package xpath

import "github.com/skarm/xmlsec/internal/transform/xdm"

func (s streamClassifier) classifyPath(expr Expr, ctx StreamContext) StreamClass {
	classify := func(e Expr) StreamClass { return s.classify(e, ctx) }
	switch e := expr.(type) {
	case ContextItemExpr:
		return ctx.Focus
	case RootExpr:
		return streamRoot(ctx.Focus)
	case LocationPath:
		return s.path(e, ctx)
	case PathExpr:
		left := classify(e.Filter)

		scanning := s.streamPatternPrefix(e.Filter, ctx)
		if _, dot := derefExpr(e.Filter).(ContextItemExpr); dot && left.Kinds&^StreamNodes == 0 {
			// A node context item can use the equivalent self::node() prefix.
			scanning = true
		}

		return s.pathFrom(left, *e.Path, ctx, scanning)

	case PathStepExpr:
		left := classify(e.Left)
		if e.DescOrSelf {
			left = streamPathJoin(left, ClassifyStreamAxis(AxisDescendantOrSelf, StreamNodes, left.StreamFocus()))
		}

		return s.mapping(left, e.Right, ctx)
	case SimpleMapExpr:
		return s.mapping(classify(e.Left), e.Right, ctx)
	case FilterExpr:
		return s.filter(classify(e.Expr), e.Predicates, ctx)
	default:
		return StreamClass{Unknown: true, Kinds: StreamAll}
	}
}

// ClassifyStreamAxis implements the context posture transition table in §19.8.8.9.
func ClassifyStreamAxis(axis AxisType, kinds StreamKinds, focus StreamClass) StreamClass {
	if focus.Posture == StreamRoaming {
		return StreamInvalid()
	}

	if focus.Posture == StreamGrounded || kinds == 0 {
		return StreamClass{Kinds: kinds, Unknown: focus.Unknown}
	}

	c := StreamClass{Kinds: kinds, Posture: StreamStriding, Unknown: focus.Unknown}

	switch axis {
	case AxisParent, AxisAncestor, AxisAncestorOrSelf:
		c.Posture = StreamClimbing
	case AxisAttribute, AxisNamespace:
	case AxisSelf:
		if focus.Posture == StreamClimbing || focus.Posture == StreamCrawling && kinds&StreamElement != 0 {
			c.Posture = focus.Posture
		}
	case AxisChild, AxisDescendant, AxisDescendantOrSelf:
		if focus.Posture != StreamStriding {
			return StreamInvalid()
		}

		c.Sweep = StreamConsuming

		if axis != AxisChild && kinds&StreamElement != 0 {
			c.Posture = StreamCrawling
		}
	default:
		return StreamInvalid()
	}

	return c
}

// StreamAxisKinds infers the type of an axis step without consulting instance data.
func StreamAxisKinds(step Step, input StreamKinds) StreamKinds {
	var allowed StreamKinds

	switch step.Axis {
	case AxisChild, AxisDescendant:
		if input&streamContainers != 0 {
			allowed = StreamElement | StreamLeaf
		}
	case AxisAttribute:
		if input&StreamElement != 0 {
			allowed = StreamAttribute
		}
	case AxisNamespace:
		if input&StreamElement != 0 {
			allowed = StreamNamespace
		}
	case AxisParent, AxisAncestor:
		if input&(StreamNodes&^StreamDocument) != 0 {
			allowed = streamContainers
		}
	case AxisAncestorOrSelf:
		allowed = input & StreamNodes
		if input&(StreamNodes&^StreamDocument) != 0 {
			allowed |= streamContainers
		}
	case AxisSelf:
		allowed = input & StreamNodes
	case AxisDescendantOrSelf:
		allowed = input & StreamNodes
		if input&streamContainers != 0 {
			allowed |= StreamElement | StreamLeaf
		}
	default:
		if input&(StreamNodes&^StreamDocument) != 0 {
			allowed = StreamElement | StreamLeaf
		}
	}

	if _, name := step.NodeTest.(xdm.NameTest); name {
		switch step.Axis {
		case AxisAttribute:
			return allowed & StreamAttribute
		case AxisNamespace:
			return allowed & StreamNamespace
		default:
			return allowed & StreamElement
		}
	}

	return allowed & StreamTypeKinds(step.NodeTest)
}

func (s streamClassifier) path(path LocationPath, ctx StreamContext) StreamClass {
	start := ctx.Focus
	if path.Absolute {
		start = streamRoot(start)
	}

	patternSyntax := len(path.Steps) == 0 || path.Steps[0].Axis != AxisSelf || path.Steps[0].ExplicitAxis

	return s.pathFrom(start, path, ctx, patternSyntax)
}

func (s streamClassifier) pathFrom(start StreamClass, path LocationPath, ctx StreamContext, patternSyntax bool) StreamClass {
	result := start
	scanning := patternSyntax && streamForward(start.Posture)

	for i := 0; i < len(path.Steps); i++ {
		step := path.Steps[i]
		if i+1 < len(path.Steps) && streamDescendantAbbreviation(step, path.Steps[i+1]) {
			i++
			step = path.Steps[i]
			step.Axis = AxisDescendant
		}

		if result.Sweep == StreamFreeRanging {
			return result
		}

		focus := result.StreamFocus()
		kinds := StreamAxisKinds(step, focus.Kinds)
		axis := ClassifyStreamAxis(step.Axis, kinds, focus)

		scanning = scanning && scanAxis(step.Axis)

		scanned := scanning && axis.Sweep == StreamFreeRanging && focus.Posture == StreamCrawling
		if scanned {
			axis = StreamClass{Kinds: kinds, Sweep: StreamConsuming, Posture: StreamStriding}
			if kinds&StreamElement != 0 {
				axis.Posture = StreamCrawling
			}
		}

		scanning = scanning && s.scanningPredicates(step.Predicates, axis, ctx)
		if scanned && !scanning {
			return StreamInvalid()
		}

		axis = s.filter(axis, step.Predicates, ctx)
		if axis.Sweep == StreamFreeRanging {
			return axis
		}

		result = streamPathJoin(result, axis)
	}

	return result
}

// A // step followed by an unfiltered child test can use a descendant axis
// directly. Child predicates cannot be moved because their focus is per parent.
func streamDescendantAbbreviation(step, next Step) bool {
	return step.Axis == AxisDescendantOrSelf && !step.ExplicitAxis && next.Axis == AxisChild && len(next.Predicates) == 0
}

// PeerUnion identifies a union of child-only paths at the same depth.
// For direct iteration the merged document-order result contains only peers.
func (e *Expression) PeerUnion() bool {
	if e == nil {
		return false
	}

	union, ok := derefExpr(e.AST()).(UnionExpr)

	return ok && sameChildDepth(union.Left, union.Right)
}

func sameChildDepth(a, b Expr) bool {
	left, leftOK := derefExpr(a).(LocationPath)
	right, rightOK := derefExpr(b).(LocationPath)

	if !leftOK || !rightOK || left.Absolute != right.Absolute || len(left.Steps) != len(right.Steps) {
		return false
	}

	for i := range left.Steps {
		if left.Steps[i].Axis != AxisChild || right.Steps[i].Axis != AxisChild {
			return false
		}
	}

	return true
}

func (s streamClassifier) streamPatternPrefix(expr Expr, ctx StreamContext) bool {
	switch value := derefExpr(expr).(type) {
	case LocationPath:
		if value.Absolute {
			return false
		}

		for _, step := range value.Steps {
			if !scanAxis(step.Axis) || !s.scanningPredicates(step.Predicates, StreamClass{Posture: StreamStriding, Kinds: StreamNodes}, ctx) {
				return false
			}
		}

		return len(value.Steps) != 0
	case UnionExpr:
		return s.streamPatternPrefix(value.Left, ctx) && s.streamPatternPrefix(value.Right, ctx)
	case IntersectExceptExpr:
		return s.streamPatternPrefix(value.Left, ctx) && s.streamPatternPrefix(value.Right, ctx)
	}

	return false
}

func scanAxis(axis AxisType) bool {
	switch axis {
	case AxisChild, AxisDescendant, AxisDescendantOrSelf, AxisAttribute, AxisSelf:
		return true
	default:
		return false
	}
}

func (s streamClassifier) scanningPredicates(predicates []Expr, node StreamClass, ctx StreamContext) bool {
	ctx.Pattern = true
	ctx.Focus = node.StreamFocus()

	for _, predicate := range predicates {
		c := s.classify(predicate, ctx)
		if c.Sweep != StreamMotionless || c.Kinds&StreamNumeric != 0 || c.Unknown {
			return false
		}
	}

	return true
}

func (s streamClassifier) filter(base StreamClass, predicates []Expr, ctx StreamContext) StreamClass {
	if base.Sweep == StreamFreeRanging || base.Kinds == 0 {
		return base
	}

	ctx.Focus = base.StreamFocus()
	if base.Posture == StreamCrawling {
		for _, predicate := range predicates {
			if !s.numericFocusIndependent(predicate) {
				continue
			}

			if c := s.classify(predicate, ctx); c.Kinds == StreamNumeric && c.Sweep == StreamMotionless {
				base.Posture = StreamStriding

				return base
			}
		}
	}

	for _, predicate := range predicates {
		c := s.classify(predicate, ctx)
		if c.Sweep != StreamMotionless {
			return StreamInvalid()
		}

		base.Unknown = base.Unknown || c.Unknown
	}

	return base
}

func (s streamClassifier) numericFocusIndependent(expr Expr) bool {
	switch e := derefExpr(expr).(type) {
	case LiteralExpr, VariableExpr:
		return true
	case BinaryExpr:
		return s.numericFocusIndependent(e.Left) && s.numericFocusIndependent(e.Right)
	case UnaryExpr:
		return s.numericFocusIndependent(e.Operand)
	case RangeExpr:
		return s.numericFocusIndependent(e.Start) && s.numericFocusIndependent(e.End)
	case FilterExpr:
		return s.numericFocusIndependent(e.Expr)
	case SequenceExpr:
		for _, item := range e.Items {
			if !s.numericFocusIndependent(item) {
				return false
			}
		}

		return true
	case FunctionCall:
		name := s.qualifiedName(e.Prefix, e.Name, NSFn)
		if name.URI != NSFn || len(e.Args) == 0 {
			return false
		}

		switch name.Name {
		case fnNameCount, nameSum, fnNameAvg, fnNameMin, fnNameMax, nameFloor, nameCeiling, nameRound, fnNameIndexOf:
			for _, arg := range e.Args {
				if !s.numericFocusIndependent(arg) {
					return false
				}
			}

			return true
		}
	}

	return false
}

func (s streamClassifier) mapping(left StreamClass, right Expr, ctx StreamContext) StreamClass {
	if left.Sweep == StreamFreeRanging || left.Kinds == 0 {
		return left
	}

	ctx.Focus = left.StreamFocus()

	ctx.Group = StreamInvalid()
	if ctx.Current.Posture != StreamGrounded && ctx.Current.Posture != StreamRoaming {
		ctx.Current.Posture = StreamClimbing
	}

	return streamPathJoin(left, s.classify(right, ctx))
}

func streamPathJoin(left, right StreamClass) StreamClass {
	if left.Sweep == StreamFreeRanging || right.Sweep == StreamFreeRanging {
		return StreamInvalid()
	}

	right.Sweep = max(left.Sweep, right.Sweep)
	right.Unknown = right.Unknown || left.Unknown

	return right
}
