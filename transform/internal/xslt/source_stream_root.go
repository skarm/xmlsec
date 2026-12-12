package xslt

import (
	"context"
	"errors"
	"io"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

func (ec *execContext) canApplyStreamedRootMode(inst *sourceDocumentInst, apply *applyTemplatesInst) bool {
	if apply.Select != nil || len(apply.Sort) != 0 || len(apply.Params) != 0 || apply.usesXSLT10() {
		return false
	}

	mode, restore := ec.pushMode(apply.Mode)
	defer restore()

	sheet := ec.activeModePackage()
	if sheet == nil || sheet != ec.effectiveStylesheet() || len(sheet.usedPackages) != 0 {
		return false
	}

	def := ec.lookupModeDef(mode)
	if def == nil || !def.Streamable || def.Typed != "" && def.Typed != "no" || def.OnNoMatch != onNoMatchShallowCopy {
		return false
	}

	for _, group := range [][]*template{sheet.modeTemplates[mode], sheet.modeTemplates[modeAll]} {
		for _, rule := range group {
			if len(rule.Params) != 0 || rule.ContextItemAs != "" || !rootStreamPattern(rule.Match, true) ||
				!rootStreamTemplateBody(rule.Body) {
				return false
			}
		}
	}

	allowed := accumulatorGrant(inst.UseAccumulators, sheet)
	for def := range allowed {
		if !rootStreamAccumulator(def) {
			return false
		}
	}

	return true
}

// executeStreamedRootMode copies the document and its envelope while applying
// ordinary shallow-copy dispatch inside one direct child record at a time.
func (ec *execContext) executeStreamedRootMode(ctx context.Context, inst *sourceDocumentInst, apply *applyTemplatesInst, options xdm.ParseOptions, input io.Reader, reader io.Closer, original, resolved string) error {
	defer ec.restoreExecutionFocus(ec.captureExecutionFocus())
	defer ec.pushDeclarationBaseURI(apply.StaticBaseURI)()

	mode, restoreMode := ec.pushMode(apply.Mode)
	defer restoreMode()
	defer ec.pushPackage(ec.activeModePackage())()

	doc := newStreamedDocument(resolved)

	source, merge, initial := ec.sourceDoc, ec.inMergeAction, ec.initialTemplateCall
	ec.sourceDoc, ec.inMergeAction, ec.initialTemplateCall = doc, false, false

	defer func() { ec.sourceDoc, ec.inMergeAction, ec.initialTemplateCall = source, merge, initial }()

	ec.setIterateContext(xdm.NodeItem{Node: doc}, 1)
	ec.size = 1

	if _, err := ec.selectNodeTemplate(ctx, doc, mode); err != nil {
		return errors.Join(err, reader.Close(), ctx.Err())
	}

	state := streamedRootMode{ec: ec, ctx: ctx, doc: doc, options: options, mode: mode}
	state.accum = newRootStreamAccumulators(ec.effectiveStylesheet(), inst.UseAccumulators)

	finishDoc := ec.beginShallowCopyDocument(doc)

	defer state.restoreEnvelope()

	if err := state.accum.beginDocument(ctx, ec, doc); err != nil {
		finishDoc(false)

		return errors.Join(err, reader.Close(), ctx.Err())
	}

	records := tree.RecordOptions{Limits: options.Limits, MaxInputBytes: int64(options.Limits.MaxBytes)}
	err := options.ReadRootRecords(ctx, input, records, state.recordHooks(), state.emitRecord)

	err = errors.Join(err, reader.Close(), ctx.Err())
	if err == nil {
		err = state.accum.documentEnd(ctx, ec, doc)
	}

	state.restoreEnvelope()
	finishDoc(err == nil)

	if err != nil {
		if state.processingError || preserveControlFailure(ctx, err) != nil {
			return err
		}

		return documentParsingError(original, err)
	}

	markCompletedSourceStream(ctx)

	return nil
}

type streamedRootMode struct {
	ec              *execContext
	ctx             context.Context
	doc             *xdm.Document
	envelope        *xdm.Document
	envelopeNode    *tree.Node
	releaseEnvelope func()
	accum           rootStreamAccumulators
	options         xdm.ParseOptions
	mode            string
	processingError bool
}

func (s *streamedRootMode) recordHooks() tree.RootRecordHooks {
	return tree.RootRecordHooks{
		OpenEnvelope:  func(doc *tree.Document) error { return s.noteError(s.openEnvelope(doc)) },
		Leaf:          func(node *tree.Node) error { return s.noteError(s.emitLeaf(node)) },
		CloseEnvelope: func() error { return s.noteError(s.closeEnvelope()) },
	}
}

func (s *streamedRootMode) noteError(err error) error {
	s.processingError = s.processingError || err != nil

	return err
}

func (s *streamedRootMode) openEnvelope(snapshot *tree.Document) error {
	doc, err := s.wrap(snapshot)
	if err != nil {
		return err
	}

	s.envelope = doc
	_, s.envelopeNode = tree.Unwrap(snapshot.Root())

	root := doc.DocumentElement()
	if err := s.accum.beginEnvelope(s.ctx, s.ec, root); err != nil {
		return err
	}

	// The root has no children in this view. Admission allows only
	// motionless name/attribute tests, so match decisions here are final.
	rule, err := s.accum.selectEnvelopeTemplate(s.ctx, s.ec, root, s.mode)
	if err != nil {
		return err
	}

	if rule != nil {
		return ErrSourceStreamingUnavailable
	}

	s.releaseEnvelope, err = s.ec.beginShallowCopyElement(root)
	if err != nil {
		return err
	}

	return s.ec.applyTemplatesToAttributes(s.ctx, root, modeCurrent)
}

func (s *streamedRootMode) restoreEnvelope() {
	if s.releaseEnvelope != nil {
		s.releaseEnvelope()
		s.releaseEnvelope = nil
	}
}

func (s *streamedRootMode) closeEnvelope() error {
	defer s.restoreEnvelope()

	return s.accum.endEnvelope(s.ctx, s.ec, s.envelope.DocumentElement())
}

func (s *streamedRootMode) emitRecord(snapshot *tree.Document) error {
	_, record := tree.Unwrap(snapshot.Root())

	return s.noteError(s.emit(record, s.envelopeNode != nil, snapshot.Version()))
}

func (s *streamedRootMode) emitLeaf(source *tree.Node) error {
	leaf := *source
	version := s.doc.Version()

	if s.envelope != nil {
		version = s.envelope.Version()
	}

	return s.emit(&leaf, source.Parent != nil, version)
}

func (s *streamedRootMode) emit(node *tree.Node, enclosed bool, version string) error {
	snapshot := s.recordSnapshot(node, enclosed, version)

	doc, err := s.wrap(snapshot)
	if err != nil {
		return err
	}

	item := doc.FirstChild()
	if enclosed {
		item = doc.DocumentElement().FirstChild()
		if len(s.ec.effectiveStripSpace()) != 0 {
			s.ec.stripWhitespaceFromDoc(doc)

			if doc.DocumentElement().FirstChild() == nil {
				return nil
			}
		}
	}

	return s.applyRecord(doc, item)
}

func (s *streamedRootMode) recordSnapshot(node *tree.Node, enclosed bool, version string) *tree.Document {
	root := node

	if enclosed {
		// Supply real ancestor attributes, namespaces and xml:space to
		// the record without retaining any preceding or succeeding child.
		envelope := *s.envelopeNode
		node.Parent = &envelope
		envelope.Children = []*tree.Node{node}
		root = &envelope
	}

	snapshot := tree.FromNodes([]*tree.Node{root}, s.options.Limits)
	tree.SetDraftXMLVersion(snapshot, version)
	tree.SetBaseURI(snapshot, s.doc.URL())

	return snapshot
}

func (s *streamedRootMode) applyRecord(doc *xdm.Document, item xdm.Node) error {
	order := s.ec.docOrderCache

	s.ec.docOrderCache = xpath.NewDocOrderCache()
	defer func() { s.ec.docOrderCache = order }()

	if err := xpath.Charge(s.ctx, 1); err != nil {
		return err
	}

	restore := s.accum.attachRecord(s.ec, doc)
	defer restore()

	if err := s.accum.visitRecord(s.ctx, s.ec, item); err != nil {
		return err
	}

	s.ec.position, s.ec.size = 1, 1
	defer s.ec.leaveStreamedGroupingContext()()

	return s.ec.applyTemplates(s.ctx, item, modeCurrent, nil)
}

func (s *streamedRootMode) wrap(snapshot *tree.Document) (*xdm.Document, error) {
	if s.options.BeforeWrap != nil {
		if err := s.options.BeforeWrap(s.ctx, snapshot); err != nil {
			return nil, err
		}
	}

	doc, err := xdm.WrapDocument(s.ctx, snapshot)
	if err == nil {
		doc.SetURL(s.doc.URL())
	}

	return doc, err
}

// Root-mode dispatch never executes user instructions on the envelope. Rules
// inside each record may inspect the ancestor chain and grounded values.
func rootStreamPattern(p *pattern, elementsOnly bool) bool {
	if p == nil || p.compat {
		return false
	}

	for _, alt := range p.Alternatives {
		var path xpath.LocationPath

		switch exp := alt.expr.(type) {
		case xpath.LocationPath:
			path = exp
		case *xpath.LocationPath:
			path = *exp
		default:
			return false
		}

		if path.Absolute || len(path.Steps) == 0 || !rootStreamPatternPath(p, path, elementsOnly) {
			return false
		}
	}

	return true
}

// streamNamedAttributePattern identifies attribute rules that need at most
// the owning element, which is available with a complete record.
func streamNamedAttributePattern(p *pattern) bool {
	if p == nil || p.compat || len(p.Alternatives) == 0 {
		return false
	}

	for _, alt := range p.Alternatives {
		var path xpath.LocationPath

		switch exp := alt.expr.(type) {
		case xpath.LocationPath:
			path = exp
		case *xpath.LocationPath:
			path = *exp
		default:
			return false
		}

		if !streamNamedAttributePath(path) {
			return false
		}
	}

	return true
}

func streamNamedAttributePath(path xpath.LocationPath) bool {
	n := len(path.Steps)
	if path.Absolute || n == 0 || n > 2 {
		return false
	}

	attribute := path.Steps[n-1]
	if _, named := attribute.NodeTest.(xdm.NameTest); !named || attribute.Axis != xpath.AxisAttribute || len(attribute.Predicates) != 0 {
		return false
	}

	if n == 1 {
		return true
	}

	owner := path.Steps[0]
	_, named := owner.NodeTest.(xdm.NameTest)

	return named && owner.Axis == xpath.AxisChild && len(owner.Predicates) == 0
}

func rootStreamPatternPath(p *pattern, path xpath.LocationPath, elementsOnly bool) bool {
	for i, step := range path.Steps {
		if step.Axis != xpath.AxisChild {
			return false
		}

		if _, name := step.NodeTest.(xdm.NameTest); !name {
			test, kind := step.NodeTest.(xdm.TypeTest)
			if elementsOnly || !kind || i != len(path.Steps)-1 {
				return false
			}

			switch test.Kind {
			case xdm.NodeKindNode, xdm.NodeKindText, xdm.NodeKindComment, xdm.NodeKindProcessingInstruction:
			default:
				return false
			}
		}

		kinds := xpath.StreamAxisKinds(step, xpath.StreamNodes)
		for pIdx := range step.Predicates {
			predicate := p.predicates[&step.Predicates[pIdx]]
			if predicate == nil || !predicate.focusFree || !rootStreamExpression(predicate.compiled, kinds, true) {
				return false
			}
		}
	}

	return true
}

func rootStreamTemplateBody(body []instruction) bool {
	for _, inst := range body {
		if source, ok := inst.(interface{ usesXSLT10() bool }); ok && source.usesXSLT10() {
			return false
		}

		if !rootStreamTemplateInstruction(inst) {
			return false
		}
	}

	return true
}

func rootStreamTemplateInstruction(inst instruction) bool {
	switch value := inst.(type) {
	case *ifInst:
		return rootStreamExpression(value.Test, xpath.StreamElement, false) && rootStreamTemplateBody(value.Body)
	case *nextMatchInst:
		return len(value.Params) == 0
	case *copyInst:
		return value.Select == nil && len(value.UseAttrSets) == 0 && value.CopyNamespacesAVT == nil &&
			value.InheritNamespacesAVT == nil && value.TypeName == "" && value.Validation == "" && rootStreamTemplateBody(value.Body)
	case *valueOfInst:
		return value.Select != nil && value.Separator == nil && len(value.Body) == 0 &&
			rootStreamExpression(value.Select, xpath.StreamElement, false)
	case *literalTextInst:
		return value.TVT == nil
	case *textInst:
		return value.TVT == nil
	default:
		return false
	}
}

func rootStreamExpression(expr *xpath.Expression, kinds xpath.StreamKinds, predicate bool) bool {
	return rootStreamExpressionWithUsage(expr, kinds, xpath.StreamTransmission, predicate)
}

func rootStreamExpressionWithUsage(expr *xpath.Expression, kinds xpath.StreamKinds, usage xpath.StreamUsage, predicate bool) bool {
	if expr == nil || !rootStreamXPathSyntax(expr) {
		return false
	}

	for _, ref := range expr.StaticReferences(nil).FunctionNames {
		if !rootStreamFunction(ref) {
			return false
		}
	}

	focus := xpath.StreamClass{Posture: xpath.StreamStriding, Kinds: kinds}
	if kinds == 0 {
		focus = xpath.StreamInvalid() // An accumulator initial value has no focus.
	}

	result := expr.ClassifyStream(xpath.StreamContext{Focus: focus, Current: focus, Pattern: predicate})
	if usage != xpath.StreamTransmission {
		result = streamOperands(usage, result)
	}

	return !result.Unknown && result.Posture == xpath.StreamGrounded && result.Sweep == xpath.StreamMotionless &&
		(!predicate || result.Kinds&xpath.StreamNumeric == 0)
}

func rootStreamXPathSyntax(expr *xpath.Expression) bool {
	allowed := true

	xpath.WalkExpr(expr.AST(), func(node xpath.Expr) bool {
		if !allowed {
			return false
		}

		switch value := node.(type) {
		case xpath.RootExpr, xpath.NamedFunctionRef, xpath.DynamicFunctionCall, xpath.InlineFunctionExpr, xpath.PlaceholderExpr,
			xpath.FLWORExpr, xpath.QuantifiedExpr, xpath.TryCatchExpr:
			allowed = false
		case xpath.LocationPath:
			allowed = rootStreamMotionlessPath(value)
		case xpath.BinaryExpr:
			allowed = value.Op != xpath.TokenNodePre && value.Op != xpath.TokenNodeFol
		case xpath.FunctionCall:
			name, builtin := expr.StreamingFunction(value)
			if builtin && name == "key" {
				// Only the third argument supplies the tree in which the
				// index is built. That tree has to come from an outer binding.
				allowed = len(value.Args) == 3 && rootStreamOuterBinding(value.Args[2])
			}
		}

		return allowed
	})

	return allowed
}

func rootStreamMotionlessPath(path xpath.LocationPath) bool {
	if path.Absolute {
		return false
	}

	for _, step := range path.Steps {
		if len(step.Predicates) != 0 || streamDocumentElementTest(step.NodeTest) {
			return false
		}

		switch step.Axis {
		case xpath.AxisSelf, xpath.AxisParent, xpath.AxisAncestor, xpath.AxisAncestorOrSelf, xpath.AxisAttribute:
		default:
			return false
		}
	}

	return true
}

func rootStreamOuterBinding(expr xpath.Expr) bool {
	switch expr.(type) {
	case xpath.VariableExpr, *xpath.VariableExpr:
		return true
	default:
		return false
	}
}

func rootStreamFunction(ref xpath.FunctionNameRef) bool {
	switch ref.URI {
	case xpath.NSFn:
		switch ref.Name {
		case lexicon.FnCurrent, streamFnNot, lexicon.ValueTrue, lexicon.ValueFalse, lexicon.TypeBoolean, fnNameString, fnNameData, sourceAggregateCount, "key", "lang", "matches", lexicon.FnAccumulatorBefore:
			return true
		}
	case lexicon.NamespaceMap:
		return ref.Name == "put" || ref.Name == "contains"
	case lexicon.NamespaceXSD:
		return true // Constructor functions atomize their arguments.
	}

	return false
}
