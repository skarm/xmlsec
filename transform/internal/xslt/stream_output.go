package xslt

import (
	"context"
	"errors"
	"io"
	"math/big"
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

// Read a single source-dependent expression before executing its surrounding
// constructor. The normal evaluator owns conditional output, validation,
// rollback and result document registration.
type streamOutputPlan struct {
	jsonChild           *xpath.Expression
	projection          *streamConstructorProjection
	children            *copyOfInst
	fork                *streamForkPlan
	root                *copyInst
	child               *xpath.Expression
	absorbing           *funcKey
	copyMode            *applyTemplatesInst
	choice              *streamOutputChoice
	nameFilter          *xpath.Expression
	fragment            string
	recordMode          string
	named               string
	sets                []string
	position            int64
	repeatedDocument    bool
	jsonFirst           bool
	defaultApply        bool
	rootLoop            bool
	targeted            bool
	hasLocalBindings    bool
	documentSnapshot    bool
	documentElementCopy bool
	documentString      bool
	countContent        bool
	jsonComposite       bool
	indentJSON          bool
}

func (p *streamOutputPlan) needsChildEvents() bool {
	return p.documentString || p.nameFilter != nil || p.jsonComposite || p.documentSnapshot || p.countContent || p.projection.whenTrue.allText || p.projection.whenTrue.firstText
}

func planStreamOutput(body []instruction) *streamOutputPlan {
	p := &streamOutputPlan{}
	if !p.body(body) || !p.targeted {
		return nil
	}

	if p.projection == nil {
		p.projection = &streamConstructorProjection{}
	}

	return p
}

func (p *streamOutputPlan) body(body []instruction) bool {
	for _, inst := range body {
		if info, ok := inst.(interface{ usesXSLT10() bool }); ok && info.usesXSLT10() {
			return false
		}

		if !p.instruction(inst) {
			return false
		}
	}

	return true
}

func (p *streamOutputPlan) instruction(inst instruction) bool {
	switch inst.(type) {
	case *copyOfInst, *assertInst, *messageInst, *mapInst, *chooseInst, *wherePopulatedInst, *onEmptyInst, *resultDocumentInst, *copyInst, *onNonEmptyInst, *elementInst, *literalResultElement, *documentInst:
		p.targeted = true
	}

	switch v := inst.(type) {
	case *namespaceInst:
		return p.avt(v.Name) && p.expression(v.Select, streamProjectionValueOf) && p.body(v.Body)
	case *commentInst:
		return p.expression(v.Select, streamProjectionValueOf) && p.body(v.Body)
	case *piInst:
		return p.avt(v.Name) && p.expression(v.Select, streamProjectionValueOf) && p.body(v.Body)
	case *assertInst:
		return p.expression(v.Test, streamProjectionValueOf) && p.avt(v.ErrorCode) && p.expression(v.Select, streamProjectionConstructedContent) && p.body(v.Body)
	case *messageInst:
		return p.avt(v.Terminate) && p.avt(v.ErrorCode) && p.expression(v.Select, streamProjectionConstructedContent) && p.body(v.Body)
	case *mapInst:
		return p.sharedMap(v) || p.body(v.Body)
	case *mapEntryInst:
		return p.expression(v.Key, streamProjectionValueOf) && p.expression(v.Select, streamProjectionSequence) && p.body(v.Body)
	case *resultDocumentInst:
		return p.planSecondary(v)
	case *literalResultElement:
		return p.planLiteral(v)
	case *attributeInst:
		p.targeted = true
		return p.outputAttribute(v)
	case *elementInst:
		return p.outputElement(v)
	case *textInst:
		return p.avt(v.TVT)
	case *literalTextInst:
		return p.avt(v.TVT)
	}

	return p.outputControl(inst)
}

func (p *streamOutputPlan) outputControl(inst instruction) bool {
	switch v := inst.(type) {
	case *documentInst:
		return p.body(v.Body)
	case *wherePopulatedInst:
		return p.body(v.Body)
	case *onEmptyInst:
		return p.expression(v.Select, streamProjectionConstructedContent) && p.body(v.Body)
	case *onNonEmptyInst:
		return p.expression(v.Select, streamProjectionConstructedContent) && p.body(v.Body)
	case *ifInst:
		return p.outputIf(v)
	case *variableInst:
		p.hasLocalBindings = true
		return p.outputVariable(v)
	case *chooseInst:
		return p.outputChoose(v)
	case *tryCatchInst:
		return p.planTry(v)
	case *copyInst, *copyOfInst:
		return p.copyInstruction(inst)
	case *valueOfInst:
		if p.projection == nil && v.Select != nil && streamRecordResultContext(v.Select) && independentConstructorAVT(v.Separator) {
			p.projection = &streamConstructorProjection{expression: v.Select}
			p.documentString, p.targeted = true, true

			return true
		}

		return p.avt(v.Separator) && p.expression(v.Select, streamProjectionValueOf) && p.body(v.Body)
	case *xslSequenceInst:
		return v.Select != nil && p.expression(v.Select, streamProjectionConstructedContent)
	case *applyTemplatesInst:
		if p.projection == nil && v.Select == nil && v.Mode != "" && len(v.Params)+len(v.Sort) == 0 {
			p.targeted = true
			p.copyMode = v
			p.projection = &streamConstructorProjection{consumer: v}

			return true
		}

		return p.applyProjection(v)
	case *iterateInst:
		return p.outputIteration(v)
	case *forEachInst:
		return p.loop(v)
	case *forkInst:
		return p.planFork(v)
	}

	return false
}

func (p *streamOutputPlan) avt(a *avt) bool {
	if a != nil {
		for _, part := range a.parts {
			if !p.expression(part.expr, streamProjectionValueOf) {
				return false
			}
		}
	}

	return true
}

func outputIndependent(e *xpath.Expression) bool {
	if e == nil || streamProjectionIndependent(e) {
		return true
	}

	return outputLocal(e, e.AST())
}

func outputLocal(e *xpath.Expression, syntax xpath.Expr) bool {
	switch v := syntax.(type) {
	case xpath.SequenceExpr:
		for _, item := range v.Items {
			if !outputLocal(e, item) {
				return false
			}
		}

		return true
	case xpath.SimpleMapExpr:
		return outputLocal(e, v.Left) && boundedStreamModeSyntax(e, v.Right, streamModeUse{withVariables: true})
	case xpath.DynamicFunctionCall:
		if _, ok := v.Func.(xpath.VariableExpr); !ok {
			return false
		}

		return outputLocal(e, xpath.SequenceExpr{Items: v.Args})
	case xpath.NamedFunctionRef, xpath.VariableExpr, xpath.LiteralExpr:
		return true
	case xpath.PathStepExpr:
		return outputLocal(e, v.Left) && streamContinuationLocal(e, v.Right)
	case xpath.PathExpr:
		return outputLocal(e, v.Filter) && v.Path != nil && !v.Path.Absolute && boundedStreamModeSyntax(e, *v.Path, streamModeUse{withVariables: true, detached: true})
	case xpath.TreatAsExpr:
		return outputLocal(e, v.Expr)
	case xpath.InstanceOfExpr:
		return outputLocal(e, v.Expr)
	case xpath.ConcatExpr:
		return outputLocal(e, v.Left) && outputLocal(e, v.Right)
	case xpath.BinaryExpr:
		return outputLocal(e, v.Left) && outputLocal(e, v.Right)
	}

	return outputLocalOperand(e, syntax)
}

func outputLocalOperand(e *xpath.Expression, syntax xpath.Expr) bool {
	switch v := syntax.(type) {
	case xpath.FilterExpr:
		if !outputLocal(e, v.Expr) {
			return false
		}

		for _, pred := range v.Predicates {
			if !streamContinuationLocal(e, pred) && !outputLocal(e, pred) {
				return false
			}
		}

		return true
	case xpath.UnaryExpr:
		return outputLocal(e, v.Operand)
	case xpath.MapConstructorExpr:
		for _, pair := range v.Pairs {
			if !outputLocal(e, pair.Key) || !outputLocal(e, pair.Value) {
				return false
			}
		}

		return true
	case xpath.RangeExpr:
		return outputLocal(e, v.Start) && outputLocal(e, v.End)
	case xpath.FunctionCall:
		return outputLocalCall(e, v)
	}

	return false
}

func outputLocalCall(e *xpath.Expression, v xpath.FunctionCall) bool {
	name, builtin := e.StreamingFunction(v)
	if !builtin && e.StreamingFunctionName(v).URI != lexicon.NamespaceXSD {
		return false
	}

	if builtin && name == streamFnDocumentURI && len(v.Args) == 1 {
		_, ok := v.Args[0].(xpath.ContextItemExpr)
		return ok
	}

	if builtin && (name == nameUnparsedEntityURI || name == nameUnparsedEntityPublicID) && len(v.Args) == 1 {
		return outputLocal(e, v.Args[0])
	}

	if builtin && name == "doc" && len(v.Args) == 1 {
		_, literal := v.Args[0].(xpath.LiteralExpr)
		return literal
	}

	if len(v.Args) == 0 {
		return name == lexicon.ValueTrue || name == lexicon.ValueFalse || name == streamFnCurrentDate || name == nameBaseURI
	}

	if builtin && name != streamDeepEqual && !boundedStreamModeFunction(name, streamModeUse{}) {
		return false
	}

	for _, arg := range v.Args {
		if !outputLocal(e, arg) {
			return false
		}
	}

	return true
}

func (p *streamOutputPlan) expression(e *xpath.Expression, use streamProjectionUse) bool {
	if outputArray(e) || outputExtended(e) {
		p.targeted = true
	}

	if outputIndependent(e) {
		return true
	}

	if p.projection != nil {
		return false
	}

	if p.countRootUnion(e) {
		return true
	}

	if p.planJSON(e) || p.positionFunction(e) {
		return true
	}

	if call, ok := forkFunctionCall(e.AST()); ok && len(call.Args) == 1 {
		if name, builtin := e.StreamingFunction(call); builtin && name == lexicon.FnCopyOf {
			if _, dot := call.Args[0].(xpath.ContextItemExpr); dot {
				p.targeted, p.documentSnapshot = true, true
				p.projection = &streamConstructorProjection{expression: e}

				return true
			}
		}
	}

	if snapshotDocument(e) {
		p.documentSnapshot = true
		p.projection = &streamConstructorProjection{expression: e}

		return true
	}

	if p.conditionalOutput(e, false) {
		return true
	}

	if use == streamProjectionConstructedContent && p.planPosition(e, outputPath(e.AST())) {
		return true
	}

	if plan := planStreamConstructorProjection(e, use); plan != nil && plan.whenTrue.set == nil && plan.whenFalse.set == nil && plan.whenTrue.disjointSet == nil && plan.whenFalse.disjointSet == nil {
		p.projection = plan
		return true
	}

	plan := &streamConstructorProjection{expression: e}

	syntax, ok := outputProjection(e, e.AST(), &plan.whenTrue)
	if !ok {
		plan.whenTrue = streamProjectionBranch{}
		syntax, ok = p.absorbingProjection(e, &plan.whenTrue)
	}

	if !ok {
		return false
	}

	cont, err := e.CompileFragment(syntax)
	if err != nil {
		return false
	}

	plan.continuation = cont
	p.projection = plan

	return true
}

// Replace one forward selection by its detached values. A sequence's other
// members remain in the original dynamic scope, in their original order.
func outputProjection(e *xpath.Expression, syntax xpath.Expr, b *streamProjectionBranch) (xpath.Expr, bool) {
	binding := xpath.VariableExpr{Name: streamProjectionInput}

	if path, ok := e.StreamingPositionalChildPath(syntax); ok && len(path) > 0 {
		b.path, b.copyNodes = path, true
		return binding, true
	}

	if sub, err := e.CompileFragment(syntax); err == nil {
		if path, filter, ok := sub.StreamingRecordFilterWithDescendants(); ok && streamProjectionLocalExpression(filter) {
			b.path, b.filter, b.copyNodes = path, filter, true
			return binding, true
		}
	}

	if _, _, leaf, ok := e.StreamingAncestorProjection(syntax); ok && leaf {
		copyAttr, err := e.CompileFragment(xpath.FunctionCall{Name: "Q{" + xpath.NSFn + "}" + lexicon.FnCopyOf})
		return binding, err == nil && b.planAncestorProjection(e, syntax, "", copyAttr)
	}

	if allDescendantKind(syntax, xdm.NodeKindText) {
		b.allText = true
		return binding, true
	}

	if path, text, ok := e.StreamingTextProjection(syntax); ok {
		b.path, b.textSelection, b.copyNodes = path, text, true
		return binding, true
	}

	if path, ok := e.StreamingCountPath(syntax); ok && len(path) == 1 && path[0].Descendants {
		b.path, b.copyNodes = path, true
		return binding, true
	}

	if b.planContentPath(e, syntax, true) {
		return binding, true
	}

	switch v := syntax.(type) {
	case xpath.SequenceExpr:
		items, ok := outputMembers(e, v.Items, b)
		v.Items = items

		return v, ok
	case xpath.FunctionCall:
		return outputFunction(e, v, b)
	}

	return outputWrapper(e, syntax, b)
}

func outputMembers(e *xpath.Expression, items []xpath.Expr, b *streamProjectionBranch) ([]xpath.Expr, bool) {
	out := slices.Clone(items)
	found := false

	for i, item := range items {
		if outputLocal(e, item) {
			continue
		}

		if found {
			return nil, false
		}

		out[i], found = outputProjection(e, item, b)
		if !found {
			return nil, false
		}
	}

	return out, found
}

func (p *streamOutputPlan) loop(v *forEachInst) bool {
	p.targeted = true

	if v.Select != nil && outputIndependent(v.Select) && len(v.Sort) == 0 && outputStaticBody(v.Body) {
		return true
	}

	if v.Select != nil && outputMapKeys(v.Select) {
		return streamGroupSorts(v.Sort, streamModeUse{withVariables: true})
	}

	if v.Select == nil || len(v.Sort) > 0 || p.projection != nil || v.DiscardRange {
		return false
	}

	use := streamModeUse{position: true, withVariables: true, localFork: true, isolatedIdentity: true, ancestorMetadata: true}

	if p.specialLoop(v) {
		return true
	}

	if snapshotSelection(v.Select) {
		return p.expression(v.Select, streamProjectionSequence)
	}

	operand := v.Select.AST()
	if steps, ok := v.Select.StreamingPositionalChildPath(operand); ok && len(steps) == 1 {
		q := &streamOutputPlan{rootLoop: true, projection: &streamConstructorProjection{}}
		if !q.rootLoopBody(v.Body) {
			return false
		}

		p.rootLoop, p.child, p.projection, p.sets = true, q.child, q.projection, q.sets

		return true
	}

	_, outer := streamOutermostDescendantPath(v.Select)
	if outer != nil {
		operand = outer
	}

	if path, ok := v.Select.StreamingSetPath(operand); ok && !path.Text && path.Ancestors == nil && (len(path.Steps) > 1 || outer != nil) && outputRecordBody(v.Body, use) {
		set := &streamProjectionSet{left: path, outermost: outer != nil, consumer: v}
		p.projection = &streamConstructorProjection{consumer: v, whenTrue: streamProjectionBranch{set: set}}

		return true
	}

	use.resultDocuments = true
	if !outputRecordBody(v.Body, use) {
		return false
	}

	if outer != nil {
		path, ok := v.Select.StreamingSetPath(outer)
		if !ok {
			return false
		}

		p.projection = &streamConstructorProjection{expression: v.Select, whenTrue: streamProjectionBranch{set: &streamProjectionSet{left: path, outermost: true}, copyNodes: true}}

		return true
	}

	if records, local, ok := v.Select.StreamingTextProjection(operand); ok {
		snap, err := v.Select.CompileFragment(xpath.FunctionCall{Name: "Q{" + xpath.NSFn + "}" + lexicon.FnSnapshot, Args: []xpath.Expr{local.AST()}})
		if err != nil {
			return false
		}

		p.projection = &streamConstructorProjection{expression: v.Select, whenTrue: streamProjectionBranch{path: records, keepAncestors: true, mapRight: snap}}

		return true
	}

	return p.expression(v.Select, streamProjectionCopyOf)
}

func independentOutputAVT(a *avt) bool {
	if a != nil {
		for _, part := range a.parts {
			if !outputIndependent(part.expr) {
				return false
			}
		}
	}

	return true
}

func outputRecordBody(body []instruction, use streamModeUse) bool {
	for _, inst := range body {
		if !outputRecordInstruction(inst, use) {
			return false
		}
	}

	return true
}

func outputRecordInstruction(inst instruction, use streamModeUse) bool {
	switch v := inst.(type) {
	case *variableInst:
		return outputRecordVariable(v, use)
	case *mapInst:
		return outputRecordBody(v.Body, use)
	case *forEachInst:
		return len(v.Sort) == 0 && (boundedStreamModeXPath(v.Select, use) || use.ancestorMetadata && v.Select != nil && streamAncestorPath(v.Select.AST(), false)) && outputRecordBody(v.Body, use)
	case *chooseInst:
		for _, w := range v.When {
			if (!boundedStreamModeXPath(w.Test, use) && !streamAncestorPath(w.Test.AST(), true)) || !outputRecordBody(w.Body, use) {
				return false
			}
		}

		return outputRecordBody(v.Otherwise, use)
	case *ifInst:
		return (outputIndependent(v.Test) || boundedStreamModeXPath(v.Test, use)) && outputRecordBody(v.Body, use)
	case *onEmptyInst:
		return v.Select == nil && outputRecordBody(v.Body, use)
	case *assertInst:
		return boundedStreamModeXPath(v.Test, use) && boundedStreamModeAVT(v.ErrorCode, use) && boundedStreamModeXPath(v.Select, use) && outputRecordBody(v.Body, use)
	case *messageInst:
		return boundedStreamModeAVT(v.Terminate, use) && boundedStreamModeAVT(v.ErrorCode, use) && boundedStreamModeXPath(v.Select, use) && outputRecordBody(v.Body, use)
	case *mapEntryInst:
		return boundedStreamModeXPath(v.Key, use) && boundedStreamModeXPath(v.Select, use) && outputRecordBody(v.Body, use)
	}

	return outputRecordContent(inst, use)
}

func outputRecordContent(inst instruction, use streamModeUse) bool {
	switch v := inst.(type) {
	case *applyTemplatesInst:
		return boundedStreamApply(v, use) || recordApplyAllowed(v, use)
	case *documentInst:
		return outputRecordBody(v.Body, use)
	case *elementInst:
		return outputRecordElement(v, use)
	case *copyOfInst:
		use.grouped = outputArray(v.Select)
		return streamRecordResultCopy(v) && boundedStreamModeXPath(v.Select, use)
	case *literalResultElement:
		return recordLiteral(v, use)
	case *wherePopulatedInst:
		return outputRecordBody(v.Body, use)
	case *onNonEmptyInst:
		return v.Select == nil && outputRecordBody(v.Body, use)
	case *copyInst:
		return len(v.UseAttrSets) == 0 && v.CopyNamespacesAVT == nil && v.InheritNamespacesAVT == nil &&
			boundedStreamModeXPath(v.Select, use) && outputRecordBody(v.Body, use)
	case *xslSequenceInst:
		return v.Select != nil && boundedStreamModeXPath(v.Select, use) &&
			(streamGroupSequenceAtomic(v.Select) || use.resultDocuments || outputIndependent(v.Select))
	case *commentInst:
		return len(v.Body) == 0 && outputRecordValue(v.Select, use)
	case *valueOfInst:
		return len(v.Body) == 0 && boundedStreamModeAVT(v.Separator, use) && outputRecordValue(v.Select, use)
	case *resultDocumentInst:
		return outputRecordResult(v, use)
	default:
		if !boundedStreamModeInstruction(inst, use) {
			return false
		}
	}

	return true
}

func (ec *execContext) executeStreamOutput(ctx context.Context, inst *sourceDocumentInst, options xdm.ParseOptions, input io.Reader, reader io.Closer, original, resolved string) error {
	p := inst.StreamPlan.output

	doc := newStreamedDocument(resolved)

	records := tree.RecordOptions{Limits: options.Limits, MaxInputBytes: int64(options.Limits.MaxBytes), ResolveXMLBase: xdm.BuildURI}

	if c := p.choice; c != nil {
		restore := ec.pushStreamConstructorFocus(doc)

		yes, err := ec.evalXPathEBV(ctx, c.test, doc)

		restore()

		if failure := preserveControlFailure(ctx, err); failure != nil {
			return errors.Join(failure, reader.Close())
		}

		// Replay dynamic errors inside the original constructor after parsing,
		// so malformed input takes priority and enclosing catches still apply.
		defer ec.pushStreamConstructorProjection(&streamConstructorProjection{expression: c.test}, streamForkValue{sequence: xdm.SingleBoolean(yes), err: err})()

		switch {
		case err != nil:
			p = &streamOutputPlan{projection: &streamConstructorProjection{}}
		case yes:
			p = c.yes
		default:
			p = c.no
		}
	}

	if p.fragment == "" && !p.needsChildEvents() && p.copyMode == nil && p.position == 0 && !p.rootLoop && p.root == nil && p.fork == nil && p.children == nil && (p.projection.expression != nil || p.projection.consumer != nil) {
		return ec.executeStreamConstructorProjection(ctx, inst.Body, p.projection, doc, options, input, reader, records, original)
	}

	defer ec.pushStreamConstructorFocus(doc)()

	var (
		value streamForkValue
		err   error
	)
	if p.fork == nil {
		value, err = ec.readOutputChildren(ctx, p, options, input, doc, original)
	} else {
		value, err = ec.readOutputFork(ctx, p.fork, options, input, records, original)
	}

	if err = errors.Join(err, reader.Close(), ctx.Err()); err != nil {
		return err
	}

	markCompletedSourceStream(ctx)

	if p.projection.consumer != nil || p.projection.expression != nil {
		defer ec.pushStreamConstructorProjection(p.projection, value)()
	}

	return ec.executeSequenceConstructor(ctx, inst.Body)
}

func (ec *execContext) readOutputFork(ctx context.Context, fork *streamForkPlan, options xdm.ParseOptions, input io.Reader, records tree.RecordOptions, original string) (streamForkValue, error) {
	out, err := ec.newSequenceOutput()
	if err != nil {
		return streamForkValue{}, err
	}
	defer ec.pushSequenceOutput(out)()

	scan := &documentSelection{fork: fork, label: original}

	err = ec.readStreamFork(ctx, scan, options, input, records)
	if !scan.completed || preserveControlFailure(ctx, err) != nil {
		return streamForkValue{}, err
	}

	return streamForkValue{sequence: out.pendingItems, err: err}, nil
}

func (ec *execContext) readOutputChildren(ctx context.Context, p *streamOutputPlan, options xdm.ParseOptions, input io.Reader, doc *xdm.Document, original string) (streamForkValue, error) {
	var value streamForkValue

	_, err := ec.withDocumentStream(ctx, options, input, int64(options.Limits.MaxBytes), doc, original, "", nil, nil, true, func() error {
		s := ec.documentStream

		if p.fragment != "" {
			return s.fragmentCopy(p.fragment, &value)
		}

		if p.documentString {
			return s.visitRoot(tree.RecordStep{AnyLocal: true, AnyNamespace: true}, func(*xdm.Element) error {
				var readErr error

				value.sequence, readErr = s.envelopeString()

				return readErr
			})
		}

		if p.jsonChild != nil {
			return s.readJSONChildren(p, &value)
		}

		if p.jsonComposite {
			return s.readJSONComposite(p, &value)
		}

		if p.nameFilter != nil || p.countContent {
			return s.countContent(&value, p.nameFilter)
		}

		if p.projection.whenTrue.firstText || p.projection.whenTrue.allText {
			value.continuation = p.projection.continuation

			return s.outputText(&value, p.projection.whenTrue.firstText)
		}

		if p.position == 0 && p.root == nil && !p.rootLoop {
			return s.outputDocument(p, doc, &value)
		}

		return s.visitRoot(tree.RecordStep{AnyLocal: true, AnyNamespace: true}, func(root *xdm.Element) error {
			return s.readOutputRoot(p, doc, root, &value)
		})
	})

	return value, err
}

func (s *documentStreamDispatch) readOutputRoot(p *streamOutputPlan, doc *xdm.Document, root *xdm.Element, value *streamForkValue) error {
	if p.position > 0 {
		return s.outputPosition(p, value)
	}

	shell, err := xdm.CopyNode(root, doc)
	if err != nil {
		return err
	}

	if err := doc.AddChild(shell); err != nil {
		return err
	}

	if p.children != nil {
		result := newCopyDocument(doc)
		if err := s.copyDocumentResultRoot(result, root, 0); err != nil {
			return err
		}

		value.sequence = outputChildren(result.DocumentElement())
	}

	if p.child != nil {
		return s.outputMatches(p, value)
	}

	return nil
}

func outputChildren(parent xdm.Node) xdm.ItemSlice {
	var items xdm.ItemSlice
	for child := parent.FirstChild(); child != nil; child = child.NextSibling() {
		items = append(items, xdm.NodeItem{Node: child})
	}

	return items
}

func outputPath(syntax xpath.Expr) xpath.LocationPath {
	if path, ok := syntax.(xpath.PathExpr); ok && path.Path != nil {
		if _, dot := path.Filter.(xpath.ContextItemExpr); dot {
			return *path.Path
		}
	}

	switch v := syntax.(type) {
	case xpath.LocationPath:
		return v
	case *xpath.LocationPath:
		return *v
	}

	return xpath.LocationPath{}
}

func outputRecordValue(e *xpath.Expression, use streamModeUse) bool {
	if e == nil {
		return false
	}

	use.grouped = outputArray(e)
	if boundedStreamModeXPath(e, use) || !use.resultDocuments && (streamAncestorInspection(e) || recordAttributeMath(e)) {
		return true
	}

	path := outputPath(e.AST())
	if path.Absolute || len(path.Steps) != 1 || path.Steps[0].Axis != xpath.AxisChild || len(path.Steps[0].Predicates) != 1 {
		return false
	}

	pred := outputPath(path.Steps[0].Predicates[0])

	return len(pred.Steps) == 1 && pred.Steps[0].Axis == xpath.AxisParent && rootStreamMotionlessPath(pred)
}

func (p *streamOutputPlan) planCopy(v *copyInst) bool {
	path := outputPath(v.Select.AST())
	if len(path.Steps) == 2 {
		if (outputRecordBody(v.Body, streamModeUse{withVariables: true}) || outputStaticBody(v.Body)) && p.planPosition(v.Select, path) {
			p.root = v
			return true
		}

		return false
	}

	if len(path.Steps) != 1 || path.Steps[0].Axis != xpath.AxisChild {
		return false
	}

	if _, ok := path.Steps[0].NodeTest.(xdm.NameTest); !ok {
		return false
	}

	for _, pred := range path.Steps[0].Predicates {
		test, err := v.Select.CompileFragment(pred)
		if err != nil || !rootStreamExpressionWithUsage(test, xpath.StreamElement, xpath.StreamInspection, false) {
			return false
		}
	}

	q := &streamOutputPlan{root: v, projection: &streamConstructorProjection{}}
	if !q.rootCopyBody(v.Body) {
		return false
	}

	if q.child != nil {
		if q.children != nil || !streamRecordChildPath(q.child.AST()) {
			return false
		}

		steps, ok := q.child.StreamingPositionalChildPath(q.child.AST())
		if !ok || len(steps) == 0 || steps[0].Position > 1 {
			return false
		}

		q.projection.expression = q.child
	}

	p.root, p.child, p.children, p.projection = q.root, q.child, q.children, q.projection

	return true
}

// Each snapshot carries the root start tag and a single child. Count matches
// after whitespace stripping, then retain only the selected snapshot.
func (s *documentStreamDispatch) outputPosition(p *streamOutputPlan, value *streamForkValue) error {
	remaining := p.position

	return s.outputRecords(func(node xdm.Node) error {
		if remaining <= 0 {
			return nil
		}

		defer s.ec.forkRecordOrder()()

		items, err := s.ec.evalXPath(s.ctx, p.child, node.OwnerDocument())
		if err != nil {
			return err
		}

		if xdm.SequenceLen(items.Sequence()) > 0 {
			remaining--
			if remaining == 0 {
				value.sequence = items.Sequence()
			}
		}

		return nil
	})
}

// Evaluate relative child paths against one record at a time. Only
// non-positional and first-child selections distribute over these records.
func (s *documentStreamDispatch) outputMatches(p *streamOutputPlan, value *streamForkValue) error {
	syntax := outputPath(p.child.AST())
	if len(syntax.Steps) > 0 && syntax.Steps[len(syntax.Steps)-1].Axis == xpath.AxisAttribute {
		syntax.Steps = syntax.Steps[:len(syntax.Steps)-1]
	}

	path, ok := p.child.StreamingPositionalChildPath(syntax)
	if !ok || len(path) == 0 {
		return ErrSourceStreamingUnavailable
	}

	var out streamProjectionOutput

	count := 0
	err := s.outputRecords(func(node xdm.Node) error {
		if _, ok := node.(*xdm.Element); !ok || !streamStepAcceptsPosition(path[0], node.Reference().Name(), &count) {
			return nil
		}

		defer s.ec.forkRecordOrder()()

		selected, err := s.ec.evalXPath(s.ctx, p.child, node.Parent())
		if err != nil {
			return err
		}

		return s.ec.appendStreamProjectionItems(s.ctx, streamProjectionBranch{copyNodes: true}, &out, selected.Sequence())
	})
	value.sequence = out.values

	return err
}

func (s *documentStreamDispatch) outputRecords(visit func(xdm.Node) error) error {
	if err := consumeDocumentEvents(&s.envelopeConsumed); err != nil {
		return err
	}

	for {
		event, ok, err := s.nextEvent()
		if err != nil || !ok || event.closed {
			return err
		}

		node, err := s.wrapEvent(event, true)
		if err != nil {
			return err
		}

		if node != nil {
			if err := visit(node); err != nil {
				return err
			}
		}
	}
}

func outputStaticBody(body []instruction) bool {
	q := &streamOutputPlan{projection: &streamConstructorProjection{}}
	return q.body(body)
}

func (p *streamOutputPlan) planTry(v *tryCatchInst) bool {
	if !v.RollbackOutput {
		return false
	}

	for _, c := range v.Catches {
		if !outputIndependent(c.Select) || !motionlessSourceBody(c.Body) && (len(c.Body) != 1 || !streamResultCatchValue(c.Body[0])) {
			return false
		}
	}

	if v.Select != nil {
		p.targeted = true
		return p.expression(v.Select, streamProjectionSequence)
	}

	return p.body(v.Try)
}

func (p *streamOutputPlan) planSecondary(v *resultDocumentInst) bool {
	if v.ParameterDocAVT != nil {
		return false
	}

	for _, attr := range resultDocumentAVTs(v) {
		if !independentConstructorAVT(attr) {
			return false
		}
	}

	return p.body(v.Body)
}

func (p *streamOutputPlan) planLiteral(v *literalResultElement) bool {
	if len(v.UseAttrSets) != 0 {
		return false
	}

	for _, a := range v.Attrs {
		if !p.avt(a.Value) {
			return false
		}
	}

	return p.body(v.Body)
}

func (p *streamOutputPlan) planFork(v *forkInst) bool {
	if p.projection != nil {
		return false
	}

	p.fork = planStreamFork(v, false)
	if p.fork == nil {
		return false
	}

	for _, input := range p.fork.inputs {
		if input.expression == nil {
			return false
		}
	}

	p.projection = &streamConstructorProjection{consumer: v}

	return true
}

func (p *streamOutputPlan) planPosition(expr *xpath.Expression, path xpath.LocationPath) bool {
	if len(path.Steps) == 2 && path.Steps[0].Axis == xpath.AxisChild && len(path.Steps[0].Predicates) == 0 && path.Steps[1].Axis == xpath.AxisChild && len(path.Steps[1].Predicates) == 1 {
		literal, _ := path.Steps[1].Predicates[0].(xpath.LiteralExpr)

		pos, ok := literal.Value.(*big.Int)
		if !ok || !pos.IsInt64() || pos.Sign() <= 0 {
			return false
		}

		path.Steps = slices.Clone(path.Steps)
		path.Steps[1].Predicates = nil

		selectChild, err := expr.CompileFragment(path)
		if err != nil {
			return false
		}

		p.child, p.position = selectChild, pos.Int64()
		p.projection = &streamConstructorProjection{expression: expr}

		return true
	}

	return false
}

func (p *streamOutputPlan) streamableAttributes(sheet *Stylesheet) bool {
	if p.named != "" && !streamNamedTemplate(sheet, p.named) {
		return false
	}

	if p.defaultApply && !defaultRecordMode(sheet) {
		return false
	}

	if p.choice != nil {
		return p.choice.yes.streamableAttributes(sheet) && p.choice.no.streamableAttributes(sheet)
	}

	if p.copyMode != nil {
		return p.simpleCopyMode(sheet)
	}

	if p.repeatedDocument && !documentRepetition(sheet.functions[*p.absorbing]) {
		return false
	}

	if p.absorbing != nil && !streamProjectionFunction(sheet, *p.absorbing) {
		return false
	}

	if p.recordMode != "" {
		rules := sheet.modeTemplates[p.recordMode]
		if len(rules) == 0 || len(sheet.modeTemplates[modeAll]) != 0 {
			return false
		}

		for _, rule := range rules {
			if !absorbingRecordBody(sheet, rule.Body) || len(rule.Params) != 0 {
				return false
			}
		}
	}

	sets := p.sets
	if p.root != nil {
		sets = p.root.UseAttrSets
	}

	if len(sets) != 0 {
		for _, name := range sets {
			if set := sheet.attributeSets[name]; set == nil || !set.Streamable {
				return false
			}
		}
	}

	return true
}

// A document has at most one element. Run the loop on its start tag,
// projecting the sole downward sequence from its child records.
func (p *streamOutputPlan) rootLoopBody(body []instruction) bool {
	for _, inst := range body {
		switch v := inst.(type) {
		case *literalResultElement:
			p.sets = append(p.sets, v.UseAttrSets...)
			if len(v.Attrs) != 0 || !p.rootLoopBody(v.Body) {
				return false
			}
		case *wherePopulatedInst:
			if !p.rootLoopBody(v.Body) {
				return false
			}
		case *elementInst:
			if !outputRootAVT(v.Name) || !outputRootAVT(v.Namespace) || !p.rootLoopBody(v.Body) {
				return false
			}

			p.sets = append(p.sets, v.UseAttrSets...)
		case *copyOfInst:
			if !streamRecordResultCopy(v) || !p.rootSelection(v.Select) {
				return false
			}
		case *variableInst:
			if v.Select == nil || !rootStreamExpressionWithUsage(v.Select, xpath.StreamElement, xpath.StreamAbsorption, false) {
				return false
			}
		case *xslSequenceInst:
			if !p.rootSequence(v.Select) {
				return false
			}
		default:
			if !p.instruction(inst) {
				return false
			}
		}
	}

	return true
}

func (p *streamOutputPlan) copyInstruction(inst instruction) bool {
	switch v := inst.(type) {
	case *copyInst:
		if v.CopyNamespacesAVT != nil || v.InheritNamespacesAVT != nil {
			return false
		}

		if streamRecordResultContext(v.Select) {
			return len(v.UseAttrSets) == 0 && p.body(v.Body)
		}

		if p.projection == nil && p.planCopy(v) {
			return true
		}

		return len(v.Body) == 0 && len(v.UseAttrSets) == 0 && p.expression(v.Select, streamProjectionCopyOf)
	case *copyOfInst:
		if streamRecordResultContext(v.Select) && p.projection == nil && streamRecordResultCopy(v) {
			p.documentSnapshot = true
			p.projection = &streamConstructorProjection{expression: v.Select}

			return true
		}

		if !streamRecordResultCopy(v) {
			return false
		}

		if streamRecordResultChildCopy(v) && v.CopyNamespaces && v.Validation == "" && p.projection == nil {
			p.children = v
			p.projection = &streamConstructorProjection{consumer: v}

			return true
		}

		return p.expression(v.Select, streamProjectionCopyOf)
	}

	return false
}

func (p *streamOutputPlan) rootCopyBody(body []instruction) bool {
	for _, inst := range body {
		switch child := inst.(type) {
		case *copyInst:
			if p.child != nil || child.Select == nil || !outputRecordBody([]instruction{child}, streamModeUse{}) {
				return false
			}

			p.child = child.Select
		case *copyOfInst:
			if p.child != nil || p.children != nil || !streamRecordResultCopy(child) {
				return false
			}

			if streamRecordResultChildCopy(child) && child.CopyNamespaces && child.Validation == "" {
				p.children, p.projection.consumer = child, child
			} else {
				p.child = child.Select
			}
		default:
			if !p.instruction(inst) {
				return false
			}
		}
	}

	return true
}

func (s *documentStreamDispatch) outputText(value *streamForkValue, first bool) error {
	var (
		items xdm.ItemSlice
		visit func(xdm.Node) error
	)

	visit = func(n xdm.Node) error {
		if first && len(items) > 0 {
			return nil
		}

		if n.Type() == xdm.TextNode || n.Type() == xdm.CDATASectionNode {
			copied, err := s.ec.copyFunctionNode(s.ctx, n)
			if err != nil {
				return err
			}

			items = append(items, xdm.NodeItem{Node: copied})

			return nil
		}

		for child := range xdm.Children(n) {
			if err := visit(child); err != nil {
				return err
			}
		}

		return nil
	}
	err := s.visitRoot(tree.RecordStep{AnyLocal: true, AnyNamespace: true}, func(*xdm.Element) error { return s.outputRecords(visit) })
	value.sequence = items

	return err
}

func outputFunction(e *xpath.Expression, v xpath.FunctionCall, b *streamProjectionBranch) (xpath.Expr, bool) {
	name, builtin := e.StreamingFunction(v)
	if builtin && streamHigherOrderName(name) {
		return outputHigherOrder(e, name, v, b)
	}

	if builtin && (name == sourceAggregateEmpty || name == sourceAggregateExists || name == lexicon.TypeBoolean || name == streamFnNot) && len(v.Args) == 1 {
		return outputBoolean(e, v, b)
	}

	if builtin && name == sourceAggregateCount && len(v.Args) == 1 {
		inner, ok := outputSequenceOperand(e, v.Args[0], b)
		v.Args = []xpath.Expr{inner}

		return v, ok
	}

	if builtin && name == lexicon.FnSnapshot && len(v.Args) == 1 {
		return outputSnapshot(e, v.Args[0], b)
	}

	return outputWindowFunction(e, v, b)
}

func outputWindowFunction(e *xpath.Expression, v xpath.FunctionCall, b *streamProjectionBranch) (xpath.Expr, bool) {
	binding := xpath.VariableExpr{Name: streamProjectionInput}

	name, builtin := e.StreamingFunction(v)
	if builtin && name == fnNameOutermost && len(v.Args) == 1 {
		path, ok := e.StreamingSetPath(v.Args[0])
		if !ok || path.Text || path.Ancestors != nil {
			args, found := outputMembers(e, v.Args, b)
			v.Args = args

			return v, found
		}

		b.set = &streamProjectionSet{left: path, outermost: true}
		b.copyNodes = true

		return binding, true
	}

	if builtin && name == streamFnHead && outputTextHead(v) {
		b.firstText = true
		return binding, true
	}

	if b.planWindow(e, v, streamProjectionCopyOf, "") {
		return binding, true
	}

	if builtin && name == streamFnHead && len(v.Args) == 1 {
		if inner, ok := outputAttributeHead(e, v, b); ok {
			return inner, true
		}
	}

	ref := e.StreamingFunctionName(v)
	if ref.URI != lexicon.NamespaceXSD && !(ref.URI == xpath.NSArray && ref.Name == "size") && (!builtin || !outputWrapperFunction(name)) {
		return nil, false
	}

	args, ok := outputMembers(e, v.Args, b)
	v.Args = args

	return v, ok
}

const streamLowerCase = "lower-case"

func outputRecordResult(v *resultDocumentInst, use streamModeUse) bool {
	if !use.resultDocuments || v.ParameterDocAVT != nil {
		return false
	}

	for _, attr := range resultDocumentAVTs(v) {
		if !boundedStreamModeAVT(attr, use) {
			return false
		}
	}

	return outputRecordBody(v.Body, use)
}

func (p *streamOutputPlan) applyProjection(v *applyTemplatesInst) bool {
	if len(v.Sort) != 0 || v.Select == nil || p.projection != nil {
		return false
	}

	if streamModeArguments(v.Params, true) && p.projectCopiedRecords(v.Select) {
		return true
	}

	if len(v.Params) != 0 {
		return false
	}

	if outputArray(v.Select) {
		return p.expression(v.Select, streamProjectionSequence) && p.projection != nil && p.projection.whenTrue.keepAncestors
	}

	if p.conditionalOutput(v.Select, true) {
		return true
	}

	if v.Mode == "" || v.Mode == modeDefault || v.Mode == modeUnnamed {
		if path, ok := v.Select.StreamingPositionalChildPath(v.Select.AST()); ok && len(path) > 1 {
			p.projection = &streamConstructorProjection{expression: v.Select, whenTrue: streamProjectionBranch{path: path}}
			p.defaultApply, p.targeted = true, true

			return p.projection.whenTrue.snapshotSelection(v.Select)
		}
	}

	if v.Mode != "" && p.applyRecords(v) {
		return true
	}

	call, ok := outputSequenceCall(v.Select, v.Select.AST())
	if !ok {
		return false
	}

	plan := &streamConstructorProjection{expression: v.Select}
	snapshot := xpath.FunctionCall{Name: "Q{" + xpath.NSFn + "}" + lexicon.FnSnapshot}

	call.Args[0], ok = outputMap(v.Select, call.Args[0], snapshot, &plan.whenTrue, false)
	if !ok || !plan.whenTrue.keepAncestors {
		return false
	}

	cont, err := v.Select.CompileFragment(call)
	if err != nil {
		return false
	}

	plan.continuation = cont
	p.projection, p.targeted = plan, true

	return true
}

func (p *streamOutputPlan) rootSequence(e *xpath.Expression) bool {
	return e != nil && (outputIndependent(e) || rootStreamExpressionWithUsage(e, xpath.StreamElement, xpath.StreamAbsorption, false) || p.rootSelection(e))
}

func outputRecordElement(v *elementInst, use streamModeUse) bool {
	return len(v.UseAttrSets) == 0 && outputRecordAVT(v.Name, use) && outputRecordAVT(v.Namespace, use) && outputRecordBody(v.Body, use)
}

func (p *streamOutputPlan) outputAttribute(v *attributeInst) bool {
	return p.avt(v.Name) && p.avt(v.Namespace) && p.avt(v.Separator) && p.expression(v.Select, streamProjectionValueOf) && p.body(v.Body)
}

func (p *streamOutputPlan) outputElement(v *elementInst) bool {
	return len(v.UseAttrSets) == 0 && p.avt(v.Name) && p.avt(v.Namespace) && p.body(v.Body)
}

func (s *documentStreamDispatch) outputDocument(p *streamOutputPlan, doc *xdm.Document, value *streamForkValue) error {
	if !p.documentElementCopy && !p.documentSnapshot && p.children == nil && p.copyMode == nil {
		return nil
	}

	result := newCopyDocument(doc)
	if err := s.copyDocumentResult(result, p.documentSnapshot); err != nil {
		return err
	}

	if p.documentElementCopy {
		value.sequence = xdm.ItemSlice{xdm.NodeItem{Node: result.DocumentElement()}}
	} else if p.documentSnapshot {
		value.sequence = xdm.ItemSlice{xdm.NodeItem{Node: result}}
		value.continuation = p.projection.continuation
	} else {
		value.sequence = outputChildren(result)
	}

	return nil
}

// An ancestor name projection has no descendant text for trace() to
// atomize. It can only be used when the trace has no external observer.
func (p *streamOutputPlan) supportsTrace(w io.Writer) bool {
	if p.choice != nil {
		return p.choice.yes.supportsTrace(w) && p.choice.no.supportsTrace(w)
	}

	if w == nil {
		return true
	}

	for _, a := range []*streamAncestorProjection{p.projection.whenTrue.ancestors, p.projection.whenFalse.ancestors} {
		if a != nil && a.traceNames {
			sink, ok := w.(interface{ DiscardsTrace() bool })
			return ok && sink.DiscardsTrace()
		}
	}

	return true
}

func outputAttributeHead(e *xpath.Expression, v xpath.FunctionCall, b *streamProjectionBranch) (xpath.Expr, bool) {
	binding := xpath.VariableExpr{Name: streamProjectionInput}

	path := outputPath(v.Args[0])
	if !path.Absolute {
		return nil, false
	}

	path.Absolute = false

	attr, ok := envelopeDescendantAttribute(path)
	if !ok {
		return nil, false
	}

	local, err := e.CompileFragment(xpath.LocationPath{Steps: []xpath.Step{attr}})
	if err != nil {
		return nil, false
	}

	b.path = []tree.RecordStep{{AnyLocal: true, AnyNamespace: true, Descendants: true}}
	b.shallowMetadata, b.mapRight, b.copyNodes = true, local, true
	v.Args = []xpath.Expr{binding}

	return v, true
}

func (s *documentStreamDispatch) countContent(value *streamForkValue, filter *xpath.Expression) error {
	var (
		items xdm.ItemSlice
		count int64
	)

	check := func(n xdm.Node) error {
		if filter != nil && n != nil {
			matched, err := s.ec.evalXPathEBV(s.ctx, filter, n)
			if matched {
				items = append(items, xdm.SingleBoolean(true).Get(0))
			}

			return err
		}

		if n != nil && (n.Type() == xdm.ElementNode || n.Type() == xdm.TextNode || n.Type() == xdm.CDATASectionNode) {
			count++
		}

		return nil
	}

	var walk func(xdm.Node) error

	walk = func(n xdm.Node) error {
		if n == nil {
			return nil
		}

		if err := check(n); err != nil {
			return err
		}

		for child := range xdm.Children(n) {
			if err := walk(child); err != nil {
				return err
			}
		}

		return nil
	}
	err := s.visitDescendants(check, walk)

	value.sequence = xdm.SingleInteger(count)
	if filter != nil {
		value.sequence = items
	}

	return err
}

func (s *documentStreamDispatch) readJSONComposite(p *streamOutputPlan, value *streamForkValue) error {
	return s.visitRoot(tree.RecordStep{AnyLocal: true, AnyNamespace: true}, func(root *xdm.Element) error {
		if root.LocalName() != "map" && root.LocalName() != "array" {
			return ErrSourceStreamingUnavailable
		}

		var err error

		value.sequence, err = xpath.StreamJSONComposite(root, p.indentJSON, s.outputRecords)

		return err
	})
}

func streamNamedTemplate(sheet *Stylesheet, name string) bool {
	t := sheet.namedTemplates[name]
	if t == nil || !outputRecordBody(t.Body, streamModeUse{withVariables: true}) {
		return false
	}

	return true
}

func (p *streamOutputPlan) outputVariable(v *variableInst) bool {
	if v.Select != nil && p.mapExpression(v.Select) {
		return true
	}

	if v.Select != nil {
		return (outputIndependent(v.Select) || snapshotSelection(v.Select) || outputExtended(v.Select)) && p.expression(v.Select, streamProjectionSequence)
	}

	return p.body(v.Body)
}

func outputRecordVariable(v *variableInst, use streamModeUse) bool {
	use.grouped = true

	if v.Select != nil {
		if call, ok := forkFunctionCall(v.Select.AST()); ok && len(call.Args) == 1 {
			ref := v.Select.StreamingFunctionName(call)
			if ref.URI == xpath.NSMap && ref.Name == "merge" {
				return boundedStreamModeSyntax(v.Select, call.Args[0], use)
			}
		}
	}

	return boundedStreamModeXPath(v.Select, use) && outputRecordBody(v.Body, use)
}

func recordApplyAllowed(v *applyTemplatesInst, use streamModeUse) bool {
	if v.Select == nil || len(v.Sort) != 0 {
		return false
	}

	if use.attributeRules && streamStartTagAttribute(outputPath(v.Select.AST())) && len(v.Params) == 0 && (v.Mode == "" || v.Mode == modeDefault || v.Mode == modeUnnamed) {
		return true
	}

	path, ok := v.Select.AST().(xpath.PathExpr)
	if !ok || path.Path == nil || !boundedStreamModePath(*path.Path, use) {
		return false
	}

	if _, ok := path.Filter.(xpath.VariableExpr); !ok {
		return false
	}

	for _, param := range v.Params {
		if param.Select == nil || !streamAppliesToCopy(param.Select) {
			return false
		}
	}

	return true
}

func (s *documentStreamDispatch) fragmentCopy(id string, value *streamForkValue) error {
	var (
		item  xdm.Node
		visit func(xdm.Node) error
	)

	visit = func(n xdm.Node) error {
		elem, ok := n.(*xdm.Element)
		if !ok || item != nil {
			return nil
		}

		if attr, ok := elem.GetAttributeNS("id", tree.XMLNamespace); ok && attr == id {
			copied, err := s.ec.copyFunctionNode(s.ctx, elem)
			item = copied

			return err
		}

		for child := range xdm.Children(n) {
			if err := visit(child); err != nil {
				return err
			}
		}

		return nil
	}

	err := s.visitDescendants(func(n xdm.Node) error {
		if elem, ok := n.(*xdm.Element); ok {
			if attr, ok := elem.GetAttributeNS("id", tree.XMLNamespace); ok && attr == id {
				return ErrSourceStreamingUnavailable
			}
		}

		return nil
	}, visit)
	if err != nil {
		return err
	}

	if item == nil {
		value.err = dynamicError(lexicon.ErrFODC0002, "fragment %q not found", id)
	} else {
		value.sequence = xdm.ItemSlice{xdm.NodeItem{Node: item}}
	}

	return nil
}

func (p *streamOutputPlan) countRootUnion(e *xpath.Expression) bool {
	if call, ok := forkFunctionCall(e.AST()); ok && len(call.Args) == 1 {
		if name, builtin := e.StreamingFunction(call); builtin && name == sourceAggregateCount && outputIncludesRoot(e, call.Args[0]) {
			if _, union := call.Args[0].(xpath.UnionExpr); union {
				p.countContent = true
				p.projection = &streamConstructorProjection{expression: e}

				return true
			}
		}
	}

	return false
}

func recordLiteral(v *literalResultElement, use streamModeUse) bool {
	for _, attr := range v.Attrs {
		if !independentOutputAVT(attr.Value) && !boundedStreamModeAVT(attr.Value, use) && !(use.ancestorMetadata && outputRecordAVT(attr.Value, use)) {
			return false
		}
	}

	return len(v.UseAttrSets) == 0 && outputRecordBody(v.Body, use)
}

func (p *streamOutputPlan) simpleCopyMode(sheet *Stylesheet) bool {
	mode := p.copyMode.Mode
	def := sheet.modeDefs[mode]

	return def != nil && def.Streamable && (def.OnNoMatch == onNoMatchShallowCopy || def.OnNoMatch == onNoMatchDeepCopy) && len(sheet.modeTemplates[mode])+len(sheet.modeTemplates[modeAll]) == 0 && def.UseAccumulators == nil
}

func (p *streamOutputPlan) specialLoop(v *forEachInst) bool {
	return p.currentLoop(v) || p.metadataLoop(v) || p.namedLoop(v) || p.nameLoop(v)
}
