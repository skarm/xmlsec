package xslt

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/xmlchar"
	"github.com/skarm/xmlsec/transform/internal/schematypes"
	"github.com/skarm/xmlsec/xsd"
)

type streamedTypeTest struct {
	typ        tree.Name
	attribute  *tree.RecordStep
	occurrence xdm.Occurrence
	nillable   bool
}

func (t streamedTypeTest) permits(count int) bool {
	switch t.occurrence {
	case xdm.OccurrenceExactlyOne:
		return count == 1
	case xdm.OccurrenceZeroOrOne:
		return count < 2
	case xdm.OccurrenceOneOrMore:
		return count > 0
	default:
		return true
	}
}

func planStreamInstanceOf(selectExpr *xpath.Expression, parsed xpath.InstanceOfExpr) *sourceStreamPlan {
	if attribute, ok := parsed.Type.ItemTest.(xdm.AttributeTest); ok && (attribute.Name == "" || attribute.Name == "*") {
		typ, resolved := selectExpr.StreamingTypeName(attribute.TypeName)
		if !resolved || typ.Local != "" && typ != (tree.Name{Space: xsd.Namespace, Local: lexicon.TypeUntypedAtomic}) {
			return nil
		}

		path, selected, ok := selectExpr.StreamingAttributeParentPath(parsed.Expr)
		if !ok {
			return nil
		}

		return &sourceStreamPlan{path: path, typeTest: &streamedTypeTest{
			attribute: &selected, occurrence: parsed.Type.Occurrence,
		}}
	}

	element, ok := parsed.Type.ItemTest.(xdm.ElementTest)
	if !ok || element.Name != "" && element.Name != "*" {
		return nil
	}

	steps, ok := selectExpr.StreamingCountPath(parsed.Expr)
	if !ok {
		return nil
	}

	typ, ok := selectExpr.StreamingTypeName(element.TypeName)
	if !ok {
		return nil
	}

	return &sourceStreamPlan{path: steps, typeTest: &streamedTypeTest{
		typ: typ, occurrence: parsed.Type.Occurrence, nillable: element.Nillable,
	}}
}

func (ec *execContext) writeStreamTypeTest(ctx context.Context, plan *sourceStreamPlan, count int, matching bool) error {
	return ec.writeStreamAtomic(ctx, plan, xdm.AtomicValue{TypeName: xdm.TypeBoolean, Value: plan.typeTest.permits(count) && (count == 0 || matching)})
}

type streamedEnvelopeFrame struct {
	model *xsd.StreamEnvelope
	index int
	count int
	owner int
}

func (f *streamedEnvelopeFrame) next(name tree.Name) (*xsd.StreamParticle, bool) {
	for f.index < len(f.model.Children) {
		particle := &f.model.Children[f.index]
		if particle.Name == name && (particle.MaxOccurs < 0 || f.count < particle.MaxOccurs) {
			f.count++

			return particle, true
		}

		if f.count < particle.MinOccurs {
			break
		}

		f.index++
		f.count = 0
	}

	return nil, false
}

func (f *streamedEnvelopeFrame) complete() bool {
	for f.index < len(f.model.Children) {
		if f.count < f.model.Children[f.index].MinOccurs {
			return false
		}

		f.index++
		f.count = 0
	}

	return true
}

type streamSchemaInstance struct {
	ctx            context.Context
	sheet          *Stylesheet
	schema         *xsd.Schema
	selected       tree.RecordStep
	frames         []streamedEnvelopeFrame
	typeName       tree.Name
	typeTest       *streamedTypeTest
	code           string
	ids            map[string]int
	refs           map[string]bool
	sharedIDOwners bool
	owner          int
	count          int
	matches        bool
}

func (ec *execContext) executeSchemaInstanceStream(ctx context.Context, inst *sourceDocumentInst, options xdm.ParseOptions, input io.Reader, reader io.Closer, uri string) error {
	stream := streamSchemaInstance{
		ctx: ctx, sheet: ec.effectiveStylesheet(), typeName: schematypes.ExpandedName(inst.TypeName),
		selected: inst.StreamPlan.path[0], typeTest: inst.StreamPlan.typeTest, code: errCodeXTTE1510,
		matches: true, ids: make(map[string]int), refs: make(map[string]bool),
	}
	if inst.TypeName != "" {
		stream.code = errCodeXTTE1540
	}

	err := options.ReadNestedRecords(ctx, input, tree.RecordOptions{Limits: options.Limits, MaxInputBytes: int64(options.Limits.MaxBytes)},
		tree.NestedRecordHooks{Start: stream.start, Text: stream.text, End: stream.end}, stream.record)

	closeErr := errors.Join(reader.Close(), ctx.Err())
	if errors.Is(err, ErrSourceStreamingUnavailable) {
		if closeErr != nil {
			return documentParsingError(uri, closeErr)
		}

		return ErrSourceStreamingUnavailable
	}

	if err = errors.Join(err, closeErr); err != nil {
		if _, ok := errors.AsType[*XSLTError](err); ok || preserveControlFailure(ctx, err) != nil {
			return err
		}

		return documentParsingError(uri, err)
	}

	if err := stream.checkReferences(); err != nil {
		return err
	}

	markCompletedSourceStream(ctx)

	return ec.writeStreamTypeTest(ctx, inst.StreamPlan, stream.count, stream.matches)
}

func (s *streamSchemaInstance) checkReferences() error {
	for ref := range s.refs {
		if s.ids[ref] == 0 {
			return dynamicError(errCodeXTTE1555, "unresolved IDREF %q in document", ref)
		}
	}

	return nil
}

func (s *streamSchemaInstance) start(name tree.Name, attributes []tree.Attribute) (bool, error) {
	if err := xpath.Charge(s.ctx, 1); err != nil {
		return false, err
	}

	var envelope *xsd.StreamEnvelope

	if len(s.frames) == 0 {
		if s.schema == nil {
			s.schema = s.sheet.elementValidationSchema(name, lexicalStreamType(s.typeName))
		}

		if s.typeName.Local == "" {
			if _, known := s.schema.LookupElement(name); !known {
				return false, dynamicError(errCodeXTTE1512, "no global element declaration for %s", name.Local)
			}
		}

		var ok bool

		envelope, ok = s.schema.PlanStreamEnvelope(name, s.typeName)
		if !ok {
			return false, ErrSourceStreamingUnavailable
		}

		s.sharedIDOwners = envelope.SharedIDOwners
	} else {
		particle, ok := s.frames[len(s.frames)-1].next(name)
		if !ok {
			return false, dynamicError(s.code, "schema validation: unexpected element %s", name.Local)
		}

		if particle.Envelope == nil {
			return true, nil
		}

		envelope = particle.Envelope
	}

	if err := s.checkEnvelopeAttributes(envelope, attributes); err != nil {
		return false, err
	}

	s.observe(name, envelope.Type, false)
	s.owner++
	s.frames = append(s.frames, streamedEnvelopeFrame{model: envelope, owner: s.owner})

	return false, nil
}

func (s *streamSchemaInstance) checkEnvelopeAttributes(model *xsd.StreamEnvelope, attributes []tree.Attribute) error {
	for _, actual := range attributes {
		if actual.Name.Space == xsd.InstanceNamespace || actual.Name.Space == tree.XMLNamespace {
			return ErrSourceStreamingUnavailable
		}

		declared := false

		for _, attribute := range model.Attributes {
			if actual.Name != attribute.Name {
				continue
			}

			declared = true

			if attribute.Fixed != nil && *attribute.Fixed != actual.Value {
				return dynamicError(s.code, "schema validation: value violates fixed attribute %s", actual.Name.Local)
			}

			if attribute.Type.Local != lexicon.TypeString {
				if _, err := s.schema.ValidateAttributeType(s.ctx, attribute.Type, actual.Value, nil); err != nil {
					return schemaValidationError(s.code, err)
				}
			}

			break
		}

		if !declared {
			return dynamicError(s.code, "schema validation: undeclared attribute %s", actual.Name.Local)
		}
	}

	for _, attribute := range model.Attributes {
		if attribute.Required && !containsStreamAttribute(attributes, attribute.Name) {
			return dynamicError(s.code, "schema validation: required attribute %s is missing", attribute.Name.Local)
		}
	}

	return nil
}

func containsStreamAttribute(attributes []tree.Attribute, name tree.Name) bool {
	for _, attribute := range attributes {
		if attribute.Name == name {
			return true
		}
	}

	return false
}

func (s *streamSchemaInstance) text(whitespace bool) error {
	if !whitespace && !s.frames[len(s.frames)-1].model.Mixed {
		return dynamicError(s.code, "schema validation: character data in an element-only content model")
	}

	return nil
}

func (s *streamSchemaInstance) end() error {
	index := len(s.frames) - 1
	if !s.frames[index].complete() {
		return dynamicError(s.code, "schema validation: missing required element in content model")
	}

	s.frames = s.frames[:index]

	return nil
}

func (s *streamSchemaInstance) record(record *tree.Document) error {
	_, err := s.validateRecord(record)

	return err
}

func (s *streamSchemaInstance) validateRecord(record *tree.Document) (*xsd.Result, error) {
	if !permittedStreamAssessment(record.Root()) {
		return nil, ErrSourceStreamingUnavailable
	}

	nodes, bytes, err := xpath.RemainingMaterialization(s.ctx)
	if err != nil {
		return nil, err
	}

	result, err := s.schema.ValidateElementWithLimits(s.ctx, record, xsd.ValidationLimits{MaxTypedValues: nodes, MaxTypedBytes: bytes})
	if err != nil {
		return nil, schemaValidationError(s.code, err)
	}

	if err := s.assess(result, result.AugmentedDocument().Root(), s.frames[len(s.frames)-1].owner); err != nil {
		return nil, err
	}

	return result, nil
}

func permittedStreamAssessment(node tree.Element) bool {
	if _, found := node.Attribute(tree.Name{Space: xsd.InstanceNamespace, Local: "type"}); found {
		return false
	}

	for _, child := range node.Children() {
		if !permittedStreamAssessment(child) {
			return false
		}
	}

	return true
}

func (s *streamSchemaInstance) assess(result *xsd.Result, node tree.Element, parentOwner int) error {
	if err := xpath.Charge(s.ctx, 1); err != nil {
		return err
	}

	ann, known := result.Annotation(node.Node())
	if !known {
		if result.SkippedSubtree(node.Node()) {
			return s.assessSkipped(node)
		}

		return ErrSourceStreamingUnavailable
	}

	s.observe(node.Name(), ann.Type, ann.Nilled)
	s.owner++

	owner := s.owner
	if err := s.identity(ann, parentOwner, node.Text); err != nil {
		return err
	}

	for _, attribute := range node.Attributes() {
		ann, known := result.Attribute(node, attribute.Name)
		if attribute.Name == (tree.Name{Space: tree.XMLNamespace, Local: "id"}) {
			ann = xsd.Annotation{Type: tree.Name{Space: xsd.Namespace, Local: lexicon.TypeID}}
			known = true
		}

		if known {
			if err := s.identity(ann, owner, func() string { return attribute.Value }); err != nil {
				return err
			}
		}
	}

	for _, child := range node.Children() {
		if err := s.assess(result, child, owner); err != nil {
			return err
		}
	}

	return nil
}

// A skipped subtree has no assessed XSD types. Its xml:id attributes
// still participate in the same XDM document-wide identity checks.
func (s *streamSchemaInstance) assessSkipped(node tree.Element) error {
	if err := xpath.Charge(s.ctx, 1); err != nil {
		return err
	}

	s.observe(node.Name(), tree.Name{Space: xsd.Namespace, Local: lexicon.TypeAnyType}, false)
	s.owner++

	if id, found := node.Attribute(tree.Name{Space: tree.XMLNamespace, Local: "id"}); found {
		if err := s.identityValue(tree.Name{Space: xsd.Namespace, Local: lexicon.TypeID}, id, s.owner); err != nil {
			return err
		}
	}

	for _, child := range node.Children() {
		if err := s.assessSkipped(child); err != nil {
			return err
		}
	}

	return nil
}

func (s *streamSchemaInstance) observe(name, typ tree.Name, nilled bool) {
	if s.typeTest == nil || !s.selected.AnyLocal && s.selected.Local != name.Local || !s.selected.AnyNamespace && s.selected.Space != name.Space {
		return
	}

	s.count++
	namedMatch := (!nilled || s.typeTest.nillable) && (typ == s.typeTest.typ || s.schema.IsSubtypeOf(typ, s.typeTest.typ))
	s.matches = s.matches && (s.typeTest.typ.Local == "" || namedMatch)
}

func (s *streamSchemaInstance) identity(annotation xsd.Annotation, owner int, read func() string) error {
	if annotation.Nilled {
		return nil
	}

	if len(annotation.Values) != 0 {
		for _, value := range annotation.Values {
			if err := s.identityValue(value.Type, value.Lexical, owner); err != nil {
				return err
			}
		}

		return nil
	}

	if s.identityKind(annotation.Type) != "" {
		return s.identityValue(annotation.Type, read(), owner)
	}

	return nil
}

func (s *streamSchemaInstance) identityKind(typ tree.Name) string {
	for _, local := range []string{lexicon.TypeID, lexicon.TypeIDREF, lexicon.TypeIDREFS, lexicon.TypeENTITY, lexicon.TypeENTITIES} {
		base := tree.Name{Space: xsd.Namespace, Local: local}
		if typ == base || s.schema.IsSubtypeOf(typ, base) {
			return local
		}
	}

	return ""
}

func (s *streamSchemaInstance) identityValue(typ tree.Name, value string, owner int) error {
	switch s.identityKind(typ) {
	case lexicon.TypeID:
		id := xmlchar.CollapseSpace(value)

		previous := s.ids[id]
		if previous == owner && s.sharedIDOwners {
			return nil
		}

		if !xmlchar.IsValidNCName(id) || previous != 0 {
			return dynamicError(errCodeXTTE1555, "invalid or duplicate document ID %q", id)
		}

		if err := s.chargeIdentifier(id); err != nil {
			return err
		}

		s.ids[strings.Clone(id)] = owner

	case lexicon.TypeIDREF, lexicon.TypeIDREFS:
		for ref := range strings.FieldsFuncSeq(value, xmlchar.IsSpace) {
			if err := s.keepIdentifier(ref, s.refs); err != nil {
				return err
			}
		}
	case lexicon.TypeENTITY, lexicon.TypeENTITIES:
		return dynamicError(s.code, "schema validation: an ENTITY value requires an unparsed entity declaration")
	}

	return nil
}

func (s *streamSchemaInstance) keepIdentifier(value string, index map[string]bool) error {
	if index[value] {
		return nil
	}

	if err := s.chargeIdentifier(value); err != nil {
		return err
	}

	index[strings.Clone(value)] = true

	return nil
}

func (s *streamSchemaInstance) chargeIdentifier(value string) error {
	if err := xpath.ChargeTreeNodes(s.ctx, 1); err != nil {
		return err
	}

	return xpath.ChargeString(s.ctx, len(value))
}

func lexicalStreamType(name tree.Name) string {
	if name.Space == "" {
		return name.Local
	}

	return xdm.QAnnotation(name.Space, name.Local)
}
