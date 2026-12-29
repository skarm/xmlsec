package xsd

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xdm/lexical"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

// AtomicValue represents an item's normalized lexical value. Type is the most
// specific named atomic type. Primitive is the built-in type that can decode
// Lexical, including derived integer types. QName is the expanded value when
// Primitive is xs:QName or xs:NOTATION.
type AtomicValue struct {
	Type      document.Name
	Primitive document.Name
	Lexical   string
	QName     document.Name
}

// Annotation records the selected type and typed value for an element or
// attribute. Anonymous types use their nearest named ancestor. HasTypedValue
// can be true with no Values for a nilled element or an empty list.
type Annotation struct {
	Type               document.Name
	Values             []AtomicValue
	HasTypedValue      bool
	Nilled             bool
	Defaulted          bool
	Normalized         string
	HasNormalizedValue bool
}

type attributeKey struct {
	element document.Element
	name    document.Name
}

// Result retains type annotations tied to the exact validated XML snapshot.
// Defaults are available in annotations. The input XML is never modified.
type Result struct {
	doc        *document.Document
	augmented  *document.Document
	elements   map[document.Element]Annotation
	attributes map[attributeKey]Annotation
	skipped    map[document.Element]bool
}

// Document returns the validated XML snapshot.
func (r *Result) Document() *document.Document {
	if r == nil {
		return nil
	}

	return r.doc
}

// AugmentedDocument returns an immutable snapshot with the schema's default
// element and attribute values materialized. When there are no defaults, it
// returns Document. Annotation accepts nodes from either snapshot.
// Validation returns ErrUnsupported when a QName default requires a lexical
// representation that cannot preserve the validated QName values and facets.
func (r *Result) AugmentedDocument() *document.Document {
	if r == nil {
		return nil
	}

	return r.augmented
}

// Annotation returns an owned annotation for an explicitly validated node.
// If distinct anonymous XSD 1.1 conditional types share the same named
// ancestor, the validator leaves their exact identity unresolved. Annotation
// returns false for that subtree rather than reporting guessed typed values.
func (r *Result) Annotation(node document.Node) (Annotation, bool) {
	if r == nil || node.Document() != r.doc && node.Document() != r.augmented {
		return Annotation{}, false
	}

	if e, ok := node.Element(); ok {
		v, exists := r.elements[e]
		v.Values = slices.Clone(v.Values)

		return v, exists
	}

	if node.Kind() == document.AttributeNode {
		if e, ok := node.Parent().Element(); ok {
			return r.Attribute(e, node.Name())
		}
	}

	return Annotation{}, false
}

// Attribute returns metadata for a present or schema-defaulted attribute.
func (r *Result) Attribute(element document.Element, name document.Name) (Annotation, bool) {
	if r == nil || element.Node().Document() != r.doc && element.Node().Document() != r.augmented {
		return Annotation{}, false
	}

	a, found := r.attributes[attributeKey{element, name}]
	a.Values = slices.Clone(a.Values)

	return a, found
}

// SkippedSubtree reports whether node is the root of a subtree admitted by an
// element wildcard with processContents="skip". It accepts nodes from Document
// or AugmentedDocument.
func (r *Result) SkippedSubtree(node document.Node) bool {
	if r == nil || node.Document() != r.doc && node.Document() != r.augmented {
		return false
	}

	element, ok := node.Element()

	return ok && r.skipped[element]
}

// Validate checks an instance against the global declaration of its root.
// Instance schema-location hints remain visible as attributes, including in
// schema assertions. They do not authorize any schema resolution.
func (s *Schema) Validate(ctx context.Context, instance *document.Document) (*Result, error) {
	return s.ValidateWithLimits(ctx, instance, ValidationLimits{})
}

// ValidationLimits can tighten the compiled schema's typed-value limits for
// an individual instance. Zero selects the compiled limits.
type ValidationLimits struct {
	MaxTypedValues int
	MaxTypedBytes  int
}

// ValidateWithLimits checks the instance while bounding its collected
// typed-value metadata by an additional invocation policy.
func (s *Schema) ValidateWithLimits(ctx context.Context, instance *document.Document, limits ValidationLimits) (*Result, error) {
	return s.validate(ctx, instance, nil, limits, false)
}

// ValidateElement checks the standalone element against its global declaration.
// Constraints such as xs:key and xs:keyref still apply. Document-scope
// datatype integrity checks for ID/IDREF and ENTITY are omitted.
func (s *Schema) ValidateElement(ctx context.Context, instance *document.Document) (*Result, error) {
	return s.ValidateElementWithLimits(ctx, instance, ValidationLimits{})
}

// ValidateElementWithLimits is ValidateElement with tighter typed-value limits.
func (s *Schema) ValidateElementWithLimits(ctx context.Context, instance *document.Document, limits ValidationLimits) (*Result, error) {
	return s.validate(ctx, instance, nil, limits, true)
}

// ValidateType checks an instance root against the explicitly selected named
// type. This is used for validating a constructed node with a requested type.
func (s *Schema) ValidateType(ctx context.Context, instance *document.Document, name document.Name) (*Result, error) {
	td, ok := s.typeDef(name)
	if !ok || td.Abstract {
		return nil, ErrSchema
	}

	return s.validate(ctx, instance, td, ValidationLimits{}, true)
}

func (s *Schema) validate(ctx context.Context, instance *document.Document, selected *typeDefinition, limits ValidationLimits, detached bool) (*Result, error) {
	r, err := s.validateInstance(ctx, instance, selected, limits, detached)
	if err != nil {
		return nil, err
	}

	checkQNames, err := r.materialize(ctx, s.limits)
	if err != nil {
		return nil, errors.Join(ErrValidation, err)
	}

	if checkQNames {
		checked, err := s.validateInstance(ctx, r.augmented, selected, limits, detached)
		if err != nil {
			return nil, errors.Join(ErrUnsupported, err)
		}

		if err := r.checkMaterializedQNames(ctx, checked); err != nil {
			return nil, err
		}
	}

	return r, nil
}

func (s *Schema) validateInstance(ctx context.Context, instance *document.Document, selected *typeDefinition, limits ValidationLimits, detached bool) (*Result, error) {
	if ctx == nil || s == nil || s.elements == nil || instance == nil {
		return nil, ErrValidation
	}

	if limits.MaxTypedValues < 0 || limits.MaxTypedBytes < 0 {
		return nil, ErrLimit
	}

	if err := checkInput(ctx, instance, s.limits); err != nil {
		return nil, errors.Join(ErrValidation, err)
	}

	owned, err := s.validationDocument(ctx, instance)
	if err != nil {
		return nil, errors.Join(ErrValidation, err)
	}

	var raw typeAnnotations

	var nilled nilledElements

	var diag firstDiagnostic

	root := owned.DocumentElement()

	if s.version == Version10 || s.requireConsistentLocations {
		hints := instanceLocations{strict: s.requireConsistentLocations, allowRepeat: s.allowRepeatedLocations}
		if s.version == Version10 {
			hints.used = make(map[string]bool)
		}

		if hints.strict || hints.allowRepeat {
			hints.locations = make(map[string]locationHint)
		}

		if err := hints.check(ctx, root); err != nil {
			return nil, errors.Join(ErrValidation, err)
		}
	}

	if selected == nil {
		options := instanceValidationOptions{
			Annotations: &raw, NilledElements: &nilled,
			SkipDatatypeIntegrity: detached,
		}
		if !validateDocument(ctx, owned, s, &options, &diag) {
			err = errValidationFailed
		}
	} else {
		err = selected.validateElementAnnotated(ctx, root, s, &raw)
	}

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	if err != nil {
		return nil, failedValidation(errors.Join(err, diag.err))
	}

	r := &Result{
		doc: instance, elements: make(map[document.Element]Annotation),
		attributes: make(map[attributeKey]Annotation),
	}

	typer := newValueTyper(ctx, s)
	if limits.MaxTypedValues > 0 {
		typer.itemsLeft = min(typer.itemsLeft, limits.MaxTypedValues)
	}

	if limits.MaxTypedBytes > 0 {
		typer.bytesLeft = min(typer.bytesLeft, limits.MaxTypedBytes)
	}

	c := annotationCollector{
		ctx: ctx, schema: s, result: r, raw: raw, nilled: nilled,
		models: make(map[*typeDefinition]elementModel), typer: typer,
	}

	var decl *elementDeclaration

	if selected == nil {
		name := elementName(root)
		decl, _ = s.elementDeclaration(name.Local, name.Space)
	}

	if err := c.collect(root, instance.Root(), decl, selected); err != nil {
		return nil, err
	}

	return r, nil
}

type annotationCollector struct {
	ctx    context.Context
	schema *Schema
	result *Result
	raw    typeAnnotations
	nilled nilledElements
	models map[*typeDefinition]elementModel
	scopes map[*xdm.Element]*typeDefinition
	typer  *valueTyper
}

func (c *annotationCollector) collect(elem *xdm.Element, original document.Element, decl *elementDeclaration, selected *typeDefinition) error {
	if err := c.ctx.Err(); err != nil {
		return err
	}

	name := decodeName(c.raw[elem])
	if selected == nil && (name.Local == "" || name == xsdName(lexicon.TypeUntyped)) {
		return nil
	}

	td := c.elementType(elem, decl, selected, name)
	if td == nil {
		return nil
	}

	_, isNil := c.nilled[elem]
	if c.nilled == nil && selected == nil && decl != nil && decl.Nillable {
		nilValue, _ := elem.GetAttributeNS("nil", InstanceNamespace)
		nilValue = xmlchar.CollapseSpace(nilValue)
		isNil = nilValue == attrValTrue || nilValue == "1"
	}

	annotation, err := c.elementAnnotation(elem, td, decl, isNil)
	if err != nil {
		return err
	}

	c.result.elements[original] = annotation

	if err := c.recordAttributes(elem, original, td); err != nil {
		return err
	}

	if c.schema.version == Version11 {
		if c.scopes == nil {
			c.scopes = make(map[*xdm.Element]*typeDefinition)
		}

		c.scopes[elem] = td
		defer delete(c.scopes, elem)
	}

	return c.recordChildren(elem, original, td)
}

func (c *annotationCollector) elementType(elem *xdm.Element, decl *elementDeclaration, selected *typeDefinition, name document.Name) *typeDefinition {
	if selected != nil {
		return selected
	}

	if _, explicit := elem.GetAttributeNS("type", InstanceNamespace); decl != nil && !explicit {
		return c.matchDeclaredType(decl, name)
	}

	td, _ := c.schema.typeDef(name)

	return td
}

func (c *annotationCollector) matchDeclaredType(decl *elementDeclaration, name document.Name) *typeDefinition {
	var matched *typeDefinition

	if effective := c.schema.effectiveElementType(decl); effective != nil && typeName(effective) == name {
		matched = effective
	}

	for _, alternative := range decl.Alternatives {
		candidate := alternative.Type
		if candidate == nil || typeName(candidate) != name {
			continue
		}

		if matched != nil && candidate != matched {
			// Backend annotations identify anonymous kinds by a named ancestor.
			// Multiple candidate types can share it but atomize differently.
			return nil
		}

		matched = candidate
	}

	if matched != nil {
		return matched
	}

	td, _ := c.schema.typeDef(name)

	return td
}

func (c *annotationCollector) elementAnnotation(elem *xdm.Element, td *typeDefinition, decl *elementDeclaration, nilled bool) (Annotation, error) {
	a := Annotation{Type: typeName(td), Nilled: nilled}
	if nilled {
		a.HasTypedValue = true

		return a, nil
	}

	switch contentKind(td.ContentType) {
	case ContentElementOnly:
		return a, nil
	case ContentEmpty:
		a.HasTypedValue = true

		return a, nil
	case ContentMixed:
		a.HasTypedValue = true

		a.Normalized = xdm.StringValue(elem)
		if err := c.typer.charge(1, len(a.Normalized)); err != nil {
			return Annotation{}, err
		}

		a.Values = untypedValue(a.Normalized)

		return a, nil
	}

	value := xdm.DirectCharacterData(elem)

	var namespaces map[string]string

	if value == "" && decl != nil {
		if decl.Fixed != nil {
			value, namespaces, a.Defaulted = *decl.Fixed, decl.FixedNS, true
		} else if decl.Default != nil {
			value, namespaces, a.Defaulted = *decl.Default, decl.DefaultNS, true
		}
	}

	if namespaces == nil {
		namespaces = instanceNamespaceBindings(elem)
	}

	values, normalized, err := c.typer.values(effectiveContentSimpleType(td), value, namespaces, !a.Defaulted)
	a.Values, a.Normalized = values, normalized
	a.HasTypedValue = a.Values != nil
	a.HasNormalizedValue = a.HasTypedValue

	return a, err
}

func (c *annotationCollector) recordAttributes(elem *xdm.Element, original document.Element, td *typeDefinition) error {
	for _, a := range elem.Attributes() {
		if err := c.ctx.Err(); err != nil {
			return err
		}

		name := document.Name{Space: a.URI(), Local: a.LocalName()}
		encoded := decodeName(c.raw[a])

		decl := localAttributeUse(td, name)

		assessed := encoded.Local != "" && encoded != xsdName(lexicon.TypeUntyped) && encoded != xsdName(lexicon.TypeUntypedAtomic)
		if decl == nil && assessed {
			decl, _ = c.schema.attributeDeclaration(name.Local, name.Space)
		}

		if encoded.Local == "" || encoded == xsdName(lexicon.TypeUntyped) {
			if decl == nil {
				continue
			}

			encoded = xsdName(lexicon.TypeAnySimpleType)
		}

		attributeType, _ := c.schema.typeDef(encoded)
		if decl != nil && decl.Type != nil {
			attributeType = decl.Type
		}

		if attributeType == nil {
			continue
		}

		_, present := original.Attribute(name)
		namespaces := instanceNamespaceBindings(elem)

		value := a.Value()

		if !present && decl != nil {
			if decl.Default != nil {
				value, namespaces = *decl.Default, decl.DefaultNS
			} else if decl.Fixed != nil {
				value, namespaces = *decl.Fixed, decl.FixedNS
			}
		}

		values, normalized, err := c.typer.values(attributeType, value, namespaces, present)
		if err != nil {
			return err
		}

		c.result.attributes[attributeKey{original, name}] = Annotation{
			Type: typeName(attributeType), Values: values, HasTypedValue: values != nil,
			Normalized: normalized, HasNormalizedValue: values != nil, Defaulted: !present,
		}
	}

	return nil
}

func localAttributeUse(td *typeDefinition, name document.Name) *attributeUse {
	for _, use := range td.Attributes {
		if !use.Prohibited && use.Name == (schemaQName{Local: name.Local, NS: name.Space}) {
			return use
		}
	}

	return nil
}

// Instance values include the implicit XML binding. Keep explicit
// undeclarations in the lexical map used for QName validation.
func instanceNamespaceBindings(elem *xdm.Element) map[string]string {
	ns := xdm.LexicalNamespaceBindings(elem)
	ns[lexicon.PrefixXML] = document.XMLNamespace

	return ns
}

func xsdName(local string) document.Name { return document.Name{Space: Namespace, Local: local} }

func elementName(elem *xdm.Element) document.Name {
	return document.Name{Space: elem.URI(), Local: elem.LocalName()}
}

func untypedValue(s string) []AtomicValue {
	name := xsdName(lexicon.TypeUntypedAtomic)

	return []AtomicValue{{Type: name, Primitive: name, Lexical: s}}
}

func normalizedValue(td *typeDefinition, builtin, value string) string {
	for cur := td; cur != nil; cur = cur.BaseType {
		if cur.Facets != nil && cur.Facets.WhiteSpace != nil {
			return normalizeWhitespace(*cur.Facets.WhiteSpace, value)
		}
	}

	switch builtin {
	case lexicon.TypeString, lexicon.TypeAnySimpleType, lexicon.TypeUntypedAtomic:
		return value
	default:
		return normalizeWhitespace(lexical.WhiteSpace(builtin), value)
	}
}

func normalizeWhitespace(mode, value string) string {
	switch mode {
	case lexical.WhiteSpacePreserve:
		return value
	case lexical.WhiteSpaceReplace:
		return strings.NewReplacer("\t", " ", "\r", " ", "\n", " ").Replace(value)
	default:
		return xmlchar.CollapseSpace(value)
	}
}

type valueTyper struct {
	ctx       context.Context
	schema    *Schema
	itemsLeft int
	bytesLeft int
}

func newValueTyper(ctx context.Context, s *Schema) *valueTyper {
	nodes := s.limits.MaxNodeSetNodes
	if nodes == 0 {
		nodes = document.DefaultLimits().MaxNodeSetNodes
	}

	return &valueTyper{ctx: ctx, schema: s, itemsLeft: nodes, bytesLeft: 2 * min(s.limits.MaxBytes, maxSchemaBytes)}
}

func (t *valueTyper) charge(items, bytes int) error {
	if err := t.ctx.Err(); err != nil {
		return err
	}

	if items > t.itemsLeft || bytes > t.bytesLeft {
		return ErrLimit
	}

	t.itemsLeft -= items
	t.bytesLeft -= bytes

	return nil
}

func (t *valueTyper) values(td *typeDefinition, value string, ns map[string]string, allowLegacyGMonth bool) ([]AtomicValue, string, error) {
	if err := t.ctx.Err(); err != nil {
		return nil, value, err
	}

	allowLegacyGMonth = allowLegacyGMonth && t.schema.allowLegacyGMonth

	for base := td; base != nil; base = base.BaseType {
		switch {
		case base.ItemType != nil:
			return t.listValues(base.ItemType, value, ns, allowLegacyGMonth && typeChainHasNoFacets(td))
		case len(base.MemberTypes) != 0:
			return t.unionValues(td, value, ns, allowLegacyGMonth && typeChainHasNoFacets(td))
		case base.Name.NS == Namespace && builtinTypeAvailable(base.Name.Local, t.schema.version):
			if itemName := builtinListItem(base.Name.Local); itemName != "" {
				item, ok := t.schema.typeDef(xsdName(itemName))
				if !ok {
					return nil, value, ErrSchema
				}

				return t.listValues(item, value, ns, false)
			}

			return t.atomicValue(td, base.Name.Local, value, ns, allowLegacyGMonth)
		}
	}

	if err := t.charge(1, len(value)); err != nil {
		return nil, value, err
	}

	return untypedValue(value), value, nil
}

// A schema-for-schemas defines types in the XML Schema namespace in addition
// to the processor's built-in types. Follow their actual base declarations.
func (t *valueTyper) listValues(itemType *typeDefinition, value string, ns map[string]string, allowLegacyGMonth bool) ([]AtomicValue, string, error) {
	normalized := xmlchar.CollapseSpace(value)
	if err := t.charge(0, len(normalized)); err != nil {
		return nil, value, err
	}

	values := make([]AtomicValue, 0)
	for token := range strings.FieldsFuncSeq(normalized, xmlchar.IsSpace) {
		item, _, err := t.values(itemType, token, ns, allowLegacyGMonth)
		if err != nil || item == nil {
			return nil, normalized, err
		}

		values = append(values, item...)
	}

	return values, normalized, nil
}

func (t *valueTyper) unionValues(td *typeDefinition, value string, ns map[string]string, allowLegacyGMonth bool) ([]AtomicValue, string, error) {
	for _, member := range resolveUnionMembers(td) {
		if err := t.ctx.Err(); err != nil {
			return nil, value, err
		}

		if unionMemberAccepts(t.ctx, value, ns, member, t.schema, t.schema.version, allowLegacyGMonth) {
			return t.values(member, value, ns, allowLegacyGMonth)
		}
	}

	return nil, value, nil
}

func (t *valueTyper) atomicValue(td *typeDefinition, builtin, value string, ns map[string]string, allowLegacyGMonth bool) ([]AtomicValue, string, error) {
	normalized := normalizedValue(td, builtin, value)
	if err := t.charge(1, len(normalized)); err != nil {
		return nil, normalized, err
	}

	if builtin == lexicon.TypeAnySimpleType || builtin == lexicon.TypeAnyType {
		return untypedValue(normalized), normalized, nil
	}

	item := AtomicValue{Type: typeName(td), Primitive: xsdName(builtin), Lexical: normalized}
	// Keep the instance spelling in Annotation.Normalized. Consumers must
	// still be able to decode the atomic item with its declared primitive.
	if current, ok := xsd10LegacyGMonthCurrentLexicalForType(normalized, builtin, td, allowLegacyGMonth, t.schema.version); ok {
		item.Lexical = current
	}

	if builtin == lexicon.TypeQName || builtin == lexicon.TypeNotation {
		prefix, local, qualified := strings.Cut(normalized, ":")
		if !qualified {
			local, prefix = prefix, ""
		}

		item.QName = document.Name{Space: ns[prefix], Local: local}
	}

	return []AtomicValue{item}, normalized, nil
}

// XSD 1.0 §4.3.2 constrains the order of hints and namespace use.
// Applications may independently require a single location per namespace.
// Both maps are scoped to one assessment. Neither mode dereferences hints.
type instanceLocations struct {
	used                map[string]bool
	locations           map[string]locationHint
	strict, allowRepeat bool
}

type locationHint struct {
	value     string
	ambiguous bool
}

func (h instanceLocations) record(namespace, location string) error {
	prior, seen := h.locations[namespace]
	if h.used[namespace] {
		if h.allowRepeat && seen && prior.value == location && !prior.ambiguous {
			return nil
		}

		if namespace == "" {
			return errors.New("late xsi:noNamespaceSchemaLocation")
		}

		return errors.New("late xsi:schemaLocation")
	}

	if h.locations != nil {
		if seen && prior.value != location {
			if h.strict {
				return errors.New("conflicting schema locations for one namespace")
			}
			// Conflicting early hints were already allowed. No later hint can
			// count as a repeat unless the namespace has a unique location.
			prior.ambiguous = true
		}

		prior.value = location
		h.locations[namespace] = prior
	}

	return nil
}

func (h instanceLocations) check(ctx context.Context, e *xdm.Element) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if value, ok := e.GetAttributeNS(attrNoNSSchemaLocation, InstanceNamespace); ok {
		if err := h.record("", lexical.NormalizeWhiteSpace(value, lexical.WhiteSpaceCollapse)); err != nil {
			return err
		}
	}

	if value, ok := e.GetAttributeNS(attrSchemaLocation, InstanceNamespace); ok {
		tokens := xsiSchemaLocationTokens(value)
		if h.locations != nil && (len(tokens) == 0 || len(tokens)%2 != 0) {
			return errors.New("xsi:schemaLocation requires complete namespace and location pairs")
		}

		for i := 0; i+1 < len(tokens); i += 2 {
			if err := h.record(tokens[i], tokens[i+1]); err != nil {
				return err
			}
		}
	}

	if h.used != nil {
		h.used[e.URI()] = true
		e.ForEachAttributeValue(func(_, ns, _ string) bool { h.used[ns] = true; return true })
	}

	for child := range xdm.Children(e) {
		if n, ok := xdm.AsNode[*xdm.Element](child); ok {
			if err := h.check(ctx, n); err != nil {
				return err
			}
		}
	}

	return nil
}
