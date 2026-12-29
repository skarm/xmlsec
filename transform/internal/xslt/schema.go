package xslt

import (
	"context"
	"errors"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/xmlchar"
	"github.com/skarm/xmlsec/transform/internal/schematypes"
	"github.com/skarm/xmlsec/xsd"
)

func (ec *execContext) importInputValidation(root xdm.Node, validation *xdm.DocumentValidation, copied map[xdm.Node]xdm.Node, strip bool) {
	if validation == nil {
		return
	}

	if strip {
		for node := range validation.IDNodes {
			ec.preserveNodeIDAnnotation(remapValidationNode(copied, node), xdm.TypeID)
		}

		for node := range validation.IDRefNodes {
			ec.preserveNodeIDAnnotation(remapValidationNode(copied, node), xdm.TypeIDREF)
		}

		return
	}

	documentNode, _ := remapValidationNode(copied, root).(*xdm.Document)
	if documentNode != nil {
		if ec.validatedDocs == nil {
			ec.validatedDocs = make(map[*xdm.Document]struct{})
		}

		if _, installed := ec.validatedDocs[documentNode]; installed {
			return
		}

		ec.validatedDocs[documentNode] = struct{}{}
	}

	for node, annotation := range validation.Annotations {
		ec.annotateNode(remapValidationNode(copied, node), annotation)
	}

	for node, value := range validation.Values {
		ec.recordSchemaValue(remapValidationNode(copied, node), value)
	}

	for node := range validation.Nilled {
		if element, ok := remapValidationNode(copied, node).(*xdm.Element); ok {
			ec.markNilled(element)
		}
	}

	for node := range validation.IDNodes {
		ec.preserveNodeIDAnnotation(remapValidationNode(copied, node), xdm.TypeID)
	}

	for node := range validation.IDRefNodes {
		ec.preserveNodeIDAnnotation(remapValidationNode(copied, node), xdm.TypeIDREF)
	}
}

func (ec *execContext) recordSchemaValue(node xdm.Node, value *xdm.ValidatedValue) {
	if ec.schemaValues == nil {
		ec.schemaValues = make(map[xdm.Node]*xdm.ValidatedValue)
	}

	ec.schemaValues[node] = value
}

func (ec *execContext) transferSchemaNode(src, dst xdm.Node) {
	if annotation, ok := ec.typeAnnotations[src]; ok {
		ec.annotateNode(dst, annotation)
	}

	if value, ok := ec.schemaValues[src]; ok {
		ec.recordSchemaValue(dst, value)
	}
}

func (ec *execContext) importedTypeSchema(annotation string) *xsd.Schema {
	sheet := ec.effectiveStylesheet()
	if sheet == nil || !sheet.schemaImportsEnabled && !sheet.schemaImported {
		return nil
	}

	return sheet.typeValidationSchema(schematypes.ExpandedName(annotation))
}

func (ec *execContext) hasSimpleContent(annotation string) bool {
	if annotation == "" {
		return false
	}

	sheet := ec.effectiveStylesheet()
	name := schematypes.ExpandedName(annotation)

	schema := sheet.typeValidationSchema(name)
	if schema == nil {
		schema = sheet.schema
	}

	info, known := schema.LookupType(name)

	return known && info.Content == xsd.ContentSimple
}

func (ec *execContext) validateSchemaDocument(ctx context.Context, doc *xdm.Document, validation, typeName string) error {
	if typeName == "" && validation != validationStrict && validation != validationLax {
		if validation == validationStrip {
			ec.stripAnnotations(doc)
		}

		return nil
	}

	if err := validateDocumentStructure(doc); err != nil {
		return err
	}

	if err := ec.validateSchemaElement(ctx, doc.DocumentElement(), validation, typeName); err != nil {
		if detail, ok := errors.AsType[*XSLTError](err); ok && (detail.Code == errCodeXTTE1512 || detail.Code == errCodeXTTE1510) {
			if idErr := checkIntrinsicDocumentIDs(ctx, doc); idErr != nil {
				return idErr
			}

			if detail.Code == errCodeXTTE1512 && validation == validationStrict && typeName == "" {
				if idErr := ec.checkUndeclaredDocumentReferences(ctx, doc); idErr != nil {
					return idErr
				}
			}
		}

		return err
	}

	return ec.checkSchemaDocumentIDs(ctx, doc.DocumentElement(), typeName)
}

func localInstanceType(element *xdm.Element) string {
	value, found := element.GetAttributeNS(lexicon.AttrType, lexicon.NamespaceXSI)
	if !found {
		return ""
	}

	prefix, local, qualified, valid := xdm.SplitLexicalQName(xmlchar.CollapseSpace(value))
	if !valid || qualified && prefix == "" {
		return ""
	}

	uri := inScopeNamespaces(element)[prefix]
	if qualified && uri == "" {
		return ""
	}

	typeName := schematypes.AnnotationName(document.Name{Space: uri, Local: local})
	if typeName == lexicon.XSUntyped || typeName == lexicon.XSUntypedAtomic {
		return ""
	}

	return typeName
}

// A root xsi:type cannot supply the missing declaration required by strict
// validation. It can still establish a separate document-level IDREF error.
// Assess the type on a copy so defaults and annotations never reach the caller.
func (ec *execContext) checkUndeclaredDocumentReferences(ctx context.Context, doc *xdm.Document) error {
	element := doc.DocumentElement()

	typeName := localInstanceType(element)
	if typeName == "" {
		return nil
	}

	probe, err := ec.copyDocumentNode(doc)
	if err != nil {
		return err
	}

	defer ec.stripAnnotations(probe)

	root := probe.DocumentElement()
	if err := ec.validateSchemaElement(ctx, root, "", typeName); err != nil {
		if detail, ok := errors.AsType[*XSLTError](err); ok && (detail.Code == errCodeXTTE1540 || detail.Code == errCodeXTTE1512) {
			return nil
		}

		return err
	}

	return ec.checkSchemaDocumentIDs(ctx, root, typeName)
}

// XSLT §25.4.2–3. Duplicate xml:id values are a document constraint
// independent of the root declaration. When element validation fails,
// check only these intrinsic IDs, without relying on partial annotations.
func checkIntrinsicDocumentIDs(ctx context.Context, doc *xdm.Document) error {
	ids := make(map[string]struct{})

	return xdm.Walk(doc, xdm.NodeWalkerFunc(func(node xdm.Node) error {
		if err := xpath.Charge(ctx, 1); err != nil {
			return err
		}

		elem, ok := node.(*xdm.Element)
		if !ok {
			return nil
		}

		value, found := elem.GetAttributeNS("id", lexicon.NamespaceXML)
		if !found {
			return nil
		}

		id := xmlchar.CollapseSpace(value)
		if !xmlchar.IsValidNCName(id) {
			return nil
		}

		if _, exists := ids[id]; exists {
			return dynamicError(errCodeXTTE1555, "duplicate document ID %q", id)
		}

		ids[id] = struct{}{}

		return nil
	}))
}

// elementAssessment resolves a declaration or a governing type. A nil
// schema without an error means lax assessment should continue on children.
func (ec *execContext) elementAssessment(element *xdm.Element, validation, typeName string) (*xsd.Schema, string, error) {
	validationType := typeName
	if typeName == lexicon.XSUntypedAtomic {
		validationType = xdm.TypeString
	}

	sheet := ec.effectiveStylesheet()
	name := document.Name{Space: element.URI(), Local: element.LocalName()}

	schema := sheet.elementValidationSchema(name, validationType)
	if validationType != "" {
		if schema == nil {
			return nil, "", dynamicError(errCodeXTTE1512, "no imported schema for element %s", element.Name())
		}

		return schema, validationType, nil
	}

	if _, known := schema.LookupElement(name); known {
		return schema, "", nil
	}

	if validation != validationLax || !sheet.schemaAware {
		return nil, "", dynamicError(errCodeXTTE1512, "no global element declaration for %s", element.Name())
	}

	// XSD 1.0 §3.3.4 allows a local type without a declaration.
	if local := localInstanceType(element); local != "" {
		return ec.importedTypeSchema(local), local, nil
	}

	return nil, "", nil
}

func (ec *execContext) validateSchemaElement(ctx context.Context, element *xdm.Element, validation, typeName string) error {
	if typeName == lexicon.XSUntyped {
		ec.stripAnnotations(element)
		return nil
	}

	schema, validationType, err := ec.elementAssessment(element, validation, typeName)
	if err != nil {
		return err
	}

	if schema == nil {
		return ec.laxUnknownElement(ctx, element)
	}

	if err := xpath.ChargeTree(ctx, element); err != nil {
		return err
	}

	ref, ok := element.Reference().Element()
	if !ok {
		return document.ErrMalformed
	}

	_, n := tree.Unwrap(ref)
	draft := tree.FromNodes([]*tree.Node{tree.ExtractSubtree(n)}, document.DefaultLimits())

	// A constructed copy can retain XML 1.1 characters or namespace
	// undeclarations even when its output document uses XML 1.0.
	if ec.transformConfig != nil && ec.transformConfig.parseOptions != nil && ec.transformConfig.parseOptions.AllowXML11 {
		tree.SetDraftXMLVersion(draft, lexicon.XMLVersion11)
	}

	snapshot, err := tree.Clone(ctx, draft)
	if err != nil {
		return err
	}

	var result *xsd.Result

	if validationType == "" {
		result, err = schema.ValidateElement(ctx, snapshot)
	} else {
		result, err = schema.ValidateType(ctx, snapshot, schematypes.ExpandedName(validationType))
	}

	if err != nil {
		return schemaValidationError(constructedValidationCode(validation, typeName), err)
	}

	ec.stripAnnotations(element)

	if err := ec.applySchemaResult(ctx, result, snapshot.Root(), result.AugmentedDocument().Root(), element); err != nil {
		return err
	}

	if typeName == lexicon.XSUntypedAtomic {
		ec.annotateNode(element, xdm.TypeUntypedAtomic)

		if value := ec.schemaValues[element]; value != nil {
			for i := range value.Items {
				value.Items[i].TypeName = xdm.TypeUntypedAtomic
				value.Items[i].BaseType = ""
			}
		}
	}

	return nil
}

// Named type and lax validation can bypass the schema validator's document
// root datatype check. Check the XDM ID and IDREF properties of the result.
func (ec *execContext) checkSchemaDocumentIDs(ctx context.Context, root *xdm.Element, typeName string) error {
	sharedOwners := xpath.XMLSchemaVersion(ctx) != xmlSchemaProfile10
	name := document.Name{Space: root.URI(), Local: root.LocalName()}

	if schema := ec.effectiveStylesheet().elementValidationSchema(name, typeName); schema != nil {
		sharedOwners = schema.Version() == xsd.Version11
	}

	ids, refs := make(map[string]xdm.Node), make(map[string]bool)

	err := ec.gatherSchemaDocumentIDs(ctx, root, nil, sharedOwners, ids, refs)
	if err != nil {
		return err
	}

	for ref := range refs {
		if ids[ref] == nil {
			return dynamicError(errCodeXTTE1555, "unresolved IDREF %q in document", ref)
		}
	}

	return nil
}

func (ec *execContext) gatherSchemaDocumentIDs(ctx context.Context, root, parent *xdm.Element, sharedOwners bool, ids map[string]xdm.Node, refs map[string]bool) error {
	if err := xpath.Charge(ctx, 1); err != nil {
		return err
	}

	if !ec.isNilled(root) {
		if err := ec.checkSchemaID(root, parent, sharedOwners, ids, refs); err != nil {
			return err
		}
	}

	for _, attribute := range root.Attributes() {
		if err := ec.checkSchemaID(attribute, root, sharedOwners, ids, refs); err != nil {
			return err
		}
	}

	for child := range xdm.ChildElements(root) {
		if err := ec.gatherSchemaDocumentIDs(ctx, child, root, sharedOwners, ids, refs); err != nil {
			return err
		}
	}

	return nil
}

func (ec *execContext) checkSchemaID(node xdm.Node, parent *xdm.Element, sharedOwners bool, ids map[string]xdm.Node, refs map[string]bool) error {
	if attr, ok := node.(*xdm.Attribute); ok && attr.URI() == lexicon.NamespaceXML && attr.LocalName() == "id" {
		return recordSchemaID(xdm.TypeID, attr.Value(), node, parent, sharedOwners, ids, refs)
	}

	if value := ec.schemaValues[node]; value != nil && value.Available {
		for _, item := range value.Items {
			typed := xdm.PromoteSchemaType(item)
			if typed.TypeName != xdm.TypeID && typed.TypeName != xdm.TypeIDREF && typed.TypeName != xdm.TypeIDREFS {
				continue
			}

			if err := recordSchemaID(typed.TypeName, typed.StringVal(), node, parent, sharedOwners, ids, refs); err != nil {
				return err
			}
		}

		return nil
	}

	annotation := ec.idFamilyAnnotation(node)
	if annotation == "" {
		return nil
	}

	return recordSchemaID(annotation, xdm.CharacterData(node), node, parent, sharedOwners, ids, refs)
}

func recordSchemaID(annotation, value string, node xdm.Node, parent *xdm.Element, sharedOwners bool, ids map[string]xdm.Node, refs map[string]bool) error {
	if isIDType(annotation) {
		id := xmlchar.CollapseSpace(value)
		if !xmlchar.IsValidNCName(id) {
			return dynamicError(errCodeXTTE1555, "invalid document ID %q", id)
		}

		owner := node

		if sharedOwners {
			// XSD 1.1 binds the ID to its parent within the episode.
			// The root's own value still needs a binding in the table.
			if parent == nil {
				refs[id] = true

				return nil
			}

			owner = parent
		}

		if previous := ids[id]; previous != nil && (!sharedOwners || previous != owner) {
			return dynamicError(errCodeXTTE1555, "duplicate document ID %q", id)
		}

		ids[id] = owner
	} else if isIDRefType(annotation) || isIDRefsType(annotation) {
		for ref := range strings.FieldsFuncSeq(value, xmlchar.IsSpace) {
			refs[ref] = true
		}
	}

	return nil
}

func constructedValidationCode(validation, typeName string) string {
	switch {
	case typeName != "":
		return errCodeXTTE1540
	case validation == validationLax:
		return errCodeXTTE1515
	default:
		return errCodeXTTE1510
	}
}

func schemaValidationError(code string, err error) error {
	if errors.Is(err, xsd.ErrLimit) || errors.Is(err, document.ErrLimit) {
		return errors.Join(ErrResourceTooLarge, err)
	}

	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}

	return dynamicErrorCause(code, err, "schema validation: %v", err)
}

func (ec *execContext) laxUnknownElement(ctx context.Context, element *xdm.Element) error {
	if err := xpath.Charge(ctx, 1); err != nil {
		return err
	}

	ec.stripSchemaNode(element)
	ec.annotateNode(element, xdm.TypeAnyType)

	for _, attr := range element.Attributes() {
		if err := ec.validateSchemaAttribute(ctx, attr, validationLax, ""); err != nil {
			return err
		}
	}

	for child := range xdm.ChildElements(element) {
		if err := ec.validateSchemaElement(ctx, child, validationLax, ""); err != nil {
			return err
		}
	}

	return nil
}

func (ec *execContext) applySchemaResult(ctx context.Context, result *xsd.Result, original, augmented document.Element, target *xdm.Element) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	ann, known := result.Annotation(augmented.Node())
	if known {
		if err := ec.recordSchemaAnnotation(ctx, target, ann); err != nil {
			return err
		}
	} else {
		ec.annotateNode(target, xdm.TypeAnyType)
	}

	if err := ec.applySchemaAttributes(ctx, result, augmented, target); err != nil {
		return err
	}

	if err := applySchemaText(original, augmented, target, ann); err != nil {
		return err
	}

	sourceChildren, augmentedChildren := original.Children(), augmented.Children()
	index := 0

	for child := range xdm.ChildElements(target) {
		if index >= len(augmentedChildren) || index >= len(sourceChildren) {
			return document.ErrMalformed
		}

		if err := ec.applySchemaResult(ctx, result, sourceChildren[index], augmentedChildren[index], child); err != nil {
			return err
		}

		index++
	}

	return nil
}

// Validation can spell an existing QName differently when a schema default
// requires changing the default namespace. Update just the lexical text nodes
// affected by that change, retaining comments, element identity and metadata.
func applySchemaText(original, augmented document.Element, target *xdm.Element, annotation xsd.Annotation) error {
	before := original.Node().Children()

	after := augmented.Node().Children()
	if annotation.Defaulted && len(after) > len(before) {
		return target.AppendText(annotation.Normalized)
	}

	targetChild := target.FirstChild()
	for i := 0; i < min(len(before), len(after)) && targetChild != nil; i++ {
		next := targetChild.NextSibling()
		if before[i].Kind() == document.TextNode && after[i].Kind() == document.TextNode && before[i].Value() != after[i].Value() {
			text, ok := targetChild.(xdm.MutableNode)
			if !ok {
				return document.ErrMalformed
			}

			if err := text.Replace(target.OwnerDocument().CreateText(after[i].Value())); err != nil {
				return err
			}
		}

		targetChild = next
	}

	return nil
}

func (ec *execContext) applySchemaAttributes(ctx context.Context, result *xsd.Result, augmented document.Element, target *xdm.Element) error {
	_, raw := tree.Unwrap(augmented)
	if raw.Prefix != target.Prefix() {
		if err := target.SetActiveNamespace(raw.Prefix, raw.Name.Space); err != nil {
			return err
		}
	}

	ns := inScopeNamespaces(target)
	for _, binding := range raw.NS {
		if ns[binding.Prefix] != binding.URI {
			if err := target.DeclareNamespace(binding.Prefix, binding.URI); err != nil {
				return err
			}
		}
	}

	for _, a := range augmented.Attributes() {
		attr := target.GetAttributeNodeNS(a.Name.Local, a.Name.Space)
		if attr == nil || attr.Prefix() != a.Prefix || attr.Value() != a.Value {
			var ns *xdm.Namespace
			if a.Name.Space != "" {
				ns = xdm.NewNamespace(a.Prefix, a.Name.Space)
			}

			if err := target.SetAttributeNS(a.Name.Local, a.Value, ns); err != nil {
				return err
			}

			attr = target.GetAttributeNodeNS(a.Name.Local, a.Name.Space)
		}

		if ann, ok := result.Attribute(augmented, a.Name); ok {
			if err := ec.recordSchemaAnnotation(ctx, attr, ann); err != nil {
				return err
			}
		}
	}

	return nil
}

func (ec *execContext) recordSchemaAnnotation(ctx context.Context, node xdm.Node, annotation xsd.Annotation) error {
	value := &xdm.ValidatedValue{Available: annotation.HasTypedValue || annotation.Nilled}
	if annotation.HasNormalizedValue {
		value.Normalized = new(annotation.Normalized)
	}

	for _, source := range annotation.Values {
		item, err := schematypes.Atomic(ctx, source)
		if err != nil {
			return err
		}

		value.Items = append(value.Items, item)
		switch item.BaseType {
		case xdm.TypeID:
			ec.preserveNodeIDAnnotation(node, xdm.TypeID)
		case xdm.TypeIDREF, xdm.TypeIDREFS:
			ec.preserveNodeIDAnnotation(node, xdm.TypeIDREF)
		}
	}

	if annotation.Nilled {
		if element, ok := node.(*xdm.Element); ok {
			ec.markNilled(element)
		}
	}

	ec.annotateNode(node, schematypes.AnnotationName(annotation.Type))
	ec.recordSchemaValue(node, value)

	return nil
}

func (ec *execContext) validateSchemaAttribute(ctx context.Context, attribute *xdm.Attribute, validation, typeName string) error {
	if attribute == nil {
		return document.ErrMalformed
	}

	value, name := attribute.Value(), document.Name{Space: attribute.URI(), Local: attribute.LocalName()}

	annotation, err := ec.schemaAttributeAnnotation(ctx, name, value, validation, typeName)
	if err != nil {
		return err
	}

	ec.stripSchemaNode(attribute)

	if annotation.Type.Local == "" {
		return nil
	}

	return ec.recordSchemaAnnotation(ctx, attribute, annotation)
}

func (ec *execContext) schemaAttributeAnnotation(ctx context.Context, name document.Name, value, validation, typeName string) (xsd.Annotation, error) {
	validationType := typeName
	if typeName == lexicon.XSUntypedAtomic {
		validationType = xdm.TypeString
	}

	sheet := ec.effectiveStylesheet()

	schema := sheet.attributeValidationSchema(name, validationType)
	if schema == nil {
		if validation == validationLax && sheet.schemaAware {
			return xsd.Annotation{}, nil
		}

		return xsd.Annotation{}, dynamicError(errCodeXTTE1512, "no imported schema for attribute %s", name.Local)
	}

	ns := ec.effectiveXPathNamespaces()

	var annotation xsd.Annotation

	var err error

	switch {
	case typeName != "":
		annotation, err = schema.ValidateAttributeType(ctx, schematypes.ExpandedName(validationType), value, ns)
	case name == (document.Name{Space: lexicon.NamespaceXML, Local: "id"}):
		annotation, err = schema.ValidateAttributeType(ctx, document.Name{Space: lexicon.NamespaceXSD, Local: "ID"}, value, ns)
	default:
		if _, known := schema.LookupAttribute(name); !known {
			if validation == validationLax {
				return xsd.Annotation{}, nil
			}

			return xsd.Annotation{}, dynamicError(errCodeXTTE1512, "no global attribute declaration for %s", name.Local)
		}

		annotation, err = schema.ValidateAttribute(ctx, name, value, ns)
	}

	if err != nil {
		return xsd.Annotation{}, schemaValidationError(constructedValidationCode(validation, typeName), err)
	}

	if typeName == lexicon.XSUntypedAtomic {
		name := schematypes.ExpandedName(typeName)

		annotation.Type = name
		for i := range annotation.Values {
			annotation.Values[i].Type = name
			annotation.Values[i].Primitive = name
		}
	}

	for _, member := range annotation.Values {
		switch member.Primitive.Local {
		case "QName", "NOTATION":
			return xsd.Annotation{}, dynamicError("XTTE1545", "new attributes cannot have namespace-sensitive typed values")
		}
	}

	return annotation, nil
}
