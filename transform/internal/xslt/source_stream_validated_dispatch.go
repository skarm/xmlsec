package xslt

import (
	"context"
	"errors"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/xsd"
)

// streamedDocumentValidation validates a root envelope and then each complete
// child before exposing that child to the template dispatcher.
type streamedDocumentValidation struct {
	instance   streamSchemaInstance
	rootType   tree.Name
	mixed      bool
	attributes map[tree.Name]xsd.Annotation
	failed     bool
}

func newStreamedDocumentValidation(ctx context.Context, sheet *Stylesheet) *streamedDocumentValidation {
	return &streamedDocumentValidation{instance: streamSchemaInstance{
		ctx: ctx, sheet: sheet, code: errCodeXTTE1510,
		ids: make(map[string]int), refs: make(map[string]bool),
	}}
}

func (v *streamedDocumentValidation) sourceError(err error) error {
	if _, ok := errors.AsType[*XSLTError](err); ok {
		v.failed = true
	}

	return err
}

func (v *streamedDocumentValidation) open(doc *tree.Document) error {
	root := doc.Root()
	if _, err := v.instance.start(root.Name(), root.Attributes()); err != nil {
		return err
	}

	model := v.instance.frames[0].model
	// The dispatcher receives complete child records. Each particle was
	// resolved to an equivalent global declaration by PlanStreamEnvelope.
	// Validate its nested model through the record validator.
	for i := range model.Children {
		model.Children[i].Envelope = nil
	}

	v.rootType = model.Type
	v.mixed = model.Mixed
	v.attributes = make(map[tree.Name]xsd.Annotation)

	for _, declaration := range model.Attributes {
		if declaration.HasDefault {
			return ErrSourceStreamingUnavailable
		}

		value, found := root.Attribute(declaration.Name)
		if !found {
			continue
		}

		annotation, err := v.instance.schema.ValidateAttributeType(v.instance.ctx, declaration.Type, value, nil)
		if err != nil {
			return schemaValidationError(v.instance.code, err)
		}

		v.attributes[declaration.Name] = annotation
	}

	return nil
}

func (v *streamedDocumentValidation) record(doc *tree.Document) (*xsd.Result, error) {
	root := doc.Root()

	grounded, err := v.instance.start(root.Name(), nil)
	if err != nil {
		return nil, err
	}

	if !grounded {
		return nil, ErrSourceStreamingUnavailable
	}

	return v.instance.validateRecord(doc)
}

func (v *streamedDocumentValidation) close() error {
	if err := v.instance.end(); err != nil {
		return err
	}

	return v.instance.checkReferences()
}

func (v *streamedDocumentValidation) annotateEnvelope(ec *execContext, root *xdm.Element) error {
	if root == nil {
		return nil
	}

	ctx := v.instance.ctx
	if err := ec.recordSchemaAnnotation(ctx, root, xsd.Annotation{Type: v.rootType}); err != nil {
		return err
	}

	for name, annotation := range v.attributes {
		attribute := root.GetAttributeNodeNS(name.Local, name.Space)
		if attribute == nil {
			return ErrSourceStreamingUnavailable
		}

		if err := chargeStreamedAnnotation(ctx, annotation); err != nil {
			return err
		}

		if err := ec.recordSchemaAnnotation(ctx, attribute, annotation); err != nil {
			return err
		}
	}

	return nil
}

func (v *streamedDocumentValidation) annotateRecord(ec *execContext, target xdm.Node, validation *xsd.Result) error {
	if target == nil {
		return ErrSourceStreamingUnavailable
	}

	if err := v.annotateEnvelope(ec, target.OwnerDocument().DocumentElement()); err != nil {
		return err
	}

	if validation == nil {
		return nil
	}

	element, ok := target.(*xdm.Element)
	if !ok {
		return ErrSourceStreamingUnavailable
	}

	root := validation.AugmentedDocument().Root()
	if err := chargeStreamedRecordAnnotations(v.instance.ctx, validation, root); err != nil {
		return err
	}

	return ec.applySchemaResult(v.instance.ctx, validation, validation.Document().Root(), root, element)
}

func chargeStreamedRecordAnnotations(ctx context.Context, result *xsd.Result, root tree.Element) error {
	if ann, ok := result.Annotation(root.Node()); ok {
		if err := chargeStreamedAnnotation(ctx, ann); err != nil {
			return err
		}
	}

	for _, attribute := range root.Attributes() {
		if ann, ok := result.Attribute(root, attribute.Name); ok {
			if err := chargeStreamedAnnotation(ctx, ann); err != nil {
				return err
			}
		}
	}

	for _, child := range root.Children() {
		if err := chargeStreamedRecordAnnotations(ctx, result, child); err != nil {
			return err
		}
	}

	return nil
}

func chargeStreamedAnnotation(ctx context.Context, annotation xsd.Annotation) error {
	if err := xpath.Charge(ctx, len(annotation.Values)); err != nil {
		return err
	}

	if err := xpath.ChargeTreeNodes(ctx, len(annotation.Values)); err != nil {
		return err
	}

	if annotation.HasNormalizedValue && (len(annotation.Values) != 1 || annotation.Values[0].Lexical != annotation.Normalized) {
		if err := xpath.ChargeString(ctx, len(annotation.Normalized)); err != nil {
			return err
		}
	}

	for _, value := range annotation.Values {
		if err := xpath.ChargeString(ctx, len(value.Lexical)); err != nil {
			return err
		}
	}

	return nil
}

// Validation maps are keyed by XDM node identity. Copies made by the
// stylesheet are independent of the private nodes in this snapshot.
func (ec *execContext) releaseValidatedStreamNode(node xdm.Node) {
	ec.stripSchemaNode(node)
	delete(ec.preservedIDAnnotations, node)

	if element, ok := node.(*xdm.Element); ok {
		delete(ec.xmlSpacePreserveMemo, element)

		for _, attribute := range element.Attributes() {
			ec.stripSchemaNode(attribute)
			delete(ec.preservedIDAnnotations, attribute)
		}
	}

	for child := range xdm.Children(node) {
		ec.releaseValidatedStreamNode(child)
	}
}
