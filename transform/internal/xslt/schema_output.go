package xslt

import (
	"context"

	"github.com/skarm/xmlsec/transform/internal/xdm"
	"github.com/skarm/xmlsec/transform/internal/xpath"
	"github.com/skarm/xmlsec/xsd"
)

type outputValidationIdentityKey struct{}

// WithOutputValidationIdentity identifies the host authorized to read
// metadata for typed trees constructed by the current transformation.
func WithOutputValidationIdentity(ctx context.Context, identity any) context.Context {
	return context.WithValue(ctx, outputValidationIdentityKey{}, identity)
}

func trustedNormalizedValidation(identity any) bool {
	_, explicit := identity.(*xsd.Schema)
	return explicit || identity == xpath.IntrinsicSchemaIdentity
}

func (ec *execContext) attachOutputValidation(ctx context.Context) error {
	identity := ctx.Value(outputValidationIdentityKey{})
	if identity == nil || !ec.stylesheet.schemaAware {
		return nil
	}

	if err := xpath.Charge(ctx, len(ec.typeAnnotations)+len(ec.schemaValues)+len(ec.preservedIDAnnotations)+len(ec.nilledElements)); err != nil {
		return err
	}

	byDocument := make(map[*xdm.Document]*xdm.DocumentValidation)

	lookup := func(node xdm.Node) *xdm.DocumentValidation {
		doc := node.OwnerDocument()
		if doc == nil || doc.Validation() != nil {
			return nil
		}

		validation := byDocument[doc]
		if validation == nil {
			validation = xdm.NewDocumentValidation(identity)
			byDocument[doc] = validation
		}

		return validation
	}
	for node, annotation := range ec.typeAnnotations {
		if validation := lookup(node); validation != nil {
			validation.Annotations[node] = annotation
			storeValidationID(validation, node, annotation)
		}
	}

	for node, value := range ec.schemaValues {
		if validation := lookup(node); validation != nil {
			validation.Values[node] = value
		}
	}

	for node := range ec.nilledElements {
		if validation := lookup(node); validation != nil {
			validation.Nilled[node] = struct{}{}
		}
	}

	for node, annotation := range ec.preservedIDAnnotations {
		if validation := lookup(node); validation != nil {
			storeValidationID(validation, node, annotation)
		}
	}

	for doc, validation := range byDocument {
		doc.SetValidation(validation)
	}

	return nil
}

func storeValidationID(validation *xdm.DocumentValidation, node xdm.Node, annotation string) {
	if isIDType(annotation) {
		validation.IDNodes[node] = struct{}{}
	}

	if isIDRefType(annotation) || isIDRefsType(annotation) {
		validation.IDRefNodes[node] = struct{}{}
	}
}
