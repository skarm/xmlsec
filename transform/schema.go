package transform

import (
	"context"
	"errors"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/transform/internal/schematypes"
	"github.com/skarm/xmlsec/transform/internal/xdm"
	"github.com/skarm/xmlsec/transform/internal/xpath"
	"github.com/skarm/xmlsec/xsd"
)

// ValidateXML applies the engine's expressly selected XML Schema and creates an
// immutable XDM view with its validated node types and typed values.
func (e *Engine) ValidateXML(ctx context.Context, snapshot *document.Document) (*Document, error) {
	const operation = "validate XML"

	ctx, cancel, err := e.invocation(ctx)
	if err != nil {
		return nil, wrap(operation, err)
	}
	defer cancel()

	if e.schema == nil {
		return nil, wrap(operation, ErrUnsupported)
	}

	if snapshot == nil {
		return nil, wrap(operation, ErrInput)
	}

	if err := tree.CheckSnapshotLimits(ctx, snapshot, e.limits.xmlLimits()); err != nil {
		return nil, wrap(operation, err)
	}

	result, err := e.schema.ValidateWithLimits(ctx, snapshot, xsd.ValidationLimits{
		MaxTypedValues: e.limits.MaxNodes,
		MaxTypedBytes:  e.limits.MaxOutputBytes,
	})
	if err != nil {
		if errors.Is(err, xsd.ErrLimit) {
			err = errors.Join(ErrLimit, err)
		}

		return nil, wrap(operation, err)
	}

	augmented := result.AugmentedDocument()
	if err := tree.CheckSnapshotLimits(ctx, augmented, e.limits.xmlLimits()); err != nil {
		return nil, wrap(operation, err)
	}

	native, err := xdm.WrapDocument(ctx, augmented)
	if err != nil {
		return nil, wrap(operation, err)
	}

	validation := &xdm.DocumentValidation{
		Identity: e.schema, Annotations: make(map[xdm.Node]string), Values: make(map[xdm.Node]*xdm.ValidatedValue),
		Nilled: make(map[xdm.Node]struct{}), IDNodes: make(map[xdm.Node]struct{}), IDRefNodes: make(map[xdm.Node]struct{}),
	}
	if err := readSchemaAnnotation(ctx, result, native.DocumentElement(), validation); err != nil {
		return nil, wrap(operation, err)
	}

	native.SetValidation(validation)
	native.Freeze()

	return &Document{native: native}, nil
}

func readSchemaAnnotation(ctx context.Context, result *xsd.Result, element *xdm.Element, validation *xdm.DocumentValidation) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := storeSchemaNode(ctx, result, element, validation); err != nil {
		return err
	}

	for _, attribute := range element.Attributes() {
		if err := storeSchemaNode(ctx, result, attribute, validation); err != nil {
			return err
		}
	}

	for child := element.FirstChild(); child != nil; child = child.NextSibling() {
		if elem, ok := child.(*xdm.Element); ok {
			if err := readSchemaAnnotation(ctx, result, elem, validation); err != nil {
				return err
			}
		}
	}

	return nil
}

func storeSchemaNode(ctx context.Context, result *xsd.Result, node xdm.Node, validation *xdm.DocumentValidation) error {
	annotation, ok := result.Annotation(node.Reference())
	if !ok {
		return nil
	}

	if err := xpath.Charge(ctx, len(annotation.Values)); err != nil {
		return err
	}

	if err := xpath.ChargeTreeNodes(ctx, len(annotation.Values)); err != nil {
		return err
	}

	validation.Annotations[node] = schematypes.AnnotationName(annotation.Type)
	if annotation.Nilled {
		validation.Nilled[node] = struct{}{}
	}

	typed := &xdm.ValidatedValue{Available: annotation.HasTypedValue || annotation.Nilled}
	if annotation.HasNormalizedValue {
		typed.Normalized = new(annotation.Normalized)
	}

	for _, value := range annotation.Values {
		item, err := schematypes.Atomic(ctx, value)
		if err != nil {
			return err
		}

		typed.Items = append(typed.Items, item)
		switch item.BaseType {
		case xdm.TypeID:
			if len(annotation.Values) == 1 {
				validation.IDNodes[node] = struct{}{}
			}
		case xdm.TypeIDREF, xdm.TypeIDREFS:
			validation.IDRefNodes[node] = struct{}{}
		}
	}

	validation.Values[node] = typed

	return nil
}
