package transform

import (
	"context"
	"errors"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/transform/internal/schematypes"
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

	output, err := e.validateSnapshot(ctx, snapshot, "", false)
	if err != nil {
		return nil, wrap(operation, err)
	}

	return output, nil
}

// ValidateDocument applies the engine's XML Schema to an XDM document while
// preserving its base URI. In lax mode, a document without a declared root
// element or an xsi:type is returned unchanged.
func (e *Engine) ValidateDocument(ctx context.Context, source *Document, lax bool) (*Document, error) {
	const operation = "validate XML"

	ctx, cancel, err := e.invocation(ctx)
	if err != nil {
		return nil, wrap(operation, err)
	}
	defer cancel()

	output, err := e.validateDocument(ctx, source, lax)
	if err != nil {
		return nil, wrap(operation, err)
	}

	return output, nil
}

func (e *Engine) validateDocument(ctx context.Context, source *Document, lax bool) (*Document, error) {
	if source == nil || source.native == nil {
		return nil, ErrInput
	}

	output, err := e.validateSnapshot(ctx, source.native.Snapshot(), source.native.URL(), lax)
	if output == nil && err == nil {
		return source, nil
	}

	return output, err
}

func (e *Engine) validateSnapshot(ctx context.Context, snapshot *document.Document, url string, lax bool) (*Document, error) {
	if e.schema == nil {
		return nil, ErrUnsupported
	}

	if snapshot == nil {
		return nil, ErrInput
	}

	if err := tree.CheckSnapshotLimits(ctx, snapshot, e.limits.xmlLimits()); err != nil {
		return nil, err
	}

	if lax {
		root := snapshot.Root()
		if _, declared := e.schema.LookupElement(root.Name()); !declared {
			if _, hasType := root.Attribute(document.Name{Space: xsd.InstanceNamespace, Local: "type"}); !hasType {
				return nil, nil
			}
		}
	}

	nodes, bytes, err := xpath.RemainingMaterialization(ctx)
	if err != nil {
		return nil, err
	}

	result, err := e.schema.ValidateWithLimits(ctx, snapshot, xsd.ValidationLimits{
		MaxTypedValues: nodes,
		MaxTypedBytes:  bytes,
	})
	if err != nil {
		if errors.Is(err, xsd.ErrLimit) {
			err = errors.Join(ErrLimit, err)
		}

		return nil, err
	}

	augmented := result.AugmentedDocument()
	if err := tree.CheckSnapshotLimits(ctx, augmented, e.limits.xmlLimits()); err != nil {
		return nil, err
	}

	native, err := schematypes.WrapValidation(ctx, result, e.schema, url)
	if err != nil {
		return nil, err
	}

	return &Document{native: native}, nil
}
