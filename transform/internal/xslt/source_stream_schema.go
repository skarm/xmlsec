package xslt

import (
	"context"
	"errors"
	"io"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/transform/internal/schematypes"
	"github.com/skarm/xmlsec/xsd"
)

type sourceValidationStream struct {
	model  xsd.StreamDocumentModel
	schema *xsd.Schema
	strict bool
	code   string
}

func (ec *execContext) planStreamValidation(inst *sourceDocumentInst) *sourceValidationStream {
	if inst.TypeName == "" && ec.effectiveValidation(inst.Validation) != validationStrict {
		return nil
	}

	plan := inst.StreamPlan
	if plan == nil || len(plan.path) != 2 || plan.path[0].AnyLocal || plan.path[0].AnyNamespace || plan.path[0].Descendants || plan.textNodes || plan.motionless || plan.shallow != nil {
		return nil
	}

	root := plan.path[0].Name
	schema := ec.effectiveStylesheet().elementValidationSchema(root, inst.TypeName)

	model, ok := schema.PlanStreamDocument(root, schematypes.ExpandedName(inst.TypeName))
	if !ok {
		return nil
	}

	code := errCodeXTTE1510
	if inst.TypeName != "" {
		code = errCodeXTTE1540
	}

	return &sourceValidationStream{model: model, schema: schema, strict: inst.TypeName == "", code: code}
}

func (ec *execContext) executeValidatedSourceStream(ctx context.Context, plan *sourceStreamPlan, validation *sourceValidationStream, options xdm.ParseOptions, input io.Reader, closer io.Closer, uri string) error {
	model := validation.model
	hooks := tree.RootRecordHooks{
		Start: func(name tree.Name, attributes []tree.Attribute) error {
			if validation.strict && name != model.Root {
				schema := ec.effectiveStylesheet().elementValidationSchema(name, "")
				if _, known := schema.LookupElement(name); !known {
					return dynamicError(errCodeXTTE1512, "no global element declaration for %s", name.Local)
				}
			}

			if name != model.Root || len(attributes) > 0 {
				// Extra root attributes may be legitimate XSI declarations.
				// They require the general validator to pick a governing type.
				return ErrSourceStreamingUnavailable
			}

			return nil
		},
		Text: func(whitespaceOnly bool) error {
			if !whitespaceOnly {
				return dynamicError(validation.code, "schema validation: character data in element-only root %s", model.Root.Local)
			}

			return nil
		},
	}

	var (
		children, selected int
		callbackErr        error
	)

	records := tree.RecordOptions{Limits: options.Limits, MaxInputBytes: int64(options.Limits.MaxBytes)}
	err := options.ReadRootRecords(ctx, input, records, hooks, func(record *tree.Document) error {
		children++
		callbackErr = ec.assessStreamedChild(ctx, plan, validation, record, children, &selected)

		return callbackErr
	})

	closeErr := errors.Join(closer.Close(), ctx.Err())
	if errors.Is(err, ErrSourceStreamingUnavailable) {
		if closeErr != nil {
			return documentParsingError(uri, closeErr)
		}

		return ErrSourceStreamingUnavailable
	}

	err = errors.Join(err, closeErr)
	if err != nil {
		if callbackErr != nil {
			return err
		}

		if detail, ok := errors.AsType[*XSLTError](err); ok && (detail.Code == validation.code || detail.Code == errCodeXTTE1512) {
			return err
		}

		return documentParsingError(uri, err)
	}

	if children < model.MinOccurs {
		return dynamicError(validation.code, "schema validation: missing %s children in %s", model.Child.Local, model.Root.Local)
	}

	markCompletedSourceStream(ctx)

	return ec.writeStreamAggregate(ctx, plan, selected)
}

func (ec *execContext) assessStreamedChild(ctx context.Context, plan *sourceStreamPlan, validation *sourceValidationStream, record *tree.Document, position int, selected *int) error {
	model := validation.model

	child := record.Root()
	if child.Name() != model.Child || model.MaxOccurs >= 0 && position > model.MaxOccurs {
		return dynamicError(validation.code, "schema validation: unexpected child %s in %s", child.Name().Local, model.Root.Local)
	}

	if _, found := child.Attribute(tree.Name{Space: xsd.InstanceNamespace, Local: "type"}); found {
		return ErrSourceStreamingUnavailable
	}

	if _, found := child.Attribute(tree.Name{Space: tree.XMLNamespace, Local: "id"}); found {
		return ErrSourceStreamingUnavailable
	}

	if err := xpath.Charge(ctx, 1); err != nil {
		return err
	}

	nodes, bytes, err := xpath.RemainingMaterialization(ctx)
	if err != nil {
		return err
	}

	validated, err := validation.schema.ValidateElementWithLimits(ctx, record, xsd.ValidationLimits{MaxTypedValues: nodes, MaxTypedBytes: bytes})
	if err != nil {
		return schemaValidationError(validation.code, err)
	}

	step := plan.path[1]
	if !step.AnyLocal && step.Local != model.Child.Local || !step.AnyNamespace && step.Space != model.Child.Space || step.Position != 0 && step.Position != position {
		return nil
	}

	(*selected)++

	if plan.copy == nil {
		return nil
	}

	doc, err := schematypes.WrapValidation(ctx, validated, validation.schema, tree.BaseURI(record))
	if err != nil {
		return err
	}

	metadata := doc.Validation()

	ec.importInputValidation(doc, metadata, nil, false)
	defer ec.releaseStreamedSource(doc, metadata)

	return ec.copyStreamedDocument(ctx, plan.copy, doc)
}

func (ec *execContext) releaseStreamedSource(doc *xdm.Document, metadata *xdm.DocumentValidation) {
	for node := range metadata.Annotations {
		delete(ec.typeAnnotations, node)
	}

	for node := range metadata.Values {
		delete(ec.schemaValues, node)
	}

	for node := range metadata.Nilled {
		if element, ok := node.(*xdm.Element); ok {
			delete(ec.nilledElements, element)
		}

		ec.nilledGen++
	}

	delete(ec.validatedDocs, doc)
}
