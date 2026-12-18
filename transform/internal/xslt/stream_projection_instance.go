package xslt

import (
	"context"
	"io"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

type streamProjectionInstance struct {
	allDescendants bool
	singleton      *xpath.Expression
	typ            xdm.SequenceType
}

func (p *streamProjectionBranch) planInstance(expr *xpath.Expression, syntax xpath.InstanceOfExpr) bool {
	path, filter, ok := planStreamComparisonPath(expr, syntax.Expr)

	all := allDescendantKind(syntax.Expr, xdm.NodeKindNode)
	if !ok && !all {
		return false
	}

	plan := &streamProjectionInstance{typ: syntax.Type, allDescendants: all}
	if !syntax.Type.Void {
		syntax.Expr = xpath.ContextItemExpr{}
		syntax.Type.Occurrence = xdm.OccurrenceExactlyOne

		singleton, err := expr.CompileFragment(syntax)
		if err != nil {
			return false
		}

		plan.singleton = singleton
	}

	p.path, p.filter, p.siblingFocus, p.instance = path, filter, filter != nil, plan

	return true
}

func (p *streamProjectionInstance) matches(count int, typeMismatch bool) bool {
	if p.typ.Void {
		return count == 0
	}

	if typeMismatch {
		return false
	}

	switch p.typ.Occurrence {
	case xdm.OccurrenceExactlyOne:
		return count == 1
	case xdm.OccurrenceZeroOrOne:
		return count <= 1
	case xdm.OccurrenceZeroOrMore:
		return true
	case xdm.OccurrenceOneOrMore:
		return count != 0
	}

	return false
}

func (ec *execContext) testStreamProjectionItem(ctx context.Context, plan *streamProjectionInstance, state *streamProjectionOutput, node xdm.Node) error {
	state.typedItems++
	if plan.singleton == nil || state.typeMismatch {
		return nil
	}

	matches, err := ec.evalXPathEBV(ctx, plan.singleton, node)
	if err != nil {
		return err
	}

	state.typeMismatch = !matches

	return nil
}

// Test all child node kinds, including comments and PIs outside the root.
// After a mismatch we still consume the stream to detect malformed XML.
func (ec *execContext) readDescendantInstance(ctx context.Context, options xdm.ParseOptions, input io.Reader, plan *streamProjectionInstance, result *streamForkValue, original string) error {
	var state streamProjectionOutput

	check := func(n xdm.Node) error {
		return ec.testStreamProjectionItem(ctx, plan, &state, n)
	}

	var walk func(xdm.Node) error

	walk = func(n xdm.Node) error {
		if state.typeMismatch || n == nil {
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
	doc := newStreamedDocument(options.BaseURI)
	_, err := ec.withDocumentStream(ctx, options, input, int64(options.Limits.MaxBytes), doc, original, "", nil, nil, true, func() error {
		return ec.documentStream.visitDescendants(check, walk)
	})
	result.sequence = xdm.SingleBoolean(plan.matches(state.typedItems, state.typeMismatch))

	return err
}

func (s *documentStreamDispatch) visitDescendants(check, walk func(xdm.Node) error) error {
	for {
		event, ok, err := s.nextEvent()
		if err != nil || !ok {
			return err
		}

		if event.envelope != nil {
			err = s.dispatchEnvelope(event.envelope, func(root *xdm.Element) error {
				if err := check(root); err != nil {
					return err
				}

				return s.outputRecords(walk)
			})
		} else {
			var node xdm.Node

			node, err = s.wrapEvent(event, false)
			if err == nil {
				err = walk(node)
			}
		}

		if err != nil {
			return err
		}
	}
}
