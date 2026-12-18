package xslt

import (
	"context"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

func streamSortInput(inst *performSortInst) bool {
	if inst.Select == nil || !streamGroupSorts(inst.Sort, streamModeUse{withVariables: true}) {
		return false
	}

	call, ok := forkFunctionCall(inst.Select.AST())
	if !ok || len(call.Args) != 1 {
		return false
	}

	name, builtin := inst.Select.StreamingFunction(call)
	if !builtin {
		return false
	}

	if name == streamFnTokenize {
		_, dot := call.Args[0].(xpath.ContextItemExpr)
		return dot
	}

	path, ok := inst.Select.StreamingChildPath(call.Args[0])

	return name == lexicon.FnCopyOf && ok && len(path) == 1 && streamRecordChildPath(call.Args[0])
}

func (s *documentStreamDispatch) sortedInput(ctx context.Context, e *xpath.Expression) (xdm.Sequence, error) {
	call, _ := forkFunctionCall(e.AST())
	if name, _ := e.StreamingFunction(call); name == streamFnTokenize {
		text, err := s.envelopeString()
		if err != nil {
			return nil, err
		}

		return xpath.HostBuiltin(s.ec.stylesheet.xpathVersion(), name).Call(ctx, []xdm.Sequence{text})
	}

	path, _ := e.StreamingChildPath(call.Args[0])

	var items xdm.ItemSlice

	err := s.outputRecords(func(n xdm.Node) error {
		el, ok := n.(*xdm.Element)
		if !ok || !streamStepMatches(path[0], tree.Name{Local: el.LocalName(), Space: el.URI()}) {
			return nil
		}

		copyNode, err := s.ec.copyFunctionNode(ctx, n)
		if err == nil {
			items = append(items, xdm.NodeItem{Node: copyNode})
		}

		return err
	})

	return items, err
}

func (s *documentStreamDispatch) envelopeString() (xdm.Sequence, error) {
	var text strings.Builder

	err := s.outputRecords(func(n xdm.Node) error {
		switch n.Type() {
		case xdm.ElementNode, xdm.TextNode, xdm.CDATASectionNode:
			value := xdm.StringValue(n)
			if err := xpath.Charge(s.ctx, len(value)); err != nil {
				return err
			}

			text.WriteString(value)
		}

		return nil
	})

	return xdm.SingleString(text.String()), err
}
