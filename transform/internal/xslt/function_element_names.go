package xslt

import (
	"context"
	"fmt"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/transform/internal/xdm"
	"github.com/skarm/xmlsec/transform/internal/xpath"
)

// An element-name projection has no per-item bindings or output effects.
// The declared signature guarantees the focus is an element and the result
// is already a string; the original function argument conversion still runs.
func compileElementNameProjection(fn *xslFunction) bool {
	if len(fn.paramTypes) != 1 || len(fn.Body) != 1 || fn.returnType == nil {
		return false
	}

	in, out := fn.paramTypes[0], *fn.returnType
	elements, elementsOK := in.ItemTest.(xdm.ElementTest)
	nameType, stringsOK := out.ItemTest.(xdm.AtomicOrUnionType)

	if !elementsOK || !stringsOK || in.Occurrence != xdm.OccurrenceZeroOrMore || out.Occurrence != xdm.OccurrenceZeroOrMore ||
		elements.Name != "" || elements.TypeName != "" || nameType.Name != lexicon.EQNamePrefix+lexicon.NamespaceXSD+"}string" {
		return false
	}

	loop, ok := fn.Body[0].(*forEachInst)
	if !ok || len(loop.Sort) != 0 || len(loop.Body) != 1 {
		return false
	}

	source, ok := loop.Select.AST().(xpath.VariableExpr)
	if !ok || source.Prefix != "" || source.Name != fn.Params[0].Name {
		return false
	}

	sequence, ok := loop.Body[0].(*xslSequenceInst)
	if !ok || sequence.Select == nil {
		return false
	}

	// Check the resolved namespace rather than accepting a name with an
	// arbitrary prefix that could name a stylesheet or host function.
	call, ok := sequence.Select.AST().(xpath.FunctionCall)
	if !ok || len(call.Args) != 0 {
		return false
	}

	references := sequence.Select.StaticReferences(nil).FunctionNames

	return len(references) == 1 && references[0].URI == xpath.NSFn && references[0].Name == lexicon.FnName
}

func (ec *execContext) projectElementNames(ctx context.Context, fn *xslFunction, sequence xdm.Sequence) (xdm.Sequence, error) {
	nodes, err := ec.convertFunctionArgument(ctx, sequence, fn.paramTypes[0])
	if err != nil {
		return nil, err
	}

	n := xdm.SequenceLen(nodes)
	if n > xpath.NodeLimit(ctx, n) {
		return nil, xpath.ErrNodeSetLimit
	}

	if err := xpath.Charge(ctx, n); err != nil {
		return nil, err
	}

	names := make(xdm.ItemSlice, 0, n)

	for item := range xdm.SequenceItems(nodes) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		element, ok := item.(xdm.NodeItem)
		if !ok || element.Node == nil || element.Node.Type() != xdm.ElementNode {
			return nil, fmt.Errorf("xsl:function %s: converted argument is not an element", fn.Name.Name)
		}

		names = append(names, xdm.AtomicValue{TypeName: xdm.TypeString, Value: element.Node.Name()})
	}

	return names, nil
}
