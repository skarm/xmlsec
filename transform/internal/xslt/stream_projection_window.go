package xslt

import (
	"math"
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
)

type streamProjectionWindow struct {
	first int
	last  int // Inclusive. Zero leaves the upper bound open.
	skip  int // One position omitted by remove().
}

func (w streamProjectionWindow) includes(position int) bool {
	return position >= w.first && position != w.skip && (w.last == 0 || position <= w.last)
}

func (w streamProjectionWindow) count(population int) int {
	last := population
	if w.last != 0 {
		last = min(last, w.last)
	}

	first := max(1, w.first)
	if last < first {
		return 0
	}

	n := last - first + 1
	if w.skip >= first && w.skip <= last {
		n--
	}

	return n
}

// Plain element paths can omit a record before constructing any of its
// descendants. Nested descendant matches or leaf projections need to select
// within each grounded parent and keep the window in the consumer.
func (w streamProjectionWindow) applyToRecords(records *tree.RecordOptions) streamProjectionWindow {
	if w == (streamProjectionWindow{}) {
		return w
	}

	position := 0
	records.AcceptMatch = func() bool {
		position++

		return w.includes(position)
	}

	stop := records.StopSelection
	records.StopSelection = func() bool {
		return w.last != 0 && position >= w.last || stop != nil && stop()
	}

	return streamProjectionWindow{}
}

func (p *streamProjectionBranch) planWindow(expr *xpath.Expression, syntax xpath.Expr, use streamProjectionUse, aggregate string) bool {
	call, ok := forkFunctionCall(syntax)
	if !ok {
		return false
	}

	window, ok := streamWindowOptions(expr, call)
	if !ok {
		return aggregate == "" && use == streamProjectionValueOf && p.planDynamicAncestorWindow(expr, call)
	}

	operand := call.Args[0]
	if streamAncestorValueUse(use, aggregate) && p.planAncestorProjection(expr, operand, aggregate, nil) {
		p.window = window

		return true
	}

	copyNodes := use == streamProjectionCopyOf || use == streamProjectionConstructedContent
	explicitCopy := false

	if inner, function := forkFunctionCall(operand); function && len(inner.Args) == 1 && aggregate == "" {
		switch name, builtin := expr.StreamingFunction(inner); {
		case builtin && name == fnNameData:
			copyNodes = false
		case builtin && name == lexicon.FnCopyOf:
			copyNodes = true
			explicitCopy = true
		default:
			return false
		}

		operand = inner.Args[0]
	} else if aggregate == "" && use == streamProjectionSequence {
		return false
	}

	path, ok := expr.StreamingCountPath(operand)
	if !ok || path[0].Descendants && len(path) != 1 {
		return false
	}

	p.path, p.copyNodes, p.explicitCopy, p.window, p.aggregate = path, copyNodes, explicitCopy, window, aggregate

	return true
}

func (p *streamProjectionBranch) planDynamicAncestorWindow(expr *xpath.Expression, call xpath.FunctionCall) bool {
	name, builtin := expr.StreamingFunction(call)

	arity := len(call.Args)
	if !builtin || arity < 2 || arity > 3 || name != streamFnSubsequence && (name != streamFnRemove || arity != 2) {
		return false
	}

	if compileStreamProjectionGroundedArm(expr, xpath.SequenceExpr{Items: call.Args[1:]}) == nil {
		return false
	}

	var branch streamProjectionBranch
	if !branch.planAncestorProjection(expr, call.Args[0], "", nil) {
		return false
	}

	call.Args = slices.Clone(call.Args)
	call.Args[0] = xpath.VariableExpr{Name: streamProjectionInput}

	window, err := expr.CompileFragment(call)
	if err != nil {
		return false
	}

	branch.ancestors.window = window
	*p = branch

	return true
}

func streamWindowOptions(expr *xpath.Expression, call xpath.FunctionCall) (streamProjectionWindow, bool) {
	name, builtin := expr.StreamingFunction(call)
	if !builtin {
		return streamProjectionWindow{}, false
	}

	switch len(call.Args) {
	case 1:
		switch name {
		case streamFnHead:
			return streamProjectionWindow{first: 1, last: 1}, true
		case streamFnTail:
			return streamProjectionWindow{first: 2}, true
		}
	case 2:
		index := streamPositiveInt(call.Args[1])

		switch name {
		case streamFnRemove:
			return streamProjectionWindow{skip: index}, index != 0
		case streamFnSubsequence:
			return streamProjectionWindow{first: index}, index != 0 && int64(index) <= 1<<53
		}
	case 3:
		if name == streamFnSubsequence {
			start, length := streamPositiveInt(call.Args[1]), streamPositiveInt(call.Args[2])
			if start != 0 && length != 0 && start-1 <= math.MaxInt-length &&
				int64(start) <= (1<<53)-int64(length) {
				return streamProjectionWindow{first: start, last: start + length - 1}, true
			}
		}
	}

	return streamProjectionWindow{}, false
}
