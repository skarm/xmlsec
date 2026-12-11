// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xpath

import (
	"context"
	"fmt"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
)

// Node-list producers pass []xdm.Node directly to compatible VM consumers,
// avoiding one NodeItem allocation per node. Other consumers receive a Sequence.
// Evaluation preserves recursion accounting, errors and limits; existence-only
// paths may stop at their first selected node (eval_path_exists.go).

// Local names of the fn: functions callNodeListFunction computes.
const (
	fnNameCount   = "count"
	fnNameExists  = "exists"
	fnNameBoolean = "boolean"
	fnNameEmpty   = "empty"
	fnNameNot     = "not"
	fnNameHead    = "head"
)

// nodeListInstruction returns the index of the instruction expr refers to
// when that instruction is a node-list producer: its result is always the
// nodeItemFor wrapping of a node list, or an error. The producers are a
// location path, a union, an intersect/except, a path expression with an
// axis step after its first operand, and a filter expression over one of
// these.
func nodeListInstruction(instructions []vmInstruction, expr Expr) (int, bool) {
	ref, ok := expr.(compiledExprRef)
	if !ok || ref.index < 0 || ref.index >= len(instructions) {
		return 0, false
	}

	inst := instructions[ref.index]
	switch inst.op {
	case vmOpLocationPath:
		_, ok = AsExpr[vmLocationPathExpr](inst.payload)
	case vmOpUnion:
		_, ok = AsExpr[UnionExpr](inst.payload)
	case vmOpIntersectExcept:
		_, ok = AsExpr[IntersectExceptExpr](inst.payload)
	case vmOpPath:
		var e vmPathExpr

		e, ok = AsExpr[vmPathExpr](inst.payload)
		ok = ok && e.Path != nil
	case vmOpFilter:
		var e FilterExpr

		e, ok = AsExpr[FilterExpr](inst.payload)
		if ok {
			_, ok = nodeListInstruction(instructions, e.Expr)
		}
	default:
		ok = false
	}

	return ref.index, ok
}

// markEBV records that the parent of expr only takes the effective boolean
// value of its result, when expr refers to a node-list producer. The
// instruction then evaluates to xs:boolean, true when the node list is not
// empty: the effective boolean value of a node sequence is true exactly when
// it is not empty, and a single xs:boolean is never taken as a position by a
// predicate.
func (b *vmBuilder) markEBV(expr Expr) {
	if index, ok := nodeListInstruction(b.instructions, expr); ok {
		b.instructions[index].ebv = true
	}
}

// evalNodeListRef evaluates expr the way v.evalExpr does when expr refers to
// a node-list producer (nodeListInstruction), and returns the node list. ok
// reports whether expr is such a reference; when it is false nothing was
// evaluated and the caller evaluates expr itself.
func (v *vm) evalNodeListRef(ctx context.Context, ec *evalContext, expr Expr) ([]xdm.Node, bool, error) {
	index, ok := nodeListInstruction(v.program.instructions, expr)
	if !ok {
		return nil, false, nil
	}

	inst := v.program.instructions[index]
	// The recursion accounting of evalWith: no evaluation panics past a
	// recover, so decrementing after the call matches its deferred decrement.
	ec.depth++
	if ec.maxRecursionDepth > 0 && ec.depth > ec.maxRecursionDepth {
		return nil, true, ErrRecursionLimit
	}

	nodes, err := v.instructionNodes(ctx, ec, inst)
	ec.depth--

	return nodes, true, err
}

func (v *vm) instructionNodes(ctx context.Context, ec *evalContext, inst vmInstruction) ([]xdm.Node, error) {
	switch inst.op {
	case vmOpLocationPath:
		if lp, ok := AsExpr[vmLocationPathExpr](inst.payload); ok {
			return evalVMLocationPathNodes(v.evalExpr, ctx, ec, lp)
		}
	case vmOpUnion:
		if e, ok := AsExpr[UnionExpr](inst.payload); ok {
			return v.unionNodes(ctx, ec, e)
		}
	case vmOpIntersectExcept:
		if e, ok := AsExpr[IntersectExceptExpr](inst.payload); ok {
			return v.intersectExceptNodes(ctx, ec, e)
		}
	case vmOpPath:
		if e, ok := AsExpr[vmPathExpr](inst.payload); ok && e.Path != nil {
			return v.pathNodes(ctx, ec, e)
		}
	case vmOpFilter:
		if e, ok := AsExpr[FilterExpr](inst.payload); ok {
			return v.filterNodes(ctx, ec, e)
		}
	}

	return nil, fmt.Errorf("%w: bad payload for %s", ErrUnsupportedExpr, inst.op)
}

// evalEBV evaluates the node-list producer inst, whose parent only takes its
// effective boolean value (vmInstruction.ebv), to xs:boolean. A location path
// stops at the first node it selects (instructionExists).
func (v *vm) evalEBV(ctx context.Context, ec *evalContext, inst vmInstruction) (xdm.Sequence, error) {
	found, ok, err := v.instructionExists(ctx, ec, inst)
	if ok {
		if err != nil {
			return nil, err
		}

		return xdm.SingleBoolean(found), nil
	}

	nodes, err := v.instructionNodes(ctx, ec, inst)
	if err != nil {
		return nil, err
	}

	return xdm.SingleBoolean(len(nodes) > 0), nil
}

// instructionExists reports whether the node-list producer inst evaluates to
// a non-empty node list, when inst is a location path or a path expression
// E1/path: the path stops at the first node it selects (pathExists). ok is
// false, and nothing is evaluated, for any other producer.
//
// For E1/path, E1 is evaluated in full; the path stops early when E1 is one
// node, and otherwise runs in full from every node of E1, because the merge
// of the results of several E1 nodes registers their documents in the order
// cache in an order only the full results give.
func (v *vm) instructionExists(ctx context.Context, ec *evalContext, inst vmInstruction) (bool, bool, error) {
	switch inst.op {
	case vmOpLocationPath:
		lp, ok := AsExpr[vmLocationPathExpr](inst.payload)
		if !ok {
			return false, false, nil
		}

		found, err := pathExists(v.evalExpr, ctx, ec, lp, false)

		return found, true, err
	case vmOpPath:
		e, ok := AsExpr[vmPathExpr](inst.payload)
		if !ok || e.Path == nil {
			return false, false, nil
		}

		found, err := v.pathExprExists(ctx, ec, e)

		return found, true, err
	}

	return false, false, nil
}

// pathExprExists reports whether the path expression E1/path e, whose Path
// is not nil, selects a node.
func (v *vm) pathExprExists(ctx context.Context, ec *evalContext, e vmPathExpr) (bool, error) {
	base, err := v.evalOperand(ctx, ec, e.Filter)
	if err != nil {
		return false, err
	}

	baseNodes, ok := base.nodeList()
	if !ok {
		return false, ErrPathNotNodeSet
	}

	if len(baseNodes) != 1 {
		nodes, err := vmPathStepNodes(v.evalExpr, ctx, ec, e, baseNodes)
		if err != nil {
			return false, err
		}

		return len(nodes) > 0, nil
	}
	// vmPathStepNodes merges the result with DeduplicateNodes, which
	// registers its document when it holds more than one node.
	frame := ec.pushNodeContext(baseNodes[0], 1, 1)
	found, err := pathExists(v.evalExpr, ctx, ec, *e.Path, true)
	ec.restoreContext(frame)

	return found, err
}

// evalExistsRef evaluates expr, when it refers to a location path or a path
// expression E1/path, to whether it selects a node (instructionExists), with
// the recursion accounting of evalWith. ok reports whether expr is such a
// reference; when it is false nothing was evaluated.
func (v *vm) evalExistsRef(ctx context.Context, ec *evalContext, expr Expr) (bool, bool, error) {
	index, ok := nodeListInstruction(v.program.instructions, expr)
	if !ok {
		return false, false, nil
	}

	inst := v.program.instructions[index]
	if inst.op != vmOpLocationPath && inst.op != vmOpPath {
		return false, false, nil
	}
	// The recursion accounting of evalWith, as in evalNodeListRef.
	ec.depth++
	if ec.maxRecursionDepth > 0 && ec.depth > ec.maxRecursionDepth {
		return false, true, ErrRecursionLimit
	}

	found, ok, err := v.instructionExists(ctx, ec, inst)
	ec.depth--

	return found, ok, err
}

// evalOperand evaluates expr as v.evalExpr does, keeping the node list when
// expr is a node-list producer.
func (v *vm) evalOperand(ctx context.Context, ec *evalContext, expr Expr) (vmOperand, error) {
	nodes, ok, err := v.evalNodeListRef(ctx, ec, expr)
	if ok {
		return vmOperand{nodes: nodes, isNodes: true}, err
	}

	seq, err := v.evalExpr(ctx, ec, expr)

	return vmOperand{seq: seq}, err
}

// evalFunctionCall evaluates a static function call. When the call has one
// argument and it is a node-list producer, the argument is evaluated to its
// node list first, and the built-in fn:count, fn:exists, fn:empty,
// fn:boolean, fn:not and fn:head compute their result from that list. Every
// other function gets the node items evalFunctionCall would pass it.
func (v *vm) evalFunctionCall(ctx context.Context, ec *evalContext, e FunctionCall, tail deferStaticCall) (xdm.Sequence, error) {
	if result, ok, err := v.callRangeConsumer(ctx, ec, e); ok {
		return result, err
	}

	if result, ok, err := v.callMapMergeFor(ctx, ec, e); ok {
		return result, err
	}

	if len(e.Args) != 1 {
		return evalFunctionCall(v.evalExpr, ctx, ec, e, tail)
	}

	if seq, ok, err := v.callExistsFunction(ctx, ec, e); ok {
		return seq, err
	}

	nodes, ok, err := v.evalNodeListRef(ctx, ec, e.Args[0])
	if !ok {
		return evalFunctionCall(v.evalExpr, ctx, ec, e, tail)
	}

	if err != nil {
		return nil, err
	}

	r, err := resolveFunctionInfo(ctx, ec, e.Prefix, e.Name, 1)
	if err != nil {
		return nil, err
	}

	if seq, ok := callNodeListFunction(ctx, ec, r, nodes); ok {
		return seq, nil
	}

	args := []xdm.Sequence{enrichNodeItems(ctx, ec, nodeItemsFor(ctx, ec, nodes))}

	return callResolvedFunction(ctx, ec, r, args, e.Args, tail)
}

// callExistsFunction evaluates the one-argument call e when it calls the
// built-in fn:exists, fn:empty, fn:boolean or fn:not on a location path or a
// path expression E1/path, which then stops at the first node it selects
// (instructionExists). ok is false, and nothing is evaluated, otherwise.
//
// The function is resolved before its argument is evaluated. Resolving one of
// these names in the fn namespace with one argument ends at the user
// functions or the built-ins, never at a FunctionResolver, so the order is
// not observable. When resolution fails, the caller evaluates the argument
// before reporting the failure, as evalFunctionCall does.
func (v *vm) callExistsFunction(ctx context.Context, ec *evalContext, e FunctionCall) (xdm.Sequence, bool, error) {
	name, ok := existsBuiltin(ctx, ec, e)
	if !ok {
		return nil, false, nil
	}

	found, ok, err := v.evalExistsRef(ctx, ec, e.Args[0])
	if !ok {
		return nil, false, nil
	}

	if err != nil {
		return nil, true, err
	}

	switch name {
	case fnNameEmpty, fnNameNot:
		return xdm.SingleBoolean(!found), true, nil
	}

	return xdm.SingleBoolean(found), true, nil
}

// unionNodes evaluates a union to its node list, as evalUnionExpr does.
func (v *vm) unionNodes(ctx context.Context, ec *evalContext, e UnionExpr) ([]xdm.Node, error) {
	left, err := v.evalOperand(ctx, ec, e.Left)
	if err != nil {
		return nil, err
	}

	right, err := v.evalOperand(ctx, ec, e.Right)
	if err != nil {
		return nil, err
	}
	// Gather both operands into one buffer, left then right, so the union
	// can return it as is when it is already in document order.
	nodes, ok := left.appendNodes(make([]xdm.Node, 0, left.length()+right.length()))
	if !ok {
		return nil, languageError(ErrUnionNotNodeSet, lexicon.ErrXPTY0004, ec.version)
	}

	split := len(nodes)

	nodes, ok = right.appendNodes(nodes)
	if !ok {
		return nil, languageError(ErrUnionNotNodeSet, lexicon.ErrXPTY0004, ec.version)
	}

	return xdm.UnionNodeSets(nodes, split, ec.docOrder, ec.maxNodes)
}

// intersectExceptNodes evaluates intersect or except to its node list, as
// evalIntersectExceptExpr does.
func (v *vm) intersectExceptNodes(ctx context.Context, ec *evalContext, e IntersectExceptExpr) ([]xdm.Node, error) {
	left, err := v.evalOperand(ctx, ec, e.Left)
	if err != nil {
		return nil, err
	}

	right, err := v.evalOperand(ctx, ec, e.Right)
	if err != nil {
		return nil, err
	}

	leftNodes, ok1 := left.nodeList()

	rightNodes, ok2 := right.nodeList()
	if !ok1 || !ok2 {
		return nil, languageError(ErrUnionNotNodeSet, lexicon.ErrXPTY0004, ec.version)
	}

	return intersectExceptNodes(ec, e.Op, leftNodes, rightNodes)
}

// pathNodes evaluates a path expression E1/path to its node list, as
// evalVMPathExpr does. e.Path must not be nil.
func (v *vm) pathNodes(ctx context.Context, ec *evalContext, e vmPathExpr) ([]xdm.Node, error) {
	base, err := v.evalOperand(ctx, ec, e.Filter)
	if err != nil {
		return nil, err
	}

	baseNodes, ok := base.nodeList()
	if !ok {
		return nil, ErrPathNotNodeSet
	}

	return vmPathStepNodes(v.evalExpr, ctx, ec, e, baseNodes)
}

// evalPathExpr evaluates a path expression, reading the first operand as a
// node list when it is a node-list producer.
func (v *vm) evalPathExpr(ctx context.Context, ec *evalContext, e vmPathExpr) (xdm.Sequence, error) {
	if e.Path == nil {
		return evalVMPathExpr(v.evalExpr, ctx, ec, e)
	}

	nodes, err := v.pathNodes(ctx, ec, e)
	if err != nil {
		return nil, err
	}

	return nodeItemsFor(ctx, ec, nodes), nil
}

// evalUnionExpr evaluates a union, reading node-list operands as node
// lists.
func (v *vm) evalUnionExpr(ctx context.Context, ec *evalContext, e UnionExpr) (xdm.Sequence, error) {
	nodes, err := v.unionNodes(ctx, ec, e)
	if err != nil {
		return nil, err
	}

	return nodeItemsFor(ctx, ec, nodes), nil
}

// evalIntersectExceptExpr evaluates intersect or except, reading node-list
// operands as node lists.
func (v *vm) evalIntersectExceptExpr(ctx context.Context, ec *evalContext, e IntersectExceptExpr) (xdm.Sequence, error) {
	nodes, err := v.intersectExceptNodes(ctx, ec, e)
	if err != nil {
		return nil, err
	}

	return nodeItemsFor(ctx, ec, nodes), nil
}

// evalFilterExpr evaluates a filter expression. When the filtered expression
// is a node-list producer, its node list goes straight to the predicates,
// which evalFilterExpr would reach through a sequence of node items.
func (v *vm) evalFilterExpr(ctx context.Context, ec *evalContext, e FilterExpr) (xdm.Sequence, error) {
	if _, ok := nodeListInstruction(v.program.instructions, e.Expr); !ok {
		if seq, handled, err := v.evalPositionRangeFilter(ctx, ec, e); handled {
			return seq, err
		}

		return evalFilterExpr(v.evalExpr, ctx, ec, e)
	}

	nodes, err := v.filterNodes(ctx, ec, e)
	if err != nil {
		return nil, err
	}

	return nodeItemsFor(ctx, ec, nodes), nil
}

// filterNodes evaluates a filter expression over a node-list producer to its
// node list.
func (v *vm) filterNodes(ctx context.Context, ec *evalContext, e FilterExpr) ([]xdm.Node, error) {
	nodes, _, err := v.evalNodeListRef(ctx, ec, e.Expr)
	if err != nil {
		return nil, err
	}

	for _, pred := range e.Predicates {
		nodes, err = v.applyFilterPredicate(ctx, ec, nodes, pred)
		if err != nil {
			return nil, err
		}
	}

	return nodes, nil
}

// applyFilterPredicate applies one predicate of a filter expression to nodes,
// as applyPredicate does. A numeric literal predicate selects by position
// without evaluating the literal once per node: applyPredicate charges one
// operation per node, then evaluates the literal for each node through
// evalWith, which can only fail on the recursion limit, the same way for
// every node.
func (v *vm) applyFilterPredicate(ctx context.Context, ec *evalContext, nodes []xdm.Node, pred Expr) ([]xdm.Node, error) {
	lit, ok := pred.(LiteralExpr)
	if !ok {
		return applyPredicate(v.evalExpr, ctx, ec, nodes, pred)
	}

	seq, err := evalLiteral(lit)
	if err != nil {
		return applyPredicate(v.evalExpr, ctx, ec, nodes, pred)
	}

	av, ok := seq.Get(0).(xdm.AtomicValue)
	if !ok || !av.IsNumeric() {
		return applyPredicate(v.evalExpr, ctx, ec, nodes, pred)
	}

	if err := ec.countOps(ctx, len(nodes)); err != nil {
		return nil, err
	}

	if len(nodes) == 0 {
		return nil, nil
	}
	// evalWith on the first node: on failure it leaves the depth raised.
	ec.depth++
	if ec.maxRecursionDepth > 0 && ec.depth > ec.maxRecursionDepth {
		return nil, ErrRecursionLimit
	}

	ec.depth--
	// Use the same numeric eq rule as every other predicate path; converting
	// an exact decimal to double could round a non-integer to this position.
	var result []xdm.Node

	for i, n := range nodes {
		match, err := predicateTrue(seq, i+1)
		if err != nil {
			return nil, err
		}

		if match {
			result = append(result, n)
		}
	}

	return result, nil
}

// evalSimpleMapExpr evaluates E1 ! E2, reading E1 as a node list when it is
// a node-list producer. evalSimpleMapExpr gives each node item of E1 its node
// as the context node, so the node list sets the same focus.
func (v *vm) evalSimpleMapExpr(ctx context.Context, ec *evalContext, e SimpleMapExpr) (xdm.Sequence, error) {
	nodes, ok, err := v.evalNodeListRef(ctx, ec, e.Left)
	if !ok {
		return evalSimpleMapExpr(v.evalExpr, ctx, ec, e)
	}

	if err != nil {
		return nil, err
	}

	return simpleMapNodes(v.evalExpr, ctx, ec, e, nodes)
}

// evalPathStepExpr evaluates E1/E2 for a non-axis E2, reading E1 as a node
// list when it is a node-list producer.
func (v *vm) evalPathStepExpr(ctx context.Context, ec *evalContext, e PathStepExpr) (xdm.Sequence, error) {
	nodes, ok, err := v.evalNodeListRef(ctx, ec, e.Left)
	if !ok {
		return evalPathStepExpr(v.evalExpr, ctx, ec, e)
	}

	if err != nil {
		return nil, err
	}

	return pathStepFromNodes(v.evalExpr, ctx, ec, e, nodes)
}

// callNodeListFunction returns the result of the built-in function r applied
// to the sequence of nodes, and true, when r is one whose result depends only
// on the length of its argument or its first item. Each of them takes item()*,
// which every node sequence matches without coercion, in XPath 1.0
// compatibility mode too.
func callNodeListFunction(ctx context.Context, ec *evalContext, r resolvedFunction, nodes []xdm.Node) (xdm.Sequence, bool) {
	if !r.isBuiltin || r.uri != NSFn {
		return nil, false
	}

	switch r.name {
	case fnNameCount:
		if ec.version == xpathVersion10 {
			return xpath10Double(float64(len(nodes))), true
		}

		return xdm.SingleInteger(int64(len(nodes))), true
	case fnNameExists, fnNameBoolean:
		// A sequence that starts with a node has the effective boolean value
		// true; the empty sequence has false.
		return xdm.SingleBoolean(len(nodes) > 0), true
	case fnNameEmpty, fnNameNot:
		return xdm.SingleBoolean(len(nodes) == 0), true
	case fnNameHead:
		if len(nodes) == 0 {
			return nil, true
		}

		return xdm.ItemSlice{nodeItemFor(ctx, ec, nodes[0])}, true
	}

	return nil, false
}

// existsBuiltin returns the local name of the function the one-argument call
// e calls, and true, when that function is the built-in fn:exists, fn:empty,
// fn:boolean or fn:not. It returns false when the call names another
// function or does not resolve.
func existsBuiltin(ctx context.Context, ec *evalContext, e FunctionCall) (string, bool) {
	if !isExistsFunctionName(ec, e.Prefix, e.Name) {
		return "", false
	}

	r, err := resolveFunctionInfo(ctx, ec, e.Prefix, e.Name, 1)
	if err != nil {
		return "", false
	}

	return r.name, r.isBuiltin && r.uri == NSFn
}

// isExistsFunctionName reports whether the function name prefix:name is
// fn:exists, fn:empty, fn:boolean or fn:not, in any of its spellings.
func isExistsFunctionName(ec *evalContext, prefix, name string) bool {
	switch localFunctionName(ec, prefix, name) {
	case fnNameExists, fnNameEmpty, fnNameBoolean, fnNameNot:
		return true
	}

	return false
}

// localFunctionName returns the local name for a call in the fn namespace.
func localFunctionName(ec *evalContext, prefix, name string) string {
	uri := NSFn

	local := name
	switch {
	case prefix == "" && strings.HasPrefix(name, lexicon.EQNamePrefix):
		idx := strings.Index(name, "}")
		if idx < 0 {
			return ""
		}

		uri = name[2:idx]
		local = name[idx+1:]
	case prefix != "":
		resolved, err := resolvePrefix(ec, prefix)
		if err != nil {
			return ""
		}

		uri = resolved
	}

	if uri != NSFn {
		return ""
	}

	return local
}

// builtinFunctionShadowed reports whether a registered binding takes
// precedence over the call already identified as belonging to the fn namespace.
func builtinFunctionShadowed(ec *evalContext, call FunctionCall, name string) bool {
	return call.Prefix == "" && call.Name == name && ec.functions[name] != nil ||
		ec.fnsNS[QualifiedName{URI: NSFn, Name: name}] != nil
}

// vmOperand is an evaluated operand: the node list of a node-list producer,
// or the sequence of any other expression.
type vmOperand struct {
	nodes   []xdm.Node
	seq     xdm.Sequence
	isNodes bool
}

func (o vmOperand) length() int {
	if o.isNodes {
		return len(o.nodes)
	}

	return xdm.SequenceLen(o.seq)
}

func (o vmOperand) appendNodes(dst []xdm.Node) ([]xdm.Node, bool) {
	if o.isNodes {
		return append(dst, o.nodes...), true
	}

	return xdm.AppendSequenceNodes(dst, o.seq)
}

func (o vmOperand) nodeList() ([]xdm.Node, bool) {
	if o.isNodes {
		return o.nodes, true
	}

	return xdm.NodesFrom(o.seq)
}
