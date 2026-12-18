package xslt

import (
	"slices"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

func snapshotOperand(e *xpath.Expression, x xpath.Expr) bool {
	call, ok := forkFunctionCall(x)
	if !ok {
		return false
	}

	name, builtin := e.StreamingFunction(call)

	return builtin && name == lexicon.FnSnapshot
}

func snapshotOperandDomain(e *xpath.Expression, x xpath.Expr) bool {
	step, ok := x.(xpath.PathStepExpr)
	return ok && snapshotOperand(e, step.Right)
}

func snapshotSelection(e *xpath.Expression) bool {
	if e == nil {
		return false
	}

	x := e.AST()
	switch v := x.(type) {
	case xpath.PathStepExpr:
		return snapshotOperand(e, v.Right)
	case xpath.FunctionCall:
		name, builtin := e.StreamingFunction(v)
		if builtin && (name == streamFnSubsequence || name == streamFnRemove) && len(v.Args) > 0 {
			return snapshotOperand(e, v.Args[0])
		}
	}

	return snapshotOperand(e, x)
}

func snapshotDocument(e *xpath.Expression) bool {
	call, ok := forkFunctionCall(e.AST())
	if !ok || !snapshotOperand(e, call) || len(call.Args) > 1 {
		return false
	}

	if len(call.Args) == 0 {
		return true
	}

	switch v := call.Args[0].(type) {
	case xpath.ContextItemExpr, xpath.RootExpr, *xpath.RootExpr, *xpath.ContextItemExpr:
		return true
	case *xpath.LocationPath:
		return v.Absolute && len(v.Steps) == 0
	case xpath.LocationPath:
		return v.Absolute && len(v.Steps) == 0
	}

	return false
}

type streamOutputChoice struct {
	test    *xpath.Expression
	yes, no *streamOutputPlan
}

// A motionless test can select the reader before the first source event.
// Bind its result during replay so that only the chosen arm is evaluated.
func (p *streamOutputPlan) outputChoose(v *chooseInst) bool {
	if !p.hasLocalBindings && p.projection == nil && len(v.When) == 1 && outputIndependent(v.When[0].Test) && len(v.Otherwise) > 0 {
		yes, no := planStreamOutput(v.When[0].Body), planStreamOutput(v.Otherwise)
		if yes != nil && no != nil && yes.choice == nil && no.choice == nil {
			p.choice = &streamOutputChoice{test: v.When[0].Test, yes: yes, no: no}
			p.projection = &streamConstructorProjection{}

			return true
		}
	}

	for _, w := range v.When {
		if path, ok := w.Test.StreamingCountPath(w.Test.AST()); ok && len(path) > 0 {
			if p.projection != nil {
				return false
			}

			p.projection = &streamConstructorProjection{expression: w.Test, whenTrue: streamProjectionBranch{path: path, aggregate: sourceAggregateExists}}
		} else if !p.expression(w.Test, streamProjectionCopyOf) {
			return false
		}

		if !p.body(w.Body) {
			return false
		}
	}

	return p.body(v.Otherwise)
}

// Snapshot the selected node while the record still has its ancestors.
// Windows are over the complete sequence, including multiple leaf nodes
// from one record. Only one sequence member may consume the source.
func outputSnapshot(e *xpath.Expression, x xpath.Expr, b *streamProjectionBranch) (xpath.Expr, bool) {
	switch v := x.(type) {
	case xpath.FunctionCall:
		name, builtin := e.StreamingFunction(v)
		if !builtin || len(v.Args) == 0 {
			return nil, false
		}

		if name == lexicon.FnSnapshot {
			inner, ok := outputProjection(e, x, b)
			v.Args = []xpath.Expr{inner}

			return v, ok
		}

		if name != streamFnRemove && name != streamFnSubsequence {
			return nil, false
		}

		for _, arg := range v.Args[1:] {
			if !outputLocal(e, arg) {
				return nil, false
			}
		}

		v.Args = slices.Clone(v.Args)
		inner, ok := outputSnapshot(e, v.Args[0], b)
		v.Args[0] = inner

		return v, ok
	case xpath.SequenceExpr:
		v.Items = slices.Clone(v.Items)
		found := false

		for i, item := range v.Items {
			if outputLocal(e, item) {
				v.Items[i] = xpath.FunctionCall{Name: "Q{" + xpath.NSFn + "}" + lexicon.FnSnapshot, Args: []xpath.Expr{item}}
			} else {
				if found {
					return nil, false
				}

				v.Items[i], found = outputSnapshot(e, item, b)
				if !found {
					return nil, false
				}
			}
		}

		return v, found
	}

	return snapshotRecords(e, x, b)
}

func snapshotRecords(e *xpath.Expression, x xpath.Expr, b *streamProjectionBranch) (xpath.Expr, bool) {
	if path, local, ok := e.StreamingTextProjection(x); ok {
		b.path, b.textSelection = path, local
	} else if !b.planLeafProjection(e, x, false) {
		path, ok := e.StreamingPositionalChildPath(x)
		if !ok {
			path, ok = e.StreamingCountPath(x)
		}

		if !ok || len(path) == 0 || path[0].Descendants && len(path) > 1 {
			return nil, false
		}

		b.path = path
	}

	return xpath.VariableExpr{Name: streamProjectionInput}, b.snapshotSelection(e)
}

func (p *streamProjectionBranch) snapshotSelection(e *xpath.Expression) bool {
	var args []xpath.Expr
	if p.mapRight != nil {
		args = []xpath.Expr{p.mapRight.AST()}
	}

	snapshot, err := e.CompileFragment(xpath.FunctionCall{Name: "Q{" + xpath.NSFn + "}" + lexicon.FnSnapshot, Args: args})
	if err != nil {
		return false
	}

	p.mapRight, p.keepAncestors, p.copyNodes = snapshot, true, false

	return true
}
