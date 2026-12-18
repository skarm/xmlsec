package xslt

import (
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// An absorbing package entry point can forward the streamed document
// to one of its own streamable modes. The selected envelope rule is
// checked at dispatch time, after the function has resolved its options.
func (ss *Stylesheet) packagePrincipal(mode string, def *modeDef) *documentSelection {
	if def == nil || !def.Streamable || len(ss.accumulators) != 0 {
		return nil
	}

	rule := ss.principalDocumentRule(mode)
	if rule == nil || len(rule.Body) != 1 || len(rule.Params) != 0 {
		return nil
	}

	wrapper, ok := rule.Body[0].(*literalResultElement)
	if !ok || len(wrapper.Body) != 1 || len(wrapper.Attrs)+len(wrapper.UseAttrSets) != 0 {
		return nil
	}

	seq, ok := wrapper.Body[0].(*xslSequenceInst)
	if !ok || seq.Select == nil {
		return nil
	}

	call, ok := forkFunctionCall(seq.Select.AST())
	if !ok || len(call.Args) != 1 {
		return nil
	}

	if _, ok := call.Args[0].(xpath.ContextItemExpr); !ok {
		return nil
	}

	fn := ss.functions[funcKey{Name: seq.Select.StreamingFunctionName(call), Arity: 1}]
	if fn == nil || fn.OwnerPackage == nil || fn.Streamability != lexicon.StreamAbsorbing || fn.Cache {
		return nil
	}

	return &documentSelection{whole: true, packageCall: true}
}

func packageValueLoop(v *valueOfInst) bool {
	if v.Select != nil || v.Separator != nil {
		return false
	}

	loops := 0

	for _, inst := range v.Body {
		switch step := inst.(type) {
		case *textInst:
			if step.TVT != nil {
				return false
			}
		case *forEachInst:
			if !streamChildLoop(step) {
				return false
			}

			loops++
		default:
			return false
		}
	}

	return loops == 1
}

func streamChildLoop(loop *forEachInst) bool {
	if loop.Select == nil || len(loop.Sort) != 0 {
		return false
	}

	path, ok := streamChildPath(loop.Select)
	if !ok || len(path) != 1 || path[0].Position != 0 {
		return false
	}

	for _, inst := range loop.Body {
		switch step := inst.(type) {
		case *textInst:
			if step.TVT != nil {
				return false
			}
		case *ifInst:
			if !boundedStreamModeXPath(step.Test, streamModeUse{position: true}) || !motionlessSourceBody(step.Body) {
				return false
			}
		case *applyTemplatesInst:
			if step.Select == nil || len(step.Params)+len(step.Sort) != 0 {
				return false
			}

			if _, ok := step.Select.AST().(xpath.ContextItemExpr); !ok && !snapshotOperand(step.Select, step.Select.AST()) {
				return false
			}
		default:
			return false
		}
	}

	return true
}
