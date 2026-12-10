package xslt

import (
	"context"
	"slices"

	"github.com/skarm/xmlsec/transform/internal/xdm"
)

// A tail marker exists only in a private copy of the active template's body.
// It evaluates the arguments in their original caller scope, then leaves the
// next call to the existing invocation frame after that scope has closed.
type tailNamedTemplateCall struct {
	*callTemplateInst
	target    *template
	arguments *tailTemplateArguments
}

type tailTemplateArguments struct {
	parameters, tunnel map[string]xdm.Sequence
	pending            bool
}

func (ec *execContext) executeNamedTemplateCalls(ctx context.Context, tmpl *template, parameters map[string]xdm.Sequence) error {
	if tmpl.As != "" {
		return ec.executeCalledTemplateBody(ctx, tmpl, tmpl.Body, parameters)
	}

	var next tailTemplateArguments

	body := namedTailBody(tmpl.Body, tmpl, &next)
	if body == nil {
		return ec.executeCalledTemplateBody(ctx, tmpl, tmpl.Body, parameters)
	}

	for {
		next = tailTemplateArguments{}

		err := ec.executeCalledTemplateBody(ctx, tmpl, body, parameters)
		if err != nil || !next.pending {
			return err
		}

		parameters = next.parameters
		// The outer named invocation restores its original tunnel state.
		ec.pushTunnelArguments(next.tunnel)
	}
}

// namedTailBody rewrites a direct self call at the end of a constructor or
// final xsl:if. Conditional-output instructions and lexical scopes can
// depend on what the callee produces, so they keep their original frames.
func namedTailBody(body []instruction, target *template, next *tailTemplateArguments) []instruction {
	if len(body) == 0 || hasDeferredTailOutput(body) {
		return nil
	}

	last := len(body) - 1

	var replacement instruction

	switch inst := body[last].(type) {
	case *callTemplateInst:
		if inst.Name != target.Name || inst.StaticBaseURI != "" {
			return nil
		}

		replacement = &tailNamedTemplateCall{callTemplateInst: inst, target: target, arguments: next}
	case *ifInst:
		if inst.StaticBaseURI != "" || inst.xpathNSIsSet() {
			return nil
		}

		branch := namedTailBody(inst.Body, target, next)
		if branch == nil {
			return nil
		}

		cloned := *inst
		cloned.Body = branch
		replacement = &cloned
	default:
		return nil
	}

	cloned := slices.Clone(body)
	cloned[last] = replacement

	return cloned
}

func hasDeferredTailOutput(body []instruction) bool {
	for _, inst := range body {
		for {
			scope, wrapped := inst.(*collationScopeInst)
			if !wrapped {
				break
			}

			inst = scope.Inner
		}

		switch inst.(type) {
		case *onEmptyInst, *onNonEmptyInst:
			return true
		}
	}

	return false
}

func (ec *execContext) prepareTailNamedTemplateCall(ctx context.Context, inst *tailNamedTemplateCall) error {
	target, ok := ec.resolveNamedTemplate(inst.Name)
	if !ok || target != inst.target {
		return ec.execCallTemplate(ctx, inst.callTemplateInst)
	}

	if err := ec.checkContextItemType(target); err != nil {
		return err
	}

	parameters, tunnel, err := ec.evaluateTemplateArguments(ctx, inst.Params)
	if err != nil {
		return err
	}

	*inst.arguments = tailTemplateArguments{parameters: parameters, tunnel: tunnel, pending: true}

	return nil
}
