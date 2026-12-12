package xslt

import (
	"context"
	"maps"
	"slices"

	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// A tail marker exists only in a private copy of the active template's body.
// It evaluates the arguments in their original caller scope, then leaves the
// next call to the existing invocation frame after that scope has closed.
// A select-based text suffix becomes a continuation when present.
type tailNamedTemplateCall struct {
	*callTemplateInst
	target        *template
	arguments     *tailTemplateArguments
	suffix        []instruction
	continuations *namedTemplateContinuations
}

type tailTemplateArguments struct {
	parameters, tunnel map[string]xdm.Sequence
	pending            bool
}

func (ec *execContext) executeNamedTemplateCalls(ctx context.Context, tmpl *template, parameters map[string]xdm.Sequence) error {
	defer ec.pushDeclarationBaseURI(tmpl.BaseURI)()

	if tmpl.As != "" {
		return ec.executeCalledTemplateBody(ctx, tmpl, tmpl.Body, parameters)
	}

	var next tailTemplateArguments

	var pending *namedTemplateContinuations

	if !ec.namedContinuationsDisabled {
		pending = &namedTemplateContinuations{
			outerScope: ec.localVars,
			remaining:  xpath.NodeLimit(ctx, xdm.DefaultMaxNodeSetLength),
		}
	}

	body := namedTailBody(tmpl.Body, tmpl, &next, pending)
	if body == nil {
		return ec.executeCalledTemplateBody(ctx, tmpl, tmpl.Body, parameters)
	}

	for {
		next = tailTemplateArguments{}

		err := ec.executeCalledTemplateBody(ctx, tmpl, body, parameters)
		if err != nil {
			return err
		}

		if !next.pending {
			if pending != nil {
				return ec.resumeNamedTemplateOutput(ctx, pending.frames)
			}

			return nil
		}

		parameters = next.parameters
		// The outer named invocation restores its original tunnel state.
		ec.pushTunnelArguments(next.tunnel)
	}
}

// namedTailBody rewrites a direct self call at the end of a constructor or
// final xsl:if. For a suffix of select-based value-of instructions, keep its
// bindings and evaluate it when the callee has finished. Other constructors
// can depend on the nested output or introduce scopes and keep their frames.
func namedTailBody(body []instruction, target *template, next *tailTemplateArguments, pending *namedTemplateContinuations) []instruction {
	if len(body) == 0 || hasDeferredTailOutput(body) {
		return nil
	}

	last := len(body) - 1
	call := last

	for pending != nil && call >= 0 {
		value, ok := body[call].(*valueOfInst)
		if !ok || value.Select == nil {
			break
		}

		call--
	}

	if call < 0 {
		return nil
	}

	var replacement instruction

	switch inst := body[call].(type) {
	case *callTemplateInst:
		if inst.Name != target.Name || inst.StaticBaseURI != "" {
			return nil
		}

		replacement = &tailNamedTemplateCall{
			callTemplateInst: inst, target: target, arguments: next, suffix: body[call+1:], continuations: pending,
		}
	case *ifInst:
		if call != last || inst.StaticBaseURI != "" || inst.xpathNSIsSet() {
			return nil
		}

		branch := namedTailBody(inst.Body, target, next, pending)
		if branch == nil {
			return nil
		}

		cloned := *inst
		cloned.Body = branch
		replacement = &cloned
	default:
		return nil
	}

	cloned := slices.Clone(body[:call+1])
	cloned[call] = replacement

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
		if err := ec.execCallTemplate(ctx, inst.callTemplateInst); err != nil {
			return err
		}

		return ec.executeSequenceConstructor(ctx, inst.suffix)
	}

	var continuationCost int

	if len(inst.suffix) != 0 {
		var fits bool

		continuationCost, fits = inst.continuations.cost(ec.localVars, ec.tunnelParams)
		if !fits {
			// Bindings are immutable during argument evaluation. Choosing the
			// ordinary path here also makes it evaluate the arguments only once.
			return ec.callNamedTemplateWithoutContinuations(ctx, inst)
		}
	}

	if err := ec.checkContextItemType(target); err != nil {
		return err
	}

	parameters, tunnel, err := ec.evaluateTemplateArguments(ctx, inst.Params)
	if err != nil {
		return err
	}

	if continuationCost != 0 {
		if err := xpath.Charge(ctx, continuationCost); err != nil {
			return err
		}

		inst.continuations.push(ec.localVars, ec.tunnelParams, inst.suffix, continuationCost)
	}

	*inst.arguments = tailTemplateArguments{parameters: parameters, tunnel: tunnel, pending: true}

	return nil
}

func (ec *execContext) callNamedTemplateWithoutContinuations(ctx context.Context, inst *tailNamedTemplateCall) error {
	depth, disabled := ec.depth, ec.namedContinuationsDisabled
	if len(inst.continuations.frames) >= xpath.DepthLimit(ctx, maxRecursionDepth)-depth {
		return xpath.ErrRecursionLimit
	}

	ec.depth += len(inst.continuations.frames)
	ec.namedContinuationsDisabled = true

	defer func() { ec.depth, ec.namedContinuationsDisabled = depth, disabled }()

	if err := ec.execCallTemplate(ctx, inst.callTemplateInst); err != nil {
		return err
	}

	return ec.executeSequenceConstructor(ctx, inst.suffix)
}

type namedTemplateContinuation struct {
	scope  *varScope
	tunnel map[string]xdm.Sequence
	output []instruction
}

type namedTemplateContinuations struct {
	outerScope *varScope
	remaining  int
	frames     []namedTemplateContinuation
}

func (pending *namedTemplateContinuations) cost(scope *varScope, tunnel map[string]xdm.Sequence) (int, bool) {
	remaining, fits := continuationBindingCapacity(pending.remaining, tunnel, 1)
	if !fits {
		return 0, false
	}

	for active := scope; active != pending.outerScope; active = active.parent {
		remaining, fits = continuationBindingCapacity(remaining, active.vars, 1+len(active.deferredErrors))
		if !fits {
			return 0, false
		}
	}

	return pending.remaining - remaining, true
}

func (pending *namedTemplateContinuations) push(scope *varScope, tunnel map[string]xdm.Sequence, output []instruction, cost int) {
	// Scope storage is recycled as constructors finish. Copy the bindings
	// owned by the suspended call before the trampoline starts the next one.
	first := pending.outerScope

	var last *varScope

	for active := scope; active != pending.outerScope; active = active.parent {
		copyScope := &varScope{
			vars: maps.Clone(active.vars), deferredErrors: maps.Clone(active.deferredErrors), parent: pending.outerScope,
		}
		if last == nil {
			first = copyScope
		} else {
			last.parent = copyScope
		}

		last = copyScope
	}

	pending.remaining -= cost
	pending.frames = append(pending.frames, namedTemplateContinuation{scope: first, tunnel: tunnel, output: output})
}

func continuationBindingCapacity(remaining int, bindings map[string]xdm.Sequence, overhead int) (int, bool) {
	remaining -= overhead + len(bindings)
	if remaining < 0 {
		return 0, false
	}

	for _, seq := range bindings {
		size := xdm.SequenceLen(seq)
		if size > remaining {
			return 0, false
		}

		remaining -= size
	}

	return remaining, true
}

func (ec *execContext) resumeNamedTemplateOutput(ctx context.Context, pending []namedTemplateContinuation) error {
	if len(pending) == 0 {
		return nil
	}

	scope, tunnel := ec.localVars, ec.tunnelParams
	defer func() { ec.localVars, ec.tunnelParams = scope, tunnel }()

	for _, frame := range slices.Backward(pending) {
		ec.localVars, ec.tunnelParams = frame.scope, frame.tunnel
		if err := ec.executeSequenceConstructor(ctx, frame.output); err != nil {
			return err
		}
	}

	return nil
}
