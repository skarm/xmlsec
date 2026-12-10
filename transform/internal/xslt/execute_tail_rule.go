package xslt

import (
	"context"
	"slices"

	"github.com/skarm/xmlsec/transform/internal/xdm"
)

type tailApplyTemplates struct {
	*applyTemplatesInst
	tail      *tailTemplateRule
	inForEach bool
}

type tailTemplateRule struct {
	target      *template
	mode        string
	modePackage *Stylesheet
	node        xdm.Node
	parameters  map[string]xdm.Sequence
	tunnel      map[string]xdm.Sequence
}

func (ec *execContext) executeTemplateRuleCalls(ctx context.Context, tmpl *template, node xdm.Node, mode string, params map[string]xdm.Sequence) error {
	next := tailTemplateRule{target: tmpl, mode: mode, modePackage: ec.currentModePackage}
	body := ruleTailBody(tmpl.Body, &next, false)

	if body == nil {
		return ec.executeNodeTemplateBody(ctx, tmpl, node, mode, tmpl.Body, params)
	}

	savedPos, savedSize, savedTunnel, savedMerge := ec.position, ec.size, ec.tunnelParams, ec.inMergeAction
	defer func() {
		ec.position, ec.size, ec.tunnelParams, ec.inMergeAction = savedPos, savedSize, savedTunnel, savedMerge
	}()

	for {
		next.node = nil
		err := ec.executeNodeTemplateBody(ctx, tmpl, node, mode, body, params)

		if err != nil || next.node == nil {
			return err
		}

		node, params = next.node, next.parameters
		ec.position, ec.size, ec.tunnelParams, ec.inMergeAction = 1, 1, next.tunnel, false
	}
}

// Only a single selected item can reuse the current template-rule frame. A
// loop with more than one item can still have work after each application.
// The private body copy never mutates the compiled stylesheet.
func ruleTailBody(body []instruction, tail *tailTemplateRule, inForEach bool) []instruction {
	if len(body) == 0 || hasDeferredTailOutput(body) {
		return nil
	}

	var replacement instruction

	switch inst := body[len(body)-1].(type) {
	case *applyTemplatesInst:
		if inst.StaticBaseURI != "" || inst.xpathNSIsSet() {
			return nil
		}

		replacement = &tailApplyTemplates{applyTemplatesInst: inst, tail: tail, inForEach: inForEach}
	case *ifInst:
		if inst.StaticBaseURI != "" || inst.xpathNSIsSet() {
			return nil
		}

		branch := ruleTailBody(inst.Body, tail, inForEach)
		if branch == nil {
			return nil
		}

		cloned := *inst
		cloned.Body = branch
		replacement = &cloned
	case *forEachInst:
		if inForEach || inst.StaticBaseURI != "" || inst.xpathNSIsSet() {
			return nil
		}

		branch := ruleTailBody(inst.Body, tail, true)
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
	cloned[len(cloned)-1] = replacement

	return cloned
}
