package xslt

import (
	"context"
	"errors"
	"io"

	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/transform/internal/xdm"
	"github.com/skarm/xmlsec/transform/internal/xpath"
)

type principalStream struct {
	reader    io.Reader
	path      []tree.RecordStep
	loop      *forEachInst
	bytes     int64
	started   bool
	completed bool
}

// ExecuteStream uses a caller-owned XML reader as the initial match selection.
func (inv Invocation) ExecuteStream(ctx context.Context, input io.Reader, sourceURI string, maxInputBytes int64) (*Execution, error) {
	if err := inv.validate(); err != nil {
		return nil, err
	}

	if inv.cfg.kind != invocationTransform || inv.cfg.source != nil || nilcheck.IsNil(input) || maxInputBytes <= 0 {
		return nil, ErrSourceStreamingUnavailable
	}

	ss := inv.cfg.ss

	plan := ss.planPrincipalStream(inv.cfg.mode)
	if plan == nil {
		return nil, ErrSourceStreamingUnavailable
	}

	if err := ss.CheckStreamability(ctx); err != nil {
		return nil, err
	}

	plan.reader, plan.bytes = input, maxInputBytes

	cfg := inv.toTransformConfig()
	cfg.principalStream = plan
	cfg.globalContextAbsent = cfg.globalContextItem == nil

	// Dispatch starts on a document node with the principal source URI. The
	// shell must never be published as an available document for fn:doc().
	source := xdm.NewDefaultDocument()
	source.SetURL(sourceURI)
	source.SetProperties(xdm.DocInternal | xdm.DocStreamedPrincipal)

	result, err := inv.execute(ctx, source, cfg)
	if err == nil && !plan.completed {
		return nil, ErrSourceStreamingUnavailable
	}

	return result, err
}

func (ss *Stylesheet) planPrincipalStream(mode string) *principalStream {
	if ss.processorLanguage() != processorXSLT30 || len(ss.usedPackages) != 0 {
		return nil
	}

	if mode == "" || mode == modeDefault {
		mode = ss.defaultMode
	}

	if mode == modeUnnamed {
		mode = ""
	}

	def := ss.modeDefs[mode]
	if def == nil && mode == "" {
		def = ss.modeDefs[modeDefault]
	}

	if def == nil || !def.Streamable || def.Typed != "" && def.Typed != "no" ||
		def.UseAccumulators != nil && *def.UseAccumulators != "" {
		return nil
	}

	rule := ss.principalDocumentRule(mode)
	if rule == nil || len(rule.Params) != 0 || rule.ContextItemAs != "" || rule.ContextItemUse == ctxItemAbsent {
		return nil
	}

	plan := &principalStream{}
	if !plan.planBody(rule.Body) || plan.loop == nil {
		return nil
	}

	return plan
}

func (ss *Stylesheet) principalDocumentRule(mode string) *template {
	var rule *template

	for _, group := range [][]*template{ss.modeTemplates[mode], ss.modeTemplates[modeAll]} {
		for _, candidate := range group {
			if streamModeOnlyDocument(candidate.Match) {
				if rule != nil {
					return nil
				}

				rule = candidate
			} else if !rootStreamPattern(candidate.Match, true) {
				// Other rules must be known to match only elements.
				return nil
			}
		}
	}

	return rule
}

func (p *principalStream) planBody(body []instruction) bool {
	for _, inst := range body {
		if !p.planInstruction(inst) {
			return false
		}
	}

	return true
}

func (p *principalStream) planInstruction(inst instruction) bool {
	switch value := inst.(type) {
	case *literalResultElement:
		if value.usesXSLT10() || len(value.UseAttrSets) != 0 {
			return false
		}

		for _, attr := range value.Attrs {
			if !motionlessSourceAVT(attr.Value) {
				return false
			}
		}

		return p.planBody(value.Body)
	case *forEachInst:
		return p.planLoop(value)
	default:
		return motionlessSourceBody([]instruction{inst})
	}
}

func (p *principalStream) planLoop(loop *forEachInst) bool {
	if p.loop != nil || loop.usesXSLT10() || len(loop.Sort) != 0 || loop.Select == nil {
		return false
	}

	if !absolutePrincipalPath(loop.Select.AST()) || !principalRecordBody(loop.Body) {
		return false
	}

	path, ok := streamChildPath(loop.Select)
	if !ok {
		return false
	}

	p.loop, p.path = loop, path

	return true
}

func absolutePrincipalPath(expr xpath.Expr) bool {
	switch path := expr.(type) {
	case xpath.LocationPath:
		return path.Absolute
	case *xpath.LocationPath:
		return path.Absolute
	default:
		return false
	}
}

func principalRecordBody(body []instruction) bool {
	use := streamModeUse{withVariables: true}

	for _, inst := range body {
		switch value := inst.(type) {
		case *variableInst:
			if len(value.Body) != 0 || !principalRecordValue(value.Select, use) {
				return false
			}
		case *sourceDocumentInst:
			if !value.Streamable || value.StreamPlan == nil || !independentConstructorAVT(value.Href) {
				return false
			}
		default:
			if !boundedStreamModeInstruction(inst, use) {
				return false
			}
		}
	}

	return true
}

func principalRecordValue(expr *xpath.Expression, use streamModeUse) bool {
	if expr == nil {
		return false
	}

	switch value := expr.AST().(type) {
	case xpath.LiteralExpr, xpath.VariableExpr:
		return true
	case xpath.FunctionCall:
		name, builtin := expr.StreamingFunction(value)

		return builtin && (name == fnNameString || name == fnNameData) && boundedStreamModeXPath(expr, use)
	default:
		return false
	}
}

func (ec *execContext) executePrincipalLoop(ctx context.Context, plan *principalStream) error {
	if plan.started {
		return ErrSourceStreamingUnavailable
	}

	plan.started = true

	var options xdm.ParseOptions
	if configured := ec.inputParseOptions(); configured != nil {
		options = *configured
	}

	options.BaseURI = ec.sourceDoc.URL()
	options = options.WithByteLimit(plan.bytes)

	input := plan.reader
	if options.AllowDTD {
		replay, hasDTD, err := options.ProbeDTD(ctx, input)
		if err != nil {
			return documentParsingError(options.BaseURI, errors.Join(err, ctx.Err()))
		}

		if hasDTD {
			return ErrSourceStreamingUnavailable
		}

		input = replay
	}

	defer ec.withoutTemplateRule()()

	records := tree.RecordOptions{Limits: options.Limits, MaxInputBytes: plan.bytes, ResolveXMLBase: xdm.BuildURI}

	count, err := ec.readStreamLoop(ctx, plan.loop, plan.path, options, input, records, false, options.BaseURI)
	if err != nil {
		return err
	}

	if err := xpath.Charge(ctx, count); err != nil {
		return err
	}

	plan.completed = true

	return nil
}
