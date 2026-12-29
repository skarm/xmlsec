package main

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/transform"
)

const (
	suiteStreamNotRun         = "not-run"
	suiteStreamPreflightError = "preflight-error"
	suiteStreamingUnavailable = "streaming-unavailable"
	suitePrincipal            = "principal"
	suiteErrorElement         = "error"
	suiteStreamingFallback    = "streaming-fallback"
	suiteStreamingControl     = "unstreamed-control"
	suiteStreamingCatalogPin  = "fddf1cf920087e791f13315d68dfbe874d97dc56"
	suiteStreamAdapterInput   = "adapter-input"
	suiteStreamAdapterCall    = "adapter-invocation"
	suiteStreamFallbackPath   = "fallback"
)

type suiteStreamingDiagnostic struct {
	FallbackPassed       bool                      `json:"fallback_passed,omitempty"`
	GlobalContextFailure bool                      `json:"global_context_failure,omitempty"`
	Dependencies         []suiteApplicabilityIssue `json:"dependencies"`
	Compilation          string                    `json:"compilation"`
	CompilationErrorCode string                    `json:"compilation_error_code,omitempty"`
	Invocation           string                    `json:"invocation,omitempty"`
	ExecutionErrorCode   string                    `json:"execution_error_code,omitempty"`
	Execution            string                    `json:"execution"`
	Disposition          string                    `json:"disposition,omitempty"`
}

func prepareSuiteCase(options suiteOptions, item suiteCase, outcome *suiteOutcome) bool {
	outcome.CorrectedApplicability = item.ignoredSetDependency != nil

	// Use the bounded source-document probe as the baseline. Its cases have a
	// separate runner and are outside the remaining streaming cohort.
	profile := options
	profile.streamingSourceDocuments = profile.streamingSourceDocuments || profile.streamingDiagnostics

	issues := suiteApplicabilityIssues(profile, item)
	if options.streamingDiagnostics {
		issues = selectSuiteStreamingDiagnostic(issues, outcome)
		if outcome.Streaming == nil {
			outcome.Status, outcome.Reason = suiteSkipped, "outside the streaming diagnostics cohort"

			return false
		}

		issues = append(issues, incompatibleStreamingDependencies(item, outcome.Streaming.permitsFallback())...)
	}

	outcome.ApplicabilityIssues = issues

	status, reason := suiteApplicabilityStatus(issues)
	if status == "" {
		return true
	}

	outcome.Status, outcome.Reason = status, reason
	if status == suiteFailed {
		outcome.Kind = "dependency"
	}

	return false
}

func selectSuiteStreamingDiagnostic(issues []suiteApplicabilityIssue, outcome *suiteOutcome) []suiteApplicabilityIssue {
	var dependencies, other []suiteApplicabilityIssue

	for _, issue := range issues {
		if isSuiteStreamingExclusion(issue) {
			dependencies = append(dependencies, issue)
		} else {
			other = append(other, issue)
		}
	}

	if len(dependencies) != 0 {
		outcome.Streaming = &suiteStreamingDiagnostic{Dependencies: dependencies, Compilation: suiteStreamNotRun, Execution: suiteStreamNotRun}
	}

	return other
}

func isSuiteStreamingExclusion(issue suiteApplicabilityIssue) bool {
	if issue.Status != suiteNotApplicable {
		return false
	}

	return issue.Kind == suiteDependencyFeature &&
		(requiresSuiteStreaming(issue.Kind, issue.Value, issue.Satisfied) ||
			issue.Value == suiteStreamingFallback && issue.Satisfied != suiteFalse && issue.Satisfied != "0") ||
		issue.Scope == suiteSourceTag && issue.Kind == suiteStreamingFeature
}

func (d *suiteStreamingDiagnostic) permitsFallback() bool {
	for _, dep := range d.Dependencies {
		if dep.Kind == suiteDependencyFeature && dep.Value == suiteStreamingFallback {
			return true
		}
	}

	return false
}

// Cases requesting both features still need their fallback run. Only
// replay when the stylesheet also passed the strict static checks.
func (d *suiteStreamingDiagnostic) needsStrictReplay() bool {
	if d == nil || d.Invocation != suiteStreamFallbackPath || d.Compilation != suitePassed {
		return false
	}

	return slices.ContainsFunc(d.Dependencies, func(dep suiteApplicabilityIssue) bool {
		return dep.Kind == suiteDependencyFeature && dep.Value == suiteStreamingFeature
	})
}

func compileStreamingDiagnostic(ctx context.Context, environment *preparedSuiteEnvironment, raw []byte, options transform.XSLTOptions) (*transform.Stylesheet, error) {
	diagnostic := environment.streamingDiagnostic
	options.CheckStreamability = true
	options.Streaming = !environment.allowStreamingFallback

	sheet, err := environment.engine.CompileXSLT(ctx, raw, options)
	if err == nil {
		diagnostic.Compilation = suitePassed

		return sheet, nil
	}

	diagnostic.Compilation = suiteFailed
	if detail, ok := errors.AsType[*transform.Error](err); ok {
		diagnostic.CompilationErrorCode = detail.Code
	}

	if !environment.allowStreamingFallback || diagnostic.CompilationErrorCode != "XTSE3430" {
		return nil, err
	}

	options.Streaming = false
	options.CheckStreamability = false

	return environment.engine.CompileXSLT(ctx, raw, options)
}

func (d *suiteStreamingDiagnostic) startExecution(environment *preparedSuiteEnvironment) error {
	switch {
	case environment.unstreamedControl:
		d.Invocation = suiteStreamingControl
	case environment.allowStreamingFallback:
		d.Invocation = suiteStreamFallbackPath
	case environment.principalStreamUnsupported:
		d.Invocation = suitePrincipal
		d.Disposition = suiteStreamAdapterInput

		return transform.ErrSourceStreamingUnavailable
	case environment.streamedPrincipalURI() != "":
		d.Invocation = suitePrincipal
	default:
		d.Invocation = "guarded"
	}

	return nil
}

func markUnverifiedSuiteStreaming(revision string, outcome *suiteOutcome) {
	diagnostic := outcome.Streaming
	if diagnostic == nil {
		return
	}

	// Called only after the actual compilation error matched the assertion.
	if diagnostic.Compilation == suiteFailed && diagnostic.Execution == suiteStreamNotRun &&
		strings.HasPrefix(diagnostic.CompilationErrorCode, "XTSE") {
		diagnostic.Disposition = "static-error"

		return
	}

	if diagnostic.Invocation == "" {
		return
	}

	switch {
	case outcome.StreamedSourceDocument || outcome.StreamedPrincipal:
		diagnostic.Disposition = "stream-verified"
	case diagnostic.Invocation == suiteStreamFallbackPath:
		diagnostic.Disposition = suiteStreamFallbackPath
	case diagnostic.Invocation == suiteStreamingControl || revision == suiteStreamingCatalogPin && suiteGroundedStreamingControl(outcome):
		diagnostic.Disposition = "grounded-control"
	case revision == suiteStreamingCatalogPin && outcome.Set == lexicon.XSLTElementMerge &&
		outcome.Name == "merge-075" && diagnostic.ExecutionErrorCode == "XTDE2210":
		// Incompatible key options must fail before any merge source opens.
		diagnostic.Disposition = suiteStreamPreflightError
	case diagnostic.Invocation == suitePrincipal && diagnostic.GlobalContextFailure && diagnostic.ExecutionErrorCode == "XPDY0002":
		// ExecuteStream excludes the streamed selection from global focus.
		// This failure precedes input dispatch, so it cannot attest a read.
		diagnostic.Disposition = suiteStreamPreflightError
	case diagnostic.ExecutionErrorCode != "":
		diagnostic.Disposition = "matched-error-without-stream"
	case revision == suiteStreamingCatalogPin && suiteGroundedStreamingResource(outcome):
		diagnostic.Disposition = "grounded-resource"
	default:
		diagnostic.Disposition = "no-stream-evidence"
	}

	switch diagnostic.Disposition {
	case "stream-verified", suiteStreamFallbackPath, "grounded-control", suiteStreamPreflightError:
		return
	}

	outcome.Status, outcome.Reason = suiteStreamingUnavailable, "execution matched the catalog without evidence of streamed input"
}

// These catalog controls use constructed nodes, explicitly disable streaming,
// or use ordinary sources. Still evaluate and check their assertions.
func suiteGroundedStreamingControl(outcome *suiteOutcome) bool {
	switch outcome.Set {
	case "system-property":
		// A named template queries the processor without an input document.
		return outcome.Name == "system-property-012"
	case "xml-to-json":
		return strings.HasPrefix(outcome.Name, "xml-to-json-A2-") || strings.HasPrefix(outcome.Name, "xml-to-json-B2-")
	case "mode":
		switch outcome.Name {
		case "mode-0002", "mode-0004", "mode-0006", "mode-0008", "mode-0010", "mode-0012", "mode-1436":
			return true
		}
	case "accumulator":
		return outcome.Name == "accumulator-032" || outcome.Name == "accumulator-032s" || outcome.Name == "accumulator-069"
	case lexicon.XSLTElementMerge:
		return outcome.Name == "merge-073" || outcome.Name == "merge-099"
	case "si-merge":
		return outcome.Name == "si-merge-004ns"
	case "sf-snapshot":
		return outcome.Name == "sf-snapshot-0205"
	}

	return false
}

// These cases request a stream for a named resource reached by document().
func suiteGroundedStreamingResource(outcome *suiteOutcome) bool {
	if outcome.Set != "streamable" {
		return false
	}

	switch outcome.Name {
	case "streamable-099", "streamable-100", "streamable-101", "streamable-102", "streamable-115":
		return true
	default:
		return false
	}
}

func (d *suiteStreamingDiagnostic) recordExecution(evaluation *suiteEvaluation) {
	if d.Invocation == "" {
		return
	}

	if evaluation.err == nil {
		d.Execution = "completed"

		return
	}

	d.Execution = "errored"
	if detail, ok := errors.AsType[*transform.Error](evaluation.err); ok {
		d.ExecutionErrorCode = detail.Code
		d.GlobalContextFailure = detail.StreamedGlobalContextFailure()
	}
}

func configureSuiteDiagnosticReport(options suiteOptions, report *suiteReport) {
	if options.streamingDiagnostics {
		report.Settings["streaming_diagnostics"] = true
		report.Settings["bounded_streaming"] = true
		report.Totals[suiteStreamingUnavailable] = 0
		report.StreamingDispositions = make(map[string]int)
	}
}

func recordSuiteStreamingDisposition(report *suiteReport, d *suiteStreamingDiagnostic) {
	if d != nil && d.Disposition != "" {
		report.StreamingDispositions[d.Disposition]++
	}
}

func configureSuiteStreamingEnvironment(options suiteOptions, item suiteCase, environment *preparedSuiteEnvironment) {
	environment.requireStreamedDocuments = suiteProbesSourceDocuments(options, item) && suiteRequiresStreamedDocuments(item)
	environment.probeStreamedPrincipal = environment.requireStreamedDocuments || options.streamingDiagnostics && !options.streamingFallback
	environment.allowStreamingFallback = options.streamingFallback
	environment.unstreamedControl = options.streamingDiagnostics && suiteUnstreamedControl(item)

	if environment.unstreamedControl {
		environment.probeStreamedPrincipal = false
		environment.requireStreamedDocuments = false
	}
}

// Paired W3C cases disable stylesheet streaming with a static STREAMABLE
// parameter. The explicit stylesheet variant takes precedence in this probe
// even when the catalog source still carries the streaming marker.
func suiteUnstreamedControl(item suiteCase) bool {
	environment := item.node.child("environment")
	test := item.node.child("test")

	if environment == nil || test == nil {
		return false
	}

	hasPrincipal := false

	for _, source := range environment.Children {
		if source.XMLName.Local == suiteSourceTag && source.attr(suiteRoleAttribute) == "." && source.attr(suiteStreamingFeature) != "" {
			hasPrincipal = true

			break
		}
	}

	if !hasPrincipal {
		return false
	}

	for _, param := range test.Children {
		if param.XMLName.Local == suiteParam && param.attr("name") == "STREAMABLE" &&
			param.attr("static") == suiteYes && strings.TrimSpace(param.attr("select")) == "false()" {
			return true
		}
	}

	return false
}

func configureSuiteStreamingInvocation(environment *preparedSuiteEnvironment, invocation *transform.XSLTContext) error {
	diagnostic := environment.streamingDiagnostic
	if diagnostic == nil {
		return nil
	}

	invocation.DisallowStreamedResourceFallback = !environment.allowStreamingFallback

	return diagnostic.startExecution(environment)
}

func recordSuiteStreamUnavailable(ctx context.Context, err error, assertion *suiteNode, outcome *suiteOutcome) bool {
	if !errors.Is(err, transform.ErrSourceStreamingUnavailable) || suiteBudgetFailure(ctx, err) != nil {
		return false
	}

	if diagnostic := outcome.Streaming; diagnostic != nil {
		diagnostic.Execution = "unavailable"
		if diagnostic.Disposition == "" {
			diagnostic.Disposition = "engine-unavailable"
		}

		outcome.Status, outcome.Reason = suiteStreamingUnavailable, "requested streaming execution is unavailable"

		if diagnostic.Compilation == suitePassed && suiteRequiresStaticError(assertion) {
			outcome.Status, outcome.Kind, outcome.Reason = suiteFailed, "assertion", "compilation succeeded but the catalog requires a static error"
		}

		return true
	}

	outcome.Status, outcome.Reason = suiteNotApplicable, "case requires streaming beyond the bounded source-document execution profile"
	outcome.ApplicabilityIssues = append(outcome.ApplicabilityIssues, suiteApplicabilityIssue{
		Scope: "execution", Kind: "source-document-streaming", Status: outcome.Status, Reason: outcome.Reason,
	})

	return true
}

func suiteRequiresStaticError(assertion *suiteNode) bool {
	if assertion == nil {
		return false
	}

	switch assertion.XMLName.Local {
	case suiteErrorElement:
		codes := strings.Fields(assertion.attr("code"))
		for _, code := range codes {
			if !strings.HasPrefix(code, "XTSE") && !strings.HasPrefix(code, "XPST") {
				return false
			}
		}

		return len(codes) != 0
	case suiteAnyOf:
		if len(assertion.Children) == 0 {
			return false
		}

		for _, child := range assertion.Children {
			if !suiteRequiresStaticError(child) {
				return false
			}
		}

		return true
	case suiteResultVariable, suiteAllOf:
		if slices.ContainsFunc(assertion.Children, suiteRequiresStaticError) {
			return true
		}
	}

	return false
}

func incompatibleStreamingDependencies(item suiteCase, fallback bool) []suiteApplicabilityIssue {
	var issues []suiteApplicabilityIssue

	for _, source := range []struct {
		node  *suiteNode
		scope string
	}{{item.setNode, suiteTestSetTag}, {item.node, "test-case"}} {
		for _, dependency := range suiteNodeDependencies(source.node) {
			if dependency == item.ignoredSetDependency && source.node == item.setNode {
				continue
			}

			matcher := suiteDependencyMatcherFor(dependency)
			if matcher.Kind == suiteDependencyFeature && (matcher.Satisfied == suiteFalse || matcher.Satisfied == "0") &&
				(matcher.Value == suiteStreamingFeature || fallback && matcher.Value == suiteStreamingFallback) {
				issues = append(issues, suiteApplicabilityIssue{
					Scope: source.scope, Kind: matcher.Kind, Value: matcher.Value, Satisfied: matcher.Satisfied,
					Status: suiteNotApplicable, Reason: "catalog requires the streaming feature or fallback to be disabled",
				})
			}
		}
	}

	return issues
}
