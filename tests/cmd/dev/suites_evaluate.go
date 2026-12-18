package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/transform"
)

type suiteEvaluation struct {
	environment    *preparedSuiteEnvironment
	options        suiteOptions
	item           suiteCase
	sequence       transform.Sequence
	result         *transform.Result
	err            error
	secondaryURI   string
	warningEmitted bool
}

func (e *suiteEvaluation) prepareOutput(ctx context.Context) error {
	if e.environment.output.attr("serialize") == suiteYes {
		_, err := e.serialized(ctx)
		return err
	}

	return nil
}

func (e *suiteEvaluation) serialized(ctx context.Context) ([]byte, error) {
	if e.err != nil {
		return nil, e.err
	}

	if e.result != nil {
		if e.secondaryURI != "" {
			var output bytes.Buffer

			_, err := e.result.WriteSecondary(ctx, e.secondaryURI, &output)

			return output.Bytes(), err
		}

		output, err := e.result.Serialize(ctx)
		if err != nil {
			return nil, err
		}

		return output.Primary, nil
	}

	result, err := e.environment.query(ctx, `serialize($result, map{'method':'xml', 'omit-xml-declaration':true(), 'indent':false()})`, transform.Bindings{{Local: suiteResultVariable}: e.sequence})
	if err != nil {
		return nil, err
	}

	text, err := result.Text()

	return []byte(text), err
}

func (e *suiteEvaluation) assertionValue(ctx context.Context, expression string, extra transform.Bindings) (transform.Sequence, error) {
	bindings := transform.Bindings{{Local: suiteResultVariable}: e.sequence}
	if variable := e.environment.output.attr("result-var"); variable != "" {
		bindings[transform.Name{Local: variable}] = e.sequence
	}

	maps.Copy(bindings, extra)

	assertionContext := *e.environment
	assertionContext.document = nil

	assertionContext.contextItem = transform.Value{}
	if e.sequence.Len() == 1 {
		assertionContext.contextItem, _ = e.sequence.At(0)
	}

	result, err := assertionContext.query(ctx, expression, bindings)
	if err != nil {
		return transform.Sequence{}, suiteHarness("assertion evaluation: %w", err)
	}

	return result, nil
}

func (e *suiteEvaluation) assertionTrue(ctx context.Context, expression string, extra transform.Bindings) error {
	result, err := e.assertionValue(ctx, expression, extra)
	if err != nil {
		return err
	}

	value, err := result.Single()
	if err != nil {
		return suiteHarness("assertion did not return one item: %w", err)
	}

	matched, err := value.Boolean()
	if err != nil {
		return suiteHarness("assertion did not return a boolean: %w", err)
	}

	if !matched {
		return fmt.Errorf("%s assertion was false", e.item.node.attr(lexicon.AttrName))
	}

	return nil
}

func evaluateSuiteCase(ctx context.Context, options suiteOptions, item suiteCase, environment *preparedSuiteEnvironment) *suiteEvaluation {
	evaluation := &suiteEvaluation{environment: environment, options: options, item: item}
	if options.kind == suiteQT3 {
		evaluation.sequence, evaluation.err = evaluateQT3(ctx, options, item, environment)
	} else {
		evaluation.result, evaluation.err = evaluateXSLTSuite(ctx, options, item, environment, func(string) {
			evaluation.warningEmitted = true
		})
		if evaluation.result != nil {
			evaluation.sequence = evaluation.result.Primary()
			if environment.output != nil && evaluation.err == nil {
				evaluation.err = evaluation.prepareOutput(ctx)
			}
		}
	}

	return evaluation
}

func evaluateQT3(ctx context.Context, options suiteOptions, item suiteCase, environment *preparedSuiteEnvironment) (transform.Sequence, error) {
	test := item.node.child("test")
	if test == nil {
		return transform.Sequence{}, suiteHarness("test expression is missing")
	}

	expression := test.Text
	if test.attr(suiteFile) != "" {
		raw, _, err := readSuiteReferencedFile(options.directory, item.base, test)
		if err != nil {
			return transform.Sequence{}, suiteHarness("query file: %w", err)
		}

		expression = string(raw)
	}

	version := transform.XPath31
	switch options.version {
	case suiteVersion20:
		version = transform.XPath20
	case suiteVersion30:
		version = transform.XPath30
	}

	query, err := environment.engine.CompileXPath(ctx, expression, transform.XPathOptions{Version: version, XPath10Compatibility: options.xpath10Compatibility, Namespaces: environment.namespaces, BaseURI: environment.baseURI, DefaultCollation: environment.collation, DecimalFormats: environment.decimalFormats})
	if err != nil {
		return transform.Sequence{}, err
	}

	environment.executionVersion = options.version

	return query.Evaluate(ctx, environment.document, transform.XPathContext{Variables: environment.variables, ContextItem: environment.contextItem, Context: environment.dynamicContext()})
}

func evaluateXSLTSuite(ctx context.Context, options suiteOptions, item suiteCase, environment *preparedSuiteEnvironment, warn func(string)) (*transform.Result, error) {
	test := item.node.child("test")
	if test == nil {
		return nil, suiteHarness("test invocation is missing")
	}

	if err := prepareSuiteInvocation(ctx, options, item, test, environment); err != nil {
		return nil, err
	}

	compiled, err := compileSuiteStylesheet(ctx, options, environment)
	if err != nil {
		return nil, err
	}

	return evaluateCompiledXSLTSuite(ctx, item, environment, compiled, warn)
}

// evaluateCompiledXSLTSuite applies the catalog invocation to an already compiled
// stylesheet, keeping compilation and invocation independently reproducible.
func evaluateCompiledXSLTSuite(ctx context.Context, item suiteCase, environment *preparedSuiteEnvironment, compiled *transform.Stylesheet, warn func(string)) (*transform.Result, error) {
	test := item.node.child("test")
	if test == nil {
		return nil, suiteHarness("test invocation is missing")
	}

	environment.executionVersion = fmt.Sprintf("%d.%d", compiled.Version()/10, compiled.Version()%10)

	invocation := transform.XSLTContext{Parameters: environment.variables, Context: environment.dynamicContext(), BaseOutputURI: environment.baseOutputURI}
	invocation.OnWarning = warn
	invocation.RequireStreamedSourceDocuments = environment.requireStreamedDocuments

	if environment.output.attr("serialize") != suiteYes {
		invocation.ResultMode = transform.ResultDefault

		switch environment.output.attr("tree") {
		case suiteYes:
			invocation.ResultMode = transform.ResultDocument
		case "no":
			invocation.ResultMode = transform.ResultRaw
		}
	}

	if err := configureSuiteStreamingInvocation(environment, &invocation); err != nil {
		return nil, err
	}

	if uri := environment.streamedPrincipalURI(); uri != "" {
		return executeStreamedSuitePrincipal(ctx, compiled, environment, test, uri, invocation)
	}

	if environment.contextSpecified {
		invocation.ContextItem = &environment.contextItem
	}

	if initial := test.child("initial-template"); initial != nil {
		if err := suiteInitialTemplate(ctx, environment, initial, &invocation); err != nil {
			return nil, err
		}
	}

	if initial := test.child("initial-mode"); initial != nil {
		if err := suiteInitialMode(ctx, environment, initial, &invocation); err != nil {
			return nil, err
		}

		if selectExpression := initial.attr(lexicon.AttrSelect); selectExpression != "" {
			selectionContext := *environment
			selectionContext.document = nil
			selectionContext.contextItem = transform.Value{}
			selectionContext.namespaces = suiteScopedNamespaces(environment, initial)

			if initial.baseURI != "" {
				selectionContext.baseURI = initial.baseURI
			}

			selection, err := selectionContext.query(ctx, selectExpression, nil)
			if err != nil {
				return nil, suiteHarness("initial selection: %w", err)
			}

			return compiled.ApplyTemplates(ctx, environment.document, selection, invocation)
		}
	}

	if initial := test.child("initial-function"); initial != nil {
		return suiteFunctionInvocation(ctx, compiled, environment, initial, invocation)
	}

	if environment.contextSpecified && invocation.Template.Local == "" {
		return compiled.ApplyTemplates(ctx, environment.document, transform.Values(environment.contextItem), invocation)
	}

	if environment.document == nil && invocation.Template.Local == "" && test.child("initial-mode") == nil {
		invocation.Template = transform.Name{Space: lexicon.NamespaceXSLT, Local: "initial-template"}
	}

	return compiled.Execute(ctx, environment.document, invocation)
}

func executeStreamedSuitePrincipal(ctx context.Context, compiled *transform.Stylesheet, environment *preparedSuiteEnvironment, test *suiteNode, uri string, invocation transform.XSLTContext) (*transform.Result, error) {
	initial := test.child("initial-template")
	if initial != nil && environment.streamingDiagnostic != nil && !environment.contextSpecified {
		return probeNamedSuiteSourceDocuments(ctx, compiled, environment, initial, invocation)
	}

	if environment.contextSpecified || initial != nil || test.child("initial-function") != nil {
		return nil, unavailableSuiteStreamingInvocation(environment)
	}

	if initial := test.child("initial-mode"); initial != nil {
		if initial.attr(lexicon.AttrSelect) != "" {
			return nil, unavailableSuiteStreamingInvocation(environment)
		}

		if err := suiteInitialMode(ctx, environment, initial, &invocation); err != nil {
			return nil, err
		}
	}

	reader, err := environment.resources.openStreamedPrincipal(ctx)
	if err != nil {
		return nil, suiteHarness("open streamed principal input: %w", err)
	}

	invocation.ValidateStreamedPrincipal = environment.resources.DocumentValidation(uri) == transform.DocumentValidationStrict
	result, err := compiled.ExecuteStream(ctx, reader, uri, invocation)

	environment.streamedPrincipal = err == nil && result != nil
	if failure, ok := errors.AsType[*transform.Error](err); ok {
		environment.streamedPrincipal = failure.StreamedPrincipal()
	}

	return result, errors.Join(err, reader.Close())
}

func unavailableSuiteStreamingInvocation(environment *preparedSuiteEnvironment) error {
	if diagnostic := environment.streamingDiagnostic; diagnostic != nil {
		diagnostic.Disposition = suiteStreamAdapterCall
	}

	return transform.ErrSourceStreamingUnavailable
}

// A named initial template has no initial match selection. It can still open
// streamed secondary inputs. Keep that evidence separate from principal
// streaming and report a required global context as unavailable.
func probeNamedSuiteSourceDocuments(ctx context.Context, compiled *transform.Stylesheet, environment *preparedSuiteEnvironment, initial *suiteNode, invocation transform.XSLTContext) (*transform.Result, error) {
	if err := suiteInitialTemplate(ctx, environment, initial, &invocation); err != nil {
		return nil, err
	}

	environment.streamingDiagnostic.Invocation = "guarded-named-template"
	invocation.RequireStreamedSourceDocuments = true

	result, err := compiled.Execute(ctx, nil, invocation)
	if detail, ok := errors.AsType[*transform.Error](err); ok &&
		!detail.StreamedSourceDocument() && (detail.Code == "XPDY0002" || detail.Code == "XTDE3086") {
		// The guarded call has no global context item. An error can also
		// originate inside the template, so keep its code without assigning
		// it to a particular adapter restriction.
		environment.streamingDiagnostic.Disposition = "named-template-context-error"
		environment.streamingDiagnostic.ExecutionErrorCode = detail.Code

		return nil, transform.ErrSourceStreamingUnavailable
	}

	return result, err
}

func suiteInitialTemplate(ctx context.Context, environment *preparedSuiteEnvironment, initial *suiteNode, invocation *transform.XSLTContext) error {
	name := initial.attr(lexicon.AttrName)
	if name == "" {
		name = "Q{http://www.w3.org/1999/XSL/Transform}initial-template"
	}

	template, err := suiteQName(name, suiteScopedNamespaces(environment, initial))
	if err != nil {
		return err
	}

	invocation.Template = template

	return suiteInitialParameters(ctx, environment, initial, invocation)
}

func suiteInitialMode(ctx context.Context, environment *preparedSuiteEnvironment, initial *suiteNode, invocation *transform.XSLTContext) error {
	if err := suiteInitialParameters(ctx, environment, initial, invocation); err != nil {
		return err
	}

	mode, err := suiteQName(initial.attr(lexicon.AttrName), suiteScopedNamespaces(environment, initial))
	invocation.Mode = mode

	return err
}

func suiteFunctionInvocation(ctx context.Context, compiled *transform.Stylesheet, environment *preparedSuiteEnvironment, initial *suiteNode, invocation transform.XSLTContext) (*transform.Result, error) {
	name, err := suiteQName(initial.attr(lexicon.AttrName), suiteScopedNamespaces(environment, initial))
	if err != nil {
		return nil, err
	}

	arguments := make([]transform.Sequence, 0, len(initial.Children))
	for _, parameter := range initial.Children {
		if parameter.XMLName.Local != suiteParam {
			return nil, suiteHarness("unknown initial-function argument %q", parameter.XMLName.Local)
		}

		value, err := suiteParameterValue(ctx, environment, parameter)
		if err != nil {
			return nil, err
		}

		arguments = append(arguments, value)
	}

	return compiled.CallFunction(ctx, environment.document, name, arguments, invocation)
}

func suiteInitialParameters(ctx context.Context, environment *preparedSuiteEnvironment, initial *suiteNode, invocation *transform.XSLTContext) error {
	invocation.InitialParameters, invocation.TunnelParameters = make(transform.Bindings), make(transform.Bindings)

	for _, node := range initial.Children {
		if node.XMLName.Local != suiteParam {
			return suiteHarness("unknown initial invocation parameter %q", node.XMLName.Local)
		}

		name, err := suiteQName(node.attr(lexicon.AttrName), suiteScopedNamespaces(environment, node))
		if err != nil {
			return err
		}

		value, err := suiteParameterValue(ctx, environment, node)
		if err != nil {
			return err
		}

		if node.attr("tunnel") == suiteYes || node.attr("tunnel") == suiteTrue || node.attr("tunnel") == "1" {
			invocation.TunnelParameters[name] = value
		} else {
			invocation.InitialParameters[name] = value
		}
	}

	return nil
}

func prepareSuiteInvocation(ctx context.Context, options suiteOptions, item suiteCase, test *suiteNode, environment *preparedSuiteEnvironment) error {
	if test.child(suiteStylesheetTag) != nil || test.child(suitePackageTag) != nil {
		environment.stylesheet = suiteEnvironmentRef{}
	}

	entries := 0

	for _, node := range test.Children {
		switch node.XMLName.Local {
		case suiteParam:
			if err := loadSuiteParameter(ctx, environment, node); err != nil {
				return err
			}
		case suiteStylesheetTag, suitePackageTag:
			if err := loadSuiteModule(options.directory, item.base, environment, node); err != nil {
				return err
			}
		case suiteOutput:
			if err := loadSuiteOutput(item.base, environment, node); err != nil {
				return err
			}
		case "initial-template", "initial-mode", "initial-function":
			entries++
		case "posture-and-sweep":
			return suiteHarness("invocation item %q is not implemented", node.XMLName.Local)
		default:
			return suiteHarness("unknown invocation item %q", node.XMLName.Local)
		}
	}

	if entries > 1 && (entries != 2 || test.child("initial-template") == nil || test.child("initial-mode") == nil) {
		return suiteHarness("an invocation cannot select multiple initial entry points")
	}

	return nil
}

func compileSuiteStylesheet(ctx context.Context, options suiteOptions, environment *preparedSuiteEnvironment) (*transform.Stylesheet, error) {
	raw, compileOptions, err := suiteStylesheetSource(options, environment)
	if err != nil {
		return nil, err
	}

	if environment.streamingDiagnostic != nil {
		return compileStreamingDiagnostic(ctx, environment, raw, compileOptions)
	}

	return environment.engine.CompileXSLT(ctx, raw, compileOptions)
}

// suiteStylesheetSource resolves the publisher module and its compilation context.
func suiteStylesheetSource(options suiteOptions, environment *preparedSuiteEnvironment) ([]byte, transform.XSLTOptions, error) {
	stylesheet, base := environment.stylesheet.node, environment.stylesheet.base

	if stylesheet == nil || stylesheet.attr(suiteFile) == "" {
		return nil, transform.XSLTOptions{}, suiteHarness("a stylesheet file in the test invocation is required by this harness")
	}

	raw, path, err := readSuiteReferencedFile(options.directory, base, stylesheet)
	if err != nil {
		return nil, transform.XSLTOptions{}, suiteHarness("stylesheet: %w", err)
	}

	baseURI := suiteFileURI(path)
	if stylesheet.attr(suiteURIAttribute) != "" {
		baseURI, err = resolveSuiteURI(environment.baseURI, stylesheet.attr(suiteURIAttribute))
		if err != nil {
			return nil, transform.XSLTOptions{}, err
		}
	}

	processor := transform.XSLT30

	switch options.version {
	case suiteVersion10:
		processor = transform.XSLT10
	case suiteVersion20:
		processor = transform.XSLT20
	}

	return raw, transform.XSLTOptions{
		ProcessorVersion: processor, BaseURI: baseURI, StaticParameters: environment.staticParameters,
		CheckStreamability: environment.requireStreamedDocuments,
	}, nil
}
