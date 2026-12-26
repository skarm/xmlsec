package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/packageversion"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/transform"
)

// Environment references are counted during resolution. Output URI and language/catalog identities come from the deterministic offline harness context.
const (
	suiteBaseOutputURI                = "file:///xmlsec-suite-output/"
	suiteQT3Namespace                 = "http://www.w3.org/2010/09/qt-fots-catalog"
	suiteMaximumEnvironmentReferences = 64
)

type suiteApplicabilityIssue struct {
	Scope     string `json:"scope"`
	Kind      string `json:"kind"`
	Value     string `json:"value,omitempty"`
	Satisfied string `json:"satisfied,omitempty"`
	Range     string `json:"range,omitempty"`
	Status    string `json:"status"`
	Reason    string `json:"reason"`
}

const (
	suiteUnresolvedDependency = "unresolved"
	suiteNeedsHarnessSupport  = "requires-harness"
)

func suiteNodeDependencies(node *suiteNode) []*suiteNode {
	dependencies := node.children("dependency")
	if group := node.child("dependencies"); group != nil {
		dependencies = append(dependencies, group.Children...)
	}

	return dependencies
}

func suiteApplicability(options suiteOptions, item suiteCase) (string, string) {
	status, reason, _ := suiteApplicabilityDetails(options, item)

	return status, reason
}

func suiteApplicabilityDetails(options suiteOptions, item suiteCase) (string, string, []suiteApplicabilityIssue) {
	issues := suiteApplicabilityIssues(options, item)
	status, reason := suiteApplicabilityStatus(issues)

	return status, reason, issues
}

func suiteApplicabilityIssues(options suiteOptions, item suiteCase) []suiteApplicabilityIssue {
	var (
		issues                []suiteApplicabilityIssue
		compatibilityDeclared bool
	)

	probeSourceDocuments := suiteProbesSourceDocuments(options, item)
	for _, source := range []struct {
		node  *suiteNode
		scope string
	}{{item.setNode, suiteTestSetTag}, {item.node, "test-case"}} {
		for _, dependency := range suiteNodeDependencies(source.node) {
			if dependency == item.ignoredSetDependency && source.node == item.setNode {
				continue
			}

			issue := suiteDependencyIssue(options, dependency, source.scope, probeSourceDocuments)
			compatibilityDeclared = compatibilityDeclared || issue.Kind == suiteDependencyFeature && issue.Value == suiteXPath10Feature

			if issue.Status != "" {
				issues = append(issues, issue)
			}
		}
	}

	// Ordinary QT3 expressions require the default false compatibility property.
	if options.kind == suiteQT3 && options.xpath10Compatibility && !compatibilityDeclared {
		issues = append(issues, suiteApplicabilityIssue{
			Scope: "profile", Kind: suiteXPath10Feature, Value: suiteFalse, Status: suiteNotApplicable,
			Reason: "QT3 tests without an xpath-1.0-compatibility dependency require the default false compatibility property (guide/running.html)",
		})
	}

	return append(issues, suiteEnvironmentIssues(options, item)...)
}

func suiteApplicabilityStatus(issues []suiteApplicabilityIssue) (string, string) {
	// Malformed metadata is a harness failure even when a separate condition
	// makes the test inapplicable. Otherwise preserve the first known exclusion.
	var firstExclusion string

	var unresolved []string

	for _, issue := range issues {
		switch issue.Status {
		case suiteFailed:
			return issue.Status, issue.Reason
		case suiteNotApplicable:
			if firstExclusion == "" {
				firstExclusion = issue.Reason
			}
		case suiteUnresolvedDependency:
			unresolved = append(unresolved, issue.Reason)
		}
	}

	if firstExclusion != "" {
		return suiteNotApplicable, firstExclusion
	}

	if len(unresolved) != 0 {
		return suiteFailed, "unresolved dependencies: " + strings.Join(unresolved, ", ") + "; unknown conditions are not silently skipped"
	}

	return "", ""
}

func suiteDependencyIssue(options suiteOptions, dependency *suiteNode, scope string, probeSourceDocuments bool) suiteApplicabilityIssue {
	matcher := suiteDependencyMatcherFor(dependency)
	kind := matcher.Kind
	issue := suiteApplicabilityIssue{
		Scope: scope, Kind: kind, Value: matcher.Value, Satisfied: matcher.Satisfied, Range: matcher.Range,
	}

	matched, known := suiteDependency(options, kind, issue.Value)
	if !known {
		issue.Status = suiteUnresolvedDependency
		issue.Reason = fmt.Sprintf("%s=%q", kind, issue.Value)

		return issue
	}

	if probeSourceDocuments && requiresSuiteStreaming(matcher.Kind, matcher.Value, matcher.Satisfied) {
		matched = true // The invocation must demonstrate bounded execution.
	}

	if matched && kind == "combinations_for_numbering" && issue.Range != "" {
		actual, supported := suiteNumberingRange(issue.Value)
		matched = supported && strings.Join(strings.Fields(issue.Range), " ") == actual
	}

	if issue.Satisfied == suiteFalse || issue.Satisfied == "0" {
		matched = !matched
	}

	if !matched {
		issue.Status = suiteNotApplicable
		issue.Reason = fmt.Sprintf("catalog dependency %s=%q (satisfied=%s) does not match the selected language/optional-feature profile", kind, issue.Value, issue.Satisfied)
	}

	return issue
}

const (
	suiteSourceDocumentSet  = "source-document"
	suiteStreamingFeature   = "streaming"
	suiteAvailableDocuments = "available_documents"
)

func requiresSuiteStreaming(kind, value, satisfied string) bool {
	return kind == suiteDependencyFeature && value == suiteStreamingFeature && satisfied != suiteFalse && satisfied != "0"
}

func suiteProbesSourceDocuments(options suiteOptions, item suiteCase) bool {
	return options.kind == suiteXSLT && options.streamingSourceDocuments && item.setNode.attr("name") == suiteSourceDocumentSet
}

func suiteRequiresStreamedDocuments(item suiteCase) bool {
	if item.setNode.attr("name") != suiteSourceDocumentSet ||
		strings.HasPrefix(item.node.attr(lexicon.AttrName), "non-stream-") {
		// In the pinned set these controls either bind STREAMABLE=false()
		// or supply a stylesheet with an explicitly unstreamed source.
		return false
	}

	for _, node := range []*suiteNode{item.setNode, item.node} {
		for _, dependency := range suiteNodeDependencies(node) {
			if dependency == item.ignoredSetDependency && node == item.setNode {
				continue
			}

			matcher := suiteDependencyMatcherFor(dependency)
			if requiresSuiteStreaming(matcher.Kind, matcher.Value, matcher.Satisfied) {
				return true
			}
		}
	}

	return false
}

func suiteEnvironmentIssues(options suiteOptions, item suiteCase) []suiteApplicabilityIssue {
	allowXML11 := options.xmlVersion == suiteVersion11
	stylesheetIssues := suiteStylesheetIssues(item.node.child("test"), allowXML11)

	selected := item.node.child("environment")
	if selected == nil {
		return stylesheetIssues
	}

	ref, err := resolveSuiteEnvironment(item, suiteEnvironmentRef{node: selected, base: item.base}, make(map[*suiteNode]struct{}))
	if err != nil {
		return stylesheetIssues // Preparation retains its existing harness error.
	}

	var issues []suiteApplicabilityIssue
	// QT3 schema declarations imply schema-awareness. XSLT can declare
	// an unused schema, so its dependencies remain explicit.
	for _, schema := range ref.node.children("schema") {
		if !options.schemaAware && schema.XMLName.Space == suiteQT3Namespace && !suiteBuiltinJSONSchema(schema) {
			issues = append(issues, suiteApplicabilityIssue{
				Scope: "environment", Kind: "schema-awareness", Status: suiteNotApplicable,
				Reason: "QT3 catalog schema declaration implies schema-awareness, which is outside the selected Basic profile (catalog-schema.xsd: schema)",
			})

			break
		}
	}

	sources := ref.node.children(suiteSourceTag)
	environmentSources := len(sources)

	for _, collection := range ref.node.children("collection") {
		sources = append(sources, collection.children(suiteSourceTag)...)
	}

	probePrincipal := suiteProbesSourceDocuments(options, item) && suiteRequiresStreamedDocuments(item)
	for i, source := range sources {
		issues = append(issues, suiteSourceIssues(source, allowXML11, probePrincipal && i < environmentSources)...)

		if issue := suiteSourceValidationIssue(source, options.schemaAware); issue.Status != "" {
			issues = append(issues, issue)
		}
	}

	issues = append(issues, suiteStylesheetIssues(ref.node, allowXML11)...)

	return append(issues, stylesheetIssues...)
}

func suiteStylesheetIssues(container *suiteNode, allowXML11 bool) []suiteApplicabilityIssue {
	var issues []suiteApplicabilityIssue

	for _, kind := range []string{suiteStylesheetTag, suitePackageTag} {
		for _, node := range container.children(kind) {
			if issue := suiteXMLVersionIssue(node, kind, allowXML11); issue.Status != "" {
				issues = append(issues, issue)
			}
		}
	}

	return issues
}

// Validation still happens during source preparation. Report that missing
// harness support even in cases excluded by a separate dependency.
func suiteSourceValidationIssue(source *suiteNode, schemaAware bool) suiteApplicabilityIssue {
	value := source.attr("validation")
	issue := suiteApplicabilityIssue{Scope: suiteSourceTag, Kind: "validation", Value: value}

	switch value {
	case "", suiteSkipValidation:
	case suiteStrictValidation, suiteLaxValidation:
		if !schemaAware {
			issue.Status = suiteNeedsHarnessSupport
			issue.Reason = fmt.Sprintf("source validation=%q requires the schema-aware profile", value)
		}
	default:
		issue.Status = suiteFailed
		issue.Reason = fmt.Sprintf("invalid source validation=%q", value)
	}

	return issue
}

func streamedPrincipalRequested(source *suiteNode) bool {
	value := strings.Trim(source.attr(suiteStreamingFeature), " \t\r\n")

	return source.attr(suiteRoleAttribute) == "." && (value == suiteTrue || value == "1")
}

func supportedStreamedPrincipal(source *suiteNode) bool {
	file, uri, validation := source.attr(suiteFile), source.attr(suiteURIAttribute), source.attr("validation")

	if source.child("content") != nil {
		return file == "" && uri == "" && source.attr(lexicon.AttrSelect) == "" && (validation == "" || validation == suiteSkipValidation)
	}

	return file != "" && !strings.Contains(file, "#") && !strings.Contains(uri, "#") &&
		source.attr(lexicon.AttrSelect) == "" && source.child("content") == nil &&
		(validation == "" || validation == suiteSkipValidation || validation == suiteStrictValidation)
}

func suiteSourceIssues(source *suiteNode, allowXML11, allowPrincipalStream bool) []suiteApplicabilityIssue {
	var issues []suiteApplicabilityIssue

	for _, name := range []string{"xinclude", suiteStreamingFeature, "defines-stylesheet"} {
		value := strings.Trim(source.attr(name), " \t\r\n")
		if value == "" || value == suiteFalse || value == "0" {
			continue
		}

		issue := suiteApplicabilityIssue{Scope: suiteSourceTag, Kind: name, Value: value}
		if value != suiteTrue && value != "1" {
			issue.Status, issue.Reason = suiteFailed, fmt.Sprintf("invalid source %s=%q", name, value)
		} else if name == suiteStreamingFeature && allowPrincipalStream && streamedPrincipalRequested(source) {
			if !supportedStreamedPrincipal(source) {
				issue.Status = suiteNotApplicable
				issue.Reason = "the streamed principal input requires a complete XML file with skipped or strict validation"
			}
		} else if name == "xinclude" || source.attr(suiteRoleAttribute) == "." {
			issue.Status = suiteNotApplicable
			issue.Reason = fmt.Sprintf("source %s=%q requires optional preprocessing outside the selected language profile", name, value)
		}

		if issue.Status != "" {
			issues = append(issues, issue)
		}
	}

	if issue := suiteXMLVersionIssue(source, suiteSourceTag, allowXML11); issue.Status != "" {
		issues = append(issues, issue)
	}

	return issues
}

func suiteXMLVersionIssue(node *suiteNode, scope string, allowXML11 bool) suiteApplicabilityIssue {
	value := strings.Trim(node.attr(suiteXMLVersionAttribute), " \t\r\n")
	if value == "" {
		return suiteApplicabilityIssue{}
	}

	issue := suiteApplicabilityIssue{Scope: scope, Kind: suiteXMLVersionAttribute, Value: value}

	switch suiteSourceXMLVersion(value) {
	case "":
		issue.Status, issue.Reason = suiteFailed, fmt.Sprintf("invalid %s xml-version=%q", scope, value)
	case suiteVersion11:
		if !allowXML11 {
			issue.Status, issue.Reason = suiteNotApplicable, scope+" xml-version requires the optional XML 1.1 input profile"
		}
	}

	return issue
}

// The catalog uses an xs:decimal enumeration. Compare its exact value without
// rounding unsupported versions to 1.0 or 1.1 through a float conversion.
func suiteSourceXMLVersion(value string) string {
	value = strings.TrimPrefix(value, "+")

	whole, fraction, _ := strings.Cut(value, ".")
	if strings.IndexFunc(whole+fraction, func(r rune) bool { return r < '0' || r > '9' }) >= 0 || strings.TrimLeft(whole, "0") != "1" {
		return ""
	}

	switch strings.TrimRight(fraction, "0") {
	case "":
		return "1.0"
	case "1":
		return "1.1"
	default:
		return ""
	}
}

func suiteDependency(options suiteOptions, kind, value string) (bool, bool) {
	switch kind {
	case "spec":
		return suiteLanguageMatches(options, value), true
	case suiteDependencyFeature:
		return suiteFeature(options, value)
	case suiteXMLVersionAttribute:
		editions := strings.Fields(value)
		selected := suiteXMLVersionName(options)

		return slices.Contains(editions, selected) || selected == suiteVersion10 && slices.Contains(editions, "1.0:5+"), true
	case "xsd-version":
		return value == suiteXSDVersionName(options), true
	case "unicode-version":
		// Catalog dependencies name an edition, not a minimum. Category counts
		// and case mappings can change between Unicode releases.
		return value == strings.TrimSuffix(unicode.Version, ".0"), true
	case "default-language":
		return value == options.languageName(), true
	case "default_language_for_numbering":
		return value == suiteDefaultLanguage, true
	case suiteLanguage, "languages_for_numbering":
		language := options.languageName()

		return value == language && language != suiteCanadianFrench, true
	case "unicode-normalization-form":
		return slices.Contains([]string{"NFC", "NFD", "NFKC", "NFKD", "FULLY-NORMALIZED"}, value), true
	case "additional_normalization_form":
		return strings.HasPrefix(value, "support "), true
	case "default_output_encoding":
		return value == lexicon.EncodingUTF8U, true
	case "on-multiple-match":
		return value == "recover", true
	case "maximum_number_of_decimal_digits":
		_, err := strconv.Atoi(value)
		return err == nil, err == nil
	default:
		return suiteImplementationDependency(options, kind, value)
	}
}

func suiteImplementationDependency(options suiteOptions, kind, value string) (bool, bool) {
	switch kind {
	case "limits":
		return value == "year_lt_0", value == "year_lt_0"
	case "year_component_values":
		switch value {
		case "support negative year", "support year above 9999":
			return true, true
		case "support year zero":
			return suiteXSDVersion(options) == transform.XMLSchema11, true
		}
	case "calendar", "supported_calendars_in_date_formatting_functions":
		return value == "AD" || value == "ISO", true
	case "default_calendar_in_date_formatting_functions":
		return value == "AD", true
	case "package_version_resolution":
		return value == options.packageResolution()+"_version" || value == "unspecified", true
	case "ordinal_scheme_name":
		switch value {
		case "CLDR":
			return suiteOrdinalSpelloutProfile(options), true
		case "inflection":
			return options.languageName() == suiteGermanLanguage, true
		}
	case "enable_assertions":
		return options.xsltAssertions, true
	case "detect_accumulator_cycles", "recognize_id_as_uri_fragment":
		return true, true
	case "ignore_doc_failure":
		return false, true
	case "unparsed_text_encoding":
		return strings.EqualFold(value, lexicon.EncodingUTF8U) || strings.EqualFold(value, "iso-8859-1"), true
	case "default_html_version":
		return value == "5", true
	case suiteAvailableDocuments:
		_, available := options.resourceSnapshots[value]

		return available, true
	case "extension-function":
		if value == "Q{http://relaxng.org/ns/structure/1.0}schema-report#1" {
			return false, true
		}
	case "format-integer-sequence":
		switch value {
		case "١", "①", "⑴", "⒈", "Α", "α", "一":
			return true, true
		case "ﯴ":
			return false, true
		}
	case "combinations_for_numbering":
		return suiteNumberingCombination(value)
	}

	return false, false
}

func suiteNumberingCombination(value string) (bool, bool) {
	switch value {
	case "CIRCLED DIGIT ONE", "PARENTHESIZED DIGIT ONE", "DIGIT ONE FULL STOP",
		"DOUBLE CIRCLED DIGIT ONE", "DINGBAT NEGATIVE CIRCLED DIGIT ONE",
		"DINGBAT CIRCLED SANS-SERIF DIGIT ONE", "DINGBAT NEGATIVE CIRCLED SANS-SERIF DIGIT ONE",
		"PARENTHESIZED IDEOGRAPH ONE", "CIRCLED IDEOGRAPH ONE", "AEGEAN NUMBER ONE",
		"COPTIC EPACT DIGIT ONE", "RUMI DIGIT ONE", "BRAHMI NUMBER ONE", "SINHALA ARCHAIC DIGIT ONE",
		"COUNTING ROD UNIT DIGIT ONE", "MENDE KIKAKUI DIGIT ONE", "DIGIT ONE COMMA",
		"GREEK SMALL LETTER ALPHA (ALPHABETIC)":
		return true, true
	case "GREEK SMALL LETTER ALPHA (TRADITIONAL)":
		return false, true
	default:
		return false, false
	}
}

// The catalog's range describes the processor's exact range, including tests
// whose expected decimal fallback depends on exceeding that range.
func suiteNumberingRange(value string) (string, bool) {
	switch value {
	case "CIRCLED DIGIT ONE":
		return "0 to 50", true
	case "PARENTHESIZED DIGIT ONE":
		return "1 to 20", true
	case "DIGIT ONE FULL STOP", "DINGBAT NEGATIVE CIRCLED DIGIT ONE":
		return "0 to 20", true
	case "DOUBLE CIRCLED DIGIT ONE", "PARENTHESIZED IDEOGRAPH ONE", "CIRCLED IDEOGRAPH ONE",
		"AEGEAN NUMBER ONE", "COPTIC EPACT DIGIT ONE", "RUMI DIGIT ONE", "BRAHMI NUMBER ONE", "SINHALA ARCHAIC DIGIT ONE":
		return "1 to 10", true
	case "DINGBAT CIRCLED SANS-SERIF DIGIT ONE", "DINGBAT NEGATIVE CIRCLED SANS-SERIF DIGIT ONE":
		return "0 to 10", true
	case "COUNTING ROD UNIT DIGIT ONE", "MENDE KIKAKUI DIGIT ONE":
		return "1 to 9", true
	case "DIGIT ONE COMMA":
		return "0 to 9", true
	default:
		return "", false
	}
}

func suiteXMLVersionName(options suiteOptions) string {
	if options.xmlVersion == suiteVersion11 {
		return suiteVersion11
	}

	return suiteVersion10
}

func suiteXSDVersionName(options suiteOptions) string {
	if options.xsdVersion == suiteVersion11 {
		return suiteVersion11
	}

	return suiteVersion10
}

func suiteXSDVersion(options suiteOptions) transform.XMLSchemaVersion {
	if suiteXSDVersionName(options) == suiteVersion11 {
		return transform.XMLSchema11
	}

	return transform.XMLSchema10
}

func suiteLanguageMatches(options suiteOptions, required string) bool {
	prefix := "XP"
	if options.kind == suiteXSLT {
		prefix = "XSLT"
	}

	current, _ := strconv.Atoi(strings.ReplaceAll(options.version, ".", ""))

	for choice := range strings.FieldsSeq(required) {
		language, minimum, later := parseSuiteSpec(choice)
		if language == prefix && (current == minimum || later && current >= minimum) {
			return true
		}
	}

	return false
}

// The catalog uses the named German base ordinal and Italian masculine and
// feminine word ordinals. These selectors are supported by the number formatters.
func suiteOrdinalSpelloutProfile(options suiteOptions) bool {
	language := options.languageName()

	return language == suiteGermanLanguage || language == suiteItalianLanguage
}

func suiteFeature(options suiteOptions, name string) (bool, bool) {
	switch name {
	case "schemaImport", "schemaValidation", "typedData", "schema_aware":
		return options.schemaAware, true
	case "schema-location-hint", "staticTyping", "moduleImport", "fn-load-xquery-module", "xquery_invocation", suiteStreamingFeature, "streaming-fallback", "remote_http", "directory-as-collection-uri", "xsl-stylesheet-processing-instruction":
		return false, true
	case suiteXPath10Feature:
		return options.xpath10Compatibility, true
	case "fn-format-integer-CLDR":
		return suiteOrdinalSpelloutProfile(options), true
	case "simple-uca-fallback", "advanced-uca-fallback", "olson-timezone":
		return true, true
	case "XML_1.1":
		return options.xmlVersion == suiteVersion11, true
	case "XSD_1.1":
		return suiteXSDVersion(options) == transform.XMLSchema11, true
	case "higherOrderFunctions", "higher_order_functions":
		return options.version != suiteVersion10 && options.version != suiteVersion20, true
	case "infoset-dtd", "dtd", "serialization", "namespace-axis", "namespace_axis", "arbitraryPrecisionDecimal", "backwards_compatibility", "built_in_derived_types", "disabling_output_escaping", "dynamic_evaluation", "collection-stability", "non_empty_sequence_collection", "non_unicode_codepoint_collation", "fn-transform-XSLT", "fn-transform-XSLT30", "HTML4", "HTML5":
		return true, true
	case "XPath_3.1":
		return options.version == suiteVersion30 || options.version == suiteVersion31, true
	default:
		return false, false
	}
}

type preparedSuiteEnvironment struct {
	currentTime                time.Time
	contextItem                transform.Value
	engine                     *transform.Engine
	document                   *transform.Document
	namespaces                 map[string]string
	variables                  transform.Bindings
	staticParameters           transform.Bindings
	decimalFormats             map[transform.Name]map[string]string
	resources                  *suiteResourceResolver
	documents                  map[string]*transform.Document
	output                     *suiteNode
	streamingDiagnostic        *suiteStreamingDiagnostic
	stylesheet                 suiteEnvironmentRef
	xmlVersion                 string
	baseURI                    string
	collation                  string
	baseOutputURI              string
	executionVersion           string
	language                   string
	schemaAware                bool
	requireStreamedDocuments   bool
	unstreamedControl          bool
	probeStreamedPrincipal     bool
	streamedPrincipal          bool
	allowStreamingFallback     bool
	principalStreamUnsupported bool
	hasSchema                  bool
	contextSpecified           bool
}

func (e *preparedSuiteEnvironment) dynamicContext() transform.DynamicContext {
	return suiteDynamicContext(e.currentTime, e.language)
}

func (e *preparedSuiteEnvironment) streamedPrincipalURI() string {
	if e.resources == nil {
		return ""
	}

	return e.resources.streamedPrincipalURI
}

type suitePackage struct {
	name    string
	version string
	uri     string
}

func (e *preparedSuiteEnvironment) query(ctx context.Context, expression string, extra transform.Bindings) (transform.Sequence, error) {
	bindings := make(transform.Bindings, len(e.variables)+len(extra))
	maps.Copy(bindings, e.variables)

	maps.Copy(bindings, extra)

	query, err := e.engine.CompileXPath(ctx, expression, transform.XPathOptions{Version: transform.XPath31, Namespaces: e.namespaces, BaseURI: e.baseURI, DefaultCollation: e.collation, DecimalFormats: e.decimalFormats})
	if err != nil {
		return transform.Sequence{}, err
	}

	return query.Evaluate(ctx, e.document, transform.XPathContext{Variables: bindings, ContextItem: e.contextItem, Context: e.dynamicContext()})
}

type suiteResourceResolver struct {
	resources            map[string]string
	unavailable          map[string]string // declared remote files; this runner never fetches them
	snapshots            map[string]suiteResourceSnapshot
	collections          map[string]transform.Sequence
	uriCollections       map[string][]string
	mediaTypes           map[string]string
	documentValidation   map[string]transform.DocumentValidationMode
	root                 string
	streamedPrincipalURI string
	inlinePrincipal      *string
	packages             []suitePackage
	fileLimit            int
	directoryCollections bool
	lowestPackageVersion bool
}

func (r *suiteResourceResolver) DocumentValidation(uri string) transform.DocumentValidationMode {
	return r.documentValidation[uri]
}

func (r *suiteResourceResolver) ResolvePackage(ctx context.Context, name, constraint string) (transform.PackageResource, error) {
	required := packageversion.ParseConstraint(constraint)

	var (
		selected        *suitePackage
		selectedVersion packageversion.Version
	)

	for i := range r.packages {
		candidate := &r.packages[i]
		if candidate.name != name {
			continue
		}

		version := packageversion.Parse(candidate.version)
		if !required.Matches(version) {
			continue
		}

		order := version.Compare(selectedVersion)
		if selected == nil || order < 0 && r.lowestPackageVersion || order > 0 && !r.lowestPackageVersion {
			selected, selectedVersion = candidate, version
		}
	}

	if selected == nil {
		return transform.PackageResource{}, fmt.Errorf("suite package %q matching %q is not declared", name, constraint)
	}

	reader, err := r.Resolve(ctx, selected.uri)

	return transform.PackageResource{Reader: reader, BaseURI: selected.uri}, err
}

func (r *suiteResourceResolver) Resolve(ctx context.Context, uri string) (io.ReadCloser, error) {
	if r.streamedPrincipalURI != "" && uri == r.streamedPrincipalURI {
		return r.openStreamedPrincipal(ctx)
	}

	reader, err := r.resolveAtMost(ctx, uri, 0)
	if err != nil {
		return nil, err
	}

	return reader, nil
}

// openRelative confines resource access during the open itself. Resource
// readers need no canonical filename, so avoid walking the entire absolute
// checkout path for every referenced document.
func (r *suiteResourceResolver) openRelative(relative string) (*os.File, error) {
	checkout, err := os.OpenRoot(r.root)
	if err != nil {
		return nil, err
	}

	file, openErr := checkout.Open(relative)
	if err := errors.Join(openErr, checkout.Close()); err != nil {
		if file != nil {
			err = errors.Join(err, file.Close())
		}

		return nil, err
	}

	return file, nil
}

// openStreamedPrincipal opens a fresh reader for the initial source and each
// xsl:source-document that retrieves the same resource.
func (r *suiteResourceResolver) openStreamedPrincipal(ctx context.Context) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if r.inlinePrincipal != nil {
		return io.NopCloser(strings.NewReader(*r.inlinePrincipal)), nil
	}

	path := r.resources[r.streamedPrincipalURI]

	relative, err := filepath.Rel(r.root, path)
	if err != nil {
		return nil, err
	}

	file, err := r.openRelative(relative)
	if err != nil {
		return nil, err
	}

	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}

	if !info.Mode().IsRegular() {
		return nil, errors.Join(suiteHarness("a streamed source must be a regular file"), file.Close())
	}

	maximum := r.fileLimit
	if maximum == 0 {
		maximum = suiteMaxFileBytes
	}

	reader := struct {
		io.Reader
		io.Closer
	}{
		Reader: &streamio.Reader{Context: ctx, Source: file, Limit: int64(maximum), LimitError: transform.ErrLimit},
		Closer: file,
	}

	return &suiteMediaReader{ReadCloser: reader, mediaType: r.mediaTypes[r.streamedPrincipalURI]}, nil
}

func (r *suiteResourceResolver) resolveAtMost(ctx context.Context, uri string, limit int) (*suiteMediaReader, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if remote, declared := r.unavailable[uri]; declared {
		if snapshot, exists := r.snapshots[remote]; exists {
			if limit > 0 && len(snapshot.data) > limit {
				return nil, transform.ErrLimit
			}

			return &suiteMediaReader{ReadCloser: io.NopCloser(bytes.NewReader(snapshot.data)), mediaType: cmp.Or(r.mediaTypes[uri], snapshot.mediaType), size: len(snapshot.data)}, nil
		}

		return nil, fmt.Errorf("declared resource %q is unavailable in the offline suite profile", remote)
	}

	path := r.resources[uri]
	if path == "" && filepath.IsAbs(uri) {
		path = uri
	}

	if path == "" {
		u, err := url.Parse(uri)
		if err != nil || u.Host != "" || u.Scheme != suiteFile {
			return nil, fmt.Errorf("suite resolver has no explicit mapping for %q", uri)
		}

		path = suiteFileURIPath(u.Path)
	}

	relative, err := filepath.Rel(r.root, path)
	if err != nil {
		return nil, err
	}

	maximum := r.fileLimit
	if maximum == 0 {
		maximum = suiteMaxFileBytes
	}

	if limit > 0 {
		maximum = min(maximum, limit)
	}

	file, err := r.openRelative(relative)
	if err != nil {
		// Root.Open rejects absolute symlinks even when their target is
		// inside the checkout. Preserve those existing mappings by resolving
		// the target first and still opening it through the checkout root.
		target, resolveErr := localPath(r.root, r.root, relative)
		if resolveErr != nil {
			return nil, resolveErr
		}

		canonical, relErr := filepath.Rel(r.root, target)
		if relErr != nil {
			return nil, relErr
		}

		file, err = r.openRelative(canonical)
		if err != nil {
			return nil, err
		}
	}

	raw, err := readBoundedSuiteFile(file, maximum)
	if err != nil {
		return nil, err
	}

	return &suiteMediaReader{ReadCloser: io.NopCloser(bytes.NewReader(raw)), mediaType: r.mediaTypes[uri], size: len(raw)}, nil
}

func (r *suiteResourceResolver) ResolveCollection(ctx context.Context, uri string) (transform.Sequence, error) {
	if err := ctx.Err(); err != nil {
		return transform.Sequence{}, err
	}

	collection, ok := r.collections[uri]
	if !ok {
		return transform.Sequence{}, fmt.Errorf("suite collection not declared: %q", uri)
	}

	return collection, nil
}

func (r *suiteResourceResolver) ResolveURICollection(ctx context.Context, uri string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	values, ok := r.uriCollections[uri]
	if ok {
		return slices.Clone(values), nil
	}

	if !r.directoryCollections {
		return nil, fmt.Errorf("suite URI collection not declared: %q", uri)
	}

	return r.resolveDirectoryURICollection(ctx, uri)
}

// The XSLT catalog includes Saxon directory collection URIs. The harness
// supports their nonrecursive filename-filter form inside the catalog checkout.
func (r *suiteResourceResolver) resolveDirectoryURICollection(ctx context.Context, uri string) ([]string, error) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != suiteFile || u.Host != "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("suite URI collection not declared: %q", uri)
	}

	query, err := url.ParseQuery(u.RawQuery)

	pattern := query.Get("select")
	if err != nil || len(query) != 1 || len(query["select"]) != 1 || pattern == "" || strings.ContainsAny(pattern, "/\\") {
		return nil, fmt.Errorf("suite URI collection not declared: %q", uri)
	}

	if _, err := filepath.Match(pattern, ""); err != nil {
		return nil, err
	}

	path := suiteFileURIPath(u.Path)

	relative, err := filepath.Rel(r.root, path)
	if err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(r.root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	info, err := root.Stat(relative)
	if err != nil {
		return nil, err
	}

	if !info.IsDir() {
		return nil, fmt.Errorf("suite URI collection %q does not address a directory", uri)
	}

	dir, err := root.Open(relative)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()

	return readSuiteDirectoryCollection(ctx, dir, path, pattern)
}

func readSuiteDirectoryCollection(ctx context.Context, dir *os.File, path, pattern string) ([]string, error) {
	const (
		batchSize  = 256
		maxEntries = 16_384
	)

	var values []string

	seen := 0

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		entries, err := dir.ReadDir(batchSize)

		seen += len(entries)
		if seen > maxEntries {
			return nil, transform.ErrLimit
		}

		for _, entry := range entries {
			match, _ := filepath.Match(pattern, entry.Name())
			if match && entry.Type().IsRegular() {
				values = append(values, suiteFileURI(filepath.Join(path, entry.Name())))
			}
		}

		if errors.Is(err, io.EOF) {
			slices.Sort(values)

			return values, nil
		}

		if err != nil {
			return nil, err
		}
	}
}

type suiteMediaReader struct {
	io.ReadCloser
	mediaType string
	size      int
}

func (r *suiteMediaReader) MediaType() string { return r.mediaType }

type suiteResourceSnapshot struct {
	mediaType string
	data      []byte
	digest    string
}

type suiteSnapshotEntry struct {
	MediaType string `json:"media_type,omitempty"`
	URL       string `json:"url"`
	File      string `json:"file"`
	SHA256    string `json:"sha256"`
}

func loadSuiteResourceSnapshots(manifest string) (map[string]suiteResourceSnapshot, error) {
	const maxManifestBytes = 64 << 10

	root, err := os.OpenRoot(filepath.Dir(manifest))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	raw, err := readSuiteSnapshotFile(root, filepath.Base(manifest), maxManifestBytes)
	if err != nil {
		return nil, err
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()

	var entries []suiteSnapshotEntry
	if err := decoder.Decode(&entries); err != nil {
		return nil, fmt.Errorf("resource snapshots manifest: %w", err)
	}

	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("resource snapshots manifest must contain one JSON array")
	}

	if len(entries) == 0 {
		return nil, errors.New("resource snapshots manifest is empty")
	}

	snapshots := make(map[string]suiteResourceSnapshot, len(entries))
	remaining := suiteMaxFileBytes

	for _, entry := range entries {
		uri, err := url.Parse(entry.URL)
		if err != nil || uri.Scheme != lexicon.SchemeHTTP && uri.Scheme != lexicon.SchemeHTTPS ||
			uri.Hostname() == "" || uri.User != nil || uri.Fragment != "" || uri.String() != entry.URL {
			return nil, fmt.Errorf("invalid resource snapshot URL %q", entry.URL)
		}

		if _, exists := snapshots[entry.URL]; exists {
			return nil, fmt.Errorf("duplicate resource snapshot URL %q", entry.URL)
		}

		data, err := readSuiteSnapshotFile(root, filepath.FromSlash(entry.File), remaining)
		if err != nil {
			return nil, err
		}

		sum := sha256.Sum256(data)

		digest := hex.EncodeToString(sum[:])
		if digest != entry.SHA256 {
			return nil, fmt.Errorf("resource snapshot SHA-256 mismatch for %q", entry.URL)
		}

		if entry.MediaType != "" {
			if _, _, err := mime.ParseMediaType(entry.MediaType); err != nil {
				return nil, fmt.Errorf("invalid resource snapshot media type: %w", err)
			}
		}

		snapshots[entry.URL] = suiteResourceSnapshot{data: data, digest: digest, mediaType: entry.MediaType}
		remaining -= len(data)
	}

	return snapshots, nil
}

func readSuiteSnapshotFile(root *os.Root, name string, maximum int) ([]byte, error) {
	if !filepath.IsLocal(name) {
		return nil, fmt.Errorf("resource snapshot path must be relative to the manifest: %q", name)
	}

	info, err := root.Stat(name)
	if err != nil {
		return nil, err
	}

	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("resource snapshot must be a regular file: %q", name)
	}

	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}

	data, readErr := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err := errors.Join(readErr, file.Close()); err != nil {
		return nil, err
	}

	if len(data) > maximum {
		return nil, fmt.Errorf("resource snapshot %q exceeds the remaining %d-byte limit", name, maximum)
	}

	return data, nil
}

func prepareSuiteEnvironment(ctx context.Context, options suiteOptions, item suiteCase) (*preparedSuiteEnvironment, error) {
	return prepareSuiteEnvironmentWithLimits(ctx, options, item, suiteLimits(options))
}

func suiteEngineConfig(options suiteOptions, limits transform.Limits, resources *suiteResourceResolver) transform.Config {
	return transform.Config{
		Limits: limits, XMLSchemaVersion: suiteXSDVersion(options), EnableXSLTAssertions: options.xsltAssertions,
		AllowXML11: options.xmlVersion == suiteVersion11, AllowSingleByteEncodings: true,
		Resolver: resources, CollectionResolver: resources, PackageResolver: resources,
		EnableXSLTLegacyExtensions: options.kind == suiteXSLT, EnableXSLTSchemaImports: options.schemaAware,
		EnableXPathSchemaAwareness: options.schemaAware,
	}
}

// prepareSuiteEnvironmentWithLimits keeps fixture construction and all resource
// policies identical when reproducing a case with explicit finite host budgets.
func prepareSuiteEnvironmentWithLimits(ctx context.Context, options suiteOptions, item suiteCase, limits transform.Limits) (*preparedSuiteEnvironment, error) {
	resources := &suiteResourceResolver{
		root: options.directory, resources: make(map[string]string), collections: make(map[string]transform.Sequence),
		uriCollections: make(map[string][]string), snapshots: options.resourceSnapshots, directoryCollections: options.kind == suiteXSLT,
		lowestPackageVersion: options.packageResolution() == suitePackageLowest,
	}
	if len(resources.snapshots) != 0 {
		resources.bindAvailableDocuments(item)
	}

	if options.limitsProfile == suiteLanguage || options.limitsProfile == suiteStress {
		resources.fileLimit = limits.MaxInputBytes
	}

	var ref suiteEnvironmentRef

	if selected := item.node.child("environment"); selected != nil {
		resolved, err := resolveSuiteEnvironment(item, suiteEnvironmentRef{node: selected, base: item.base}, make(map[*suiteNode]struct{}))
		if err != nil {
			return nil, err
		}

		ref = resolved
	}

	if options.schemaAware {
		corrected, err := options.expectations.correctSource(item, ref)
		if err != nil {
			return nil, err
		}

		ref = corrected
	}

	schema, err := prepareSuiteSchemas(ctx, options, ref, resources, limits)
	if err != nil {
		return nil, err
	}

	config := suiteEngineConfig(options, limits, resources)
	config.Schema = schema

	engine, err := transform.NewEngine(config)
	if err != nil {
		return nil, err
	}

	environment := &preparedSuiteEnvironment{xmlVersion: suiteXMLVersionName(options), schemaAware: options.schemaAware, hasSchema: schema != nil, currentTime: options.currentTime, engine: engine, namespaces: make(map[string]string), variables: make(transform.Bindings), staticParameters: make(transform.Bindings), baseURI: suiteFileURI(item.base) + "/", resources: resources, baseOutputURI: suiteBaseOutputURI}
	configureSuiteStreamingEnvironment(options, item, environment)
	suiteNamespaceDeclarations(item.setNode, environment.namespaces)
	suiteNamespaceDeclarations(item.node, environment.namespaces)

	environment.language = options.languageName()

	if ref.node == nil {
		return environment, nil
	}

	// Static context does not depend on the order of metadata declarations.
	suiteNamespaceDeclarations(ref.node, environment.namespaces)

	for _, child := range ref.node.children(suiteNamespace) {
		if err := applySuiteEnvironment(ctx, options.directory, ref.base, resources, environment, child); err != nil {
			return nil, err
		}
	}

	for _, child := range ref.node.Children {
		if isSuiteStaticMetadata(child) && child.XMLName.Local != suiteNamespace {
			if err := applySuiteEnvironment(ctx, options.directory, ref.base, resources, environment, child); err != nil {
				return nil, err
			}
		}
	}

	for _, child := range ref.node.Children {
		if isSuiteStaticMetadata(child) || options.schemaAware && child.XMLName.Local == suiteSchemaTag {
			continue
		}

		if err := applySuiteEnvironment(ctx, options.directory, ref.base, resources, environment, child); err != nil {
			return nil, err
		}
	}

	return environment, nil
}

func resolveSuiteEnvironment(item suiteCase, ref suiteEnvironmentRef, seen map[*suiteNode]struct{}) (suiteEnvironmentRef, error) {
	if _, exists := seen[ref.node]; exists || len(seen) >= suiteMaximumEnvironmentReferences {
		return suiteEnvironmentRef{}, suiteHarness("environment reference cycle or depth limit")
	}

	seen[ref.node] = struct{}{}

	if name := ref.node.attr("ref"); name != "" {
		parent, ok := item.environments[name]
		if !ok {
			return suiteEnvironmentRef{}, suiteHarness("unknown environment %q", name)
		}

		// The catalog selects the referenced environment. Inline children of
		// the reference do not extend it; see the W3C runner's c:get-environment.
		return resolveSuiteEnvironment(item, parent, seen)
	}

	return ref, nil
}

func isSuiteStaticMetadata(node *suiteNode) bool {
	return node.XMLName.Local == suiteNamespace || node.XMLName.Local == "static-base-uri" || node.XMLName.Local == "collation" || node.XMLName.Local == "decimal-format"
}

func applySuiteEnvironment(ctx context.Context, root, base string, resources *suiteResourceResolver, environment *preparedSuiteEnvironment, node *suiteNode) error {
	switch node.XMLName.Local {
	case suiteNamespace:
		environment.namespaces[node.attr("prefix")] = node.attr(suiteURIAttribute)
	case "static-base-uri":
		environment.baseURI = node.attr(suiteURIAttribute)
		if environment.baseURI == "#UNDEFINED" {
			environment.baseURI = ""
		}
	case "collation":
		if node.attr("default") == suiteTrue || node.attr("default") == "1" {
			environment.collation = node.attr(suiteURIAttribute)
		}
	case "decimal-format":
		return loadSuiteDecimalFormat(environment, node)
	case suiteSourceTag:
		return loadSuiteSource(ctx, root, base, resources, environment, node)
	case suiteResourceTag:
		return loadSuiteResource(root, base, resources, environment, node)
	case "collection":
		return loadSuiteCollection(ctx, root, base, resources, environment, node)
	case suiteStylesheetTag, suitePackageTag:
		return loadSuiteModule(root, base, environment, node)
	case suiteOutput:
		return loadSuiteOutput(base, environment, node)
	case suiteParam:
		return loadSuiteParameter(ctx, environment, node)
	case "context-item":
		environment.contextSpecified = true

		expression := node.attr(lexicon.AttrSelect)
		if expression == "" {
			expression = "()"
		}

		value, err := environment.query(ctx, expression, nil)
		if err != nil {
			return suiteHarness("context item: %w", err)
		}

		if value.Len() == 0 {
			environment.contextItem = transform.Value{}
			return nil
		}

		environment.contextItem, err = value.Single()

		return err
	case "schema":
		return loadSuiteSchema(root, base, resources, environment, node)
	case "description", "created", "modified":
	default:
		return suiteHarness("environment item %q is not implemented", node.XMLName.Local)
	}

	return nil
}

func loadSuiteModule(root, base string, environment *preparedSuiteEnvironment, node *suiteNode) error {
	if role := node.attr(suiteRoleAttribute); role != "" && role != suitePrincipal && role != suiteSecondary {
		return suiteHarness("unknown module role %q", role)
	}

	if node.attr(suiteRoleAttribute) != suiteSecondary {
		if environment.stylesheet.node != nil {
			return suiteHarness("multiple principal modules in an environment or invocation")
		}

		environment.stylesheet = suiteEnvironmentRef{node: node, base: base}
	}

	resourceNode := node
	if node.XMLName.Local == suitePackageTag && node.attr(suiteRoleAttribute) == suiteSecondary {
		// A package URI identifies a package, not a single source file. Distinct
		// versions have distinct retrieval/base URIs even when their name agrees.
		resourceNode = suiteRetrievalResource(node)
	}

	uri, err := registerSuiteResource(root, base, environment.resources, environment.baseURI, resourceNode)
	if err != nil || node.XMLName.Local != suitePackageTag || node.attr(suiteRoleAttribute) != suiteSecondary {
		return err
	}

	declaration, _, err := readSuiteReferencedNode(root, base, node)
	if err != nil {
		return suiteHarness("package metadata: %w", err)
	}

	name, version := suitePackageIdentity(node, declaration)
	environment.resources.packages = append(environment.resources.packages, suitePackage{name: name, version: version, uri: uri})

	return nil
}

func suitePackageIdentity(catalog, declaration *suiteNode) (string, string) {
	name, version := catalog.attr(lexicon.AttrName), catalog.attr("package-version")
	if name == "" {
		name = catalog.attr(suiteURIAttribute)
	}

	if declaration.XMLName == (xml.Name{Space: lexicon.NamespaceXSLT, Local: suitePackageTag}) {
		// The publisher runner registers sourceLocation, so the package's own
		// declaration supplies its identity. Catalog metadata does not rewrite it.
		// For computed shadow attributes, explicit catalog values remain discovery
		// hints; the compiler alone evaluates and validates the effective identity.
		shadowName, shadowVersion := false, false
		for _, attribute := range declaration.Attributes {
			shadowName = shadowName || attribute.Name == (xml.Name{Local: "_name"})
			shadowVersion = shadowVersion || attribute.Name == (xml.Name{Local: "_package-version"})
		}

		if !shadowName && declaration.attr(lexicon.AttrName) != "" {
			name = declaration.attr(lexicon.AttrName)
		}

		if !shadowVersion {
			version = declaration.attr("package-version")
		}
	}

	if version == "" {
		version = "1"
	}

	return name, version
}

// A package name or schema target namespace identifies its content, not the
// retrieval URI of one particular file. Preserve the distinct local resources.
func suiteRetrievalResource(node *suiteNode) *suiteNode {
	copyNode := *node
	copyNode.Attributes = slices.DeleteFunc(slices.Clone(node.Attributes), func(a xml.Attr) bool { return a.Name.Space == "" && a.Name.Local == suiteURIAttribute })

	return &copyNode
}

func loadSuiteSchema(root, base string, resources *suiteResourceResolver, environment *preparedSuiteEnvironment, node *suiteNode) error {
	if node.XMLName.Space != suiteXSLTNamespace {
		// QT3 imports the built-in functions namespace without a schema file
		// for untyped json-to-xml. This supplies no schema validation;
		// validate=true still reaches the evaluator's FOJS0004.
		if suiteBuiltinJSONSchema(node) {
			return nil
		}

		return suiteHarness("schema-bearing environment is not implemented by the Basic-profile harness")
	}

	switch node.attr(suiteRoleAttribute) {
	case "", "stylesheet-import", "source-reference", suiteSecondary:
	default:
		return suiteHarness("unknown schema role %q", node.attr(suiteRoleAttribute))
	}
	// Declaring an available schema does not require validation. A Basic
	// compiler must still diagnose import-schema/type requests itself. Source
	// validation remains explicit and is rejected by readSuiteSource.
	_, err := registerSuiteResource(root, base, resources, environment.baseURI, suiteRetrievalResource(node))

	return err
}

func suiteBuiltinJSONSchema(node *suiteNode) bool {
	return node.XMLName.Space == suiteQT3Namespace && node.attr(suiteRoleAttribute) == "import" && node.attr(suiteURIAttribute) == lexicon.NamespaceFn && node.attr(suiteFile) == ""
}

func loadSuiteOutput(base string, environment *preparedSuiteEnvironment, node *suiteNode) error {
	file, fileSpecified := "", false

	for _, attribute := range node.Attributes {
		if attribute.Name.Space == "" && !slices.Contains([]string{suiteFile, "serialize", "tree", "well-formed", "result-var"}, attribute.Name.Local) {
			return suiteHarness("unknown output property %q", attribute.Name.Local)
		}

		if attribute.Name.Space == "" && attribute.Name.Local == suiteFile {
			file, fileSpecified = attribute.Value, true
		}
	}

	for _, property := range []string{"serialize", "tree", "well-formed"} {
		if value := node.attr(property); value != "" && value != suiteYes && value != "no" {
			return suiteHarness("invalid output %s=%q", property, value)
		}
	}

	if fileSpecified {
		if file == "#absent" {
			environment.baseOutputURI = ""
		} else {
			location := node.baseURI
			if location == "" {
				location = suiteFileURI(base) + "/"
			}

			uri, err := resolveSuiteURI(location, file)
			if err != nil {
				return err
			}

			environment.baseOutputURI = uri
		}
	}

	environment.output = node

	return nil
}

func loadSuiteDecimalFormat(environment *preparedSuiteEnvironment, node *suiteNode) error {
	namespaces := maps.Clone(environment.namespaces)
	suiteNamespaceDeclarations(node, namespaces)

	name, err := suiteQName(node.attr(lexicon.AttrName), namespaces)
	if err != nil {
		return err
	}

	if environment.decimalFormats == nil {
		environment.decimalFormats = make(map[transform.Name]map[string]string)
	}

	properties := environment.decimalFormats[name]
	if properties == nil {
		properties = make(map[string]string)
		environment.decimalFormats[name] = properties
	}

	for _, attribute := range node.Attributes {
		if attribute.Name.Space != "" || attribute.Name.Local == lexicon.AttrName {
			continue
		}

		if previous, exists := properties[attribute.Name.Local]; exists && previous != attribute.Value {
			return suiteHarness("conflicting decimal-format property %q", attribute.Name.Local)
		}

		properties[attribute.Name.Local] = attribute.Value
	}

	return nil
}

func loadSuiteParameter(ctx context.Context, environment *preparedSuiteEnvironment, node *suiteNode) error {
	name, err := suiteQName(node.attr(lexicon.AttrName), suiteScopedNamespaces(environment, node))
	if err != nil {
		return err
	}

	value, err := suiteParameterValue(ctx, environment, node)
	if err != nil {
		return err
	}

	if static := node.attr("static"); static == suiteTrue || static == "1" || static == suiteYes {
		environment.staticParameters[name] = value
	} else {
		environment.variables[name] = value
	}

	return nil
}

func suiteParameterValue(ctx context.Context, environment *preparedSuiteEnvironment, node *suiteNode) (transform.Sequence, error) {
	scoped := *environment
	scoped.namespaces = suiteScopedNamespaces(environment, node)

	expression := node.attr(lexicon.AttrSelect)

	var bindings transform.Bindings

	if source := node.attr(suiteSourceTag); source != "" {
		if expression != "" {
			return transform.Sequence{}, suiteHarness("parameter specifies both select and source")
		}

		expression = "doc($parameterSource)"
		bindings = transform.Bindings{{Local: "parameterSource"}: transform.Values(transform.String(source))}
	}

	if expression == "" || len(node.Children) != 0 {
		return transform.Sequence{}, suiteHarness("parameter requires a select expression or source URI and no child content")
	}

	// A standalone XPath string literal is catalog data, already bounded
	// by the catalog file limit. Bind it without compiling it as a program.
	if literal, ok := suiteParameterStringLiteral(expression); ok {
		if err := ctx.Err(); err != nil {
			return transform.Sequence{}, err
		}

		return transform.Values(transform.String(literal)), nil
	}

	value, err := scoped.query(ctx, expression, bindings)
	if err != nil {
		return transform.Sequence{}, suiteHarness("parameter %s: %w", node.attr(lexicon.AttrName), err)
	}

	return value, nil
}

func suiteParameterStringLiteral(expression string) (string, bool) {
	expression = strings.Trim(expression, " \t\r\n")
	if len(expression) < 2 || (expression[0] != '\'' && expression[0] != '"') {
		return "", false
	}

	quote := expression[0]
	body := expression[1:]

	for at := 0; at < len(body); {
		end := strings.IndexByte(body[at:], quote)
		if end < 0 {
			break
		}

		at += end + 1
		if at == len(body) {
			return strings.ReplaceAll(body[:at-1], strings.Repeat(string(quote), 2), string(quote)), true
		}

		if body[at] != quote {
			break
		}

		at++
	}

	return "", false
}

func loadSuiteSource(ctx context.Context, root, base string, resources *suiteResourceResolver, environment *preparedSuiteEnvironment, node *suiteNode) error {
	streamPrincipal := environment.probeStreamedPrincipal && streamedPrincipalRequested(node)
	if err := checkSuiteSourceIssues(node, environment.xmlVersion == suiteVersion11, streamPrincipal, environment.allowStreamingFallback || environment.unstreamedControl && streamedPrincipalRequested(node)); err != nil {
		return err
	}

	if node.attr(suiteRoleAttribute) == "." && (resources.streamedPrincipalURI != "" || environment.principalStreamUnsupported || streamPrincipal && environment.document != nil) {
		return suiteHarness("a streamed principal input cannot be combined with another principal source")
	}

	if streamPrincipal {
		if !supportedStreamedPrincipal(node) || node.attr("validation") == suiteStrictValidation && !environment.hasSchema {
			environment.principalStreamUnsupported = true
			return nil
		}

		if content := node.child("content"); content != nil {
			resources.inlinePrincipal = &content.Text

			resources.streamedPrincipalURI = content.baseURI
			if resources.streamedPrincipalURI == "" {
				resources.streamedPrincipalURI = environment.baseURI
			}

			return nil
		}

		uri, err := registerSuiteResource(root, base, resources, environment.baseURI, node)
		if err != nil {
			return err
		}

		resources.streamedPrincipalURI = uri

		return registerSuiteSourceValidation(environment, uri, node.attr("validation"))
	}
	// Sources without a role only declare retrievable resources. Defer their
	// XML parse to doc()/document(), where the test can assert loading errors.
	if node.attr(suiteRoleAttribute) == "" && node.attr(suiteFile) != "" {
		uri, err := registerSuiteResource(root, base, resources, environment.baseURI, node)
		if err != nil {
			return err
		}

		return registerSuiteSourceValidation(environment, uri, node.attr("validation"))
	}

	if node.attr(suiteFile) == "" && node.child("content") == nil && node.attr(lexicon.AttrSelect) != "" {
		return loadSuiteSelectedSource(ctx, environment, node)
	}

	doc, uri, err := readSuiteSource(ctx, root, base, resources, environment, node)
	if err != nil {
		return err
	}

	return bindSuiteSource(ctx, environment, doc, uri, node)
}

func bindSuiteSource(ctx context.Context, environment *preparedSuiteEnvironment, doc *transform.Document, uri string, node *suiteNode) error {
	value, fragment, err := suiteSourceValue(ctx, environment, doc, uri, node)
	if err != nil {
		return err
	}

	role := node.attr(suiteRoleAttribute)
	if role == "." {
		environment.document = doc
		if fragment {
			environment.contextItem, environment.contextSpecified = value, true
		}

		if expression := node.attr(lexicon.AttrSelect); expression != "" {
			scoped := *environment

			scoped.contextItem = transform.Value{}
			if fragment {
				scoped.contextItem = value
			}

			scoped.namespaces = suiteScopedNamespaces(environment, node)

			selected, err := scoped.query(ctx, expression, nil)
			if err != nil {
				return suiteHarness("source selection: %w", err)
			}

			environment.contextItem, err = selected.Single()
			if err != nil {
				return suiteHarness("source selection must be a singleton: %w", err)
			}

			environment.contextSpecified = true
		}
	} else if after, ok := strings.CutPrefix(role, "$"); ok {
		name, err := suiteQName(after, suiteScopedNamespaces(environment, node))
		if err != nil {
			return err
		}

		environment.variables[name] = transform.Values(value)
	}

	return nil
}

// loadSuiteSelectedSource evaluates a source constructor once, without an
// implicit context document. Its selected node retains its owning document.
func loadSuiteSelectedSource(ctx context.Context, environment *preparedSuiteEnvironment, node *suiteNode) error {
	if node.attr(suiteRoleAttribute) != "." {
		return suiteHarness("a select-only source requires role=\".\"")
	}

	validation := node.attr("validation")
	if !environment.schemaAware && validation != "" && validation != suiteSkipValidation {
		return suiteHarness("source validation=%q requires unimplemented harness schema processing", validation)
	}

	scoped := *environment
	scoped.document = nil
	scoped.contextItem = transform.Value{}
	scoped.namespaces = suiteScopedNamespaces(environment, node)

	selected, err := scoped.query(ctx, node.attr(lexicon.AttrSelect), nil)
	if err != nil {
		return suiteHarness("source selection: %w", err)
	}

	value, err := selected.Single()
	if err != nil {
		return suiteHarness("source selection must be a singleton: %w", err)
	}

	environment.document = nil
	if selectedNode, ok := value.Node(); ok {
		environment.document = selectedNode.Document()
		if validation != "" && validation != suiteSkipValidation {
			if selectedNode.Kind() != "document" {
				return suiteHarness("source validation requires a selected document")
			}

			environment.document, err = validateSuiteSource(ctx, environment, environment.document, validation)
			if err != nil {
				return err
			}

			value = environment.document.Root()
		}
	} else if validation != "" && validation != suiteSkipValidation {
		return suiteHarness("source validation requires a selected document")
	}

	environment.contextItem, environment.contextSpecified = value, true

	return nil
}

func checkSuiteSourceIssues(node *suiteNode, allowXML11, principal, fallback bool) error {
	for _, issue := range suiteSourceIssues(node, allowXML11, principal) {
		if issue.Kind != suiteStreamingFeature || issue.Status != suiteNotApplicable || !principal && !fallback {
			return suiteHarness("%s", issue.Reason)
		}
	}

	return nil
}

func readSuiteSource(ctx context.Context, root, base string, resources *suiteResourceResolver, environment *preparedSuiteEnvironment, node *suiteNode) (*transform.Document, string, error) {
	if err := checkSuiteSourceIssues(node, environment.xmlVersion == suiteVersion11, false, environment.allowStreamingFallback || environment.unstreamedControl && streamedPrincipalRequested(node)); err != nil {
		return nil, "", err
	}

	validation := node.attr("validation")
	if !environment.schemaAware && validation != "" && validation != suiteSkipValidation {
		return nil, "", suiteHarness("source validation=%q requires unimplemented harness schema processing", validation)
	}

	var (
		doc       *transform.Document
		sourceURI string
	)

	if name := node.attr(suiteFile); name != "" {
		uri, err := registerSuiteResource(root, base, resources, environment.baseURI, node)
		if err != nil {
			return nil, "", err
		}

		sourceURI = uri

		uri, _, err = suiteRetrievalURI(uri)
		if err != nil {
			return nil, "", err
		}

		if err := registerSuiteSourceValidation(environment, uri, validation); err != nil {
			return nil, "", err
		}

		if cached := environment.documents[uri]; cached != nil {
			return cached, sourceURI, nil
		}

		result, err := environment.query(ctx, "doc($sourceURI)", transform.Bindings{{Local: "sourceURI"}: transform.Values(transform.String(uri))})
		if err != nil {
			return nil, "", suiteHarness("load source: %w", err)
		}

		doc, err = suiteParsedDocument(result)
		if err != nil {
			return nil, "", err
		}

		if environment.documents == nil {
			environment.documents = make(map[string]*transform.Document)
		}

		environment.documents[uri] = doc
	} else if content := node.child("content"); content != nil {
		// The publisher's c:parse-xml uses the content element's own base,
		// independently of the transformation's static base URI.
		scoped := *environment
		scoped.baseURI = content.baseURI

		result, err := scoped.query(ctx, "parse-xml($inlineSource)", transform.Bindings{{Local: "inlineSource"}: transform.Values(transform.String(content.Text))})
		if err != nil {
			return nil, "", suiteHarness("inline source: %w", err)
		}

		doc, err = suiteParsedDocument(result)
		if err != nil {
			return nil, "", err
		}

		doc, err = validateSuiteSource(ctx, environment, doc, validation)
		if err != nil {
			return nil, "", err
		}
	} else {
		return nil, "", suiteHarness("source requires file or textual content")
	}

	return doc, sourceURI, nil
}

func suiteParsedDocument(result transform.Sequence) (*transform.Document, error) {
	value, err := result.Single()
	if err != nil {
		return nil, suiteHarness("source must be a singleton document: %w", err)
	}

	native, ok := value.Node()
	if !ok {
		return nil, suiteHarness("source is not a document node")
	}

	return native.Document(), nil
}

func suiteSourceValue(ctx context.Context, environment *preparedSuiteEnvironment, doc *transform.Document, uri string, node *suiteNode) (transform.Value, bool, error) {
	_, fragment, err := suiteRetrievalURI(uri)
	if err != nil {
		return transform.Value{}, false, err
	}

	file, err := url.Parse(node.attr(suiteFile))
	if err != nil {
		return transform.Value{}, false, err
	}

	if fragment != "" && file.Fragment != "" && fragment != file.Fragment {
		return transform.Value{}, true, suiteHarness("conflicting source fragments %q and %q", fragment, file.Fragment)
	}

	if fragment == "" {
		fragment = file.Fragment
	}

	if fragment == "" {
		return doc.Root(), false, nil
	}
	// Catalog source fragments use shorthand XML IDs. More general XPointer
	// schemes are not silently replaced by the containing document.
	selected, err := environment.query(ctx, "if (string(Q{http://www.w3.org/2001/XMLSchema}NCName($fragment)) eq $fragment) then id($fragment, $document) else ()", transform.Bindings{{Local: "fragment"}: transform.Values(transform.String(fragment)), {Local: "document"}: transform.Values(doc.Root())})
	if err != nil {
		return transform.Value{}, true, suiteHarness("source fragment %q: %w", fragment, err)
	}

	value, err := selected.Single()
	if err != nil {
		return transform.Value{}, true, suiteHarness("source fragment %q must identify one element: %w", fragment, err)
	}

	return value, true, nil
}

func registerSuiteResource(root, base string, resources *suiteResourceResolver, staticBase string, node *suiteNode) (string, error) {
	file, err := url.Parse(node.attr(suiteFile))
	if err == nil && node.XMLName.Local == suiteResourceTag && (file.Scheme == lexicon.SchemeHTTP || file.Scheme == lexicon.SchemeHTTPS) && file.Host != "" && file.User == nil && file.Fragment == "" {
		return registerSuiteRemoteResource(resources, staticBase, node, file.String())
	}

	if err != nil || file.IsAbs() || file.Host != "" || file.User != nil || file.RawQuery != "" || file.ForceQuery {
		return "", suiteHarness("invalid local resource reference %q", node.attr(suiteFile))
	}

	path, err := suiteLocalReferencePath(root, base, node, file)
	if err != nil {
		return "", err
	}

	relative, err := filepath.Rel(root, path)
	if err != nil {
		return "", err
	}

	checkout, err := os.OpenRoot(root)
	if err != nil {
		return "", err
	}

	info, statErr := checkout.Stat(relative)
	if err := errors.Join(statErr, checkout.Close()); err != nil {
		return "", err
	}

	if !info.Mode().IsRegular() {
		return "", suiteHarness("a resource must be a regular file")
	}

	uri := node.attr(suiteURIAttribute)
	if uri == "" {
		uri = suiteFileURI(path)
		if file.Fragment != "" {
			uri += "#" + file.EscapedFragment()
		}
	}

	resolved, err := resolveSuiteURI(staticBase, uri)
	if err != nil {
		return "", err
	}

	retrieval, _, err := suiteRetrievalURI(resolved)
	if err != nil {
		return "", err
	}

	if previous, exists := resources.resources[retrieval]; exists && previous != path {
		return "", suiteHarness("conflicting resource URI %q", resolved)
	}

	if _, exists := resources.unavailable[retrieval]; exists {
		return "", suiteHarness("conflicting resource URI %q", resolved)
	}

	resources.resources[retrieval] = path

	return resolved, nil
}

// The catalog may declare shared remote resources that a test never reads.
// Record their unavailability lazily; declarations do not authorize network I/O.
func registerSuiteRemoteResource(resources *suiteResourceResolver, staticBase string, node *suiteNode, file string) (string, error) {
	uri := node.attr(suiteURIAttribute)
	if uri == "" {
		uri = file
	}

	resolved, err := resolveSuiteURI(staticBase, uri)
	if err != nil {
		return "", err
	}

	retrieval, _, err := suiteRetrievalURI(resolved)
	if err != nil {
		return "", err
	}

	if _, exists := resources.resources[retrieval]; exists {
		return "", suiteHarness("conflicting resource URI %q", resolved)
	}

	if previous, exists := resources.unavailable[retrieval]; exists && previous != file {
		return "", suiteHarness("conflicting resource URI %q", resolved)
	}

	if resources.unavailable == nil {
		resources.unavailable = make(map[string]string)
	}

	resources.unavailable[retrieval] = file

	return resolved, nil
}

func suiteRetrievalURI(uri string) (string, string, error) {
	parsed, err := url.Parse(uri)
	if err != nil {
		return "", "", err
	}

	fragment := parsed.Fragment
	parsed.Fragment, parsed.RawFragment = "", ""

	return parsed.String(), fragment, nil
}

func resolveSuiteURI(base, uri string) (string, error) {
	parsed, err := url.Parse(uri)
	if err != nil {
		return "", err
	}

	if !parsed.IsAbs() {
		baseURI, err := url.Parse(base)
		if err != nil || !baseURI.IsAbs() {
			return "", suiteHarness("relative resource URI requires an absolute static base URI")
		}

		parsed = tree.ResolveURIReference(baseURI, parsed)
	}

	return parsed.String(), nil
}

func loadSuiteResource(root, base string, resources *suiteResourceResolver, environment *preparedSuiteEnvironment, node *suiteNode) error {
	_, err := registerSuiteTextResource(root, base, resources, environment, node)
	return err
}

func registerSuiteTextResource(root, base string, resources *suiteResourceResolver, environment *preparedSuiteEnvironment, node *suiteNode) (string, error) {
	uri, err := registerSuiteResource(root, base, resources, environment.baseURI, node)
	if err != nil {
		return "", err
	}

	contentType := node.attr("media-type")
	if encoding := node.attr("encoding"); encoding != "" {
		if contentType == "" {
			contentType = "text/plain"
		}

		mediaType, parameters, err := mime.ParseMediaType(contentType)
		if err != nil {
			return "", suiteHarness("resource media type: %w", err)
		}

		parameters["charset"] = encoding
		contentType = mime.FormatMediaType(mediaType, parameters)
	}

	if resources.mediaTypes == nil {
		resources.mediaTypes = make(map[string]string)
	}

	if previous, exists := resources.mediaTypes[uri]; exists && previous != contentType {
		return "", suiteHarness("conflicting resource media type for %q", uri)
	}

	resources.mediaTypes[uri] = contentType

	return uri, nil
}

func loadSuiteCollection(ctx context.Context, root, base string, resources *suiteResourceResolver, environment *preparedSuiteEnvironment, node *suiteNode) error {
	uri := node.attr(suiteURIAttribute)
	if uri != "" {
		resolved, err := resolveSuiteURI(environment.baseURI, uri)
		if err != nil {
			return err
		}

		uri = resolved
	}

	var (
		items []transform.Value
		uris  []string
	)

	for _, child := range node.Children {
		switch child.XMLName.Local {
		case suiteSourceTag:
			doc, memberURI, err := readSuiteSource(ctx, root, base, resources, environment, child)
			if err != nil {
				return err
			}

			value, _, err := suiteSourceValue(ctx, environment, doc, memberURI, child)
			if err != nil {
				return err
			}

			items = append(items, value)
			if memberURI != "" {
				uris = append(uris, memberURI)
			}
		case "query":
			scoped := *environment
			scoped.namespaces = suiteScopedNamespaces(environment, child)

			values, err := scoped.query(ctx, child.Text, nil)
			if err != nil {
				return suiteHarness("collection query: %w", err)
			}

			for index := range values.Len() {
				value, _ := values.At(index)
				items = append(items, value)
			}
		case suiteResourceTag:
			// Catalog resourceType describes a file read as text. Use the same
			// typed reader, decoder and budgets as standalone unparsed-text().
			memberURI, err := registerSuiteTextResource(root, base, resources, environment, child)
			if err != nil {
				return err
			}

			values, err := environment.query(ctx, "unparsed-text($collectionResource)", transform.Bindings{{Local: "collectionResource"}: transform.Values(transform.String(memberURI))})
			if err != nil {
				return suiteHarness("collection resource: %w", err)
			}

			value, err := values.Single()
			if err != nil {
				return suiteHarness("collection text resource must be a singleton: %w", err)
			}

			items = append(items, value)
			uris = append(uris, memberURI)
		default:
			return suiteHarness("collection item %q is not implemented", child.XMLName.Local)
		}
	}

	resources.collections[uri] = transform.Values(items...)
	resources.uriCollections[uri] = uris

	return nil
}

func suiteFileURI(path string) string {
	path = filepath.ToSlash(path)
	if filepath.VolumeName(path) != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	return (&url.URL{Scheme: suiteFile, Path: path}).String()
}

// Local Windows drive paths use a leading slash in a file URI, but not on disk.
func suiteFileURIPath(path string) string {
	if filepath.Separator == '\\' && len(path) >= 4 && path[0] == '/' && path[2] == ':' && path[3] == '/' {
		path = path[1:]
	}

	return filepath.FromSlash(path)
}

func suiteNamespaceDeclarations(node *suiteNode, namespaces map[string]string) {
	if node == nil {
		return
	}

	maps.Copy(namespaces, node.namespaces)

	for _, attribute := range node.Attributes {
		if attribute.Name.Space == lexicon.PrefixXMLNS {
			namespaces[attribute.Name.Local] = attribute.Value
		}
	}
}

func suiteQName(lexical string, namespaces map[string]string) (transform.Name, error) {
	if strings.HasPrefix(lexical, lexicon.EQNamePrefix) {
		space, local, ok := strings.Cut(lexical[2:], "}")
		if !ok || local == "" {
			return transform.Name{}, suiteHarness("invalid EQName %q", lexical)
		}

		return transform.Name{Space: space, Local: local}, nil
	}

	prefix, local, prefixed := strings.Cut(lexical, ":")
	if !prefixed {
		return transform.Name{Local: lexical}, nil
	}

	space, ok := namespaces[prefix]
	if !ok {
		return transform.Name{}, suiteHarness("unbound catalog QName %q", lexical)
	}

	return transform.Name{Space: space, Local: local}, nil
}

func suiteDynamicContext(currentTime time.Time, language string) transform.DynamicContext {
	if currentTime.IsZero() {
		currentTime, _ = time.Parse(time.RFC3339Nano, suiteDefaultCurrentTime)
	}

	if language == "" {
		language = suiteDefaultLanguage
	}

	return transform.DynamicContext{CurrentTime: currentTime, ImplicitTimezone: time.UTC, DefaultLanguage: language}
}

func (r *suiteResourceResolver) bindAvailableDocuments(item suiteCase) {
	// A snapshot alone never grants access. Bind only the exact URLs declared
	// by this test or its set, without inferring aliases between HTTP and HTTPS.
	for _, scope := range []*suiteNode{item.setNode, item.node} {
		for _, dep := range suiteNodeDependencies(scope) {
			m := suiteDependencyMatcherFor(dep)
			if m.Kind != suiteAvailableDocuments || m.Satisfied == suiteFalse || m.Satisfied == "0" {
				continue
			}

			if _, ok := r.snapshots[m.Value]; ok {
				if r.unavailable == nil {
					r.unavailable = make(map[string]string)
				}

				r.unavailable[m.Value] = m.Value
			}
		}
	}
}
