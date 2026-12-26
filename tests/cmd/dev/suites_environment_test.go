package main

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/transform"
)

func TestSuiteStreamingSourceDocumentApplicability(t *testing.T) {
	t.Parallel()

	options := suiteOptions{kind: suiteXSLT, version: suiteVersion30, streamingSourceDocuments: true}
	for _, name := range []string{"source-document", "merge"} {
		set, _, err := decodeSuiteNode([]byte(`<test-set name="`+name+`">
			<test-case name="test"><dependency type="feature" value="streaming"/></test-case>
		</test-set>`), filepath.Join(t.TempDir(), "set.xml"))
		if err != nil {
			t.Fatal(err)
		}
		item := suiteCase{setNode: set, node: set.child("test-case")}
		status, reason := suiteApplicability(options, item)
		if name == "source-document" && (status != "" || !suiteRequiresStreamedDocuments(item)) {
			t.Errorf("bounded source probe: status=%q reason=%q", status, reason)
		}
		if name == "merge" && (status != suiteNotApplicable || suiteRequiresStreamedDocuments(item)) {
			t.Errorf("broader streaming case: status=%q reason=%q", status, reason)
		}
	}
}

func TestSuiteSourceDocumentControlUsesOrdinaryExecution(t *testing.T) {
	t.Parallel()

	const source = `<test-set name="source-document">
		<dependency type="feature" value="streaming"/>
		<test-case name="non-stream-010"><environment ref="non-stream-A"/></test-case>
	</test-set>`
	set, _, err := decodeSuiteNode([]byte(source), filepath.Join(t.TempDir(), "set.xml"))
	if err != nil {
		t.Fatal(err)
	}

	item := suiteCase{setNode: set, node: set.child("test-case")}
	options := suiteOptions{kind: suiteXSLT, version: suiteVersion30, streamingSourceDocuments: true}
	if status, reason := suiteApplicability(options, item); status != "" {
		t.Fatalf("control is excluded: %s (%s)", status, reason)
	}
	if suiteRequiresStreamedDocuments(item) {
		t.Fatal("control requires streamed execution")
	}
}

func TestSuiteStreamedPrincipalSourceIsDeferredAndReopenable(t *testing.T) {
	t.Parallel()

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	const raw = "<r bad=unquoted/>"
	const mediaType = "application/xml; charset=UTF-8"
	writeFixture(t, root, "source.xml", raw)

	const setXML = `<test-set name="source-document">
		<dependency type="feature" value="streaming"/>
		<test-case name="test"><environment>
			<source role="." file="source.xml" streaming="true"/>
			<resource file="source.xml" uri="source.xml" media-type="` + mediaType + `"/>
		</environment></test-case>
	</test-set>`
	set, _, err := decodeSuiteNode([]byte(setXML), filepath.Join(root, "set.xml"))
	if err != nil {
		t.Fatal(err)
	}

	item := suiteCase{base: root, setNode: set, node: set.child("test-case")}
	options := suiteOptions{kind: suiteXSLT, directory: root, version: suiteVersion30}
	if status, _ := suiteApplicability(options, item); status != suiteNotApplicable {
		t.Fatalf("ordinary profile returned %q", status)
	}

	options.streamingSourceDocuments = true
	if status, reason := suiteApplicability(options, item); status != "" {
		t.Fatalf("stream probe is excluded: %s (%s)", status, reason)
	}

	environment, err := prepareSuiteEnvironment(t.Context(), options, item)
	if err != nil {
		t.Fatalf("source was read before execution: %v", err)
	}

	uri := suiteFileURI(filepath.Join(root, "source.xml"))
	if environment.document != nil || environment.contextSpecified || environment.streamedPrincipalURI() != uri {
		t.Fatalf("streamed principal source %q was materialized or registered incorrectly", environment.streamedPrincipalURI())
	}

	for range 2 {
		reader, err := environment.resources.Resolve(t.Context(), uri)
		if err != nil {
			t.Fatal(err)
		}

		data, err := io.ReadAll(reader)
		if err := errors.Join(err, reader.Close()); err != nil {
			t.Fatal(err)
		}

		if string(data) != raw {
			t.Fatalf("streamed resource %q, want %q", data, raw)
		}

		media, ok := reader.(interface{ MediaType() string })
		if !ok || media.MediaType() != mediaType {
			t.Fatalf("streamed resource reader %T lost the declared media type %q", reader, mediaType)
		}
	}
}

func TestSuiteExecutesStreamedPrincipalAndSecondarySource(t *testing.T) {
	t.Parallel()

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	writeFixture(t, root, "source.xml", `<r><group id="one"/><group id="two"/></r>`)
	writeFixture(t, root, "style.xsl", `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:mode streamable="yes"/>
		<xsl:template match="/">
			<out>
				<xsl:for-each select="/r/group">
					<xsl:variable name="id" select="string(@id)"/>
					<xsl:source-document href="source.xml" streamable="yes">
						<item id="{$id}" n="{count(/r/group[@id=$id])}"/>
					</xsl:source-document>
				</xsl:for-each>
			</out>
		</xsl:template>
	</xsl:stylesheet>`)

	const setXML = `<test-set name="source-document">
		<dependency type="feature" value="streaming"/>
		<test-case name="test">
			<environment><source role="." file="source.xml" streaming="true"/></environment>
			<test><stylesheet file="style.xsl"/></test>
			<result><assert-xml><![CDATA[<out><item id="one" n="1"/><item id="two" n="1"/></out>]]></assert-xml></result>
		</test-case>
	</test-set>`
	set, _, err := decodeSuiteNode([]byte(setXML), filepath.Join(root, "set.xml"))
	if err != nil {
		t.Fatal(err)
	}

	options := suiteOptions{kind: suiteXSLT, directory: root, version: suiteVersion30, timeout: 5 * time.Second, streamingSourceDocuments: true}
	item := suiteCase{base: root, setNode: set, node: set.child("test-case")}
	outcome := executeSuiteCase(t.Context(), options, item, suiteOutcome{Name: "test"})
	if outcome.Status != suitePassed || !outcome.StreamedPrincipal || !outcome.StreamedSourceDocument {
		t.Fatalf("streamed principal and repeated source outcome = %+v", outcome)
	}
}

func TestSuiteStreamingDiagnosticSelection(t *testing.T) {
	t.Parallel()

	const fixture = `<test-set name="mode">
		<test-case name="principal"><environment><source role="." file="input.xml" streaming="true"/></environment></test-case>
		<test-case name="negative"><dependency type="feature" value="streaming" satisfied="false"/></test-case>
		<test-case name="other"><dependency type="feature" value="streaming"/><dependency type="xsd-version" value="1.1"/></test-case>
	</test-set>`
	set, _, err := decodeSuiteNode([]byte(fixture), filepath.Join(t.TempDir(), "set.xml"))
	if err != nil {
		t.Fatal(err)
	}

	options := suiteOptions{kind: suiteXSLT, version: suiteVersion30, streamingDiagnostics: true}
	for _, node := range set.children("test-case") {
		item := suiteCase{setNode: set, node: node}
		outcome := suiteOutcome{Name: node.attr("name")}
		run := prepareSuiteCase(options, item, &outcome)

		switch outcome.Name {
		case "principal":
			if !run || outcome.Streaming == nil || len(outcome.Streaming.Dependencies) != 1 || outcome.Streaming.Dependencies[0].Scope != suiteSourceTag {
				t.Errorf("principal-only dependency: run=%t, outcome=%+v", run, outcome)
			}
		case "negative":
			if run || outcome.Status != suiteSkipped || outcome.Streaming != nil {
				t.Errorf("negative dependency: run=%t, outcome=%+v", run, outcome)
			}
		case "other":
			if run || outcome.Status != suiteNotApplicable || len(outcome.ApplicabilityIssues) != 1 || outcome.ApplicabilityIssues[0].Kind != "xsd-version" {
				t.Errorf("independent dependency: run=%t, outcome=%+v", run, outcome)
			}
		}
	}
}

func TestSuiteStreamingDiagnosticEvidence(t *testing.T) {
	t.Parallel()

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	writeFixture(t, root, "input.xml", `<r><i>body</i></r>`)
	writeFixture(t, root, "style.xsl", `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:mode streamable="yes"/>
		<xsl:template match="/"><out><xsl:for-each select="/r/i"><xsl:value-of select="."/></xsl:for-each></out></xsl:template>
		<xsl:template name="start"><out>body</out></xsl:template>
		<xsl:template name="merge-error">
			<xsl:merge>
				<xsl:merge-source for-each-source="'input.xml'" select="/r/i" streamable="yes">
					<xsl:merge-key select="'key'"/>
				</xsl:merge-source>
				<xsl:merge-action><out n="{last()}"/></xsl:merge-action>
			</xsl:merge>
		</xsl:template>
		<xsl:template name="context-error"><out n="{last()}"/></xsl:template>
	</xsl:stylesheet>`)
	const fixture = `<test-set name="mode">
		<test-case name="principal">
			<environment><source role="." file="input.xml" streaming="true"/></environment>
			<test><stylesheet file="style.xsl"/></test>
			<result><assert-xml>&lt;out>body&lt;/out></assert-xml></result>
		</test-case>
		<test-case name="unverified">
			<dependency type="feature" value="streaming"/>
			<test><stylesheet file="style.xsl"/><initial-template name="start"/></test>
			<result><assert-xml>&lt;out>body&lt;/out></assert-xml></result>
		</test-case>
		<test-case name="fallback">
			<dependency type="feature" value="streaming-fallback"/>
			<test><stylesheet file="style.xsl"/><initial-template name="start"/></test>
			<result><assert-xml>&lt;out>body&lt;/out></assert-xml></result>
		</test-case>
		<test-case name="both">
			<dependency type="feature" value="streaming"/>
			<dependency type="feature" value="streaming-fallback"/>
			<environment><source role="." file="input.xml" streaming="true"/></environment>
			<test><stylesheet file="style.xsl"/></test>
			<result><assert-xml>&lt;out>body&lt;/out></assert-xml></result>
		</test-case>
		<test-case name="merge-error">
			<dependency type="feature" value="streaming"/>
			<environment><source role="." file="input.xml" streaming="true"/></environment>
			<test><stylesheet file="style.xsl"/><initial-template name="merge-error"/></test>
			<result><error code="XPDY0002"/></result>
		</test-case>
		<test-case name="context-error">
			<dependency type="feature" value="streaming"/>
			<environment><source role="." file="input.xml" streaming="true"/></environment>
			<test><stylesheet file="style.xsl"/><initial-template name="context-error"/></test>
			<result><error code="XPDY0002"/></result>
		</test-case>
	</test-set>`
	set, _, err := decodeSuiteNode([]byte(fixture), filepath.Join(root, "set.xml"))
	if err != nil {
		t.Fatal(err)
	}

	options := suiteOptions{kind: suiteXSLT, directory: root, version: suiteVersion30, timeout: 5 * time.Second, streamingDiagnostics: true}
	for i, want := range []struct {
		status, invocation, execution, disposition string
		principal, secondary                       bool
	}{
		{suitePassed, suitePrincipal, "completed", "stream-verified", true, false},
		{suiteStreamingUnavailable, "guarded", "completed", "no-stream-evidence", false, false},
		{suitePassed, "fallback", "completed", "fallback", false, false},
		{suitePassed, suitePrincipal, "completed", "stream-verified", true, false},
		{suitePassed, "guarded-named-template", "errored", "stream-verified", false, true},
		{suiteStreamingUnavailable, "guarded-named-template", "unavailable", "named-template-context-error", false, false},
	} {
		node := set.children("test-case")[i]
		item := suiteCase{base: root, setNode: set, node: node}
		got := executeSuiteCase(t.Context(), options, item, suiteOutcome{Name: node.attr("name")})
		diagnostic := got.Streaming
		if got.Status != want.status || diagnostic == nil || diagnostic.Compilation != "passed" ||
			diagnostic.FallbackPassed != (got.Name == "both") ||
			diagnostic.Invocation != want.invocation || diagnostic.Execution != want.execution ||
			diagnostic.Disposition != want.disposition ||
			got.StreamedPrincipal != want.principal || got.StreamedSourceDocument != want.secondary {
			t.Errorf("%s: outcome=%+v diagnostic=%+v", got.Name, got, diagnostic)
		}
	}
}

func TestSuiteStreamingDispositionForReviewedCatalogCases(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		set, name, revision, code, disposition, status string
	}{
		{"system-property", "system-property-012", suiteStreamingCatalogPin, "", "grounded-control", suitePassed},
		{"mode", "mode-0002", suiteStreamingCatalogPin, "", "grounded-control", suitePassed},
		{"mode", "mode-0002", "other", "", "no-stream-evidence", suiteStreamingUnavailable},
		{"streamable", "streamable-099", suiteStreamingCatalogPin, "", "grounded-resource", suiteStreamingUnavailable},
		{"si-element", "si-element-117", suiteStreamingCatalogPin, "XTTE1540", "matched-error-without-stream", suiteStreamingUnavailable},
		{"merge", "merge-075", suiteStreamingCatalogPin, "XTDE2210", "preflight-error", suitePassed},
		{"merge", "merge-075", "other", "XTDE2210", "matched-error-without-stream", suiteStreamingUnavailable},
		{"merge", "merge-075", suiteStreamingCatalogPin, "XTDE2220", "matched-error-without-stream", suiteStreamingUnavailable},
	} {
		outcome := suiteOutcome{Set: test.set, Name: test.name, Status: suitePassed, Streaming: &suiteStreamingDiagnostic{
			Invocation: "guarded", ExecutionErrorCode: test.code,
		}}

		markUnverifiedSuiteStreaming(test.revision, &outcome)
		if outcome.Status != test.status || outcome.Streaming.Disposition != test.disposition {
			t.Errorf("%s at %s: got %s (%s), want %s (%s)",
				test.name, test.revision, outcome.Status, outcome.Streaming.Disposition, test.status, test.disposition)
		}
	}
}

func TestSuiteApplicabilityCorrectionRequiresBothExactDependencies(t *testing.T) {
	t.Parallel()

	const inherited = `<dependency type="feature" value="fn-load-xquery-module" satisfied="true"/>`
	const local = `<dependency type="feature" value="fn-load-xquery-module" satisfied="false"/>`
	const unrelated = `<dependency type="feature" value="higherOrderFunctions"/>`

	correction := suiteApplicabilityCorrection{
		Inherited: suiteDependencyMatcher{Kind: "feature", Value: "fn-load-xquery-module", Satisfied: "true"},
		Local:     suiteDependencyMatcher{Kind: "feature", Value: "fn-load-xquery-module", Satisfied: "false"},
	}

	for _, tt := range []struct {
		name        string
		set, branch string
		matches     bool
	}{
		{"exact", inherited, local, true},
		{"missing inherited", unrelated, local, false},
		{"missing local", inherited, unrelated, false},
		{"duplicate inherited", inherited + inherited, local, false},
		{"duplicate local", inherited, local + local, false},
		{"different inherited polarity spelling", strings.ReplaceAll(inherited, `"true"`, `"1"`), local, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			contents := `<test-set>` + unrelated + tt.set + `<test-case name="test">` + tt.branch + `</test-case></test-set>`
			set, _, err := decodeSuiteNode([]byte(contents), filepath.Join(t.TempDir(), "set.xml"))
			if err != nil {
				t.Fatal(err)
			}

			item := suiteCase{file: "set.xml", setNode: set, node: set.child("test-case")}
			removed, err := correction.inheritedDependency(item)
			if !tt.matches {
				if err == nil || removed != nil {
					t.Fatalf("matched a stale dependency: %v, %v", removed, err)
				}
				return
			}

			if err != nil || removed != set.children("dependency")[1] || len(item.node.children("dependency")) != 1 {
				t.Fatalf("removed %v instead of just the exact inherited dependency: %v", removed, err)
			}
		})
	}
}

func TestSuiteApplicabilityCorrectionManifest(t *testing.T) {
	t.Parallel()

	entry := suiteApplicabilityCorrection{
		Suite:     suiteXSLT,
		File:      "tests/attr/package-version/set.xml",
		Name:      "package-version-912a",
		Reason:    "Case tests the rejection of packages in XSLT 2.0.",
		Inherited: suiteDependencyMatcher{Kind: "spec", Value: "XSLT30+"},
		Local:     suiteDependencyMatcher{Kind: "spec", Value: "XSLT20"},
	}
	overlap := entry
	overlap.Local.Value = "XSLT30"
	escape := entry
	escape.File = "../collection.xml"

	for _, tt := range []struct {
		name       string
		revision   string
		entries    []suiteApplicabilityCorrection
		diagnostic string
	}{
		{"exact", "pinned", []suiteApplicabilityCorrection{entry}, ""},
		{"pin mismatch", "other", []suiteApplicabilityCorrection{entry}, "publisher revision"},
		{"duplicate case", "pinned", []suiteApplicabilityCorrection{entry, entry}, "duplicate"},
		{"overlapping specifications", "pinned", []suiteApplicabilityCorrection{overlap}, "conflicting"},
		{"escaping path", "pinned", []suiteApplicabilityCorrection{escape}, "relative catalog file"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}

			data, err := json.Marshal(suiteApplicabilityCorrectionFile{Revisions: map[string]string{suiteXSLT: "pinned"}, Corrections: tt.entries})
			if err != nil {
				t.Fatal(err)
			}

			writeFixture(t, root, suiteApplicabilityCorrectionsPath, string(data))
			corrections, err := loadSuiteApplicabilityCorrections(root, suiteXSLT, suitePin{Revision: tt.revision})
			if tt.diagnostic != "" {
				if err == nil || !strings.Contains(err.Error(), tt.diagnostic) {
					t.Fatalf("manifest error %v, want %q", err, tt.diagnostic)
				}
				return
			}

			key := suiteExpectationKey{file: entry.File, name: entry.Name}
			if err != nil || len(corrections.digest) != 64 || len(corrections.cases) != 1 || corrections.cases[key] != entry {
				t.Fatalf("unexpected loaded manifest: %#v, %v", corrections, err)
			}
		})
	}
}

func TestSuiteParameterStringLiteral(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		expression string
		want       string
		literal    bool
	}{
		{expression: " \t''\n", literal: true},
		{expression: `'l''été "chaud"'`, want: `l'été "chaud"`, literal: true},
		{expression: `"a""b"`, want: `a"b`, literal: true},
		{expression: `'a' || 'b'`},
		{expression: `'a''`},
		{expression: `'a' (: comment :)`},
	} {
		got, ok := suiteParameterStringLiteral(test.expression)
		if got != test.want || ok != test.literal {
			t.Errorf("%q: literal = (%q, %t), want (%q, %t)", test.expression, got, ok, test.want, test.literal)
		}
	}

	engine, err := transform.NewEngine(transform.Config{Limits: transform.Limits{MaxProgramBytes: 32}})
	if err != nil {
		t.Fatal(err)
	}

	literal := strings.Repeat("é", 64)
	node := &suiteNode{Attributes: []xml.Attr{{Name: xml.Name{Local: lexicon.AttrSelect}, Value: "'" + literal + "'"}}}
	got, err := suiteParameterValue(t.Context(), &preparedSuiteEnvironment{engine: engine}, node)
	if err != nil || got.Len() != 1 {
		t.Fatalf("catalog parameter = %v, %v", got, err)
	}

	item, _ := got.At(0)
	actual, err := item.Text()
	if err != nil || actual != literal {
		t.Fatalf("catalog parameter text = %q, %v", actual, err)
	}
}

func TestSuiteDependencyDistinguishesUnsupportedFromUnknown(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, kind, value string
		options           suiteOptions
		supported, known  bool
	}{
		{name: "year_zero_xsd10", kind: "year_component_values", value: "support year zero", known: true},
		{name: "year_zero_xsd11", kind: "year_component_values", value: "support year zero", options: suiteOptions{xsdVersion: "1.1"}, supported: true, known: true},
		{name: "negative_year", kind: "year_component_values", value: "support negative year", supported: true, known: true},
		{name: "unknown_year_dependency", kind: "year_component_values", value: "unspecified"},
		{name: "xslt_assertions_enabled", kind: "enable_assertions", value: "true", options: suiteOptions{xsltAssertions: true}, supported: true, known: true},
		{name: "xslt_assertions_disabled", kind: "enable_assertions", value: "true", known: true},
		{name: "known_unsupported_numbering", kind: "combinations_for_numbering", value: "GREEK SMALL LETTER ALPHA (TRADITIONAL)", known: true},
		{name: "known_supported_numbering", kind: "combinations_for_numbering", value: "GREEK SMALL LETTER ALPHA (ALPHABETIC)", supported: true, known: true},
		{name: "unknown_numbering", kind: "combinations_for_numbering", value: "not a catalog designation"},
		{name: "default_html_version", kind: "default_html_version", value: "5", supported: true, known: true},
		{name: "default_output_encoding", kind: "default_output_encoding", value: "UTF-8", supported: true, known: true},
		{name: "default_calendar", kind: "default_calendar_in_date_formatting_functions", value: "AD", supported: true, known: true},
		{name: "nondefault_calendar", kind: "default_calendar_in_date_formatting_functions", value: "ISO", known: true},
		{name: "default_language", kind: "default-language", value: "fr-CA", options: suiteOptions{language: "fr-CA"}, supported: true, known: true},
		{name: "default_numbering_language_stays_english", kind: "default_language_for_numbering", value: "en", options: suiteOptions{language: "de"}, supported: true, known: true},
		{name: "numbering_language", kind: "languages_for_numbering", value: "de", options: suiteOptions{language: "de"}, supported: true, known: true},
		{name: "default_context_locale_is_not_a_formatter", kind: suiteLanguage, value: "fr-CA", options: suiteOptions{language: "fr-CA"}, known: true},
		{name: "cldr_spellout_german", kind: suiteDependencyFeature, value: "fn-format-integer-CLDR", options: suiteOptions{language: "de"}, supported: true, known: true},
		{name: "cldr_spellout_baseline", kind: suiteDependencyFeature, value: "fn-format-integer-CLDR", known: true},
		{name: "cldr_ordinal_italian", kind: "ordinal_scheme_name", value: "CLDR", options: suiteOptions{language: "it"}, supported: true, known: true},
		{name: "inflected_ordinal_german", kind: "ordinal_scheme_name", value: "inflection", options: suiteOptions{language: "de"}, supported: true, known: true},
		{name: "inflection_not_advertised_for_italian", kind: "ordinal_scheme_name", value: "inflection", options: suiteOptions{language: "it"}, known: true},
		{name: "xml10_edition_alternate", kind: "xml-version", value: "1.0:5+ 1.1", supported: true, known: true},
		{name: "xml11_edition_alternate", kind: "xml-version", value: "1.0:5+ 1.1", options: suiteOptions{xmlVersion: suiteVersion11}, supported: true, known: true},
		{name: "xml11_excludes_xml10", kind: "xml-version", value: "1.0", options: suiteOptions{xmlVersion: suiteVersion11}, known: true},
		{name: "xml10_excludes_older_editions", kind: "xml-version", value: "1.0:4-", known: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			supported, known := suiteDependency(tc.options, tc.kind, tc.value)
			if supported != tc.supported || known != tc.known {
				t.Errorf("suiteDependency(%q, %q) = (%t, %t), want (%t, %t)", tc.kind, tc.value, supported, known, tc.supported, tc.known)
			}
		})
	}
}

func TestSuiteLanguageMatchesExactVersionOrMinimum(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, suite, version, required string
		want                           bool
	}{
		{"exact_xpath_version", "qt3", "3.1", "XP31", true},
		{"different_exact_xpath_version", "qt3", "3.1", "XP30", false},
		{"xpath_minimum", "qt3", "3.1", "XP30+", true},
		{"below_xpath_minimum", "qt3", "2.0", "XP30+", false},
		{"xslt_alternative", "xslt30", "3.0", "XP30 XSLT20+", true},
		{"xslt_ignores_xpath_version", "xslt30", "3.0", "XP30 XSLT20", false},
		{"malformed_version", "qt3", "3.1", "XPthree+", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			options := suiteOptions{kind: tc.suite, version: tc.version}
			if got := suiteLanguageMatches(options, tc.required); got != tc.want {
				t.Errorf("suiteLanguageMatches(%s %s, %q) = %t, want %t", tc.suite, tc.version, tc.required, got, tc.want)
			}
		})
	}
}

func TestSuiteSchemaTypedSources(t *testing.T) {
	t.Parallel()

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	writeFixture(t, root, "schemas/numbers.xsd", `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:numbers">
		<xs:include schemaLocation="declarations.xsd"/>
	</xs:schema>`)
	writeFixture(t, root, "schemas/more-numbers.xsd", `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:numbers">
		<xs:element name="decimal" type="xs:decimal"/>
	</xs:schema>`)
	writeFixture(t, root, "schemas/types.dtd", `<!ENTITY numberType "xs:integer">`)
	writeFixture(t, root, "schemas/declarations.xsd", `<?xml version="1.0" encoding="iso-8859-1"?>
	<!DOCTYPE xs:schema SYSTEM "types.dtd">
	<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:annotation><xs:documentation>num`+"\xe9"+`ro</xs:documentation></xs:annotation>
		<xs:element name="number" type="&numberType;"/>
	</xs:schema>`)
	writeFixture(t, root, "schemas/dates.xsd", `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:dates" elementFormDefault="qualified">
		<xs:element name="date" type="xs:date"/>
		<xs:element name="group"><xs:complexType>
			<xs:sequence>
				<xs:element name="optional" type="xs:integer" nillable="true"/>
				<xs:element name="reference" type="xs:IDREF"/>
			</xs:sequence>
			<xs:attribute name="id" type="xs:ID"/>
		</xs:complexType></xs:element>
	</xs:schema>`)
	writeFixture(t, root, "number.xml", `<number xmlns="urn:numbers">42</number>`)
	writeFixture(t, root, "decimal.xml", `<decimal xmlns="urn:numbers">2.5</decimal>`)
	writeFixture(t, root, "date.xml", `<date xmlns="urn:dates"> 2026-12-10 </date>`)
	writeFixture(t, root, "references.xml", `<group xmlns="urn:dates" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" id="r">
		<optional xsi:nil="true"/><reference>r</reference>
	</group>`)
	writeFixture(t, root, "unknown.xml", `<other>5</other>`)
	writeFixture(t, root, "skip.xml", `<number xmlns="urn:numbers">17</number>`)
	writeFixture(t, root, "invalid.xml", `<number xmlns="urn:numbers">invalid</number>`)

	item, _, err := decodeSuiteNode([]byte(`<test-case xmlns="http://www.w3.org/2010/09/qt-fots-catalog"><environment>
		<namespace prefix="n" uri="urn:numbers"/>
		<namespace prefix="d" uri="urn:dates"/>
		<schema file="numbers.xsd" uri="urn:numbers" xml:base="schemas/"/>
		<schema file="schemas/dates.xsd" uri="urn:dates"/>
		<schema file="schemas/more-numbers.xsd"/>
		<schema file="schemas/declarations.xsd" role="secondary"/>
		<source file="number.xml" role="." validation="strict"/>
		<source file="decimal.xml" role="$decimal" validation="strict"/>
		<source file="date.xml" role="$lax" validation="lax"/>
		<source file="unknown.xml" role="$unknown" validation="lax"/>
		<source file="skip.xml" role="$skip" validation="skip"/>
		<source file="date.xml" uri="urn:date-resource" validation="strict"/>
		<source file="references.xml" uri="urn:references" validation="strict"/>
		<source file="invalid.xml" uri="urn:invalid-resource" validation="strict"/>
	</environment></test-case>`), filepath.Join(root, "test.xml"))
	if err != nil {
		t.Fatal(err)
	}

	options := suiteOptions{kind: suiteQT3, directory: root, schemaAware: true}
	testCase := suiteCase{base: root, node: item}
	for _, limit := range []transform.Limits{{MaxResourceBytes: 580}, {MaxResources: 2}} {
		if _, err := prepareSuiteEnvironmentWithLimits(t.Context(), options, testCase, limit); !errors.Is(err, transform.ErrLimit) {
			t.Fatalf("aggregate schema preparation did not honor %+v: %v", limit, err)
		}
	}

	environment, err := prepareSuiteEnvironment(t.Context(), options, testCase)
	if err != nil {
		t.Fatal(err)
	}

	resolver := &suiteResourceResolver{root: root, resources: make(map[string]string)}
	schema, err := prepareSuiteSchemas(t.Context(), options, suiteEnvironmentRef{node: item.child("environment"), base: root}, resolver, suiteLimits(options))
	if err != nil || schema.HasNamespace("") || !schema.HasNamespace("urn:numbers") || !schema.HasNamespace("urn:dates") {
		t.Fatalf("composition namespace registration = %v, %v", schema, err)
	}

	checks := []string{
		`/* instance of schema-element(n:number) and data(/*) eq 42`,
		`$decimal/* instance of schema-element(n:decimal) and data($decimal/*) eq 2.5`,
		`$lax/* instance of schema-element(d:date) and data($lax/*) eq xs:date("2026-12-10")`,
		`data($unknown/*) instance of xs:untypedAtomic and data($skip/*) instance of xs:untypedAtomic`,
		`data(doc("urn:date-resource")/*) eq xs:date("2026-12-10")`,
		`not(doc-available("urn:invalid-resource"))`,
		`document-uri(.) eq resolve-uri("number.xml")`,
	}
	for _, expression := range checks {
		result, err := environment.query(t.Context(), expression, nil)
		if err != nil {
			t.Errorf("%s: %v", expression, err)
			continue
		}

		value, err := result.Single()
		if err != nil {
			t.Errorf("%s: %v", expression, err)
			continue
		}

		actual, err := value.Boolean()
		if err != nil || !actual {
			t.Errorf("%s: got %v, %v", expression, value, err)
		}
	}

	for _, test := range []struct{ mode, want string }{
		{"preserve", "true|10|true|true|true;true|10|true|true|true"},
		{"strip", "false|12|false|true|true;false|12|false|true|true"},
	} {
		t.Run(test.mode, func(t *testing.T) {
			t.Parallel()

			const expression = `let $refs := doc('urn:references') return concat(
				data(doc('urn:date-resource')/*) instance of xs:date, '|', string-length(string(doc('urn:date-resource')/*)), '|',
				nilled($refs/*/*:optional), '|', exists(id('r', $refs)), '|', exists(idref('r', $refs)))`
			style := `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
				xmlns:xs="http://www.w3.org/2001/XMLSchema" input-type-annotations="` + test.mode + `">
				<xsl:strip-space elements="*"/>
				<xsl:output method="text"/>
				<xsl:template match="/">
					<xsl:value-of select="` + expression + `"/><xsl:text>;</xsl:text>
					<xsl:variable name="expression">` + expression + `</xsl:variable>
					<xsl:evaluate xpath="string($expression)"/>
				</xsl:template>
			</xsl:stylesheet>`
			compiled, err := environment.engine.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{})
			if err != nil {
				t.Fatal(err)
			}

			output, err := compiled.Transform(t.Context(), environment.document, transform.XSLTContext{})
			if err != nil || string(output.Primary) != test.want {
				t.Fatalf("typed XSLT document retrieval = %q, %v, want %q", output.Primary, err, test.want)
			}
		})
	}
}

func TestSuiteSchemaValidatesXML11Copy(t *testing.T) {
	t.Parallel()

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	writeFixture(t, root, "source.xml", `<?xml version="1.1"?><root>&#x1;</root>`)
	writeFixture(t, root, "schema.xsd", `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:element name="root"><xs:complexType mixed="true">
			<xs:attribute name="marker" default="ok" type="xs:string"/>
		</xs:complexType></xs:element>
	</xs:schema>`)

	item, _, err := decodeSuiteNode([]byte(`<test-case xmlns="http://www.w3.org/2012/10/xslt-test-catalog"><environment>
		<schema file="schema.xsd" role="source-reference"/>
		<source file="source.xml" role="."/>
	</environment></test-case>`), filepath.Join(root, "test.xml"))
	if err != nil {
		t.Fatal(err)
	}

	options := suiteOptions{kind: suiteXSLT, directory: root, schemaAware: true, xmlVersion: suiteVersion11}
	environment, err := prepareSuiteEnvironment(t.Context(), options, suiteCase{base: root, node: item})
	if err != nil {
		t.Fatal(err)
	}

	stylesheet, err := environment.engine.CompileXSLT(t.Context(), []byte(`<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:import-schema/>
		<xsl:output method="text"/>
		<xsl:template match="/">
			<xsl:variable name="copied" as="document-node()"><xsl:copy-of select="." validation="strict"/></xsl:variable>
			<xsl:value-of select="string-to-codepoints($copied/root), data($copied/root/@marker)" separator="|"/>
		</xsl:template>
	</xsl:stylesheet>`), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	got, err := stylesheet.Transform(t.Context(), environment.document, transform.XSLTContext{})
	if err != nil || string(got.Primary) != "1|ok" {
		t.Fatalf("XML 1.1 schema-validated copy = %q, %v", got.Primary, err)
	}
}

func TestSuiteStreamingStaticErrorEvidence(t *testing.T) {
	t.Parallel()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, root, "invalid.xsl", `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
	<xsl:mode streamable="invalid"/>
	</xsl:stylesheet>`)
	const fixture = `<test-set name="mode">
	<dependency type="feature" value="streaming"/>
	<test-case name="match"><test><stylesheet file="invalid.xsl"/></test><result><error code="XTSE0020"/></result></test-case>
	<test-case name="mismatch"><test><stylesheet file="invalid.xsl"/></test><result><error code="XTSE3430"/></result></test-case>
	</test-set>`
	set, _, err := decodeSuiteNode([]byte(fixture), filepath.Join(root, "set.xml"))
	if err != nil {
		t.Fatal(err)
	}
	options := suiteOptions{kind: suiteXSLT, directory: root, version: suiteVersion30, timeout: 5 * time.Second, streamingDiagnostics: true}
	for _, node := range set.children("test-case") {
		item := suiteCase{base: root, setNode: set, node: node}
		got := executeSuiteCase(t.Context(), options, item, suiteOutcome{Name: node.attr("name")})
		want, disposition := suitePassed, "static-error"
		if got.Name == "mismatch" {
			want, disposition = suiteFailed, ""
		}
		d := got.Streaming
		if got.Status != want || d == nil || d.CompilationErrorCode != "XTSE0020" || d.Execution != "not-run" || d.Disposition != disposition || got.StreamedSourceDocument || got.StreamedPrincipal {
			t.Errorf("%s: outcome=%+v diagnostic=%+v", got.Name, got, d)
		}
	}
}

func TestSuiteAvailableDocumentScope(t *testing.T) {
	t.Parallel()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const uri = "https://suite.invalid/latin"
	const fixture = `<test-set name="text">
	<test-case name="allowed"><dependencies><available_documents value="https://suite.invalid/latin"/><unparsed_text_encoding value="iso-8859-1"/></dependencies></test-case>
	<test-case name="other"/>
	</test-set>`
	set, _, err := decodeSuiteNode([]byte(fixture), filepath.Join(root, "set.xml"))
	if err != nil {
		t.Fatal(err)
	}
	options := suiteOptions{kind: suiteXSLT, directory: root, version: suiteVersion30, timeout: time.Second}
	for i, node := range set.children("test-case") {
		item := suiteCase{base: root, setNode: set, node: node}
		if i == 0 {
			if status, _ := suiteApplicability(options, item); status != suiteNotApplicable {
				t.Fatal(status)
			}
			options.resourceSnapshots = map[string]suiteResourceSnapshot{uri: {data: []byte("caf\xe9"), mediaType: "text/plain; charset=iso-8859-1"}}
		}
		if status, reason := suiteApplicability(options, item); status != "" {
			t.Fatal(status, reason)
		}
		env, err := prepareSuiteEnvironment(t.Context(), options, item)
		if err != nil {
			t.Fatal(err)
		}
		reader, err := env.resources.resolveAtMost(t.Context(), uri, 4)
		if i == 1 {
			if err == nil {
				t.Fatal("snapshot leaked into another case")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if reader.MediaType() != "text/plain; charset=iso-8859-1" {
			t.Error(reader.MediaType())
		}
		if err := reader.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := env.resources.resolveAtMost(t.Context(), uri, 3); !errors.Is(err, transform.ErrLimit) {
			t.Fatal(err)
		}
	}
}

func TestSuiteXMLSchemaAliasSharesDeclarations(t *testing.T) {
	t.Parallel()

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	writeFixture(t, root, "xml.xsd", `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="http://www.w3.org/XML/1998/namespace">
		<xs:attribute name="base" type="xs:anyURI"/>
	</xs:schema>`)
	for name, location := range map[string]string{"local": "xml.xsd", "canonical": suiteXMLSchemaURI} {
		writeFixture(t, root, name+".xsd", `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:`+name+`">
			<xs:import namespace="http://www.w3.org/XML/1998/namespace" schemaLocation="`+location+`"/>
		</xs:schema>`)
	}

	item, _, err := decodeSuiteNode([]byte(`<test-case xmlns="`+suiteXSLTNamespace+`"><environment>
		<schema file="local.xsd" role="source-reference"/>
		<schema file="xml.xsd" role="secondary"/>
		<schema file="canonical.xsd" role="source-reference"/>
	</environment></test-case>`), filepath.Join(root, "test.xml"))
	if err != nil {
		t.Fatal(err)
	}

	options := suiteOptions{kind: suiteXSLT, directory: root, schemaAware: true}
	if _, err := prepareSuiteEnvironment(t.Context(), options, suiteCase{base: root, node: item}); err != nil {
		t.Fatal(err)
	}
}

func TestSuiteResolvedResourceConfinement(t *testing.T) {
	t.Parallel()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "input.xml")
	if err := os.WriteFile(path, []byte("<x/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := suiteResourceResolver{root: root}
	if _, err := r.resolveAtMost(t.Context(), path, 3); !errors.Is(err, transform.ErrLimit) {
		t.Fatal("oversized resource", err)
	}
	reader, err := r.resolveAtMost(t.Context(), path, 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.xml")
	if err := os.WriteFile(outside, []byte("<x/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.xml")
	if err := os.Symlink(outside, link); err != nil {
		t.Skip(err)
	}
	inside := filepath.Join(root, "inside.xml")
	if err := os.Symlink(path, inside); err != nil {
		t.Fatal(err)
	}
	reader, err = r.resolveAtMost(t.Context(), inside, 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.resolveAtMost(t.Context(), link, 4); err == nil {
		t.Fatal("resolver followed symlink outside checkout")
	}
}
