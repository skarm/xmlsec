package main

import (
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"regexp/syntax"
	"strings"
	"testing"
	"time"
)

func TestParseSuiteOptionsKeepsExplicitProfile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	wantDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	options, err := parseSuiteOptions([]string{
		"-dir", dir, "-suite=qt3", "-version=3.0", "-xsd-version=1.1",
		"-limits=language", "-xpath10-compatibility", "-schema-aware", "-sets=^functions$", "-match=^round-",
		"-limit=3", "-timeout=2s", "-current-time=2026-01-02T12:00:00.125+02:00",
	}, io.Discard)
	if err != nil {
		t.Fatalf("parseSuiteOptions: %v", err)
	}
	if options.directory != wantDir || options.kind != "qt3" || options.version != "3.0" || options.xsdVersion != "1.1" ||
		options.limitsProfile != "language" || !options.xpath10Compatibility || !options.schemaAware ||
		options.limit != 3 || options.timeout != 2*time.Second {
		t.Errorf("explicit suite settings were not retained: %+v", options)
	}
	wantTime := time.Date(2026, 1, 2, 10, 0, 0, 125_000_000, time.UTC)
	if options.currentTime != wantTime {
		t.Errorf("suite current time = %v, want %v in UTC", options.currentTime, wantTime)
	}
	if !options.setMatch.MatchString("functions") || options.setMatch.MatchString("other-functions") ||
		!options.caseMatch.MatchString("round-1") || options.caseMatch.MatchString("not-round-1") {
		t.Errorf("suite filters = (%q, %q), want exact set and case prefix", options.setMatch, options.caseMatch)
	}
}

func TestSuiteStressLimits(t *testing.T) {
	t.Parallel()

	options, err := parseSuiteOptions([]string{"-dir", t.TempDir(), "-limits=stress", "-timeout=30s"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}

	got := suiteLimits(options)
	language := suiteLimits(suiteOptions{limitsProfile: suiteLanguage})
	if options.timeout != 30*time.Second || got.Timeout != 30*time.Second ||
		got.MaxInputBytes != language.MaxInputBytes || got.MaxProgramBytes != language.MaxProgramBytes ||
		got.MaxResources != 16_384 || got.MaxResourceBytes != 256<<20 || got.MaxOutputBytes != 256<<20 ||
		got.MaxNodes != 5_000_000 || got.MaxOperations != 200_000_000 || got.MaxDepth != 512 {
		t.Fatalf("stress timeout=%v, limits=%+v", options.timeout, got)
	}
}

func TestSuiteSchemaProfileCatalogLimits(t *testing.T) {
	t.Parallel()

	args := []string{"-dir", t.TempDir(), "-suite=xslt30", "-version=3.0", "-schema-aware"}
	options, err := parseSuiteOptions(args, io.Discard)
	if err != nil {
		t.Fatal(err)
	}

	got := suiteLimits(options)
	basic := suiteLimits(suiteOptions{kind: suiteXSLT})
	if options.timeout != suiteSchemaTimeout || got.Timeout != suiteSchemaTimeout ||
		got.MaxOperations != suiteSchemaOperations || got.MaxResources != suiteSchemaResources ||
		got.MaxNodes != suiteSchemaNodes || got.MaxOutputBytes != suiteSchemaBytes ||
		got.MaxInputBytes != basic.MaxInputBytes || got.MaxResourceBytes != basic.MaxResourceBytes ||
		got.MaxDepth != basic.MaxDepth {
		t.Fatalf("schema-aware default timeout=%v, limits=%+v", options.timeout, got)
	}

	overridden, err := parseSuiteOptions(append(args, "-timeout=50s"), io.Discard)
	if err != nil || overridden.timeout != 50*time.Second || suiteLimits(overridden).Timeout != 50*time.Second {
		t.Fatalf("overridden timeout = %v, %v", overridden.timeout, err)
	}
}

func TestParseSuiteOptionsRejectsIncompatibleSettings(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for _, tc := range []struct {
		name       string
		args       []string
		diagnostic string
	}{
		{"unknown_limit_profile", []string{"-limits=huge"}, "limits must be"},
		{"unknown_locale", []string{"-language=es"}, "language must be"},
		{"unknown_package_order", []string{"-suite=xslt30", "-version=3.0", "-package-version-resolution=newest"}, "must be highest or lowest"},
		{"package_order_on_qt3", []string{"-package-version-resolution=lowest"}, "applies only to XSLT"},
		{"unknown_xsd_version", []string{"-xsd-version=1.2"}, "xsd-version must be"},
		{"unknown_xml_version", []string{"-xml-version=1.2"}, "xml-version must be"},
		{"xpath_compatibility_in_xslt", []string{"-suite=xslt30", "-version=3.0", "-xpath10-compatibility"}, "applies only to QT3"},
		{"xslt_version_31", []string{"-suite=xslt30", "-version=3.1"}, "select XPath"},
		{"corrected_expectation_edition", []string{"-version=3.0", "-corrected-expectations"}, "corrected expectations require"},
		{"negative_case_limit", []string{"-limit=-1"}, "nonnegative limit"},
		{"nonpositive_timeout", []string{"-timeout=0"}, "positive timeout"},
		{"unexpected_operand", []string{"catalog.xml"}, "no positional arguments"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := parseSuiteOptions(append([]string{"-dir", dir}, tc.args...), io.Discard); err == nil || !strings.Contains(err.Error(), tc.diagnostic) {
				t.Errorf("parseSuiteOptions(%v) error = %v, want diagnostic containing %q", tc.args, err, tc.diagnostic)
			}
		})
	}
}

func TestSuiteLanguageProfileReachesEvaluationAndAssertions(t *testing.T) {
	t.Parallel()

	const result = `<result><assert>string($result) = 'fr-CA' and default-language() = 'fr-CA'</assert></result>`

	for _, tc := range []struct {
		kind, namespace, version, invocation string
	}{
		{suiteQT3, suiteQTNamespace, suiteVersion31, `<test>default-language()</test>`},
		{suiteXSLT, suiteXSLTNamespace, suiteVersion30, `<test><stylesheet file="stylesheet.xsl"/><initial-template name="go"/></test>`},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			t.Parallel()

			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}

			writeFixture(t, root, suiteCatalog, `<catalog xmlns="`+tc.namespace+`"><test-set name="fixture" file="fixture.xml"/></catalog>`)
			writeFixture(t, root, "fixture.xml", `<test-set xmlns="`+tc.namespace+`"><test-case name="language"><dependency type="default-language" value="fr-CA"/>`+tc.invocation+result+`</test-case></test-set>`)
			writeFixture(t, root, "stylesheet.xsl", `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template name="go"><xsl:value-of select="default-language()"/></xsl:template></xsl:stylesheet>`)

			options, err := parseSuiteOptions([]string{"-dir", root, "-suite=" + tc.kind, "-version=" + tc.version, "-language=fr-CA"}, io.Discard)
			if err != nil {
				t.Fatal(err)
			}

			report, err := executeSuite(t.Context(), options, suitePin{Catalog: suiteCatalog, Namespace: tc.namespace})
			if err != nil {
				t.Fatal(err)
			}
			if report.Totals[suitePassed] != 1 || report.Settings["default_language"] != "fr-CA" {
				t.Fatal(report)
			}
		})
	}
}

func TestSuiteXML11InputProfile(t *testing.T) {
	t.Parallel()

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	writeFixture(t, root, suiteCatalog, `<catalog xmlns="`+suiteQTNamespace+`"><test-set name="xml11" file="set.xml"/></catalog>`)
	writeFixture(t, root, "set.xml", `<test-set xmlns="`+suiteQTNamespace+`"><test-case name="undeclaration">
  <dependency type="xml-version" value="1.1"/>
  <environment><source role="." file="input.xml" xml-version="1.1"/></environment>
  <test>empty(in-scope-prefixes(/root/child)[.='p'])</test>
  <result><assert-true/></result>
</test-case></test-set>`)
	writeFixture(t, root, "input.xml", `<?xml version="1.1"?><root xmlns:p="urn:example"><child xmlns:p=""/></root>`)

	pin := suitePin{Catalog: suiteCatalog, Namespace: suiteQTNamespace}
	for _, profile := range []struct {
		version string
		status  string
	}{{suiteVersion10, suiteNotApplicable}, {suiteVersion11, suitePassed}} {
		options, err := parseSuiteOptions([]string{"-dir", root, "-xml-version=" + profile.version}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}

		report, err := executeSuite(t.Context(), options, pin)
		if err != nil || len(report.Cases) != 1 || report.Cases[0].Status != profile.status || report.Settings["xml_version"] != profile.version {
			t.Fatal(profile, report, err)
		}
	}
}

func TestSuiteCorrectedExpectations(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	const revision = "publisher-revision"
	const testSet = "fixture.xml"
	writeFixture(t, root, suiteCatalog, `<catalog xmlns="`+suiteQTNamespace+`"><test-set name="fixture" file="`+testSet+`"/></catalog>`)
	writeFixture(t, root, testSet, `<test-set xmlns="`+suiteQTNamespace+`">
		<test-case name="corrected"><test>parse-xml('&lt;v&gt;7&lt;/v&gt;')</test>
			<result xmlns:t="urn:test" xml:base="expected/"><assert>string($result/v) eq '8'</assert></result>
		</test-case>
		<test-case name="unrelated"><test>8</test><result><assert-eq>7</assert-eq></result></test-case>
	</test-set>`)
	writeFixture(t, root, "expected/value.xml", `<v>7</v>`)

	pin := suitePin{Revision: revision, Catalog: suiteCatalog, Namespace: suiteQTNamespace}
	options, err := parseSuiteOptions([]string{"-dir", root}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()
	original, err := executeSuite(ctx, options, pin)
	if err != nil || original.Totals[suiteFailed] != 2 || original.Cases[0].CorrectedExpectation {
		t.Fatal(original, err)
	}

	entry := suiteExpectation{
		Suite: suiteQT3, Version: suiteVersion31, File: testSet, Name: "corrected",
		Reference: "https://www.w3.org/TR/xpath-31/", Reason: "Numeric equality uses the supplied literal.",
		Result: `<all-of>
			<assert>string($result/v) eq '7' and QName('urn:test', 't:ok') eq xs:QName('t:ok')</assert>
			<assert-xml file="value.xml"/>
		</all-of>`,
	}
	options.expectations = fixtureSuiteExpectations(t, root, pin, options, entry)
	corrected, err := executeSuite(ctx, options, pin)
	if err != nil || corrected.Totals[suitePassed] != 1 || corrected.Totals[suiteFailed] != 1 ||
		!corrected.Cases[0].CorrectedExpectation || corrected.Cases[1].CorrectedExpectation ||
		corrected.Settings["corrected_expectations_sha256"] != options.expectations.digest {
		t.Fatal(corrected, err)
	}

	t.Run("replacement_is_evaluated", func(t *testing.T) {
		wrong, negative := entry, options
		wrong.Result = "<assert-eq>9</assert-eq>"
		negative.expectations = fixtureSuiteExpectations(t, root, pin, negative, wrong)

		result, err := executeSuite(ctx, negative, pin)
		if err != nil || result.Totals[suiteFailed] != 2 || !result.Cases[0].CorrectedExpectation {
			t.Fatal(result, err)
		}
	})
	t.Run("unmatched_case_is_rejected", func(t *testing.T) {
		missing, negative := entry, options
		missing.Name = "missing"
		negative.expectations = fixtureSuiteExpectations(t, root, pin, negative, missing)
		if _, err := executeSuite(ctx, negative, pin); err == nil || !strings.Contains(err.Error(), "have no publisher case") {
			t.Fatal(err)
		}
	})
	t.Run("different_revision_is_rejected", func(t *testing.T) {
		changedPin := pin
		changedPin.Revision = "different"
		if _, err := loadSuiteExpectations(root, options, changedPin); err == nil || !strings.Contains(err.Error(), "publisher revision") {
			t.Fatal(err)
		}
	})
	t.Run("wildcard_error_is_rejected", func(t *testing.T) {
		wildcard := entry
		wildcard.Result = `<any-of><assert-eq>7</assert-eq><error code="XTDE0040 *"/></any-of>`
		if _, err := decodeSuiteExpectation(wildcard, filepath.Join(root, testSet)); err == nil || !strings.Contains(err.Error(), "wildcard error") {
			t.Fatal(err)
		}
	})
}

func TestSuiteExpectationXSDEdition(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		correction, edition string
		selected            bool
	}{
		{"", "1.0", true},
		{"", "1.1", false},
		{"1.1", "1.0", false},
		{"1.1", "1.1", true},
		{"both", "", true},
		{"both", "1.0", true},
		{"both", "1.1", true},
	} {
		options := suiteOptions{kind: suiteXSLT, version: suiteVersion30, xsdVersion: tc.edition}
		entry := suiteExpectation{Suite: options.kind, Version: options.version, XSDVersion: tc.correction}
		got, err := selectedSuiteExpectation(options, entry)
		if err != nil || got != tc.selected {
			t.Errorf("correction %q with XSD %q = %t, %v, want %t", tc.correction, tc.edition, got, err, tc.selected)
		}
	}
}

func TestSuiteExpectationStreamingDiagnostics(t *testing.T) {
	t.Parallel()

	entry := suiteExpectation{Suite: suiteXSLT, Version: suiteVersion30, StreamingDiagnostics: true}
	for _, diagnostics := range []bool{false, true} {
		options := suiteOptions{kind: suiteXSLT, version: suiteVersion30, streamingDiagnostics: diagnostics}
		got, err := selectedSuiteExpectation(options, entry)
		if err != nil || got != diagnostics {
			t.Errorf("selection with diagnostics=%t = %t, %v", diagnostics, got, err)
		}
	}
}

func fixtureSuiteExpectations(t *testing.T, root string, pin suitePin, options suiteOptions, entry suiteExpectation) suiteExpectations {
	t.Helper()

	raw, err := json.Marshal(suiteExpectationFile{Revisions: map[string]string{options.kind: pin.Revision}, Corrections: []suiteExpectation{entry}})
	if err != nil {
		t.Fatal(err)
	}

	writeFixture(t, root, suiteExpectationsPath, string(raw))
	expectations, err := loadSuiteExpectations(root, options, pin)
	if err != nil {
		t.Fatal(err)
	}

	return expectations
}

func TestParseSuiteOptionsPreservesFlagValueErrors(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for _, flag := range []string{"-sets=[", "-match=["} {
		t.Run(flag, func(t *testing.T) {
			t.Parallel()

			_, err := parseSuiteOptions([]string{"-dir", dir, flag}, io.Discard)
			if detail, ok := errors.AsType[*syntax.Error](err); !ok || detail.Code != syntax.ErrMissingBracket {
				t.Errorf("parseSuiteOptions(%q) error = %v, want missing bracket syntax error", flag, err)
			}
		})
	}

	_, err := parseSuiteOptions([]string{"-dir", dir, "-current-time=tomorrow"}, io.Discard)
	if detail, ok := errors.AsType[*time.ParseError](err); !ok || detail.Value != "tomorrow" {
		t.Errorf("parseSuiteOptions with invalid current time = %v, want a parse error for tomorrow", err)
	}
}

func TestSuiteStrictSourceCorrectionDoesNotChangeSharedEnvironment(t *testing.T) {
	t.Parallel()

	const sourceFile = "typed.xml"

	source, _, err := decodeSuiteNode([]byte(`<environment><source file="typed.xml" role="."/><source file="other.xml"/></environment>`), "set.xml")
	if err != nil {
		t.Fatal(err)
	}

	caseNode, _, err := decodeSuiteNode([]byte(`<test-case name="typed"/>`), "set.xml")
	if err != nil {
		t.Fatal(err)
	}

	item := suiteCase{file: "set.xml", node: caseNode}
	expectations := suiteExpectations{strictSources: map[suiteExpectationKey]string{{file: item.file, name: "typed"}: sourceFile}}
	corrected, err := expectations.correctSource(item, suiteEnvironmentRef{node: source})
	if err != nil {
		t.Fatal(err)
	}

	if entries := corrected.node.children("source"); entries[0].attr("validation") != suiteStrictValidation || entries[1].attr("validation") != "" {
		t.Fatalf("unexpected corrected sources: %v", entries)
	}

	if source.child("source").attr("validation") != "" {
		t.Fatal("correction changed the shared environment")
	}

	if _, err := expectations.correctSource(item, corrected); err == nil {
		t.Fatal("correction accepted an explicitly validated source")
	}
}

func TestDecodeSuiteNodeRespectsCatalogEncoding(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "catalog.xml")
	for _, tc := range []struct {
		name, label, text string
		want, diagnostic  string
	}{
		{"latin1", "iso-8859-1", "caf\xe9", "café", ""},
		{"ascii", "US-ASCII", "catalog", "catalog", ""},
		{"ascii_non_ascii_byte", "ascii", "caf\xe9", "", "non-ASCII byte"},
		{"unsupported_encoding", "other-encoding", "catalog", "", "unsupported suite catalog encoding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			raw := `<?xml version="1.0" encoding="` + tc.label + `"?><test-set>` + tc.text + `</test-set>`
			node, resolved, err := decodeSuiteNode([]byte(raw), path)
			if tc.diagnostic != "" {
				if node != nil || resolved != "" || err == nil || !strings.Contains(err.Error(), tc.diagnostic) {
					t.Errorf("decodeSuiteNode = (%v, %q, %v), want no catalog and diagnostic %q", node, resolved, err, tc.diagnostic)
				}
				return
			}
			if err != nil || node == nil {
				t.Fatalf("decodeSuiteNode: %v", err)
			}
			if node.XMLName.Local != "test-set" || node.Text != tc.want || resolved != path {
				t.Errorf("decodeSuiteNode = (%s, %q, %q), want (test-set, %q, %q)", node.XMLName.Local, node.Text, resolved, tc.want, path)
			}
		})
	}
}

func TestDecodeSuiteNodeChecksTrailingInput(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "catalog.xml")
	for _, tc := range []struct {
		name, tail string
		valid      bool
	}{
		{"empty", "", true},
		{"XML Misc", "\t\n <!-- trailing comment --> <?catalog declared?>\r\n", true},
		{"additional root", "<extra/>", false},
		{"trailing text", "extra", false},
		{"truncated comment", "<!--", false},
		{"second declaration", `<?xml version="1.0"?>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			node, _, err := decodeSuiteNode([]byte("<catalog/>"+tc.tail), path)
			if tc.valid && (err != nil || node == nil) || !tc.valid && (err == nil || node != nil) {
				t.Fatalf("catalog tail %q: node=%v, error=%v; valid=%t", tc.tail, node, err, tc.valid)
			}
		})
	}
}

func TestSuiteSchemaXML11CatalogTimeout(t *testing.T) {
	t.Parallel()
	args := append(make([]string, 0, 7), "-dir", t.TempDir(), "-suite=xslt30", "-version=3.0", "-schema-aware", "-xml-version=1.1")
	defaults, err := parseSuiteOptions(args, io.Discard)
	if err != nil || suiteLimits(defaults).MaxOperations != suiteSchemaXML11Operations || defaults.timeout != suiteSchemaXML11Timeout {
		t.Fatalf("XML 1.1 schema limits %+v, error %v", suiteLimits(defaults), err)
	}

	args = append(args, "-limits=stress")
	for _, tc := range []struct {
		extra []string
		want  time.Duration
	}{
		{nil, 150 * time.Second},
		{[]string{"-timeout=30s"}, 30 * time.Second},
	} {
		options, err := parseSuiteOptions(append(args, tc.extra...), io.Discard)
		if err != nil || options.timeout != tc.want || suiteLimits(options).Timeout != tc.want {
			t.Fatalf("case timeout %v, limits %+v, error %v", options.timeout, suiteLimits(options), err)
		}
	}
}
