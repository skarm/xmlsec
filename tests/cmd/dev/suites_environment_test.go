package main

import (
	"encoding/json"
	"encoding/xml"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/transform"
)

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
