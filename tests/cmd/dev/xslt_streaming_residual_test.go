package main

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Run the pinned stylesheets with the same strict streaming checks as the
// diagnostics profile. Each variant changes only an in-memory copy.
func runXSLTStreamingControls(t *testing.T, directory string) {
	t.Helper()
	options := schemaResidualOptions(directory)
	options.streamingDiagnostics = true
	root, err := repositoryRoot()
	if err != nil {
		t.Fatal(err)
	}
	reviewed, err := loadSuiteExpectations(root, options, suitePin{Revision: suiteStreamingCatalogPin})
	if err != nil {
		t.Fatal(err)
	}
	// Only compare results. Never apply source corrections to an original run.
	options.expectations.cases = reviewed.cases
	for _, tc := range []struct{ name, names string }{
		{"accumulator-033s", " a "},
		{"accumulator-042", "section-nr"},
		{"accumulator-043", "histogram"},
		{"accumulator-069", "item1-count subitem groups"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := loadPinnedResidualCase(t, directory, suiteXSLT, "tests/decl/accumulator/_accumulator-test-set.xml", tc.name)
			streamingOriginal(t, options, item, "XTSE3300")
			control := evaluateXSLTResidualSourceVariant(t, options, item, `use-accumulators="`+tc.names+`"`, `use-accumulators="#all"`)
			if control.executionError() != nil || control.AssertionError != nil {
				t.Fatal(control.executionError(), control.AssertionError)
			}
		})
	}
	t.Run("si-copy-of-801", func(t *testing.T) {
		item := loadPinnedResidualCase(t, directory, suiteXSLT, "tests/strm/si-copy-of/_si-copy-of-test-set.xml", "si-copy-of-801")
		original := streamingOriginal(t, options, item, "")
		requireStreamValue(t, original, `/p/verb/following-sibling::node()[1][self::text()] eq ' '`)
		assertion := cloneResidualNode(item.node.child(suiteResultVariable))
		expected := assertion.child("assert-xml")
		expected.Text = strings.Replace(expected.Text, "</verb> \n   <span", "</verb> <span", 1)
		if err := checkSuiteAssertion(t.Context(), original.Evaluation, assertion); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("merge-082", func(t *testing.T) {
		item := loadPinnedResidualCase(t, directory, suiteXSLT, "tests/insn/merge/_merge-test-set.xml", "merge-082")
		streamingOriginal(t, options, item, "XTSE3300")
		control := evaluateXSLTResidualSourceVariant(t, options, item, `use-accumulators="cities-counter"`, "")
		if residualErrorCode(control.executionError()) != "XTSE3195" {
			t.Fatal(control.executionError())
		}
		// Keep both counters and the original key expressions. Give both
		// accumulators streamable declarations and supply the second source
		// by URI so it may name its accumulator (XTSE3300 and XTSE3195).
		fixed := evaluateXSLTResidualSourceEdit(t, options, item, func(raw []byte) []byte {
			raw = bytes.ReplaceAll(raw, []byte(`as="xs:integer" initial-value="0"`), []byte(`as="xs:integer" initial-value="0" streamable="yes"`))
			return bytes.Replace(raw, []byte(`for-each-item="doc('weather-SE.xml')"`), []byte(`for-each-source="'weather-SE.xml'"`), 1)
		})
		if fixed.executionError() != nil || fixed.AssertionError != nil {
			t.Fatal(fixed.executionError(), fixed.AssertionError)
		}
		if !fixed.Evaluation.result.StreamedSourceDocument() {
			t.Fatal("expected the cities source to be streamed")
		}
	})
	layout := regexp.MustCompile(`>[ \t\r\n]+<`)
	for i := 1; i <= 9; i++ {
		name := fmt.Sprintf("sf-snapshot-020%d", i)
		t.Run(name, func(t *testing.T) {
			item := loadPinnedResidualCase(t, directory, suiteXSLT, "tests/strm/sf-snapshot/_sf-snapshot-test-set.xml", name)
			original := streamingOriginal(t, options, item, "")
			t.Run("saxon", func(t *testing.T) {
				// Saxon-HE grounds the same XML input. Compare all original
				// text nodes before applying the in-memory layout control.
				oracle, _ := xsltResidualSaxonOriginal(t, options, item, original.Environment, nil, "")
				actual := residualLayoutXML(t, original.Evaluation)
				if !slices.Equal(xsltResidualXMLTokens(t, actual, false, true), xsltResidualXMLTokens(t, oracle, false, true)) {
					t.Fatal("snapshot XML differs from Saxon", string(actual), string(oracle))
				}
			})
			checkLayoutNodes(t, original.Evaluation, 0)
			assertion := cloneResidualNode(item.node.child(suiteResultVariable))
			expected := assertion.child("all-of").child("assert-xml")
			checkExpectedLayout(t, []byte(expected.Text), [...]int{14, 14, 4, 4, 4, 4, 3, 3, 3}[i-1])
			expected.Text = layout.ReplaceAllString(expected.Text, "><")
			if err := checkSuiteAssertion(t.Context(), original.Evaluation, assertion); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, test := range []struct{ name, folder, code, before, after, assertion string }{
		{"accumulator-054", "decl/accumulator", "", `<xsl:mode `, `<xsl:strip-space elements="root"/><xsl:mode `, ""},
		{"si-for-each-807", "strm/si-for-each", "", `<xsl:mode `, `<xsl:strip-space elements="*"/><xsl:mode `, ""},
		{"su-absorbing-201", "strm/su-absorbing", "", `<xsl:mode `, `<xsl:strip-space elements="html head"/><xsl:mode `, ""},
		{"su-absorbing-204", "strm/su-absorbing", "", `<xsl:text>&#10;</xsl:text>`, "", ""},
		{"sf-reverse-001", "strm/sf-reverse", "", `reverse(snapshot(/chapter)//section)/@id`, `reverse(snapshot(/chapter)//section) ! @id`, ""},
		{"merge-073", "insn/merge", "XTSE3195", `streamable="no"`, "", ""},
		{"merge-081", "insn/merge", "XTSE3195", `streamable="no"`, "", ""},
		{"si-merge-004ns", "strm/si-merge", "XTSE3195", `streamable="no"`, "", ""},
		{"merge-084", "insn/merge", "XPDY0002", ` last="{last()}"`, "", ""},
		{"streamable-147", "attr/streamable", "", `validation="strict"`, `validation="strip"`, ""},
		{"si-copy-117", "strm/si-copy", "XTTE1540", `select="/*/*/@version" type="xs:date"`, `select="/*/*/@version" type="xs:decimal"`, `/out/@version = 2.1`},
		{"si-copy-of-117", "strm/si-copy-of", "XTTE1540", `select="/*/*/@version" type="xs:date"`, `select="/*/*/@version" type="xs:decimal"`, `/out/@version = 2.1`},
		{"si-result-document-024", "strm/si-result-document", "", `href="d-024.xml" validation="lax"`, `href="d-024.xml" validation="strip"`, ""},
		{"si-fork-814", "strm/si-fork", "XTDE3365", `select="'country'"`, `select="'extra'"`, `exists(/out/country[@name][@cities][@pop])`},
		{"sx-MapExpr-007", "strm/sx-MapExpr", "XTDE3365", `$a : string(PUBLISHER)`, `'publisher' : string(PUBLISHER)`, `exists(/out/book[@publisher != ''])`},
		{"si-fork-953", "strm/si-fork", "", `<xsl:sort select="position()"/>`, "", `deep-equal(/out/in ! count(AUTHOR), (1,4,1))`},
		{"su-shallow-descent-903", "strm/su-shallow-descent", "", `(1 to 5) ! $n`, `$n`, `count(/out/BOOKLIST) = 1`},
	} {
		t.Run(test.name, func(t *testing.T) {
			file := "tests/" + test.folder + "/_" + path.Base(test.folder) + "-test-set.xml"
			item := loadPinnedResidualCase(t, directory, suiteXSLT, file, test.name)
			original := streamingOriginal(t, options, item, test.code)
			switch test.name {
			case "accumulator-054":
				checkLayoutNodes(t, original.Evaluation, 7)
			case "su-absorbing-201":
				checkLayoutNodes(t, original.Evaluation, 5)
			case "su-absorbing-204":
				checkLayoutNodes(t, original.Evaluation, 6)
			case "si-for-each-807":
				secondary := *original.Evaluation
				uri, err := resolveSuiteURI(original.Environment.baseOutputURI, "student001.xml")
				if err != nil {
					t.Fatal(err)
				}
				secondary.sequence = secondary.result.Secondary()[uri]
				checkLayoutNodes(t, &secondary, 20)
			case "sf-reverse-001":
				requireStreamValue(t, original, `/out = "1 1.1 1.2 1.2.1 1.2.2 1.3"`)
			case "si-fork-953":
				requireStreamValue(t, original, test.assertion)
			case "su-shallow-descent-903":
				requireStreamValue(t, original, `count(/out/BOOKLIST) = 5 and (every $b in /out/BOOKLIST satisfies deep-equal($b,/out/BOOKLIST[1]))`)
			case "si-result-document-024":
				nonSchema := options
				nonSchema.schemaAware = false
				untyped := evaluateXSLTResidualSourceEdit(t, nonSchema, item, func(raw []byte) []byte { return raw })
				if untyped.executionError() != nil || untyped.AssertionError != nil {
					t.Fatal(untyped.executionError(), untyped.AssertionError)
				}

				secondary := *original.Evaluation
				uri, err := resolveSuiteURI(original.Environment.baseOutputURI, "d-024.xml")
				if err != nil {
					t.Fatal(err)
				}
				secondary.sequence = secondary.result.Secondary()[uri]
				if err := secondary.assertionTrue(t.Context(), `/out/* instance of element(*, xs:anyType) and not(/out/* instance of element(*, xs:untyped))`, nil); err != nil {
					t.Fatal(err)
				}
			case "streamable-147":
				requireStreamValue(t, original, `exists(//Amount) and (every $a in //Amount satisfies $a/@decimal='true')`)
			}
			control := evaluateXSLTResidualSourceEdit(t, options, item, func(raw []byte) []byte {
				n := 1
				if test.name == "merge-073" {
					n = 2
				}
				if bytes.Count(raw, []byte(test.before)) != n {
					t.Fatal("unexpected occurrence count for", test.before, bytes.Count(raw, []byte(test.before)))
				}
				return bytes.ReplaceAll(raw, []byte(test.before), []byte(test.after))
			})
			if test.assertion != "" {
				requireStreamValue(t, control, test.assertion)
				return
			}
			if control.executionError() != nil || control.AssertionError != nil {
				t.Fatal(control.executionError(), control.AssertionError)
			}
		})
	}
}

func requireStreamValue(t *testing.T, r residualCaseResult, expr string) {
	t.Helper()
	if err := r.executionError(); err != nil {
		t.Fatal(err)
	}
	if err := r.Evaluation.assertionTrue(t.Context(), expr, nil); err != nil {
		t.Fatal(expr, err)
	}
}

func streamingOriginal(t *testing.T, options suiteOptions, item suiteCase, code string) residualCaseResult {
	t.Helper()
	ctx, cancel := residualContext(t, options)
	defer cancel()
	var outcome suiteOutcome
	if !prepareSuiteCase(options, item, &outcome) {
		t.Fatal(outcome.Reason)
	}
	env, err := prepareSuiteEnvironment(ctx, options, item)
	if err != nil {
		t.Fatal(err)
	}
	env.streamingDiagnostic = outcome.Streaming
	e := evaluateSuiteCase(ctx, options, item, env)
	recordSuiteExecution(&outcome, e)
	if residualErrorCode(e.err) != code || (e.err != nil && code == "") {
		t.Fatal("expected code", code, e.err)
	}
	publisher := item.node.child(suiteResultVariable)
	publisherErr := checkSuiteAssertion(ctx, e, publisher)
	key := suiteExpectationKey{file: item.file, name: item.node.attr("name")}
	correction := options.expectations.cases[key]
	if code == "XTDE3365" {
		if publisherErr != nil || correction != nil {
			t.Fatal("duplicate key must pass the unmodified publisher assertion", publisherErr, correction)
		}
	} else {
		if publisherErr == nil || correction == nil {
			t.Fatal("expected a reviewed difference", key, publisherErr)
		}
		assertion, err := bindCorrectedExpectation(correction, publisher)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkSuiteAssertion(ctx, e, assertion); err != nil {
			t.Fatal("reviewed result", err)
		}
	}
	if strings.HasPrefix(code, "XTSE") {
		if outcome.Streaming.CompilationErrorCode != code || outcome.Streaming.Execution != suiteStreamNotRun {
			t.Fatal(outcome.Streaming)
		}
	} else {
		// The catalog uses doc() for 0205 even though its set requires streaming.
		wantStream := item.node.attr("name") != "sf-snapshot-0205"
		if (outcome.StreamedPrincipal || outcome.StreamedSourceDocument) != wantStream {
			t.Fatal("unexpected stream evidence", outcome.Streaming)
		}
	}
	return residualCaseResult{Environment: env, Evaluation: e}
}
