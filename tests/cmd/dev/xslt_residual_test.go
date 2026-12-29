package main

import (
	"bytes"
	"testing"
)

func schemaResidualOptions(directory string) suiteOptions {
	return suiteOptions{
		kind: suiteXSLT, directory: directory, version: suiteVersion30,
		schemaAware: true, xsltAssertions: true, xsdVersion: suiteVersion10,
		timeout: suiteSchemaTimeout, limitsProfile: "default",
	}
}

func requireOriginalError(t *testing.T, options suiteOptions, item suiteCase, code string) {
	t.Helper()
	original := evaluateResidualCase(t, options, item)
	if original.AssertionError == nil || residualErrorCode(original.executionError()) != code {
		t.Fatal("expected original mismatch with", code, original.executionError(), original.AssertionError)
	}
}

func runXSLTSourceTypeControls(t *testing.T, directory string) {
	t.Helper()
	options := schemaResidualOptions(directory)
	for _, name := range []string{"type-functions-0101", "type-functions-0401"} {
		t.Run(name, func(t *testing.T) {
			item := loadPinnedResidualCase(t, directory, suiteXSLT, "tests/expr/type-functions/_type-functions-test-set.xml", name)
			original := evaluateResidualCase(t, options, item)
			if original.executionError() != nil || original.AssertionError == nil {
				t.Fatal("expected a value mismatch without source validation", original.executionError(), original.AssertionError)
			}
			untyped := `/out/e1 = "falsefalsefalsefalsefalsefalse"`
			if name == "type-functions-0401" {
				untyped = `/out/e1 = "false , -12" and /out/e2 = "false , false , 1992"`
			}
			if err := original.Evaluation.assertionTrue(t.Context(), untyped, nil); err != nil {
				t.Fatal(err)
			}

			// loadPinnedResidualCase gives each subtest its own catalog tree.
			env := item.node.child("environment")
			if ref := env.attr("ref"); ref != "" {
				env = item.environments[ref].node
			}
			source := env.child("source")
			if source.attr("role") != "." || source.attr("validation") != "" {
				t.Fatal("expected a context source without a validation mode")
			}
			setXSLTResidualAttribute(source, "validation", "strict")
			typed := evaluateResidualCase(t, options, item)
			if err := typed.executionError(); err != nil {
				t.Fatal(err)
			}
			if name == "type-functions-0101" {
				if typed.AssertionError != nil {
					t.Fatal(typed.AssertionError)
				}
				return
			}
			if typed.AssertionError == nil {
				t.Fatal("strict validation alone must preserve the two explicit line breaks")
			}
			if err := typed.Evaluation.assertionTrue(t.Context(), `count(/out/text()) = 2 and (every $t in /out/text() satisfies string-to-codepoints($t) = 10 and string-length($t) = 1)`, nil); err != nil {
				t.Fatal(err)
			}
			compact := evaluateXSLTResidualSourceEdit(t, options, item, func(raw []byte) []byte {
				raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
				line := []byte("<xslt:text>\n</xslt:text>")
				if bytes.Count(raw, line) != 2 {
					t.Fatal("expected two explicit line breaks")
				}
				return bytes.ReplaceAll(raw, line, nil)
			})
			if compact.executionError() != nil || compact.AssertionError != nil {
				t.Fatal("typed values must match the original compact XML", compact.executionError(), compact.AssertionError)
			}
		})
	}
}

func runXSLTErrorControls(t *testing.T, directory string) {
	t.Helper()
	const file = "tests/misc/error/_error-test-set.xml"
	options := schemaResidualOptions(directory)
	for _, name := range []string{"error-0720a", "error-0720b", "error-0720c", "error-0720d"} {
		t.Run(name+"/unused-cycle", func(t *testing.T) {
			item := loadPinnedResidualCase(t, directory, suiteXSLT, file, name)
			requireOriginalError(t, options, item, "XTDE0640")
			before, after, assertion := `<xsl:copy use-attribute-sets="aset1"/>`, `<xsl:copy/>`, `exists(/out/doc)`
			if name == "error-0720c" || name == "error-0720d" {
				before, after, assertion = `<xsl:element name="e" use-attribute-sets="a"/>`, `<xsl:element name="e"/>`, `exists(/out/e)`
			}
			control := evaluateXSLTResidualSourceVariant(t, options, item, before, after)
			if err := control.executionError(); err != nil {
				t.Fatal(err)
			}
			if err := control.Evaluation.assertionTrue(t.Context(), assertion, nil); err != nil {
				t.Fatal(err)
			}
		})
	}
	for name, fn := range map[string]string{"error-1370a": "unparsed-entity-uri", "error-1380a": "unparsed-entity-public-id"} {
		t.Run(name+"/focus", func(t *testing.T) {
			item := loadPinnedResidualCase(t, directory, suiteXSLT, file, name)
			requireOriginalError(t, options, item, "XPDY0002")
			call := `<xsl:sequence select="` + fn + `('pling')"/>`
			withFocus := func(variable string) residualCaseResult {
				return evaluateXSLTResidualSourceVariant(t, options, item, call,
					variable+`<xsl:for-each select="$tree">`+call+`</xsl:for-each>`)
			}
			parentless := withFocus(`<xsl:variable name="tree" as="element()"><root/></xsl:variable>`)
			if parentless.executionError() == nil || parentless.AssertionError != nil {
				t.Fatal("an element-rooted tree must trigger the publisher error", parentless.executionError(), parentless.AssertionError)
			}
			doc := withFocus(`<xsl:variable name="tree"><root/></xsl:variable>`)
			if err := doc.executionError(); err != nil {
				t.Fatal(err)
			}
			if err := doc.Evaluation.assertionTrue(t.Context(), `exists(/out) and string(/out) = ''`, nil); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func runXSLTParameterControls(t *testing.T, directory string) {
	t.Helper()

	const staticFile = "tests/attr/static/_static-test-set.xml"
	const errorFile = "tests/misc/error/_error-test-set.xml"
	options := schemaResidualOptions(directory)

	// All three invocations supply the same integer literal. The catalog's
	// descriptive as attribute does not cast the value. The unused default
	// has a statically detectable type error in every variant.
	const date = `select="xs:date('2014-03-03')"`
	const valid = `select="0"`
	for _, name := range []string{"static-013a", "static-013b", "static-013c"} {
		t.Run(name+"/binding", func(t *testing.T) {
			item := loadPinnedResidualCase(t, directory, suiteXSLT, staticFile, name)
			result := evaluateResidualCase(t, options, item)
			if result.AssertionError != nil || residualErrorCode(result.executionError()) != "XTTE0590" {
				t.Fatal("incompatible constant default", result.executionError(), result.AssertionError)
			}
			checkParameterText(t, evaluateXSLTResidualSourceVariant(t, options, item, date, valid), "110889")
			control := item
			control.node = cloneResidualNode(item.node)
			parameter := control.node.child("test").child(suiteParam)
			setXSLTResidualAttribute(parameter, "select", "xs:string(111)")
			bad := evaluateXSLTResidualSourceVariant(t, options, control, date, valid)
			if residualErrorCode(bad.executionError()) != "XTTE0590" {
				t.Fatal("an explicit string must fail integer conversion", bad.executionError())
			}
		})
	}

	t.Run("static-013/binding", func(t *testing.T) {
		item := loadPinnedResidualCase(t, directory, suiteXSLT, staticFile, "static-013")
		requireOriginalError(t, options, item, "XTTE0590")
		checkParameterText(t, evaluateXSLTResidualSourceVariant(t, options, item, date, valid), "0")
	})

	t.Run("static-012/binding", func(t *testing.T) {
		item := loadPinnedResidualCase(t, directory, suiteXSLT, staticFile, "static-012")
		requireOriginalError(t, options, item, "XTDE0050")
		control := item
		control.node = cloneResidualNode(item.node)
		invocation := control.node.child("test")
		supplied := loadPinnedResidualCase(t, directory, suiteXSLT, staticFile, "static-013c")
		parameter := cloneResidualNode(supplied.node.child("test").child(suiteParam))
		invocation.Children = append(invocation.Children, parameter)
		checkParameterText(t, evaluateResidualCase(t, options, control), "1110")
		setXSLTResidualAttribute(parameter, "select", "xs:string(111)")
		if bad := evaluateResidualCase(t, options, control); residualErrorCode(bad.executionError()) != "XTTE0590" {
			t.Fatal("an explicit string must fail integer conversion", bad.executionError())
		}
	})

	t.Run("error-0600a/binding", func(t *testing.T) {
		item := loadPinnedResidualCase(t, directory, suiteXSLT, errorFile, "error-0600a")
		original := evaluateResidualCase(t, options, item)
		if residualErrorCode(original.executionError()) != "XTTE0590" || original.AssertionError == nil {
			t.Fatal("incompatible decimal default", original.executionError(), original.AssertionError)
		}
		checkParameterText(t, evaluateXSLTResidualSourceVariant(t, options, item, `select="3.5"`, `select="7"`), "7")
	})

	t.Run("error-0610d/binding", func(t *testing.T) {
		item := loadPinnedResidualCase(t, directory, suiteXSLT, errorFile, "error-0610d")
		const declaration = `<xsl:param name="records" as="xs:integer"/>`
		const template = `<xsl:template name="initial">`
		local := evaluateXSLTResidualSourceEdit(t, options, item, func(raw []byte) []byte {
			raw = bytes.Replace(raw, []byte(declaration), nil, 1)
			return bytes.Replace(raw, []byte(template), []byte(template+declaration), 1)
		})
		if residualErrorCode(local.executionError()) != "XTDE0700" || local.AssertionError != nil {
			t.Fatal("missing initial-template parameter", local.executionError(), local.AssertionError)
		}
	})
}

func checkParameterText(t *testing.T, result residualCaseResult, want string) {
	t.Helper()
	if err := result.executionError(); err != nil {
		t.Fatal(err)
	}
	value, err := result.Evaluation.assertionValue(t.Context(), `normalize-space(.)`, nil)
	if err != nil || residualSequenceText(t, value) != want {
		t.Fatal("expected parameter result", want, value, err)
	}
}

func runXSLTAdditionalSchemaControls(t *testing.T, directory string) {
	t.Helper()

	options := schemaResidualOptions(directory)
	const importXML = `<xsl:import-schema namespace="http://www.w3.org/XML/1998/namespace"/>`
	const declareDoc = importXML + `<xsl:import-schema><xs:schema><xs:element name="doc" type="xs:anyType"/></xs:schema></xsl:import-schema>`
	for _, name := range []string{"attribute-1506", "attribute-1507"} {
		t.Run(name+"/schema-control", func(t *testing.T) {
			item := loadPinnedResidualCase(t, directory, suiteXSLT, "tests/insn/attribute/_attribute-test-set.xml", name)
			for _, result := range []residualCaseResult{evaluateResidualCase(t, options, item), evaluateXSLTResidualSourceVariant(t, options, item, importXML, declareDoc)} {
				if result.AssertionError != nil || residualErrorCode(result.executionError()) != "XTTE1555" {
					t.Fatal("document ID constraint", result.executionError(), result.AssertionError)
				}
			}
		})
	}
	t.Run("import-schema-137/schema-control", func(t *testing.T) {
		item := loadPinnedResidualCase(t, directory, suiteXSLT, "tests/decl/import-schema/_import-schema-test-set.xml", "import-schema-137")
		for _, result := range []residualCaseResult{
			evaluateResidualCase(t, options, item),
			evaluateXSLTResidualSourceVariant(t, options, item, `<z:familyname xsl:validation="strict">`, `<z:familyname>`),
		} {
			if result.AssertionError != nil || residualErrorCode(result.executionError()) != "XTTE1510" {
				t.Fatal("invalid first child of person", result.executionError(), result.AssertionError)
			}
		}
	})
	for _, test := range []struct {
		name, file, code, before, after, controlCode, assertion string
	}{
		{
			"accumulator-073", "tests/decl/accumulator/_accumulator-test-set.xml", "XTDE3362",
			`<xsl:mode `, `<xsl:mode use-accumulators="#all" `, "", "",
		},
		{
			"validation-0006", "tests/attr/validation/_validation-test-set.xml", "XTTE1540",
			`name="color" select="()"`, `name="color" select="42"`, "", `normalize-space(/out) = '[ 42 ]'`,
		},
		{
			"validation-1702", "tests/attr/validation/_validation-test-set.xml", "XTTE1515",
			` xsi:type="xs:elastic"`, "", "", `exists(/*/*[@id='ABC'])`,
		},
		{
			"import-schema-203", "tests/decl/import-schema/_import-schema-test-set.xml", "XTSE0220",
			`namespace="http://unexpected/"`, `namespace="http://ns.example.com/sch002"`, "XTDE0040", "",
		},
	} {
		t.Run(test.name+"/schema-control", func(t *testing.T) {
			item := loadPinnedResidualCase(t, directory, suiteXSLT, test.file, test.name)
			requireOriginalError(t, options, item, test.code)
			control := evaluateXSLTResidualSourceVariant(t, options, item, test.before, test.after)
			if test.controlCode != "" {
				if residualErrorCode(control.executionError()) != test.controlCode {
					t.Fatal("expected subsequent error", test.controlCode, control.executionError())
				}
				if test.controlCode != "XTDE0040" && control.AssertionError != nil {
					t.Fatal(control.AssertionError)
				}
				return
			}
			if err := control.executionError(); err != nil {
				t.Fatal(err)
			}
			if test.assertion == "" {
				if control.AssertionError != nil {
					t.Fatal(control.AssertionError)
				}
				return
			}
			if err := control.Evaluation.assertionTrue(t.Context(), test.assertion, nil); err != nil {
				t.Fatal(test.assertion, err)
			}
		})
	}
}
