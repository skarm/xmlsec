package xslt //nolint:testpackage // Exercises miscellaneous instructions through the internal compiler and invocation.

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform/internal/xdm"
	"github.com/skarm/xmlsec/transform/internal/xpath"
)

func TestAnalyzeStringSetsSegmentFocusAndRestoresOuterFocus(t *testing.T) {
	t.Parallel()
	const body = `<xsl:for-each select="r/n">
		<xsl:analyze-string select="string(.)" regex="([a-z])([0-9]+)">
			<xsl:matching-substring><xsl:value-of select="concat(position(), '/', last(), ':', regex-group(2), regex-group(1), '|')"/></xsl:matching-substring>
			<xsl:non-matching-substring><xsl:value-of select="concat(position(), '/', last(), ':', ., regex-group(1), '|')"/></xsl:non-matching-substring>
		</xsl:analyze-string>
		<xsl:value-of select="concat(position(), '/', last(), ':', @id, ';')"/>
	</xsl:for-each>`
	doc := parseTestDocument(t, `<r><n id="first">[a12-b3]</n><n id="second">abc</n></r>`)
	got, err := compileTestStylesheet(t, "", body).Transform(doc).Serialize(t.Context())
	requireSerialization(t, got, err, "1/5:[|2/5:12a|3/5:-|4/5:3b|5/5:]|1/2:first;1/1:abc|2/2:second;", "")
}

func TestAnalyzeStringLastFollowsNestedAndCapturedFocus(t *testing.T) {
	t.Parallel()

	const template = `<xsl:template name="f:describe"><xsl:value-of select="position() || '/' || last()"/></xsl:template>`
	const body = `<xsl:variable name="captured" as="function(*)*">
		<xsl:analyze-string select="'[1-2]'" regex="([0-9])">
			<xsl:matching-substring>
				<xsl:sequence select="last#0, function-lookup(QName('http://www.w3.org/2005/xpath-functions','last'), 0)"/>
			</xsl:matching-substring>
		</xsl:analyze-string>
	</xsl:variable>
	<xsl:value-of select="$captured ! .()" separator=","/><xsl:text>;</xsl:text>
	<xsl:analyze-string select="'a-b'" regex="([a-z])">
		<xsl:matching-substring>
			<xsl:call-template name="f:describe"/>
			<xsl:for-each select="(2, 1)">
				<xsl:sort select="if (last() eq 2) then . else -." data-type="number"/>
				<xsl:value-of select="."/>
			</xsl:for-each>
			<xsl:analyze-string select="'#22'" regex="[0-9]+">
				<xsl:matching-substring><xsl:call-template name="f:describe"/></xsl:matching-substring>
			</xsl:analyze-string>
			<xsl:value-of select="':' || regex-group(1) || ';'"/>
		</xsl:matching-substring>
	</xsl:analyze-string>`

	got, err := compileTestStylesheet(t, template, body).Transform(parseTestDocument(t, `<r/>`)).Serialize(t.Context())
	requireSerialization(t, got, err, "5,5,5,5;1/3122/2:a;3/3122/2:b;", "")
}

func TestAnalyzeStringCountsEmptyMatchesAfterNonemptyMatches(t *testing.T) {
	t.Parallel()

	const body = `<xsl:analyze-string select="'aaαaa'" regex="a*">
		<xsl:matching-substring><xsl:value-of select="'M' || . || ':' || position() || '/' || last() || ';'"/></xsl:matching-substring>
		<xsl:non-matching-substring><xsl:value-of select="'N' || . || ':' || position() || '/' || last() || ';'"/></xsl:non-matching-substring>
	</xsl:analyze-string>`
	got, err := compileTestStylesheet(t, "", body).Transform(parseTestDocument(t, `<r/>`)).Serialize(t.Context())
	requireSerialization(t, got, err, "Maa:1/5;M:2/5;Nα:3/5;Maa:4/5;M:5/5;", "")
}

func TestAnalyzeStringStopsAfterBothPositionGuards(t *testing.T) {
	t.Parallel()

	const body = `<xsl:analyze-string select="string(.)" regex="[ab]">
		<xsl:matching-substring>
			<xsl:if test="position() le 2"><xsl:value-of select="."/></xsl:if>
		</xsl:matching-substring>
		<xsl:non-matching-substring>
			<xsl:if test="position() lt 4"><xsl:value-of select="."/></xsl:if>
		</xsl:non-matching-substring>
	</xsl:analyze-string>`
	ctx := xpath.WithBudget(t.Context(), 250, 30, 1<<17, 15)
	doc := parseTestDocument(t, "<r>[a-b]"+strings.Repeat("x", 1<<15)+"a</r>")
	got, err := compileTestStylesheet(t, "", body).Transform(doc).Serialize(ctx)
	requireSerialization(t, got, err, "[a-", "")
}

func TestAnalyzeStringPositionGuardPreservesTrailingAndCapturedFocus(t *testing.T) {
	t.Parallel()

	const body = `<xsl:variable name="captured" as="function(*)*">
		<xsl:analyze-string select="'[a-b]'" regex="[ab]">
			<xsl:matching-substring>
				<xsl:if test="position() eq 2"><xsl:sequence select="last#0"/></xsl:if>
			</xsl:matching-substring>
		</xsl:analyze-string>
	</xsl:variable>
	<xsl:value-of select="$captured ! .()"/>
	<xsl:analyze-string select="'a-z'" regex="a">
		<xsl:matching-substring>
			<xsl:if test="position() le 2"><xsl:value-of select="."/></xsl:if>
		</xsl:matching-substring>
		<xsl:non-matching-substring>
			<xsl:if test="position() le 2"><xsl:value-of select="."/></xsl:if>
		</xsl:non-matching-substring>
	</xsl:analyze-string>`
	got, err := compileTestStylesheet(t, "", body).Transform(parseTestDocument(t, `<r/>`)).Serialize(t.Context())
	requireSerialization(t, got, err, "5a-z", "")
}

func TestAnalyzeStringPositionGuardIgnoresUserFunction(t *testing.T) {
	t.Parallel()

	const decl = `<xsl:function name="f:position" as="xs:integer"><xsl:sequence select="1"/></xsl:function>`
	const body = `<xsl:analyze-string select="'aa'" regex="a">
		<xsl:matching-substring>
			<xsl:if test="f:position() le 1"><xsl:value-of select="."/></xsl:if>
		</xsl:matching-substring>
	</xsl:analyze-string>`
	got, err := compileTestStylesheet(t, decl, body).Transform(parseTestDocument(t, `<r/>`)).Serialize(t.Context())
	requireSerialization(t, got, err, "aa", "")
}

func TestAnalyzeStringStopsAtFirstBodyErrorWithoutCountingUnusedFocus(t *testing.T) {
	t.Parallel()

	const throw = `error(QName('http://www.w3.org/2005/xqt-errors','FOAR0001'))`
	const body = `<xsl:analyze-string select="string(.)" regex="a">
		<xsl:matching-substring><xsl:sequence select="` + throw + `"/></xsl:matching-substring>
	</xsl:analyze-string>`
	doc := parseTestDocument(t, "<r>a"+strings.Repeat("x", 1<<15)+"</r>")
	for _, trial := range []struct {
		name, stylesheet string
		err              error
	}{
		{"unused_context_size", body, &xdm.Error{Code: "FOAR0001"}},
		{"demanded_context_size", strings.Replace(body, throw, "last()", 1), xpath.ErrBudget},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			ctx := xpath.WithBudget(t.Context(), 200, 30, 1<<17, 15)
			got, err := compileTestStylesheet(t, "", trial.stylesheet).Transform(doc).Serialize(ctx)
			if got != "" || !errors.Is(err, trial.err) {
				t.Fatalf("output = %q, %v; want typed %v and no output", got, err, trial.err)
			}
		})
	}
}

func TestAnalyzeStringKeepsMatchLimitInBothPasses(t *testing.T) {
	t.Parallel()

	for _, selectExpr := range []string{".", "last()"} {
		t.Run(selectExpr, func(t *testing.T) {
			t.Parallel()

			body := `<xsl:analyze-string select="'aa'" regex="a">
				<xsl:matching-substring><xsl:sequence select="` + selectExpr + `"/></xsl:matching-substring>
			</xsl:analyze-string>`
			inv := compileTestStylesheet(t, "", body).Transform(parseTestDocument(t, `<r/>`))
			got, err := inv.MaxResourceBytes(1).Serialize(t.Context())
			if got != "" || !errors.Is(err, ErrResourceTooLarge) {
				t.Fatalf("output = %q, %v; want typed match limit and no output", got, err)
			}
		})
	}
}

func TestAnalyzeStringKeepsSegmentConstructorScopes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body, want string
	}{
		{
			name: "local_bindings_do_not_escape_their_segment",
			body: `<xsl:variable name="s" select="'outer'"/>
				<xsl:analyze-string select="'a-a'" regex="a">
					<xsl:matching-substring>
						<xsl:variable name="s" select="'inner'"/>
						<xsl:value-of select="$s"/>
					</xsl:matching-substring>
					<xsl:non-matching-substring><xsl:value-of select="$s"/></xsl:non-matching-substring>
				</xsl:analyze-string>
				<xsl:value-of select="'|' || $s"/>`,
			want: "innerouterinner|outer",
		},
		{
			name: "conditional_output_observes_only_the_owning_segment",
			body: `<xsl:text>prefix:</xsl:text>
				<xsl:analyze-string select="'a-a'" regex="a">
					<xsl:matching-substring><xsl:on-empty>fallback</xsl:on-empty></xsl:matching-substring>
					<xsl:non-matching-substring>
						<xsl:text>-gap:</xsl:text>
						<xsl:on-non-empty>present-</xsl:on-non-empty>
					</xsl:non-matching-substring>
				</xsl:analyze-string>`,
			want: "prefix:fallback-gap:present-fallback",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			invocation := compileTestStylesheet(t, "", tc.body).Transform(parseTestDocument(t, `<r/>`))
			got, err := invocation.Serialize(t.Context())
			requireSerialization(t, got, err, tc.want, "")
		})
	}
}

func TestAnalyzeStringEnforcesVersionAndRegexRules(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, version, selectExpr, regex, flags, want, code string
	}{
		{name: "zero_length_matches_in_xslt_30", version: "3.0", selectExpr: "'é'", regex: "z*", want: "[]é[]"},
		{name: "zero_length_matches_rejected_in_xslt_20", version: "2.0", selectExpr: "'é'", regex: "z*", code: "XTDE1150"},
		{name: "quoted_regex_in_xslt_30", version: "3.0", selectExpr: "'a.b'", regex: ".", flags: "q", want: "a[.]b"},
		{name: "quoted_regex_rejected_in_xslt_20", version: "2.0", selectExpr: "'a.b'", regex: ".", flags: "q", code: "XTDE1145"},
		{name: "noncapturing_group_rejected_in_xslt_20", version: "2.0", selectExpr: "'a'", regex: "(?:a)", code: "XTDE1140"},
		{name: "free_spacing_noncapturing_group_rejected_in_xslt_20", version: "2.0", selectExpr: "'a'", regex: "( ? : a )", flags: "x", code: "XTDE1140"},
		{name: "literal_character_class_in_xslt_20", version: "2.0", selectExpr: "'('", regex: "[(?:]", want: "[(]"},
		{name: "escaped_class_bracket_in_xslt_20", version: "2.0", selectExpr: "'?'", regex: `[\](?:]`, want: "[?]"},
		{name: "escaped_bracket_does_not_begin_character_class", version: "2.0", selectExpr: "'[a'", regex: `\[(?:a)`, code: "XTDE1140"},
		{name: "empty_selection_matches_empty_input_in_xslt_30", version: "3.0", selectExpr: "()", regex: "z*", want: "[]"},
		{name: "empty_string_matches_empty_input_in_xslt_30", version: "3.0", selectExpr: "''", regex: "z*", want: "[]"},
		{name: "empty_selection_does_not_bypass_regex_validation", version: "3.0", selectExpr: "()", regex: "[", code: "XTDE1140"},
		{name: "empty_selection_rejected_in_xslt_20", version: "2.0", selectExpr: "()", regex: "z*", code: "XPTY0004"},
		{name: "multiple_values_are_rejected", version: "3.0", selectExpr: "('a', 'b')", regex: "a", code: "XPTY0004"},
		{name: "non_string_value_is_rejected", version: "3.0", selectExpr: "1", regex: "a", code: "XPTY0004"},
		{name: "invalid_flags_are_reported", version: "3.0", selectExpr: "'a'", regex: "a", flags: "j", code: "XTDE1145"},
		{name: "invalid_pattern_is_reported", version: "3.0", selectExpr: "'a'", regex: "[", code: "XTDE1140"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body := `<xsl:analyze-string select="` + tc.selectExpr + `" regex="` + tc.regex + `" flags="` + tc.flags + `">
				<xsl:matching-substring><xsl:value-of select="concat('[', ., ']')"/></xsl:matching-substring>
				<xsl:non-matching-substring><xsl:value-of select="."/></xsl:non-matching-substring>
			</xsl:analyze-string>`
			sheet := stylesheetDocument(t, "", body)
			compiler := NewCompiler()
			if tc.version == "2.0" {
				compiler = compiler.ProcessorVersion(processorXSLT20)
			}
			ss, err := compiler.Compile(t.Context(), sheet)
			if err != nil {
				t.Fatalf("compile analyze-string: %v", err)
			}
			got, err := ss.Transform(parseTestDocument(t, `<r/>`)).Serialize(t.Context())
			requireSerialization(t, got, err, tc.want, tc.code)
		})
	}

	t.Run("XPath 2 functions share the regular expression syntax", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct{ expression, want string }{
			{`matches('?', '[\](?:]')`, "true"},
			{`matches('a', '( ? : a )', 'x')`, ""},
		} {
			body := `<xsl:value-of select="` + tc.expression + `"/>`
			sheet, err := NewCompiler().ProcessorVersion(processorXSLT20).Compile(t.Context(), stylesheetDocument(t, "", body))
			if err != nil {
				t.Fatal(err)
			}

			got, err := sheet.Transform(parseTestDocument(t, "<r/>")).Serialize(t.Context())
			if tc.want != "" {
				requireSerialization(t, got, err, tc.want, "")
			} else if got != "" || !errors.Is(err, &xdm.Error{Code: "FORX0002"}) {
				t.Errorf("XPath 2 match returned %q, %v; want FORX0002 and no output", got, err)
			}
		}
	})
}

func TestWherePopulatedFiltersItemsBeforeConstruction(t *testing.T) {
	t.Parallel()
	const body = `<xsl:variable name="population" as="item()*">
		<xsl:where-populated>
			<xsl:sequence select="('', false(), 0, map{}, map{'k':''}, [(), ['', []]], [(), [0]], /*/empty, /*/present)"/>
		</xsl:where-populated>
	</xsl:variable>
	<xsl:value-of select="$population ! (if (. instance of map(*)) then 'map' else if (. instance of array(*)) then 'array' else if (. instance of element()) then local-name(.) else string(.))" separator="|"/>`
	doc := parseTestDocument(t, `<r><empty attr="ignored"/><present><child/></present></r>`)
	got, err := compileTestStylesheet(t, "", body).Transform(doc).Serialize(t.Context())
	requireSerialization(t, got, err, "false|0|map|array|present", "")
}

func TestAssertionsFollowInvocationPolicy(t *testing.T) {
	t.Parallel()
	const body = `<xsl:assert test="/*/@approved = 'yes'" error-code="f:required" select="'approval required'"/><xsl:text>accepted</xsl:text>`
	for _, tc := range []struct {
		name, source, want, code string
		enabled                  bool
	}{
		{name: "disabled_assertion_does_not_terminate", source: `<r/>`, want: "accepted"},
		{name: "successful_assertion_does_not_terminate", source: `<r approved="yes"/>`, want: "accepted", enabled: true},
		{name: "failed_assertion_reports_custom_code", source: `<r/>`, code: "required", enabled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var message recordingMessageHandler
			invocation := compileTestStylesheet(t, "", body).Transform(parseTestDocument(t, tc.source)).MessageHandler(&message)
			got, err := invocation.Serialize(WithAssertions(t.Context(), tc.enabled))
			requireSerialization(t, got, err, tc.want, tc.code)
			if tc.code == "" {
				if message.calls != 0 {
					t.Errorf("assertion delivered %d messages, want none", message.calls)
				}
			} else {
				var detail *XSLTError
				if !errors.As(err, &detail) || detail.CodeQName().URI != "urn:unit" {
					t.Errorf("assertion error = %v, want an expanded code in urn:unit", err)
				}
				if message.calls != 1 || !message.terminate || message.message != "approval required" {
					t.Errorf("assertion message = %q; calls = %d, terminate = %t; want one terminating approval message", message.message, message.calls, message.terminate)
				}
			}
		})
	}
}

func TestEvaluateUsesExplicitContextAndParameters(t *testing.T) {
	t.Parallel()
	const source = `<r xmlns="urn:data" xmlns:p="urn:data"><item n="7"/></r>`
	for _, tc := range []struct {
		name, body, want, code string
		xpathError             bool
	}{
		{name: "map_parameter_overrides_explicit_parameter", body: `<xsl:evaluate xpath="'$f:value * 2'" with-params="map{QName('urn:unit','value'):21}"><xsl:with-param name="f:value" select="7"/></xsl:evaluate>`, want: "42"},
		{name: "atomic_context_has_singleton_focus", body: `<xsl:evaluate context-item="20" xpath="'. * position() + last()'"/>`, want: "21"},
		{name: "node_context_uses_its_in_scope_prefixes", body: `<xsl:evaluate context-item="/*" namespace-context="/*" xmlns:p="urn:unused" xpath="'p:item/@n ! string(.)'"/>`, want: "7"},
		{name: "node_context_uses_its_default_namespace", body: `<xsl:evaluate context-item="/*" namespace-context="/*" xpath-default-namespace="urn:unused" xpath="'count(item)'"/>`, want: "1"},
		{name: "absent_context_does_not_inherit_caller_focus", body: `<xsl:evaluate xpath="'position()'"/>`, code: "XPDY0002", xpathError: true},
		{name: "context_item_rejects_multiple_items", body: `<xsl:evaluate context-item="(1, 2)" xpath="'1'"/>`, code: "XTTE3210"},
		{name: "namespace_context_requires_a_node", body: `<xsl:evaluate namespace-context="1" xpath="'1'"/>`, code: "XTTE3170"},
		{name: "namespace_context_requires_a_single_item", body: `<xsl:evaluate namespace-context="()" xpath="'1'"/>`, code: "XTTE3170"},
		{name: "params_map_requires_qname_keys", body: `<xsl:evaluate xpath="'1'" with-params="map{'value':21}"/>`, code: "XTTE3165"},
		{name: "params_map_requires_single_item", body: `<xsl:evaluate xpath="'1'" with-params="()"/>`, code: "XTTE3165"},
		{name: "caller_variable_is_out_of_scope", body: `<xsl:variable name="caller" select="7"/><xsl:evaluate xpath="'$caller'"/>`, code: "XTDE3160"},
		{name: "blank_xpath_source_is_rejected", body: `<xsl:evaluate xpath="'   '"/>`, code: "XTDE3160"},
		{name: "invalid_xpath_source_is_rejected", body: `<xsl:evaluate xpath="'1 +'"/>`, code: "XTDE3160"},
		{name: "result_type_enforces_cardinality", body: `<xsl:evaluate xpath="'(1, 2)'" as="xs:integer"/>`, code: "XPTY0004", xpathError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := compileTestStylesheet(t, "", tc.body).Transform(parseTestDocument(t, source)).Serialize(t.Context())
			if tc.xpathError {
				var detail *xdm.Error
				if got != "" || !errors.As(err, &detail) || detail.Code != tc.code {
					t.Fatalf("evaluate output = %q, error = %v; want no output and XPath error %s", got, err, tc.code)
				}
			} else {
				requireSerialization(t, got, err, tc.want, tc.code)
			}
		})
	}
}

func TestEvaluateBaseURIAppliesOnlyToDynamicExpression(t *testing.T) {
	t.Parallel()
	const body = `<xsl:value-of select="static-base-uri()"/>
		<xsl:text>|</xsl:text>
		<xsl:evaluate base-uri="{'https://example.test/temporary/'}" xpath="'resolve-uri(''report.xml'')'"/>
		<xsl:text>|</xsl:text>
		<xsl:evaluate xpath="'resolve-uri(''report.xml'')'"/>
		<xsl:text>|</xsl:text>
		<xsl:value-of select="static-base-uri()"/>`
	const baseURI = "https://example.test/styles/main.xsl"
	ss, err := NewCompiler().BaseURI(baseURI).Compile(t.Context(), stylesheetDocument(t, "", body))
	if err != nil {
		t.Fatalf("compile stylesheet: %v", err)
	}
	got, err := ss.Transform(parseTestDocument(t, `<r/>`)).Serialize(t.Context())
	const want = baseURI + "|https://example.test/temporary/report.xml|https://example.test/styles/report.xml|" + baseURI
	requireSerialization(t, got, err, want, "")
}
