package transform_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXSLTMutuallyRecursiveFunctions(t *testing.T) {
	t.Parallel()

	const body = `
		<xsl:template name="start"><xsl:value-of select="f:even(200, 0)"/></xsl:template>
		<xsl:function name="f:even" as="xs:integer">
		  <xsl:param name="n" as="xs:integer"/>
		  <xsl:param name="total" as="xs:integer"/>
		  <xsl:variable name="next" as="xs:integer" select="$n - 1"/>
		  <xsl:sequence select="if ($n = 0) then $total else f:odd($next, $total + $n)"/>
		</xsl:function>
		<xsl:function name="f:odd" as="xs:integer">
		  <xsl:param name="n" as="xs:integer"/>
		  <xsl:param name="total" as="xs:integer"/>
		  <xsl:sequence select="f:even($n - 1, $total + $n)"/>
		</xsl:function>`
	for _, test := range []struct {
		name, body, wantError string
		operations            int
		outputBytes           int
	}{
		{name: "tail", body: body},
		{name: "bounded work", body: body, operations: 2000},
		{name: "cumulative numeric result", body: strings.Replace(body, `then $total else`, `then `+strings.Repeat("9", 80)+` else`, 1), outputBytes: 4000},
		{name: "cumulative return scans", body: strings.ReplaceAll(strings.Replace(body, `then $total else`, `then 1 to 512 else`, 1), `as="xs:integer">`, `as="xs:integer*">`), operations: 20_000},
		{name: "non-tail recursion", body: strings.Replace(body, `select="f:even($n - 1, $total + $n)"`, `select="f:even($n - 1, $total + $n) + 1"`, 1)},
		{name: "distinct return type", body: strings.ReplaceAll(strings.Replace(body, `name="f:odd" as="xs:integer"`, `name="f:odd" as="xs:double"`, 1), `f:even(200, 0)`, `f:even(2, 0)`), wantError: "XTTE0780"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Limits: transform.Limits{MaxDepth: 24, MaxOperations: test.operations, MaxOutputBytes: test.outputBytes}})
			style := stylesheet(t, e, strings.Replace(sheet("3.0", test.body), `version="3.0"`, `version="3.0" xmlns:f="urn:tail"`, 1))
			got, err := style.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
			if test.wantError != "" {
				detail, ok := errors.AsType[*transform.Error](err)
				if got != nil || !ok || detail.Code != test.wantError {
					t.Fatalf("expected return-type error %s; got %v, %v", test.wantError, got, err)
				}

				return
			}

			if test.name != "tail" {
				if got != nil || !errors.Is(err, transform.ErrLimit) {
					t.Fatalf("expected a resource limit; got %v, %v", got, err)
				}

				return
			}

			if err != nil || got == nil || string(got.Primary) != "20100" {
				t.Fatalf("tail calls = %v, %v; want 20100", got, err)
			}
		})
	}
}

func TestXSLTTailFunctionEffects(t *testing.T) {
	t.Parallel()

	const recursive = `<xsl:function name="Q{urn:tail}walk" as="xs:integer">
		<xsl:param name="n" as="xs:integer"/>
		<xsl:variable name="next" select="$n - 1"/>
		<xsl:sequence select="if ($n = 0) then %s else Q{urn:tail}walk(%s)"/>
	</xsl:function>`
	const call = `<xsl:value-of select="Q{urn:tail}walk(100)"/>`

	t.Run("callback and argument error order", func(t *testing.T) {
		t.Parallel()

		stop := errors.New("test stopped at the twentieth argument")
		remaining := int64(99)
		e := engine(t, transform.Config{Limits: transform.Limits{MaxDepth: 24}, Functions: []transform.Function{{
			Name:  transform.Name{Space: "urn:tail", Local: "visit"},
			Arity: 1,
			Call: func(_ context.Context, args []transform.Sequence) (transform.Sequence, error) {
				want := text(t, args[0])
				if want != strconv.FormatInt(remaining, 10) {
					t.Fatalf("tail argument = %s; want %d", want, remaining)
				}

				remaining--
				if remaining == 19 {
					return transform.Sequence{}, stop
				}

				return args[0], nil
			},
		}}})
		body := fmt.Sprintf(recursive, "0", `Q{urn:tail}visit($next)`) + `<xsl:template name="start">` + call + `</xsl:template>`
		style := stylesheet(t, e, sheet("3.0", body))
		got, err := style.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
		if got != nil || !errors.Is(err, stop) || remaining != 19 {
			t.Fatalf("expected the first host error after 80 ordered arguments; got %v, %v and remaining=%d", got, err, remaining)
		}
	})

	for _, test := range []struct {
		name, base, extra, prefix, code string
	}{
		{
			name: "temporary output", base: `Q{urn:tail}publish()`, code: "XTDE1480",
			extra: `<xsl:function name="Q{urn:tail}publish" as="xs:integer"><xsl:result-document href="urn:tail-output"><out/></xsl:result-document><xsl:sequence select="0"/></xsl:function>`,
		},
		{
			name: "secondary read conflict", base: `xs:integer(doc('urn:tail-output')/out)`, code: "XTDE1500",
			prefix: `<xsl:result-document href="urn:tail-output"><out>42</out></xsl:result-document>`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Limits: transform.Limits{MaxDepth: 24}, Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				t.Error("a conflicting read must be stopped before invoking the resolver")
				return nil, transform.ErrResource
			})})
			body := fmt.Sprintf(recursive, test.base, "$next") + test.extra + `<xsl:template name="start">` + test.prefix + call + `</xsl:template>`
			style := stylesheet(t, e, sheet("3.0", body))
			got, err := style.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
			detail, ok := errors.AsType[*transform.Error](err)
			if got != nil || !ok || detail.Code != test.code {
				t.Fatalf("expected %s; got %v, %v", test.code, got, err)
			}
		})
	}
}

func TestXSLTLetTailFunctions(t *testing.T) {
	t.Parallel()

	const body = `
		<xsl:template name="start">
		  <xsl:value-of select="Q{urn:tail}walk(200, function() { -1 })"/>
		</xsl:template>
		<xsl:function name="Q{urn:tail}walk">
		  <xsl:param name="n"/>
		  <xsl:param name="read"/>
		  <xsl:sequence select="if ($n = 0) then $read()
		    else let $next := $n - 1, $capture := function() { $next }
		         return Q{urn:tail}walk($next, $capture)"/>
		</xsl:function>`

	for _, test := range []struct {
		name        string
		body        string
		limits      transform.Limits
		observedCap string
	}{
		{name: "lexical capture", body: body},
		{
			name:        "call in binding remains pending",
			body:        strings.Replace(body, "return Q{urn:tail}walk($next, $capture)", ", $result := Q{urn:tail}walk($next, $capture) return $result", 1),
			observedCap: "recursion limit",
		},
		{
			name:        "numeric result propagation",
			body:        strings.Replace(body, "then $read()", "then "+strings.Repeat("9", 80), 1),
			limits:      transform.Limits{MaxOutputBytes: 4000},
			observedCap: "XML execution resource limit exceeded",
		},
		{
			name:        "let result accumulation",
			body:        strings.Replace(body, "then $read()", "then 1 to 512", 1),
			limits:      transform.Limits{MaxOperations: 20_000},
			observedCap: "XML execution resource limit exceeded",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			limits := test.limits
			limits.MaxDepth = 24
			e := engine(t, transform.Config{Limits: limits})
			style := stylesheet(t, e, sheet("3.0", test.body))

			got, err := style.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
			if test.observedCap != "" {
				if got != nil || !errors.Is(err, transform.ErrLimit) || !strings.Contains(err.Error(), test.observedCap) {
					t.Fatalf("expected %s; got %v, %v", test.observedCap, got, err)
				}

				return
			}

			if err != nil || got == nil || string(got.Primary) != "0" {
				t.Fatalf("tail let closure = %v, %v; want 0", got, err)
			}
		})
	}
}

func TestXSLTLetTailResourceFailureOrder(t *testing.T) {
	t.Parallel()

	const body = `
		<xsl:template name="start">
		  <xsl:value-of select="count(f:a())"/>
		</xsl:template>
		<xsl:function name="f:a" as="xs:integer*">
		  %s
		  <xsl:sequence select="let $unused := 0 return f:b()"/>
		</xsl:function>
		<xsl:function name="f:b" as="xs:integer*">
		  %s
		  <xsl:sequence select="f:c()"/>
		</xsl:function>
		<xsl:function name="f:c" as="xs:integer*">
		  <xsl:sequence select="f:d()"/>
		</xsl:function>
		<xsl:function name="f:d" as="xs:integer*">
		  <xsl:sequence select="1 to 90"/>
		  <xsl:sequence select="1 to 90"/>
		</xsl:function>`

	for _, test := range []struct {
		name       string
		operations int
		want       string
	}{
		{"return type scan exhausts work", 530, "XML execution resource limit exceeded"},
		{"let accumulation exhausts work", 620, "XML execution resource limit exceeded"},
		{"let reaches its item limit", 670, "xpath: node-set length limit exceeded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 100, MaxOperations: test.operations}})
			for _, prefix := range []string{
				`<xsl:variable name="unused" select="false()"/>`,
				`<xsl:if test="false()"><xsl:sequence select="()"/></xsl:if>`,
			} {
				source := strings.Replace(sheet("3.0", fmt.Sprintf(body, prefix, prefix)), `version="3.0"`, `version="3.0" xmlns:f="urn:tail"`, 1)
				style := stylesheet(t, e, source)

				got, err := style.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
				if got != nil || !errors.Is(err, transform.ErrLimit) || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("with %s, expected %s; got %v, %v", prefix, test.want, got, err)
				}
			}
		})
	}
}

func TestXSLTNamedTailCalls(t *testing.T) {
	t.Parallel()

	const body = `
		<xsl:template name="start">
		  <xsl:call-template name="walk">
		    <xsl:with-param name="n" select="1"/>
		    <xsl:with-param name="total" select="0"/>
		    <xsl:with-param name="unit" select="1" tunnel="yes"/>
		  </xsl:call-template>
		</xsl:template>
		<xsl:template name="walk">
		  <xsl:param name="n" required="yes"/>
		  <xsl:param name="total" required="yes"/>
		  <xsl:param name="unit" tunnel="yes" select="10"/>
		  <xsl:variable name="sum" select="$unit + $total"/>
		  <xsl:if test="$n = 1001"><xsl:value-of select="$sum"/></xsl:if>
		  <xsl:if test="$n &lt; 1001">
		    <xsl:call-template name="walk">
		      <xsl:with-param name="n" select="$n + 1"/>
		      <xsl:with-param name="total" select="$sum"/>
		      <xsl:with-param name="unit" select="$unit + 1" tunnel="yes"/>
		    </xsl:call-template>
		  </xsl:if>
		</xsl:template>`
	e := engine(t, transform.Config{Limits: transform.Limits{MaxDepth: 32}})
	for _, version := range []string{"2.0", "3.0"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()

			program := stylesheet(t, e, sheet(version, body))
			output, err := program.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
			if err != nil || output == nil || string(output.Primary) != "501501" {
				t.Fatalf("tail calls = %v, %v; want 501501", output, err)
			}
		})
	}
}

func TestXSLTNamedRecursiveTextOutput(t *testing.T) {
	t.Parallel()

	const body = `
		<xsl:template name="start">
		  <xsl:call-template name="walk">
		    <xsl:with-param name="n" select="150"/>
		    <xsl:with-param name="unit" select="0" tunnel="yes"/>
		  </xsl:call-template>
		</xsl:template>
		<xsl:template name="walk">
		  <xsl:param name="n" required="yes"/>
		  <xsl:param name="unit" tunnel="yes" required="yes"/>
		  <xsl:if test="$n = 0"><xsl:text>base|</xsl:text></xsl:if>
		  <xsl:if test="$n &gt; 0">
		    <xsl:variable name="saved" select="$n + 10"/>
		    <xsl:call-template name="walk">
		      <xsl:with-param name="n" select="$n - 1"/>
		      <xsl:with-param name="unit" select="$unit + 1" tunnel="yes"/>
		    </xsl:call-template>
		    <xsl:value-of select="concat($saved, ':', $unit)"/>
		    <xsl:value-of select="'|'"/>
		  </xsl:if>
		</xsl:template>`

	var want strings.Builder
	want.WriteString("base|")

	for n := 1; n <= 150; n++ {
		fmt.Fprintf(&want, "%d:%d|", n+10, 150-n)
	}

	for _, version := range []string{"2.0", "3.0"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Limits: transform.Limits{MaxDepth: 16}})
			style := stylesheet(t, e, sheet(version, body))
			result, err := style.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
			if err != nil || result == nil || string(result.Primary) != want.String() {
				t.Fatalf("recursive text output = %v, %v; want %q", result, err, want.String())
			}
		})
	}
}

func TestXSLTNamedRecursiveTextOutputLimits(t *testing.T) {
	t.Parallel()

	const body = `
		<xsl:template name="start">
		  <xsl:call-template name="walk"><xsl:with-param name="n" select="20"/></xsl:call-template>
		</xsl:template>
		<xsl:template name="walk">
		  <xsl:param name="n" required="yes"/>
		  <xsl:if test="$n = 0"><xsl:value-of select="trace('base', 'recursion-trace')"/></xsl:if>
		  <xsl:if test="$n &gt; 0">
		    <xsl:call-template name="walk"><xsl:with-param name="n" select="$n - 1"/></xsl:call-template>
		    <xsl:value-of select="if ($n = 2) then error() else trace($n, 'recursion-trace')"/>
		  </xsl:if>
		</xsl:template>`

	for _, test := range []struct {
		name        string
		nodes       int
		errCode     string
		traceValues []string
	}{
		{name: "deferred error preserves trace order", nodes: 1000, errCode: "FOER0000", traceValues: []string{"base", "1"}},
		{name: "pending bindings are bounded", nodes: 24},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Limits: transform.Limits{MaxDepth: 12, MaxNodes: test.nodes}})
			style := stylesheet(t, e, sheet("3.0", body))

			var trace strings.Builder
			result, err := style.Transform(t.Context(), nil, transform.XSLTContext{
				Template: transform.Name{Local: "start"},
				Context:  transform.DynamicContext{TraceWriter: &trace},
			})
			if test.errCode == "" {
				if result != nil || !errors.Is(err, transform.ErrLimit) || !strings.Contains(err.Error(), "recursion limit exceeded") || trace.Len() != 0 {
					t.Fatalf("expected a bounded continuation stack; got %v, %v and trace %q", result, err, trace.String())
				}

				return
			}

			detail, ok := errors.AsType[*transform.Error](err)
			if result != nil || !ok || detail.Code != test.errCode {
				t.Fatalf("expected deferred %s; got %v, %v", test.errCode, result, err)
			}

			lines := strings.Split(strings.TrimSpace(trace.String()), "\n")
			if len(lines) != len(test.traceValues) {
				t.Fatalf("trace = %q; want values %v", lines, test.traceValues)
			}

			for i, value := range test.traceValues {
				if !strings.HasSuffix(lines[i], value) {
					t.Fatalf("trace = %q; want values %v", lines, test.traceValues)
				}
			}
		})
	}
}

func TestXSLTNamedRecursiveTextOutputFallsBackAtCapacity(t *testing.T) {
	t.Parallel()

	const body = `<xsl:output method="text"/>
		<xsl:template name="start">
		  <xsl:call-template name="walk"><xsl:with-param name="n" select="20"/></xsl:call-template>
		</xsl:template>
		<xsl:template name="walk">
		  <xsl:param name="n" required="yes"/>
		  <xsl:if test="$n &gt; 0">
		    <xsl:variable name="saved" select="$n + 10"/>
		    <xsl:call-template name="walk">
		      <xsl:with-param name="n" select="trace($n - 1, 'call-argument')"/>
		    </xsl:call-template>
		    <xsl:value-of select="$saved"/>
		  </xsl:if>
		</xsl:template>`
	const want = "1112131415161718192021222324252627282930"

	for _, limit := range []int{32, 48, 64, 80, 120} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: limit}})
			style := stylesheet(t, e, sheet("3.0", body))

			var trace strings.Builder
			result, err := style.Transform(t.Context(), nil, transform.XSLTContext{
				Template: transform.Name{Local: "start"},
				Context:  transform.DynamicContext{TraceWriter: &trace},
			})
			if err != nil || result == nil || string(result.Primary) != want {
				t.Fatalf("recursive text output = %v, %v; want %q", result, err, want)
			}

			lines := strings.Split(strings.TrimSpace(trace.String()), "\n")
			if len(lines) != 20 {
				t.Fatalf("arguments evaluated %d times; want 20", len(lines))
			}

			for i, line := range lines {
				if line != fmt.Sprintf("[trace] call-argument: %d", 19-i) {
					t.Fatalf("argument %d = %q; want %d", i, line, 19-i)
				}
			}
		})
	}
}

func TestXSLTNamedTailCallControlLimits(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name, recurse, errorText string
	}{
		{"non-tail still consumes depth", `<xsl:call-template name="start"/><xsl:text>after</xsl:text>`, "recursion limit exceeded"},
		{"tail loop still consumes work", `<xsl:call-template name="start"/>`, "XML execution resource limit exceeded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Limits: transform.Limits{MaxDepth: 16, MaxOperations: 128}})
			program := stylesheet(t, e, sheet("3.0", `<xsl:template name="start">`+test.recurse+`</xsl:template>`))
			output, err := program.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
			if output != nil || !errors.Is(err, transform.ErrLimit) || !strings.Contains(err.Error(), test.errorText) {
				t.Fatalf("template recursion = %v, %v; want %q", output, err, test.errorText)
			}
		})
	}
}

func TestXSLTTemplateRuleTailCalls(t *testing.T) {
	t.Parallel()

	const start = `
		<xsl:mode name="walk"/>
		<xsl:variable name="value" select="'global'"/>
		<xsl:variable name="input" as="element()">
		  <root><xsl:for-each select="1 to 1000"><step n="{.}"/></xsl:for-each><stop/></root>
		</xsl:variable>
		<xsl:template name="start">
		  <xsl:variable name="value" select="'local'"/>
		  <xsl:apply-templates select="$input/step[1]" mode="walk">
		    <xsl:with-param name="sum" select="0"/>
		    <xsl:with-param name="count" select="1" tunnel="yes"/>
		  </xsl:apply-templates>
		  <xsl:value-of select="concat('|', $value)"/>
		</xsl:template>
		<xsl:template match="stop" mode="walk">
		  <xsl:param name="sum" required="yes"/>
		  <xsl:param name="count" tunnel="yes" required="yes"/>
		  <xsl:value-of select="string-join(($sum, $count, position(), last(), $value) ! string(.), ':')"/>
		</xsl:template>
		<xsl:template match="step" mode="walk">
		  <xsl:param name="sum" required="yes"/>
		  <xsl:param name="count" tunnel="yes" required="yes"/>
		  <xsl:variable name="value" select="xs:integer(@n) + $sum"/>
		  <xsl:variable name="next" select="following-sibling::*[1]"/>`

	for _, test := range []struct{ name, selectExpr, open, close string }{
		{name: "direct", selectExpr: "$next"},
		{name: "conditional", selectExpr: "$next", open: `<xsl:if test="exists($next)">`, close: `</xsl:if>`},
		{name: "singleton for-each", selectExpr: ".", open: `<xsl:for-each select="$next">`, close: `</xsl:for-each>`},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			e := engine(t, transform.Config{Limits: transform.Limits{MaxDepth: 32}})
			program := stylesheet(t, e, sheet("3.0", start+test.open+
				`<xsl:apply-templates select="`+test.selectExpr+`" mode="#current">
				  <xsl:with-param name="sum" select="$value"/>
				  <xsl:with-param name="count" select="$count + position() + last() - 1" tunnel="yes"/>
				</xsl:apply-templates>`+test.close+`</xsl:template>`))
			out, err := program.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
			const want = "500500:1001:1:1:global|local"
			if err != nil || out == nil || string(out.Primary) != want {
				t.Fatalf("template rule tail calls = %v, %v; want %q", out, err, want)
			}
		})
	}
}

func TestXSLTTemplateRuleTailCallBoundaries(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ name, body, want, errText, as string }{
		{name: "multiple for-each items", body: `<xsl:for-each select="(., .)"><xsl:apply-templates select="."/></xsl:for-each>`, errText: "recursion limit exceeded"},
		{name: "multiple applied items", body: `<xsl:apply-templates select="(., .)"/>`, errText: "recursion limit exceeded"},
		{name: "non-tail still consumes depth", body: `<xsl:apply-templates select="."/><xsl:text>after</xsl:text>`, errText: "recursion limit exceeded"},
		{name: "typed result retains its frame", body: `<xsl:apply-templates select="."/>`, errText: "recursion limit exceeded", as: ` as="item()*"`},
		{name: "tail loop consumes work", body: `<xsl:apply-templates select="."/>`, errText: "XML execution resource limit exceeded"},
		{name: "conditional output waits for callee", body: `
			<xsl:on-non-empty><xsl:text>before</xsl:text></xsl:on-non-empty>
			<xsl:if test="empty(following-sibling::step)"><xsl:text>end</xsl:text></xsl:if>
			<xsl:if test="following-sibling::step"><xsl:apply-templates select="following-sibling::step[1]"/></xsl:if>`, want: "beforebeforeend"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			e := engine(t, transform.Config{Limits: transform.Limits{MaxDepth: 16, MaxOperations: 180}})
			program := stylesheet(t, e, sheet("3.0", `
				<xsl:template match="/"><xsl:apply-templates select="root/step[1]"/></xsl:template>
				<xsl:template match="step"`+test.as+`>`+test.body+`</xsl:template>`))
			doc, err := e.Parse(t.Context(), []byte(`<root><step/><step/></root>`))
			if err != nil {
				t.Fatal(err)
			}
			out, err := program.Transform(t.Context(), doc, transform.XSLTContext{})
			if test.errText == "" {
				if err != nil || out == nil || string(out.Primary) != test.want {
					t.Fatalf("template rule tail calls = %v, %v; want %q", out, err, test.want)
				}

				return
			}
			if out != nil || !errors.Is(err, transform.ErrLimit) || !strings.Contains(err.Error(), test.errText) {
				t.Fatalf("template rule tail calls = %v, %v; want %q", out, err, test.errText)
			}
		})
	}
}
