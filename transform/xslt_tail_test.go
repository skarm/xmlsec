package transform_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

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
