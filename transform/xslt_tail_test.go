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
