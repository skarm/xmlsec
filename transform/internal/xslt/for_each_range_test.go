//nolint:testpackage // Uses the internal compiler and invocation budget.
package xslt

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform/internal/xdm"
	"github.com/skarm/xmlsec/transform/internal/xpath"
)

func TestForEachRangeWithUnreachableBody(t *testing.T) {
	t.Parallel()

	const million = "1000000"
	deepOperand := strings.Repeat("(", 198) + "1" + strings.Repeat(")", 198)
	for _, tt := range []struct {
		name, body, output, errorCode string
	}{
		{name: "negative position", body: `<xsl:for-each select="1 to ` + million + `"><xsl:if test="position() = -1"><xsl:message terminate="yes">impossible</xsl:message></xsl:if></xsl:for-each><xsl:text>ok</xsl:text>`, output: "ok"},
		{name: "deep original syntax", body: `<xsl:for-each select="` + deepOperand + ` to 2"><xsl:if test="position() = 0"><xsl:sequence select="error()"/></xsl:if></xsl:for-each><xsl:text>ok</xsl:text>`, output: "ok"},
		{name: "reversed strict comparison", body: `<xsl:for-each select="1 to ` + million + `"><xsl:if test="1 gt position()"><xsl:sequence select="error()"/></xsl:if></xsl:for-each>`},
		{name: "positive position retains focus", body: `<xsl:for-each select="4 to 7"><xsl:if test="position() = 2"><xsl:value-of select="(., position(), last())" separator="|"/></xsl:if></xsl:for-each>`, output: "5|2|4"},
		{name: "range operand still evaluated", body: `<xsl:for-each select="1 to error()"><xsl:if test="position() = 0"><xsl:sequence select="()"/></xsl:if></xsl:for-each>`, errorCode: "FOER0000"},
		{name: "sort key still evaluated", body: `<xsl:for-each select="1 to 5"><xsl:sort select="error()"/><xsl:if test="position() = 0"><xsl:sequence select="()"/></xsl:if></xsl:for-each>`, errorCode: "FOER0000"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			stylesheet := compileTestStylesheet(t, "", tt.body)
			ctx := xpath.WithBudget(t.Context(), 2000, 100, 1000, 32)
			out, err := stylesheet.Transform(parseTestDocument(t, "<r/>")).Serialize(ctx)
			if tt.errorCode != "" {
				detail, ok := errors.AsType[*xdm.Error](err)
				if !ok || detail.Code != tt.errorCode || out != "" {
					t.Fatalf("output %q and error %v, want %s", out, err, tt.errorCode)
				}

				return
			}

			requireSerialization(t, out, err, tt.output, tt.errorCode)
		})
	}

	t.Run("used range retains node limit", func(t *testing.T) {
		t.Parallel()

		stylesheet := compileTestStylesheet(t, "", `<xsl:for-each select="1 to 1000"><xsl:value-of select="."/></xsl:for-each>`)
		ctx := xpath.WithBudget(t.Context(), 2000, 100, 1000, 32)
		_, err := stylesheet.Transform(parseTestDocument(t, "<r/>")).Serialize(ctx)
		if !errors.Is(err, xpath.ErrNodeSetLimit) {
			t.Fatal("wanted a population limit error", err)
		}
	})
}
