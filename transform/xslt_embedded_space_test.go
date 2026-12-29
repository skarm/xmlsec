package transform_test

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXSLTEmbeddedStylesheetSpace(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	const test = `let $doc := parse-xml($stylesheet), $before := serialize($doc),
		$result := transform(map{'stylesheet-node':$doc/*/*/*,'source-node':parse-xml('<r/>')})?output
		return string-join((string-length($result/*), string($result/*/@xml:space), serialize($doc) eq $before), ':')`
	for _, tc := range []struct{ name, middle, own, length string }{
		{"unknown ancestor", "unknown", "", "1"},
		{"unknown local", "preserve", "unknown", "1"},
		{"reset ancestor", "default", "unknown", "0"},
		{"reset local", "unknown", "default", "0"},
	} {
		for _, kind := range []string{"standard", "simplified"} {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				attr := ""
				if tc.own != "" {
					attr = ` xml:space="` + tc.own + `"`
				}
				want := tc.length + ":" + tc.own + ":true"
				module := `<out xsl:version="3.0"` + attr + `> </out>`
				if kind == "standard" {
					module = `<xsl:stylesheet version="3.0"` + attr + `><xsl:template match="/"><out> </out></xsl:template></xsl:stylesheet>`
					want = tc.length + "::true"
				}
				input := `<outer xml:space="preserve" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><inner xml:space="` + tc.middle + `">` + module + `</inner></outer>`
				result, err := query(t, e, test, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: variableStylesheet}: transform.Values(transform.String(input))}})
				if err != nil {
					t.Fatal(err)
				}
				if got := text(t, result); got != want {
					t.Fatalf("got %q, want %q", got, want)
				}
			})
		}
	}
}

func TestXSLTEmbeddedModuleSpace(t *testing.T) {
	t.Parallel()
	const module = `<outer xml:space="preserve" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><inner xml:space="unknown"><out xml:id="part" xsl:version="3.0"> </out></inner></outer>`
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(module)), nil
	})})
	for _, kind := range []string{nameInclude, nameImport} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			source := sheet(version30, `<xsl:`+kind+` href="module.xsl#part"/><xsl:template name="start">
				<xsl:variable name="v" as="element()"><xsl:apply-templates select="parse-xml('&lt;r/>')"/></xsl:variable>
				<xsl:value-of select="concat(string-length($v),':',count($v/@xml:space))"/>
			</xsl:template>`)
			got, err := resourceStylesheetResult(t, e, source, false)
			if err != nil || got != "1:0" {
				t.Fatalf("got %q (%v), want 1:0", got, err)
			}
		})
	}
}
