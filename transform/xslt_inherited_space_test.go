package transform_test

import (
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXSLTInheritedSpaceTextCount(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
 <xsl:output method="text"/>
 <xsl:strip-space elements="*"/>
 <xsl:mode streamable="yes"/>
 <xsl:template match="/"><xsl:value-of select="count(/r/a/b/text())"/></xsl:template>
 </xsl:stylesheet>`
	s, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{Streaming: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, input, want string }{
		{"inherited", `<r xml:space="preserve"><a><b> </b></a></r>`, "1"},
		{"ignored parent", `<r xml:space="preserve"><a xml:space="other"><b> </b></a></r>`, "1"},
		{"ignored local", `<r xml:space="preserve"><a><b xml:space="other"> </b></a></r>`, "1"},
		{"reset", `<r xml:space="preserve"><a xml:space="default"><b xml:space="other"> </b></a></r>`, "0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			doc, err := e.Parse(t.Context(), []byte(c.input))
			if err != nil {
				t.Fatal(err)
			}
			out, err := s.Transform(t.Context(), doc, transform.XSLTContext{})
			if err != nil {
				t.Fatal(err)
			}
			if got := string(out.Primary); got != c.want {
				t.Errorf("tree got %q, want %q", got, c.want)
			}
			result, err := s.ExecuteStream(t.Context(), strings.NewReader(c.input), "", transform.XSLTContext{})
			if err != nil {
				t.Fatal(err)
			}
			stream, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if got := string(stream.Primary); got != c.want {
				t.Errorf("stream got %q, want %q", got, c.want)
			}
		})
	}
}
