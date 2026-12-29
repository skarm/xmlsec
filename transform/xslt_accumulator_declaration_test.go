package transform_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXSLTAccumulatorDeclarationAttributes(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	for _, tc := range []struct{ name, decl, rule, code string }{
		{"bad boolean", `streamable="maybe"`, "", "XTSE0020"},
		{"empty boolean", `streamable=""`, "", "XTSE0020"},
		{"boolean XML whitespace", `streamable=" &#x9;true "`, "", ""},
		{"non XML whitespace", `streamable="&#xA0;yes"`, "", "XTSE0020"},
		{"unknown declaration", `streamble="yes"`, "", "XTSE0090"},
		{"unknown rule", "", `new-value="yes"`, "XTSE0090"},
		{"extension", `xmlns:f="urn:ext" f:check="yes"`, "", ""},
		{"invalid phase", "", `phase="after"`, "XTSE0020"},
		{"empty phase", "", `phase=""`, "XTSE0020"},
		{"invalid phase separator", "", `phase="end&#xA0;"`, "XTSE0020"},
		{"xml whitespace", "", `phase=" &#xA;end "`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := sheet(version30, `<xsl:accumulator name="a" initial-value="0" `+tc.decl+`><xsl:accumulator-rule match="*" select="$value+1" `+tc.rule+`/></xsl:accumulator>`)
			_, err := e.CompileXSLT(t.Context(), []byte(s), transform.XSLTOptions{})
			if tc.code == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != tc.code {
				t.Fatalf("got %v, want %s", err, tc.code)
			}
		})
	}
}

func TestXSLTAccumulatorPhaseWhitespace(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	for _, phase := range []string{"start", "end"} {
		t.Run(phase, func(t *testing.T) {
			t.Parallel()
			s := sheet(version30, `<xsl:output method="text"/><xsl:mode use-accumulators="#all"/>
 <xsl:accumulator name="a" initial-value="10"><xsl:accumulator-rule phase=" &#x9;`+phase+` " match="r" select="$value+1"/></xsl:accumulator>
 <xsl:template match="r"><xsl:value-of select="accumulator-before('a'), accumulator-after('a')"/></xsl:template>`)
			style := stylesheet(t, e, s)
			doc, err := e.Parse(t.Context(), []byte("<r/>"))
			if err != nil {
				t.Fatal(err)
			}
			out, err := style.Transform(t.Context(), doc, transform.XSLTContext{})
			if err != nil {
				t.Fatal(err)
			}
			want := "11 11"
			if phase == "end" {
				want = "10 11"
			}
			if string(out.Primary) != want {
				t.Fatalf("got %q, want %q", out.Primary, want)
			}
		})
	}
}

func TestXSLTAccumulatorDeferredStreamCheck(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	for _, tc := range []struct{ name, declaration string }{
		{"mode", `<xsl:mode name="other" use-accumulators="a"/>`},
		{"source", `<xsl:template name="other"><xsl:source-document href="other.xml" use-accumulators="a"/></xsl:template>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := sheet(version30, `<xsl:mode streamable="yes"/>`+tc.declaration+`
			<xsl:accumulator name="a" initial-value="0" as="xs:integer"><xsl:accumulator-rule match="row" select="$value+1"/></xsl:accumulator>
			<xsl:template match="/"><xsl:value-of select="count(/r/row)"/></xsl:template>`)
			style := stylesheet(t, e, s)
			in := strings.NewReader("<r><row/></r>")
			_, err := style.ExecuteStream(t.Context(), in, "", transform.XSLTContext{})
			if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTSE3300" || in.Len() != int(in.Size()) {
				t.Fatalf("got %v and %d remaining bytes", err, in.Len())
			}
		})
	}
}

func TestXSLTStreamableAttributeLexicalSpace(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	for _, value := range []string{"", " ", "&#xA0;yes", "not-a-boolean", "&#x9;false "} {
		for _, kind := range []string{"mode", "source-document"} {
			t.Run(kind+"/"+value, func(t *testing.T) {
				t.Parallel()
				body := `<xsl:mode streamable="` + value + `"/>`
				if kind == "source-document" {
					body = `<xsl:template name="start"><xsl:source-document streamable="` + value + `" href="other.xml"/></xsl:template>`
				}
				_, err := e.CompileXSLT(t.Context(), []byte(sheet(version30, body)), transform.XSLTOptions{})
				if value == "&#x9;false " {
					if err != nil {
						t.Fatal(err)
					}
					return
				}
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTSE0020" {
					t.Fatalf("got %v, want XTSE0020", err)
				}
			})
		}
	}
}
