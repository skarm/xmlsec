package transform_test

import (
	"errors"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXSLTMergeSourceNames(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	source := func(attrs string) string {
		return `<xsl:merge-source ` + attrs + ` select="1"><xsl:merge-key select="."/></xsl:merge-source>`
	}
	for _, tc := range []struct{ name, sources, code string }{
		{"empty", source(`name=""`), "XTSE0020"},
		{"blank", source(`name=" &#x9;"`), "XTSE0020"},
		{"qualified", source(`xmlns:p="urn:prefix" name="p:one"`), "XTSE0020"},
		{"non XML whitespace", source(`name="&#xA0;one"`), "XTSE0020"},
		{"duplicate normalized names", source(`name="one"`) + source(`name=" one "`), "XTSE3190"},
		{"named and anonymous", source(`name=" &#x9;one&#xD;"`) + source("") + source(""), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body := `<xsl:template name="start"><xsl:merge>` + tc.sources + `<xsl:merge-action><xsl:value-of select="count(current-merge-group('one')) || '/' || count(current-merge-group())"/></xsl:merge-action></xsl:merge></xsl:template>`
			style, err := e.CompileXSLT(t.Context(), []byte(sheet(version30, body)), transform.XSLTOptions{})
			if tc.code != "" {
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != tc.code {
					t.Fatalf("compile = %v, want %s", err, tc.code)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out, err := style.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
			if err != nil {
				t.Fatal(err)
			}
			if got := string(out.Primary); got != "1/3" {
				t.Fatalf("merge membership = %q, want 1/3", got)
			}
		})
	}
}

func TestXSLTMergeSourceAttributeCombinations(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	for _, attrs := range []string{
		`for-each-item="()" streamable="no"`,
		`for-each-item="()" streamable="yes"`,
		`for-each-item="()" use-accumulators=""`,
		`use-accumulators="#all"`,
	} {
		t.Run(attrs, func(t *testing.T) {
			t.Parallel()
			body := `<xsl:template name="start"><xsl:merge><xsl:merge-source ` + attrs + ` select="."><xsl:merge-key select="."/></xsl:merge-source><xsl:merge-action/></xsl:merge></xsl:template>`
			for _, options := range []transform.XSLTOptions{{}, {CheckStreamability: true}, {Streaming: true}} {
				_, err := e.CompileXSLT(t.Context(), []byte(sheet(version30, body)), options)
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTSE3195" {
					t.Errorf("compile with %+v = %v, want XTSE3195", options, err)
				}
			}
		})
	}
}

func TestXSLTMergeSourceAccumulatorReferences(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	for _, tc := range []struct {
		list    string
		checked bool
		code    string
	}{
		{"missing", false, "XTSE3300"},
		{"unknown:n", false, "XTSE3300"},
		{"a a", false, "XTSE3300"},
		{"a #all", false, "XTSE3300"},
		{"a", false, ""},
		{"a", true, "XTSE3300"},
		{"#all", true, ""},
	} {
		body := `<xsl:template name="start">
 <xsl:merge><xsl:merge-source for-each-source="'doc.xml'" use-accumulators="` + tc.list + `" select="r/n">
 <xsl:merge-key select="@id"/></xsl:merge-source><xsl:merge-action/></xsl:merge></xsl:template>
 <xsl:accumulator name="a" initial-value="0"><xsl:accumulator-rule match="n" select="$value + 1"/></xsl:accumulator>`
		_, err := e.CompileXSLT(t.Context(), []byte(sheet(version30, body)), transform.XSLTOptions{CheckStreamability: tc.checked})
		if tc.code == "" {
			if err != nil {
				t.Errorf("list %q checked=%t: %v", tc.list, tc.checked, err)
			}
		} else if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != tc.code {
			t.Errorf("list %q checked=%t: got %v, want %s", tc.list, tc.checked, err, tc.code)
		}
	}
}
