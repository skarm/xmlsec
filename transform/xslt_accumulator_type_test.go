package transform_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXSLTAccumulatorStaticConversion(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	for _, tc := range []struct {
		name, required, initial, rule, code string
	}{
		{"appended name", "xs:integer*", "0", "$value, name(.)", "XPTY0004"},
		{"local function prefix", "xs:integer*", "0", "f:local-name(), $value", "XPTY0004"},
		{"unconditional boolean", "xs:date*", "()", "true()", "XPTY0004"},
		{"incompatible initial", "xs:integer*", "string('a')", "$value", "XPTY0004"},
		{"conditional result", "xs:integer*", "0", "if (@flag) then name(.) else $value", ""},
		{"optional result", "xs:integer*", "0", "node-name(.)", ""},
		{"inner argument", "xs:integer*", "0", "string-length(name(.))", ""},
		{"general atomic result", "xs:numeric*", "0", "sum((1,2))", ""},
		{"conditional fallback", "xs:integer*", "0", "($value, name(.))[1]", ""},
		{"numeric promotion", "xs:double*", "0", "count(@*)", ""},
		{"URI promotion", "xs:string*", "()", "namespace-uri(.)", ""},
		{"unrestricted atomics", "xs:anyAtomicType*", "0", "$value, name(.)", ""},
		{"string accepted", "xs:string*", "()", "$value, name(.)", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			source := sheet(version30, `<xsl:accumulator name="a" as="`+tc.required+`" initial-value="`+tc.initial+`">
				<xsl:accumulator-rule xmlns:f="http://www.w3.org/2005/xpath-functions" match="*" select="`+tc.rule+`"/>
			</xsl:accumulator><xsl:template name="start"/>`)
			_, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{})
			if tc.code == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != tc.code {
				t.Fatalf("got %v, want %s at compile time", err, tc.code)
			}
		})
	}
}

func TestXSLTAccumulatorStaticConversionImportPrecedence(t *testing.T) {
	t.Parallel()
	const bad = `<xsl:accumulator name="a" as="xs:integer*" initial-value="0"><xsl:accumulator-rule match="*" select="$value, name(.)"/></xsl:accumulator>`
	good := strings.Replace(bad, "name(.)", "string-length(name(.))", 1)
	duplicate := strings.Replace(good, `name="a"`, `name="b"`, 1)
	for _, tc := range []struct{ imported, local, code string }{
		{bad, good, ""},
		{good, bad, "XPTY0004"},
		{good, bad + duplicate + duplicate, "XTSE3350"},
	} {
		e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(sheet(version30, tc.imported))), ctx.Err()
		})})
		source := sheet(version30, `<xsl:import href="urn:accumulator"/>`+tc.local+`<xsl:template name="start"/>`)
		_, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{})
		if tc.code == "" {
			if err != nil {
				t.Fatal(err)
			}
		} else if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != tc.code {
			t.Fatalf("got %v, want %s", err, tc.code)
		}
	}
}

func TestXSLTAccumulatorRuleNamespaceScope(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	for _, tc := range []struct{ name, accumulator, rule, selectExpr, want string }{
		{"rule default", "", `xpath-default-namespace="urn:n"`, "$value + count(child)", "0 1"},
		{"inherited default", `xpath-default-namespace="urn:n"`, "", "$value + count(child)", "0 1"},
		{"reset default", `xpath-default-namespace="urn:n"`, `xpath-default-namespace=""`, "$value + count(child)", "1 1"},
		{"local function", `xmlns:p="http://www.w3.org/2005/xpath-functions"`, `xmlns:p="urn:custom"`, "p:name()", "5 5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			source := sheet(version30, `<xsl:output method="text"/>
			<xsl:function xmlns:p="urn:custom" name="p:name" as="xs:integer"><xsl:sequence select="5"/></xsl:function>
			<xsl:accumulator name="a" as="xs:integer" initial-value="0" `+tc.accumulator+`>
				<xsl:accumulator-rule match="n" `+tc.rule+` select="`+tc.selectExpr+`"/>
			</xsl:accumulator>
			<xsl:template name="start">
				<xsl:variable name="d"><r><n><child/></n><n xmlns="urn:n"><child/></n></r></xsl:variable>
				<xsl:value-of select="$d/r/*/accumulator-before('a')"/>
			</xsl:template>`)
			got, err := resourceStylesheetResult(t, e, source, false)
			if err != nil || got != tc.want {
				t.Fatalf("got %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}

func TestXSLTAccumulatorNameLists(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	for _, tc := range []struct {
		name, list string
		valid      bool
	}{
		{"empty", "", true},
		{"all", " #all ", true},
		{"local prefix", "p:total", true},
		{"expanded", "Q{urn:test}total", true},
		{"duplicate", "p:total&#x9;p:total", false},
		{"mixed", "#all p:total", false},
		{"bad prefix", "missing:total", false},
		{"missing declaration", "other", false},
		{"non-streamable declaration", "grounded", false},
		{"bad name", "bad:name:token", false},
		{"non XML space", "p:total&#xa0;other", false},
	} {
		for _, kind := range []string{"mode", "source-document"} {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				attrs := ` xmlns:p="urn:test" use-accumulators="` + tc.list + `"`
				body := `<xsl:mode` + attrs + `/>`
				if kind == "source-document" {
					body = `<xsl:template name="start"><xsl:source-document href="items.xml"` + attrs + `/></xsl:template>`
				}
				source := sheet(version30, `<xsl:accumulator name="grounded" initial-value="0"><xsl:accumulator-rule match="*" select="$value"/></xsl:accumulator><xsl:accumulator xmlns:q="urn:test" name="q:total" streamable="yes" initial-value="0"><xsl:accumulator-rule match="*" select="$value"/></xsl:accumulator>`+body)
				_, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{CheckStreamability: true})
				if tc.valid {
					if err != nil {
						t.Fatal(err)
					}
				} else if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTSE3300" {
					t.Fatalf("got %v, want XTSE3300", err)
				}
			})
		}
	}
}
