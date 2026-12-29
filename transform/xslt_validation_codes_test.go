package transform_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXSLTAttributeValidationErrorCodes(t *testing.T) {
	t.Parallel()

	const row = `<xsl:variable name="row" as="element()"><r version="2.1"/></xsl:variable>`
	const parentless = `<xsl:variable name="a" as="attribute()"><xsl:attribute name="n" select="()" type="xs:integer"/></xsl:variable><xsl:value-of select="$a"/>`
	for _, trial := range []struct{ name, body, code string }{
		{"empty parentless integer", parentless, "XTTE1540"},
		{"shallow typed copy", row + `<out><xsl:copy select="$row/@version" type="xs:date"/></out>`, "XTTE1540"},
		{"deep typed copy", row + `<out><xsl:copy-of select="$row/@version" type="xs:date"/></out>`, "XTTE1540"},
		{"strict intrinsic ID", `<out><xsl:attribute name="xml:id" validation="strict">1</xsl:attribute></out>`, "XTTE1510"},
		{"lax intrinsic ID", `<out><xsl:attribute name="xml:id" validation="lax">1</xsl:attribute></out>`, "XTTE1515"},
		{"explicit ID type", `<out><xsl:attribute name="xml:id" type="xs:ID">1</xsl:attribute></out>`, "XTTE1540"},
		{"lax undeclared element with invalid typed content", `<out xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:integer" xsl:validation="lax">invalid</out>`, "XTTE1515"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{EnableXSLTSchemaImports: true})
			source := sheet(version30, `<xsl:template name="start">`+trial.body+`</xsl:template>`)
			compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{})
			if err != nil {
				t.Fatal(err)
			}

			_, err = compiled.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
			if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.code {
				t.Fatalf("got %v, want %s", err, trial.code)
			}
		})
	}
}

func TestXSLTLaxLocalType(t *testing.T) {
	t.Parallel()
	const body = `<xsl:template name="start">
 <xsl:variable name="v" as="element()"><out xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type=" xs:integer " xsl:validation="lax">007</out></xsl:variable>
 <xsl:value-of select="data($v) instance of xs:integer"/>
 </xsl:template>`
	e := engine(t, transform.Config{EnableXSLTSchemaImports: true})
	compiled, err := e.CompileXSLT(t.Context(), []byte(sheet(version30, body)), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	out, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
	if err != nil {
		t.Fatal(err)
	}

	if string(out.Primary) != "true" {
		t.Fatalf("expected xs:integer, got %q", out.Primary)
	}
}

func TestXSLTExternalSchemaNamespaceMismatch(t *testing.T) {
	t.Parallel()

	const schema = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:actual"/>`
	e := engine(t, transform.Config{EnableXSLTSchemaImports: true, Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(schema)), nil
	})})
	for _, ns := range []string{"urn:actual", "urn:other"} {
		source := sheet(version30, `<xsl:import-schema namespace="`+ns+`" schema-location="https://example.test/import.xsd"/>`)
		_, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{})
		if ns == "urn:actual" {
			if err != nil {
				t.Fatal(err)
			}

			continue
		}

		if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTSE0220" {
			t.Fatalf("got %v, want XTSE0220", err)
		}
	}
}
