package transform_test

import (
	"errors"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestStrictParentContentBeforeMissingDeclaration(t *testing.T) {
	t.Parallel()

	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:t="urn:typed" targetNamespace="urn:typed" elementFormDefault="qualified">
		<xs:element name="parent"><xs:complexType><xs:sequence>
			<xs:element name="first" type="xs:string"/>
			<xs:element name="missing" type="xs:string"/>
		</xs:sequence></xs:complexType></xs:element>
	</xs:schema>`
	const open = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:t="urn:typed" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
		<xsl:import-schema namespace="urn:typed"/>
		<xsl:template name="later"><t:missing xsl:validation="strict"/></xsl:template>
		<xsl:template name="start">`
	const end = `</xsl:template></xsl:stylesheet>`
	const later = `<xsl:call-template name="later"/>`
	const wrong = `<xsl:element name="t:other" validation="lax"/>`

	e, _ := newXSLTSchemaEngine(t, declaration)
	for _, test := range []struct{ name, body, code string }{
		{"wrong first child", `<t:parent xsl:validation="strict">` + wrong + later + `</t:parent>`, "XTTE1510"},
		{"computed parent", `<xsl:element name="t:parent" validation="strict"><t:other/>` + later + `</xsl:element>`, "XTTE1510"},
		{"valid prefix", `<t:parent xsl:validation="strict"><t:first/>` + later + `</t:parent>`, "XTTE1512"},
		{"skipped branch", `<t:parent xsl:validation="strict"><xsl:if test="false()">` + wrong + `</xsl:if><t:first/>` + later + `</t:parent>`, "XTTE1512"},
		{"lax parent", `<t:parent xsl:validation="lax">` + wrong + later + `</t:parent>`, "XTTE1512"},
		{"xsi type", `<t:parent xsl:validation="strict" xsi:type="t:Other">` + wrong + later + `</t:parent>`, "XTTE1512"},
		{"unknown parent", `<t:unknown xsl:validation="strict">` + wrong + later + `</t:unknown>`, "XTTE1512"},
		{"other dynamic failure", `<t:parent xsl:validation="strict">` + wrong + `<xsl:sequence select="error()"/></t:parent>`, "FOER0000"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			sheet, err := e.CompileXSLT(t.Context(), []byte(open+test.body+end), transform.XSLTOptions{})
			if err != nil {
				t.Fatal(err)
			}

			_, err = sheet.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
			if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != test.code {
				t.Fatalf("error = %v, want %s", err, test.code)
			}
		})
	}
}
