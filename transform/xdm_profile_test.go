package transform_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/transform"
	"github.com/skarm/xmlsec/xsd"
)

// Both hosts consume the same expressions, including a dynamic atomization error.
func schemaProbes() []string {
	return []string{
		`exists(/schema-element(t:account))`,
		`/*/t:balance instance of element(t:balance,t:Money)`,
		`data(/*/t:balance) instance of xs:untypedAtomic`,
		`data(/*/t:balance) instance of xs:decimal`,
		`data(/*/t:balance) + 2.25`,
		`count(data(/*/t:amounts))`,
		`data(/*/t:amounts) instance of t:Money+`,
		`sum(data(/*/t:amounts))`,
		`nilled(/*/t:note)`,
		`exists(id('a')/t:balance)`,
		`count(id('gone'))`,
		`data(/*/@id) instance of xs:ID`,
		`data(/*/@currency)`,
		`data(/*/@code)`,
		`data(/*/t:label)`,
		`'-1' castable as t:Money`,
		`'0' castable as t:Money`,
		`data(/*)`,
	}
}

const profileAnswers = "true|true|false|true|3.75|2|true|3.25|true|true|0|true|RUB|a b|x y|false|true|FOTY0012"

func profileXPath(t *testing.T, e *transform.Engine, input *transform.Document) string {
	t.Helper()
	var values []string
	for _, q := range schemaProbes() {
		p, err := e.CompileXPath(t.Context(), q, transform.XPathOptions{Namespaces: map[string]string{"t": "urn:typed"}})
		if err != nil {
			t.Fatal(q, err)
		}
		v, err := p.Evaluate(t.Context(), input, transform.XPathContext{})
		if detail, ok := errors.AsType[*transform.Error](err); ok && detail.Code == "FOTY0012" {
			values = append(values, detail.Code)
			continue
		}
		if err != nil {
			t.Fatal(q, err)
		}
		str, err := v.Text()
		if err != nil {
			t.Fatal(q, err)
		}
		values = append(values, str)
	}
	return strings.Join(values, "|")
}

func profileSheet(t *testing.T, e *transform.Engine, validation string) *transform.Stylesheet {
	t.Helper()
	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:t="urn:typed" xmlns:xs="http://www.w3.org/2001/XMLSchema">
 <xsl:import-schema namespace="urn:typed"/>
 <xsl:output method="text"/>
 <xsl:template match="/">
 <xsl:variable name="v" as="document-node()"><xsl:copy-of select="." validation="`
	const middle = `"/></xsl:variable>
 <xsl:for-each select="$v">`
	const end = `</xsl:for-each></xsl:template></xsl:stylesheet>`
	var body strings.Builder
	for i, q := range schemaProbes() {
		if i != 0 {
			body.WriteString(`<xsl:text>|</xsl:text>`)
		}
		body.WriteString(`<xsl:try><xsl:value-of select="` + q + `"/><xsl:catch errors="err:FOTY0012" xmlns:err="http://www.w3.org/2005/xqt-errors">FOTY0012</xsl:catch></xsl:try>`)
	}
	sheet, err := e.CompileXSLT(t.Context(), []byte(start+validation+middle+body.String()+end), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return sheet
}

func compareProfileValues(t *testing.T, want string) {
	t.Helper()
	e, src := newTypedEngine(t)
	typed, err := e.ValidateXML(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := e.Import(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	if got := profileXPath(t, e, typed); got != want {
		t.Fatalf("XPath %q want %q", got, want)
	}
	for _, mode := range []string{"strict", "lax", "preserve"} {
		doc := raw
		if mode == "preserve" {
			doc = typed
		}
		out, err := profileSheet(t, e, mode).Transform(t.Context(), doc, transform.XSLTContext{})
		if err != nil || string(out.Primary) != want {
			t.Fatalf("%s: %q, %v want %q", mode, out.Primary, err, want)
		}
	}
}

func TestSchemaHostAgreement(t *testing.T) {
	compareProfileValues(t, profileAnswers)
}

func schemaInvalidInputs() []string {
	return []string{
		strings.Replace(typedInstance, "1.50", "-1", 1),
		strings.Replace(typedInstance, "1  2.25", "1 -1", 1),
		strings.Replace(typedInstance, `id="a"`, "", 1),
		strings.Replace(typedInstance, `xsi:nil="true"/>`, `xsi:nil="true">bad</t:note>`, 1),
	}
}

func TestSchemaHostRejection(t *testing.T) {
	checkInvalidCopies(t)
}

func checkInvalidCopies(t *testing.T) {
	t.Helper()
	e, _ := newTypedEngine(t)
	for mode, code := range map[string]string{"strict": "XTTE1510", "lax": "XTTE1515"} {
		sheet := profileSheet(t, e, mode)
		for _, input := range schemaInvalidInputs() {
			src, err := document.Parse(t.Context(), []byte(input), document.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			if v, err := e.ValidateXML(t.Context(), src); v != nil || !errors.Is(err, xsd.ErrValidation) {
				t.Fatalf("%s accepted by validation: %v", input, err)
			}
			raw, err := e.Import(t.Context(), src)
			if err != nil {
				t.Fatal(err)
			}
			_, err = sheet.Transform(t.Context(), raw, transform.XSLTContext{})
			if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != code {
				t.Fatalf("%s %s: %v", mode, input, err)
			}
		}
	}
}

func TestSchemaHostNilledCopy(t *testing.T) {
	checkNilledCopies(t, "true|0|true|true|RUB", "false|1|false|false|RUB")
}

func checkNilledCopies(t *testing.T, validated, stripped string) {
	t.Helper()
	e, src := newTypedEngine(t)
	typed, err := e.ValidateXML(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	const query = `string-join((nilled(/*/t:note), count(data(/*/t:note)), data(/*/t:balance) instance of t:Money, data(/*/@currency) instance of xs:token, string(/*/@currency)) ! string(.),'|')`
	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:t="urn:typed" xmlns:xs="http://www.w3.org/2001/XMLSchema">
 <xsl:import-schema namespace="urn:typed"/>
 <xsl:output method="text"/>
 <xsl:template match="/">
 <xsl:variable name="v" as="document-node()"><xsl:copy-of select="." validation="`
	const end = `"/></xsl:variable>
 <xsl:for-each select="$v"><xsl:value-of select="` + query + `"/></xsl:for-each></xsl:template></xsl:stylesheet>`
	for _, mode := range []string{"strict", "preserve", "strip", "lax"} {
		t.Run(mode, func(t *testing.T) {
			sheet, err := e.CompileXSLT(t.Context(), []byte(start+mode+end), transform.XSLTOptions{})
			if err != nil {
				t.Fatal(err)
			}
			got, err := sheet.Transform(t.Context(), typed, transform.XSLTContext{})
			want := validated
			if mode == "strip" {
				want = stripped
			}
			if err != nil || string(got.Primary) != want {
				t.Fatalf("%s: %q, %v want %q", mode, got.Primary, err, want)
			}
		})
	}
}

func TestSchemaHostTextNodes(t *testing.T) {
	e, src := newTypedEngine(t)
	typed, err := e.ValidateXML(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	// XDM §6.2.4 permits retaining the original text children. The element
	// string-value still comes from the schema-normalized token.
	const expr = `string-join((string(/*/t:label), string(/*/t:label/text()), data(/*/t:label/text()) instance of xs:untypedAtomic, count(/*/t:note/text()),string(/*/@code)) ! string(.),'|')`
	q, err := e.CompileXPath(t.Context(), expr, transform.XPathOptions{Namespaces: map[string]string{"t": "urn:typed"}})
	if err != nil {
		t.Fatal(err)
	}
	v, err := q.Evaluate(t.Context(), typed, transform.XPathContext{})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.Text(); err != nil || got != "x y|  x    y  |true|0|a b" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestSchemaHostElementOnly(t *testing.T) {
	const schema = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
 <xs:complexType name="Parent"><xs:sequence><xs:element name="v" type="xs:token"/><xs:element name="d" type="xs:token" default=" default   here "/></xs:sequence></xs:complexType>
 <xs:element name="r" type="Parent"/></xs:schema>`
	e, _ := newXSLTSchemaEngine(t, schema)
	const src = `<r> <v> a  b </v>  <d><!--empty--></d> </r>`
	raw, err := document.Parse(t.Context(), []byte(src), document.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	typed, err := e.ValidateXML(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	const expr = `string-join((string(/r), string-join(/r//text(),''), string(/r/d), count(/r/d/text()),count(/r/d/comment()))!string(.),'|')`
	q, err := e.CompileXPath(t.Context(), expr, transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}
	v, err := q.Evaluate(t.Context(), typed, transform.XPathContext{})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.Text(); err != nil || got != " a  b default here| a  b default here|default here|1|1" {
		t.Fatalf("%q %v", got, err)
	}
}

const schemaWhitespace = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
 <xs:element name="root"><xs:complexType><xs:sequence>
  <xs:element name="v" type="xs:string"/>
  <xs:element name="m"><xs:complexType mixed="true"><xs:sequence><xs:element name="w" type="xs:token"/></xs:sequence></xs:complexType></xs:element>
 </xs:sequence><xs:attribute name="key" type="xs:ID"/></xs:complexType></xs:element>
</xs:schema>`
const sourceWhitespace = `<root key="s">  <v>   </v><!--kept--><![CDATA[  ]]><m> <w>v</w> </m>  </root>`

func TestSchemaHostWhitespaceIsolation(t *testing.T) {
	checkWhitespaceIsolation(t, "0|1|2|1|1")
}

func checkWhitespaceIsolation(t *testing.T, want string) {
	t.Helper()
	e, _ := newXSLTSchemaEngine(t, schemaWhitespace)
	raw, err := document.Parse(t.Context(), []byte(sourceWhitespace), document.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := e.Import(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	typed, err := e.ValidateXML(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	const expr = `string-join((count(/root/text()),count(/root/v/text()),count(/root/m/text()),count(/root/comment()),count(id('s'))) ! string(.),'|')`
	q, err := e.CompileXPath(t.Context(), expr, transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for view, expected := range map[*transform.Document]string{typed: want, plain: "3|1|2|1|0"} {
		v, err := q.Evaluate(t.Context(), view, transform.XPathContext{})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := v.Text(); err != nil || got != expected {
			t.Fatalf("got %q %v, want %q", got, err, expected)
		}
	}
	sheet, err := e.CompileXSLT(t.Context(), []byte(sheet(version30, `<xsl:import-schema/><xsl:template match="/"><xsl:value-of select="`+expr+`"/></xsl:template>`)), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	out, err := sheet.Transform(t.Context(), typed, transform.XSLTContext{})
	if err != nil || string(out.Primary) != want {
		t.Fatalf("XSLT %q %v, want %q", out.Primary, err, want)
	}
}
