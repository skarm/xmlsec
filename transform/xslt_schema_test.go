package transform_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/transform"
	"github.com/skarm/xmlsec/xsd"
)

func TestXSLTSchemaAwareInputAndConstructedValues(t *testing.T) {
	t.Parallel()

	const head = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:t="urn:typed" exclude-result-prefixes="#all">
	<xsl:output method="text"/>
	<xsl:template match="/">
		<xsl:apply-templates select="/*"/>
	</xsl:template>
	<xsl:template match="schema-element(t:account)">
		<xsl:variable name="generated" as="element()"><xsl:element name="generated" type="t:Money">4.25</xsl:element></xsl:variable>
		<xsl:variable name="copy" as="element()"><xsl:copy-of select="$generated" validation="preserve"/></xsl:variable>
		<xsl:variable name="rebuilt" as="element()"><t:account xsl:validation="strict" id="b">
			<t:balance>2</t:balance><t:amounts>3 4</t:amounts><t:note>ok</t:note>
		</t:account></xsl:variable>
		<xsl:value-of select="(system-property('xsl:is-schema-aware'),element-available('xsl:import-schema'),type-available('t:Money'),
			data(t:balance)+1, sum(data(t:amounts)), nilled(t:note), exists(id('a')),
			data($copy)+1, data($rebuilt/@currency), sum(data($rebuilt/t:amounts)))" separator="|"/>
	</xsl:template>
	<xsl:import-schema namespace="urn:typed"/>
	</xsl:stylesheet>`

	e, snapshot := newTypedEngine(t)
	typed, err := e.ValidateXML(t.Context(), snapshot)
	if err != nil {
		t.Fatal(err)
	}

	sheet, err := e.CompileXSLT(t.Context(), []byte(head), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	output, err := sheet.Transform(t.Context(), typed, transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}

	if got := strings.TrimSpace(string(output.Primary)); got != "yes|true|true|2.5|3.25|true|true|5.25|RUB|7" {
		t.Fatalf("schema-aware transform = %q", got)
	}
}

func TestXSLTSchemaAwareDetachedValidationAndCopies(t *testing.T) {
	t.Parallel()

	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:typed">
		<xs:element name="ref" type="xs:IDREF"/>
		<xs:attribute name="qty" type="xs:integer"/>
		<xs:complexType name="Empty"/>
	</xs:schema>`

	const open = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:t="urn:typed" xmlns:xs="http://www.w3.org/2001/XMLSchema"><xsl:output method="text"/>
		<xsl:import-schema namespace="urn:typed"/><xsl:template name="start">`
	const end = `</xsl:template></xsl:stylesheet>`

	engine, _ := newXSLTSchemaEngine(t, declaration)
	for _, test := range []struct {
		name, body, text, code string
	}{
		{"detached IDREF", `<xsl:variable name="v" as="element()"><t:ref xsl:validation="strict">unknown</t:ref></xsl:variable><xsl:value-of select="data($v) instance of xs:IDREF"/>`, "true", ""},
		{"document IDREF", `<xsl:document validation="strict"><t:ref>unknown</t:ref></xsl:document>`, "", "XTTE1555"},
		{"unknown type", `<xsl:attribute name="v" type="t:Unknown" select="'ok'"/>`, "", "XTSE1520"},
		{"complex attribute type", `<xsl:attribute name="v" type="t:Empty" select="'ok'"/>`, "", "XTSE1530"},
		{"typed attribute copies", `<xsl:variable name="source" as="element()"><n t:qty="7"/></xsl:variable>
			<xsl:variable name="shallow" as="attribute()"><xsl:copy select="$source/@t:qty" validation="strict"/></xsl:variable>
			<xsl:variable name="deep" as="attribute()"><xsl:copy-of select="$source/@t:qty" type="xs:integer"/></xsl:variable>
			<xsl:value-of select="sum((data($shallow), data($deep)))"/>`, "14", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			sheet, err := engine.CompileXSLT(t.Context(), []byte(open+test.body+end), transform.XSLTOptions{})
			actual := ""
			if err == nil {
				out, runErr := sheet.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
				err = runErr
				if err == nil {
					actual = string(out.Primary)
				}
			}

			if test.code == "" {
				if err != nil || actual != test.text {
					t.Fatalf("transform = %q, %v; want %q", actual, err, test.text)
				}

				return
			}

			if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != test.code {
				t.Fatalf("error = %v; want %s", err, test.code)
			}
		})
	}
}

func newXSLTSchemaEngine(t *testing.T, source string) (*transform.Engine, *xsd.Schema) {
	t.Helper()

	doc, err := document.Parse(t.Context(), []byte(source), document.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	schema, err := xsd.Compile(t.Context(), doc, xsd.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}

	engine, err := transform.NewEngine(transform.Config{Schema: schema})
	if err != nil {
		t.Fatal(err)
	}

	return engine, schema
}

func TestXSLTSchemaAwareQNameAugmentation(t *testing.T) {
	t.Parallel()

	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:qname">
		<xs:element name="root"><xs:complexType>
		<xs:attribute name="given" type="xs:QName"/>
		<xs:attribute name="added" type="xs:QName" default="fresh"/>
		</xs:complexType></xs:element>
	</xs:schema>`

	const stylesheet = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:import-schema namespace="urn:qname"/><xsl:template name="start">
			<root xmlns="urn:qname" given="known" xsl:validation="strict"/>
		</xsl:template></xsl:stylesheet>`

	engine, schema := newXSLTSchemaEngine(t, declaration)
	sheet, err := engine.CompileXSLT(t.Context(), []byte(stylesheet), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	out, err := sheet.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
	if err != nil {
		t.Fatal(err)
	}

	doc, err := document.Parse(t.Context(), out.Primary, document.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	checked, err := schema.Validate(t.Context(), doc)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name string
		want document.Name
	}{
		{"given", document.Name{Space: "urn:qname", Local: "known"}},
		{"added", document.Name{Local: "fresh"}},
	} {
		a, ok := checked.Attribute(doc.Root(), document.Name{Local: test.name})
		if !ok || a.Defaulted || len(a.Values) != 1 || a.Values[0].QName != test.want {
			t.Errorf("attribute %s in %s = %+v; want present QName %+v", test.name, out.Primary, a, test.want)
		}
	}
}

func TestXSLTSchemaAwareNestedTransform(t *testing.T) {
	t.Parallel()

	const stylesheet = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:t="urn:typed">
		<xsl:import-schema namespace="urn:typed"/><xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:variable name="v" as="element()"><xsl:element name="n" type="t:Money">4.75</xsl:element></xsl:variable>
			<xsl:value-of select="data($v)+1"/>
		</xsl:template></xsl:stylesheet>`

	engine, _ := newTypedEngine(t)
	xpath, err := engine.CompileXPath(t.Context(), `transform(map{'stylesheet-text':$sheet,'initial-template':QName('','start'),'delivery-format':'serialized'})?output`, transform.XPathOptions{Version: transform.XPath31})
	if err != nil {
		t.Fatal(err)
	}

	value, err := xpath.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "sheet"}: transform.Values(transform.String(stylesheet))}})
	if err != nil {
		t.Fatal(err)
	}

	text, err := value.Text()
	if err != nil || text != "5.75" {
		t.Fatalf("nested result = %q, %v; want 5.75", text, err)
	}
}

func TestXSLTSchemaAwarePolicyAndValidationFailures(t *testing.T) {
	t.Parallel()

	const prefix = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:t="urn:typed">
	<xsl:import-schema namespace="urn:typed"/>
	<xsl:template name="start">`

	const suffix = `</xsl:template></xsl:stylesheet>`

	e, _ := newTypedEngine(t)
	for _, test := range []struct {
		name, body, code string
	}{
		{"strict unknown element", `<made-up xsl:validation="strict"/>`, "XTTE1512"},
		{"lax checks declared children", `<wrapper xsl:validation="lax"><t:account/></wrapper>`, "XTTE1515"},
		{"typed computed element", `<xsl:element name="value" type="t:Money">-1</xsl:element>`, "XTTE1540"},
		{"typed document disallows two roots", `<xsl:document type="t:Money"><a/><b/></xsl:document>`, "XTTE1550"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			sheet, err := e.CompileXSLT(t.Context(), []byte(prefix+test.body+suffix), transform.XSLTOptions{})
			if err != nil {
				t.Fatal(err)
			}

			_, err = sheet.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
			if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != test.code {
				t.Fatalf("validation = %v; want %s", err, test.code)
			}
		})
	}

	source := strings.Replace(prefix+suffix, `namespace="urn:typed"`, `namespace="urn:other" schema-location="https://invalid.test/schema.xsd"`, 1)
	if _, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{}); err == nil {
		t.Fatal("stylesheet selected an unconfigured schema")
	}
}

func TestXSLTMergeSourceValidationAttributes(t *testing.T) {
	t.Parallel()

	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:t="urn:typed">
		<xsl:import-schema namespace="urn:typed"/>
		<xsl:template name="start">
			<xsl:merge><xsl:merge-source select="."`
	const end = `><xsl:merge-key select="."/></xsl:merge-source>
		<xsl:merge-action><xsl:sequence select="current-merge-group()"/></xsl:merge-action>
		</xsl:merge></xsl:template></xsl:stylesheet>`

	engine, _ := newTypedEngine(t)
	for _, test := range []struct {
		name       string
		attributes string
		code       string
	}{
		{"type_and_validation", ` for-each-source="'input.xml'" type="t:Money" validation="preserve"`, "XTSE1505"},
		{"type_on_item_source", ` for-each-item="1" type="t:Money"`, "XTSE0020"},
		{"validation_on_implicit_source", ` validation="strip"`, "XTSE0020"},
		{"type_on_document_source", ` for-each-source="'input.xml'" type="t:Money"`, ""},
		{"local_type_prefix", ` xmlns:local="urn:typed" for-each-source="'input.xml'" type="local:Money"`, ""},
		{"local_default_type_namespace", ` xpath-default-namespace="urn:typed" for-each-source="'input.xml'" type="Money"`, ""},
		{"validation_on_document_source", ` for-each-source="'input.xml'" validation="strict"`, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := engine.CompileXSLT(t.Context(), []byte(start+test.attributes+end), transform.XSLTOptions{})
			if test.code == "" {
				if err != nil {
					t.Fatal(err)
				}

				return
			}

			if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != test.code {
				t.Fatalf("compile error = %v, want %s", err, test.code)
			}
		})
	}
}
