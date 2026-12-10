package schematypes

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/transform/internal/xpath"
	"github.com/skarm/xmlsec/xsd"
)

// FunctionsSchema supplies the XSD 1.0 built-in declarations for the
// xpath-functions namespace (XPath and XQuery Functions and Operators 3.1,
// appendix C). They require no application resources or resolver.
//
//nolint:gochecknoglobals // Cache the immutable standard schema across engines.
var FunctionsSchema = sync.OnceValues(func() (*xsd.Schema, error) {
	ctx := context.Background()

	var source strings.Builder
	fmt.Fprintf(&source, `<s:schema xmlns:s="%s" xmlns:f="%s" targetNamespace="%s" elementFormDefault="qualified">`,
		xsd.Namespace, xpath.NSFn, xpath.NSFn)
	source.WriteString(analyzeStringDeclarations)
	writeJSONDeclarations(&source)
	source.WriteString(`</s:schema>`)

	doc, err := document.Parse(ctx, []byte(source.String()), document.DefaultLimits())
	if err != nil {
		return nil, err
	}

	return xsd.Compile(ctx, doc, xsd.CompileOptions{})
})

const analyzeStringDeclarations = `
<s:element name="group" type="f:group-type"/>
<s:element name="match" type="f:match-type"/>
<s:element name="non-match" type="s:string"/>
<s:element name="analyze-string-result" type="f:analyze-string-result-type"/>
<s:complexType mixed="true" name="group-type">
  <s:sequence><s:element maxOccurs="unbounded" ref="f:group" minOccurs="0"/></s:sequence>
  <s:attribute type="s:positiveInteger" name="nr"/>
</s:complexType>
<s:complexType mixed="true" name="match-type">
  <s:sequence><s:element maxOccurs="unbounded" ref="f:group" minOccurs="0"/></s:sequence>
</s:complexType>
<s:complexType mixed="true" name="analyze-string-result-type">
  <s:choice maxOccurs="unbounded" minOccurs="0"><s:element ref="f:match"/><s:element ref="f:non-match"/></s:choice>
</s:complexType>`

const (
	jsonForeignAttribute = `<s:anyAttribute namespace="##other" processContents="skip"/>`
	jsonKeyAttribute     = `<s:attributeGroup ref="f:key-group"/>`
)

func writeJSONDeclarations(source *strings.Builder) {
	const (
		mapName      = "map"
		declarations = `<s:simpleType name="finiteNumberType"><s:restriction base="s:double">
  <s:minExclusive value="-INF"/><s:maxExclusive value="INF"/>
</s:restriction></s:simpleType>
<s:attributeGroup name="key-group">
  <s:attribute type="s:string" name="key" use="required"/>
  <s:attribute type="s:boolean" name="escaped-key" default="false"/>
</s:attributeGroup>`
	)
	source.WriteString(declarations)

	values := []string{mapName, "array", "string", "number", "boolean", "null"}
	for _, value := range values {
		fmt.Fprintf(source, `<s:element type="f:%sType" name="%s">`, value, value)

		if value == mapName {
			source.WriteString(`<s:unique name="unique-key"><s:selector xpath="*"/><s:field xpath="@key"/><s:field xpath="@escaped-key"/></s:unique>`)
		}

		source.WriteString(`</s:element>`)
	}

	source.WriteString(`<s:complexType name="arrayType"><s:choice maxOccurs="unbounded" minOccurs="0">`)

	for _, value := range values {
		fmt.Fprintf(source, `<s:element ref="f:%s"/>`, value)
	}

	fmt.Fprintf(source, `</s:choice>%s</s:complexType>`, jsonForeignAttribute)

	source.WriteString(`<s:complexType name="mapType"><s:choice maxOccurs="unbounded" minOccurs="0">`)

	for _, value := range values {
		fmt.Fprintf(source, `<s:element name="%s" type="f:%sWithinMapType">`, value, value)

		if value == mapName {
			source.WriteString(`<s:unique name="unique-key-2"><s:selector xpath="*"/><s:field xpath="@key"/></s:unique>`)
		}

		source.WriteString(`</s:element>`)
	}

	fmt.Fprintf(source, `</s:choice>%s</s:complexType>`, jsonForeignAttribute)

	for _, value := range values[:2] {
		fmt.Fprintf(source, `<s:complexType name="%sWithinMapType"><s:complexContent><s:extension base="f:%sType">%s</s:extension></s:complexContent></s:complexType>`,
			value, value, jsonKeyAttribute)
	}

	for _, value := range []struct{ name, base, extra string }{
		{"string", "s:string", `<s:attribute type="s:boolean" name="escaped" default="false"/>`},
		{"number", "f:finiteNumberType", ""},
		{"boolean", "s:boolean", ""},
	} {
		fmt.Fprintf(source, `<s:complexType name="%sType"><s:simpleContent><s:extension base="%s">%s%s</s:extension></s:simpleContent></s:complexType>`,
			value.name, value.base, value.extra, jsonForeignAttribute)
		fmt.Fprintf(source, `<s:complexType name="%sWithinMapType"><s:simpleContent><s:extension base="f:%sType">%s</s:extension></s:simpleContent></s:complexType>`,
			value.name, value.name, jsonKeyAttribute)
	}

	fmt.Fprintf(source, `<s:complexType name="nullType"><s:sequence/>%s</s:complexType><s:complexType name="nullWithinMapType">%s</s:complexType>`,
		jsonForeignAttribute, jsonKeyAttribute)
}
