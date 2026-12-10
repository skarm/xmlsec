package transform_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/transform"
	"github.com/skarm/xmlsec/xsd"
)

const typedSchema = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:t="urn:typed" targetNamespace="urn:typed" elementFormDefault="qualified">
  <xs:simpleType name="Money"><xs:restriction base="xs:decimal"><xs:minInclusive value="0"/></xs:restriction></xs:simpleType>
  <xs:simpleType name="Amounts"><xs:list itemType="t:Money"/></xs:simpleType>
  <xs:element name="account">
    <xs:complexType><xs:sequence>
      <xs:element name="balance" type="t:Money"/>
      <xs:element name="amounts" type="t:Amounts"/>
      <xs:element name="note" type="xs:token" nillable="true"/>
      <xs:element name="label" type="xs:token" minOccurs="0"/>
    </xs:sequence><xs:attribute name="id" type="xs:ID" use="required"/>
      <xs:attribute name="currency" type="xs:token" default="RUB"/>
      <xs:attribute name="code" type="xs:token"/>
    </xs:complexType>
  </xs:element>
</xs:schema>`

const typedInstance = `<t:account xmlns:t="urn:typed" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" id="a" code="  a    b  ">
  <t:balance>1.50</t:balance><t:amounts> 1  2.25 </t:amounts><t:note xsi:nil="true"/><t:label>  x    y  </t:label>
</t:account>`

func TestSchemaAwareXPath(t *testing.T) {
	t.Parallel()

	const namespace = "urn:typed"
	engine, snapshot := newTypedEngine(t)
	typed, err := engine.ValidateXML(t.Context(), snapshot)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		expression string
		want       bool
	}{
		{`exists(/schema-element(t:account))`, true},
		{`data(/t:account/t:balance) instance of t:Money`, true},
		{`data(/t:account/t:balance) + 2.25 eq 3.75`, true},
		{`data(/t:account/t:amounts) instance of t:Money+`, true},
		{`sum(data(/t:account/t:amounts)) eq 3.25`, true},
		{`nilled(/t:account/t:note) and empty(data(/t:account/t:note))`, true},
		{`exists(id('a')/t:balance)`, true},
		{`data(/t:account/@currency) eq 'RUB'`, true},
		{`string(/t:account/@code) eq 'a b'`, true},
		{`string(/t:account/t:label) eq 'x y'`, true},
		{`"4.5" cast as t:Money eq 4.5`, true},
		{`"-4.5" castable as t:Money`, false},
	} {
		t.Run(test.expression, func(t *testing.T) {
			t.Parallel()

			program, err := engine.CompileXPath(t.Context(), test.expression, transform.XPathOptions{Namespaces: map[string]string{"t": namespace}})
			if err != nil {
				t.Fatal(err)
			}

			selected, err := program.Evaluate(t.Context(), typed, transform.XPathContext{})
			if err != nil {
				t.Fatal(err)
			}

			got, err := selected.EffectiveBoolean()
			if err != nil || got != test.want {
				t.Fatalf("value = %v, %v; want %v", got, err, test.want)
			}
		})
	}

	program, err := engine.CompileXPath(t.Context(), `data(/*)`, transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := program.Evaluate(t.Context(), typed, transform.XPathContext{}); err == nil {
		t.Fatal("element-only content was atomized")
	} else if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "FOTY0012" {
		t.Fatalf("element-only content = %v; want FOTY0012", err)
	}

	untyped, err := engine.Import(t.Context(), snapshot)
	if err != nil {
		t.Fatal(err)
	}

	if selected, err := program.Evaluate(t.Context(), untyped, transform.XPathContext{}); err != nil || selected.Len() != 1 {
		t.Fatalf("ordinary import was implicitly typed = %v, %v", selected, err)
	}
}

func TestSchemaValidationRejectsInvalidInstance(t *testing.T) {
	t.Parallel()

	engine, _ := newTypedEngine(t)
	invalid := strings.Replace(typedInstance, "1.50", "-1.50", 1)
	doc, err := document.Parse(t.Context(), []byte(invalid), document.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	if got, err := engine.ValidateXML(t.Context(), doc); got != nil || !errors.Is(err, xsd.ErrValidation) {
		t.Fatalf("invalid input = %v, %v", got, err)
	}
}

func TestSchemaValidationBoundsTypedList(t *testing.T) {
	t.Parallel()

	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="values"><xs:simpleType><xs:list itemType="xs:integer"/></xs:simpleType></xs:element>
</xs:schema>`
	ctx := t.Context()
	schemaDoc, err := document.Parse(ctx, []byte(src), document.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	schema, err := xsd.Compile(ctx, schemaDoc, xsd.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}

	e := engine(t, transform.Config{Schema: schema, Limits: transform.Limits{MaxNodes: 8}})
	d, err := document.Parse(ctx, []byte("<values>"+strings.Repeat("1 ", 64)+"</values>"), document.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	if view, err := e.ValidateXML(ctx, d); view != nil || !errors.Is(err, transform.ErrLimit) {
		t.Fatalf("oversized typed list = %v, %v", view, err)
	}
}

func newTypedEngine(t *testing.T) (*transform.Engine, *document.Document) {
	t.Helper()

	schemaDoc, err := document.Parse(t.Context(), []byte(typedSchema), document.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	schema, err := xsd.Compile(t.Context(), schemaDoc, xsd.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}

	engine, err := transform.NewEngine(transform.Config{Schema: schema})
	if err != nil {
		t.Fatal(err)
	}

	snapshot, err := document.Parse(t.Context(), []byte(typedInstance), document.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	return engine, snapshot
}
