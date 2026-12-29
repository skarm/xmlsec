package xsd_test

import (
	"errors"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xsd"
)

// XSD 1.0 §4.3.2(4) tests the occurrence of the attribute after namespace
// use, regardless of URI equality. XSD 1.1 §4.3.2 allows ignoring both hints.
func TestRepeatedLocationOrder(t *testing.T) {
	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="root"/></xs:schema>`
	const head = `<root xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:p="urn:p" xsi:noNamespaceSchemaLocation="a.xsd">`
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		s := schema(t, src, xsd.CompileOptions{Version: v})
		for _, path := range []string{"a.xsd", "b.xsd"} {
			for _, body := range []string{
				`<p:a xsi:schemaLocation="urn:p a.xsd"/><b><c xsi:schemaLocation="urn:p ` + path + `"/></b>`,
				`<p:a xsi:noNamespaceSchemaLocation="` + path + `"/>`,
			} {
				_, err := s.Validate(t.Context(), xml(t, head+body+`</root>`))
				if v == xsd.Version10 && !errors.Is(err, xsd.ErrValidation) || v == xsd.Version11 && err != nil {
					t.Errorf("edition %v, %s: %v", v, body, err)
				}
			}
		}
	}
}

func TestConsistentLocations(t *testing.T) {
	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="root"/></xs:schema>`
	const head = `<root xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:p="urn:p" `
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		s := schema(t, src, xsd.CompileOptions{Version: v, RequireConsistentLocations: true})
		for _, tc := range []struct {
			body  string
			valid bool
		}{
			{`xsi:schemaLocation="urn:p a urn:p b"/>`, false},
			{`xsi:schemaLocation="urn:p a urn:q b"/>`, true},
			{`xsi:schemaLocation="urn:p a urn:q b"><x xsi:schemaLocation="urn:q b urn:p a"/></root>`, true},
			{`xsi:schemaLocation="urn:p a"><x><y xsi:schemaLocation="urn:q c urn:p ./a"/></x></root>`, false},
			{`><x xsi:schemaLocation="urn:p a"/><y xsi:schemaLocation="urn:p b"/></root>`, false},
			{`xsi:schemaLocation="urn:p a"><p:x/><y xsi:schemaLocation="urn:p a"/></root>`, v == xsd.Version11},
			{`xsi:noNamespaceSchemaLocation="a b"><x xsi:noNamespaceSchemaLocation="  a&#x9; b  "/></root>`, v == xsd.Version11},
			{`xsi:noNamespaceSchemaLocation="a"><x xsi:noNamespaceSchemaLocation="b"/></root>`, false},
			{`xsi:schemaLocation="urn:p b"/>`, true},
		} {
			doc := xml(t, head+tc.body)
			_, err := s.Validate(t.Context(), doc)
			if tc.valid && err != nil || !tc.valid && !errors.Is(err, xsd.ErrValidation) {
				t.Errorf("edition %v, %s: %v", v, tc.body, err)
			}
		}
	}
}

func TestConsistentLocationsRequireWholeInput(t *testing.T) {
	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:element name="part" type="xs:string"/>
		<xs:element name="root"><xs:complexType><xs:sequence>
		<xs:element ref="part" maxOccurs="unbounded"/>
		</xs:sequence></xs:complexType></xs:element></xs:schema>`
	for _, strict := range []bool{false, true} {
		s := schema(t, src, xsd.CompileOptions{Version: xsd.Version11, RequireConsistentLocations: strict})
		root := document.Name{Local: "root"}
		_, envelope := s.PlanStreamEnvelope(root, document.Name{})
		_, records := s.PlanStreamDocument(root, document.Name{})
		if envelope == strict || records == strict {
			t.Errorf("strict=%t: envelope=%t records=%t", strict, envelope, records)
		}
	}
}

func TestConsistentLocationPairs(t *testing.T) {
	t.Parallel()
	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="root"/></xs:schema>`
	const head = `<root xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><a xsi:schemaLocation="`
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		s := schema(t, src, xsd.CompileOptions{Version: v, RequireConsistentLocations: true})
		for _, value := range []string{"", "  ", "urn:x", "urn:x a.xsd urn:y", "urn:x&#xA0;a.xsd"} {
			if _, err := s.Validate(t.Context(), xml(t, head+value+`"/></root>`)); !errors.Is(err, xsd.ErrValidation) {
				t.Errorf("edition %d, accepted incomplete pairs %q: %v", v, value, err)
			}
		}
	}
}

func TestAllowRepeatedLocations(t *testing.T) {
	t.Parallel()
	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="root"/></xs:schema>`
	const head = `<root xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:p="urn:p" `
	for _, strict := range []bool{false, true} {
		s := schema(t, src, xsd.CompileOptions{Version: xsd.Version10, AllowRepeatedLocations: true, RequireConsistentLocations: strict})
		for _, tc := range []struct {
			body  string
			valid bool
		}{
			{`xsi:schemaLocation="urn:p p"><p:x/><a xsi:schemaLocation=" urn:p&#xA; p  "/></root>`, true},
			{`xsi:schemaLocation="urn:p p"><a p:attr="x"/><a xsi:schemaLocation="urn:p p urn:q q"/></root>`, true},
			{`xsi:schemaLocation="urn:p p"><p:x/><a xsi:schemaLocation="urn:p ./p"/></root>`, false},
			{`><p:x/><a xsi:schemaLocation="urn:p p"/></root>`, false},
			{`xsi:schemaLocation="urn:p p urn:p q"><p:x/></root>`, !strict},
			{`xsi:schemaLocation="urn:p p urn:p q"><p:x/><a xsi:schemaLocation="urn:p q"/></root>`, false},
			{`xsi:schemaLocation="urn:p p urn:p q urn:p p"><p:x/><a xsi:schemaLocation="urn:p p"/></root>`, false},
			{`xsi:schemaLocation="urn:p p urn:q"><p:x/></root>`, false},
			{`xsi:noNamespaceSchemaLocation="a b"><a xsi:noNamespaceSchemaLocation="a&#x9; b"/></root>`, true},
			{`xsi:noNamespaceSchemaLocation="a"><a xsi:noNamespaceSchemaLocation="b"/></root>`, false},
			{`><a xsi:noNamespaceSchemaLocation="a"/></root>`, false},
		} {
			_, err := s.Validate(t.Context(), xml(t, head+tc.body))
			if tc.valid && err != nil || !tc.valid && !errors.Is(err, xsd.ErrValidation) {
				t.Errorf("strict=%t %s: %v", strict, tc.body, err)
			}
		}
	}
}

func TestRepeatLocationStreamPlans(t *testing.T) {
	t.Parallel()
	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="part" type="xs:string"/>
  <xs:element name="root"><xs:complexType><xs:sequence>
  <xs:element ref="part" maxOccurs="unbounded"/>
  </xs:sequence></xs:complexType></xs:element></xs:schema>`
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		s := schema(t, src, xsd.CompileOptions{Version: v, AllowRepeatedLocations: true})
		root := document.Name{Local: "root"}
		_, envelope := s.PlanStreamEnvelope(root, document.Name{})
		_, records := s.PlanStreamDocument(root, document.Name{})
		if want := v == xsd.Version11; envelope != want || records != want {
			t.Errorf("%v envelope=%t records=%t", v, envelope, records)
		}
	}
}
