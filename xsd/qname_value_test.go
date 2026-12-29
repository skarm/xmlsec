package xsd_test

import (
	"errors"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xsd"
)

func TestQNameValueNamespaces(t *testing.T) {
	t.Parallel()
	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:q" xmlns:t="urn:q">
 <xs:simpleType name="blue"><xs:restriction base="xs:QName"><xs:enumeration xmlns="urn:q" value="blue"/></xs:restriction></xs:simpleType>
 <xs:simpleType name="member"><xs:union memberTypes="t:blue xs:string"/></xs:simpleType>
 <xs:simpleType name="names"><xs:list itemType="t:member"/></xs:simpleType>
 <xs:element name="fixed" type="xs:QName" fixed="t:blue"/>
 <xs:element name="defaulted" default="t:blue"><xs:complexType><xs:simpleContent>
 <xs:extension base="t:blue"/>
 </xs:simpleContent></xs:complexType></xs:element>
 <xs:element name="empty" type="xs:QName" fixed="blue"/>
 <xs:element name="enum" type="t:blue"/>
 <xs:element name="names" type="t:names" fixed="t:blue other"/>
 <xs:element name="unique"><xs:complexType><xs:sequence>
 <xs:element name="v" type="xs:QName" maxOccurs="unbounded" form="qualified"/>
 </xs:sequence></xs:complexType>
 <xs:unique name="u"><xs:selector xpath="t:v"/><xs:field xpath="."/></xs:unique></xs:element>
 <xs:attribute name="a" type="xs:QName" fixed="t:blue"/>
 </xs:schema>`
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		s := schema(t, declaration, xsd.CompileOptions{Version: v})
		if _, err := s.Validate(t.Context(), xml(t, `<q:defaulted xmlns:q="urn:q"/>`)); err != nil {
			t.Errorf("%v schema prefix missing on instance: %v", v, err)
		}

		for _, ns := range []string{"urn:q", "urn:other", ""} {
			match := ns == "urn:q"
			for _, test := range []struct {
				name, value string
				valid       bool
			}{
				{"fixed", "blue", match},
				{"empty", "blue", ns == ""},
				{"enum", "blue", match},
				{"names", "blue other", match},
				{"unique", "<t:v>blue</t:v><t:v>t:blue</t:v>", !match},
				{"unique", `<t:v xmlns="">blue</t:v><t:v>t:blue</t:v>`, true},
			} {
				doc := xml(t, `<t:`+test.name+` xmlns:t="urn:q" xmlns="`+ns+`">`+test.value+`</t:`+test.name+`>`)
				result, err := s.Validate(t.Context(), doc)
				if test.valid && err != nil || !test.valid && !errors.Is(err, xsd.ErrValidation) {
					t.Errorf("%v namespace=%q %s %s valid=%v: %v", v, ns, test.name, test.value, test.valid, err)
				} else if test.valid && test.name != "unique" {
					a := annotation(t, result, doc.Root().Node())
					if len(a.Values) == 0 || a.Values[0].QName != (document.Name{Space: ns, Local: "blue"}) {
						t.Errorf("%v annotation %+v", v, a)
					}
				}
			}
			a, err := s.ValidateAttribute(t.Context(), document.Name{Space: "urn:q", Local: "a"}, "blue", map[string]string{"": ns})
			if match && (err != nil || len(a.Values) != 1 || a.Values[0].QName.Space != ns) || !match && !errors.Is(err, xsd.ErrValidation) {
				t.Errorf("%v namespace=%q fixed attribute: %+v %v", v, ns, a, err)
			}
		}
	}
}

func TestQNameDefaultIdentity(t *testing.T) {
	t.Parallel()
	const decl = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:q" xmlns:t="urn:q" xmlns="urn:q" elementFormDefault="qualified">
 <xs:element name="root"><xs:complexType><xs:sequence>
 <xs:element name="a" maxOccurs="unbounded"><xs:complexType><xs:attribute name="k" type="xs:QName" default="blue"/></xs:complexType></xs:element>
 <xs:element name="v" type="xs:QName" default="blue" maxOccurs="unbounded"/>
 </xs:sequence></xs:complexType>
 <xs:unique name="attr"><xs:selector xpath="t:a"/><xs:field xpath="@k"/></xs:unique>
 <xs:unique name="elem"><xs:selector xpath="t:v"/><xs:field xpath="."/></xs:unique>
 </xs:element></xs:schema>`
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		s := schema(t, decl, xsd.CompileOptions{Version: v})
		for _, tc := range []struct {
			body  string
			valid bool
		}{
			{`<t:a/><t:a k="blue"/><t:v/>`, true},
			{`<t:a/><t:a k="t:blue"/><t:v/>`, false},
			{`<t:a/><t:v/><t:v>blue</t:v>`, true},
			{`<t:a/><t:v/><t:v>t:blue</t:v>`, false},
		} {
			doc := xml(t, `<t:root xmlns:t="urn:q" xmlns="urn:other">`+tc.body+`</t:root>`)
			_, err := s.Validate(t.Context(), doc)
			if tc.valid && err != nil || !tc.valid && (!errors.Is(err, xsd.ErrValidation) || errors.Is(err, xsd.ErrUnsupported)) {
				t.Errorf("%v %s valid=%v: %v", v, tc.body, tc.valid, err)
			}
		}
	}
}

func TestQNameDefaultAssertions(t *testing.T) {
	t.Parallel()

	const decl = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:q" xmlns:t="urn:q" xmlns="urn:q" elementFormDefault="qualified">
 <xs:element name="root"><xs:complexType><xs:sequence>
 <xs:element name="v" type="xs:QName" default="blue"/>
 </xs:sequence>
 <xs:attribute name="k" type="xs:QName" default="blue"/>
 <xs:assert test="resolve-QName(string(@k), .) eq xs:QName('t:blue')"/>
 <xs:assert test="resolve-QName(string(t:v), t:v) eq xs:QName('t:blue')"/>
 </xs:complexType></xs:element></xs:schema>`
	s := schema(t, decl, xsd.CompileOptions{Version: xsd.Version11})

	for _, ns := range []string{"urn:q", "urn:other", ""} {
		doc := xml(t, `<t:root xmlns:t="urn:q" xmlns="`+ns+`"><t:v/></t:root>`)
		if _, err := s.Validate(t.Context(), doc); err != nil {
			t.Errorf("namespace=%q: %v", ns, err)
		}
	}
}
