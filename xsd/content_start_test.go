package xsd_test

import (
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xsd"
)

func TestCanStartElementContent(t *testing.T) {
	t.Parallel()

	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:element name="head" type="xs:string" abstract="true"/>
		<xs:element name="member" type="xs:string" substitutionGroup="head"/>
		<xs:element name="sequence"><xs:complexType><xs:sequence>
			<xs:element name="a" minOccurs="0"/>
			<xs:choice><xs:element name="b"/><xs:element ref="head"/></xs:choice>
			<xs:element name="c"/>
		</xs:sequence></xs:complexType></xs:element>
		<xs:element name="all"><xs:complexType><xs:all>
			<xs:element name="a"/><xs:element name="b"/>
		</xs:all></xs:complexType></xs:element>
		<xs:element name="wild"><xs:complexType><xs:sequence>
			<xs:any namespace="urn:other" processContents="skip"/>
		</xs:sequence></xs:complexType></xs:element>
		<xs:element name="open"><xs:complexType>
			<xs:openContent mode="interleave"><xs:any processContents="skip"/></xs:openContent>
			<xs:sequence><xs:element name="a"/></xs:sequence>
		</xs:complexType></xs:element>
		<xs:element name="alternative">
			<xs:alternative test="true()"><xs:complexType><xs:sequence><xs:element name="a"/></xs:sequence></xs:complexType></xs:alternative>
		</xs:element>
	</xs:schema>`
	s := schema(t, declaration, xsd.CompileOptions{Version: xsd.Version11})

	for _, test := range []struct {
		parent, local, space string
		want                 bool
	}{
		{"sequence", "a", "", true},
		{"sequence", "b", "", true},
		{"sequence", "head", "", false},
		{"sequence", "member", "", true},
		{"sequence", "member", "urn:other", false},
		{"sequence", "c", "", false},
		{"all", "b", "", true},
		{"all", "c", "", false},
		{"wild", "a", "urn:other", true},
		{"wild", "a", "", false},
		{"open", "b", "", true},
		{"alternative", "b", "", true},
		{"unknown", "b", "", true},
	} {
		parent := document.Name{Local: test.parent}
		child := document.Name{Local: test.local, Space: test.space}
		if got := s.CanStartElementContent(parent, child); got != test.want {
			t.Errorf("%v with %v = %t, want %t", parent, child, got, test.want)
		}
	}
}
