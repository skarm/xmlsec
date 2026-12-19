package xsd_test

import (
	"errors"
	"testing"

	"github.com/skarm/xmlsec/xsd"
)

func TestRestrictionOpenContentParticle(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
 <xs:complexType name="Base"><xs:openContent><xs:any/></xs:openContent>
 <xs:sequence><xs:element name="e" minOccurs="0"/></xs:sequence></xs:complexType>
 <xs:complexType name="Derived"><xs:complexContent>`
	const tail = `</xs:complexContent></xs:complexType></xs:schema>`
	const open = `<xs:openContent><xs:any namespace="##other"/></xs:openContent>`
	for _, tc := range []struct {
		body  string
		valid bool
	}{
		{`<xs:restriction base="Base">` + open + `</xs:restriction>`, false},
		{`<xs:restriction base="Base"><xs:openContent mode="none"/></xs:restriction>`, false},
		{`<xs:restriction base="Base">` + open + `<xs:sequence/></xs:restriction>`, true},
		{`<xs:restriction base="Base"/>`, true},
		{`<xs:extension base="Base"><xs:openContent><xs:any/></xs:openContent></xs:extension>`, true},
	} {
		_, err := xsd.Compile(t.Context(), xml(t, head+tc.body+tail), xsd.CompileOptions{Version: xsd.Version11})
		if (err == nil) != tc.valid || (err != nil && !errors.Is(err, xsd.ErrSchema)) {
			t.Errorf("%s: %v", tc.body, err)
		}
	}
}
