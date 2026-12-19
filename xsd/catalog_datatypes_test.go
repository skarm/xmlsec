package xsd_test

import (
	"errors"
	"testing"

	"github.com/skarm/xmlsec/xsd"
)

func TestAnyURINetworkPath(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">`
	const tail = `</xs:schema>`
	const restriction = `<xs:simpleType name="paths"><xs:restriction base="xs:anyURI"><xs:enumeration value="//"/></xs:restriction></xs:simpleType>`
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		opts := xsd.CompileOptions{Version: v}
		_, err := xsd.Compile(t.Context(), xml(t, head+restriction+tail), opts)
		if (v == xsd.Version10 && !errors.Is(err, xsd.ErrSchema)) || (v == xsd.Version11 && err != nil) {
			t.Fatal(v, err)
		}
		s := schema(t, head+`<xs:element name="uri" type="xs:anyURI"/>`+tail, opts)
		for _, raw := range []string{"//", " // ", "//host", "///", "///path", "file:///tmp", "a\\b", ""} {
			_, err := s.Validate(t.Context(), xml(t, "<uri>"+raw+"</uri>"))
			reject := v == xsd.Version10 && (raw == "//" || raw == " // ")
			if (reject && !errors.Is(err, xsd.ErrValidation)) || (!reject && err != nil) {
				t.Errorf("%v %q: %v", v, raw, err)
			}
		}
	}
}
