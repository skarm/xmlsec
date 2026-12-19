package xsd_test

import (
	"errors"
	"testing"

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
