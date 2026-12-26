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

// XSD 1.1 Appendix G. A supplementary scalar occupies one character
// for both length and the unquantified pattern. Check the complement as
// well so that treating a known property as a wildcard cannot pass.
func TestSupplementaryPatternPartitions(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:element name="v"><xs:simpleType><xs:restriction base="xs:string">
		<xs:length value="1"/><xs:pattern value="`
	const tail = `"/></xs:restriction></xs:simpleType></xs:element></xs:schema>`
	for _, tc := range []struct {
		property, members, outside string
	}{
		{"Lu", "\U0001D7A8", "\U0001D7C9"},
		{"Ll", "\U0001D7C9", "\U0001D7A8"},
		{"Lo", "\U0002FA1D", "\U0001D7FF"},
		{"M", "\U0001D1AD\U0001D172", "\U0001D1DD"},
		{"Mn", "\U0001D1AD", "\U0001D172"},
		{"Mc", "\U0001D172", "\U0001D1AD"},
		{"N", "\U0001D7FF\U0001034A\U00010323", "\U0001D800"},
		{"Nd", "\U0001D7CE\U0001D7FF", "\U0001D7CD\U0001D800"},
		{"Nl", "\U0001034A", "\U00010323"},
		{"No", "\U00010323", "\U0001034A"},
		{"S", "\U0001D1DD", "\U000E0078"},
		{"So", "\U0001D1DD", "\U000E0078"},
		{"Cf", "\U000E0078", "\U0001D1DD"},
		{"Co", "\U000F0000\U000FFFFD\U00100000\U0010FFFD", "\U000FFFFE\U0010FFFF"},
		{"IsPrivateUse", "\U000F0000\U000FFFFD\U00100000\U0010FFFD", "\U000FFFFE\U0010FFFF"},
		{"digit", "\U0001D7CE\U0001D7FF", "\U0001D7CD\U0001D800"},
	} {
		patterns := []string{`\p{` + tc.property + `}`, `\P{` + tc.property + `}`}
		if tc.property == "digit" {
			patterns = []string{`\d`, `\D`}
		}
		for i, pattern := range patterns {
			s := schema(t, head+pattern+tail, xsd.CompileOptions{Version: xsd.Version11})
			for j, chars := range []string{tc.members, tc.outside} {
				for _, char := range chars {
					_, err := s.Validate(t.Context(), xml(t, "<v>"+string(char)+"</v>"))
					if i == j && err != nil || i != j && !errors.Is(err, xsd.ErrValidation) {
						t.Errorf("%s on %U: expected valid=%t got %v", pattern, char, i == j, err)
					}
				}
			}
		}
	}
}
