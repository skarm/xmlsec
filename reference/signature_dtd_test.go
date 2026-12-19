package reference_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
)

const dtdOctets = `<!DOCTYPE r [
<!ATTLIST r role CDATA "reader" tags NMTOKENS #IMPLIED>
<!ENTITY e "expanded &amp; signed">
]><r tags=" alpha   beta ">&e;</r>`

func TestSignatureInternalDTD(t *testing.T) {
	chain := []reference.Transform{{Algorithm: c14n.Canonical10}}
	opts := reference.DefaultOptions()
	in := reference.Octets([]byte(dtdOctets))
	if got, err := reference.Process(t.Context(), in, chain, opts); got != nil || !errors.Is(err, document.ErrUnsupported) {
		t.Fatal(got, err)
	}
	opts.AllowXMLDTD = true
	got := process(t, in, chain, opts)
	if string(got.Bytes()) != `<r role="reader" tags="alpha beta">expanded &amp; signed</r>` {
		t.Fatal(string(got.Bytes()))
	}
	for _, bad := range []string{`<!DOCTYPE r SYSTEM "urn:forbidden"><r/>`, `<!DOCTYPE r [<!ENTITY x SYSTEM "urn:forbidden">]><r>&x;</r>`, `<!DOCTYPE r [<!ENTITY x "&x;">]><r>&x;</r>`, `<r>&undeclared;</r>`} {
		if got, err := reference.Process(t.Context(), reference.Octets([]byte(bad)), chain, opts); got != nil || !errors.Is(err, reference.ErrInput) {
			t.Fatal(bad, got, err)
		}
	}
	expanded := `<!DOCTYPE r [<!ENTITY x "` + strings.Repeat("x", 100) + `">]><r>&x;&x;&x;</r>`
	opts.XMLLimits.MaxBytes = 200
	if got, err := reference.Process(t.Context(), reference.Octets([]byte(expanded)), chain, opts); got != nil || !errors.Is(err, document.ErrLimit) {
		t.Fatal(got, err)
	}
}
