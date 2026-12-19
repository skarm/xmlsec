package c14n_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
)

func TestCanonicalOctets(t *testing.T) {
	for _, alg := range []string{c14n.Canonical10, c14n.Canonical11, c14n.Exclusive} {
		opt := c14n.OctetOptions{Options: c14n.Options{Algorithm: alg}}
		cases := []struct{ in, want string }{
			{"\xef\xbb\xbf<r>\ufeff</r>", "<r>\ufeff</r>"},
			{"<?xml version='1.0' encoding='ISO-8859-1'?><r>caf\xe9</r>", "<r>café</r>"},
			{"<?xml version='1.0' encoding='windows-1258'?><r>a\xec</r>", "<r>á</r>"},
			{"<?xml version='1.0' encoding='windows-1258'?><r>a" + strings.Repeat("\xec", 64) + "</r>", "<r>á" + strings.Repeat("\u0301", 63) + "</r>"},
			{"<r>a\u0301</r>", "<r>a\u0301</r>"},
			{"<!DOCTYPE r [<!ATTLIST r attr NMTOKENS '  a   b  '><!ENTITY e 'A&amp;B'>]><r>&e;</r>", "<r attr=\"a b\">A&amp;B</r>"},
		}
		for _, tc := range cases {
			for _, input := range []string{tc.in, tc.want} {
				var out bytes.Buffer
				if err := c14n.WriteOctets(t.Context(), &out, strings.NewReader(input), opt); err != nil || out.String() != tc.want {
					t.Fatalf("%s %q got %q: %v", alg, input, out.String(), err)
				}
			}
		}
		for _, bad := range []string{"<r xmlns:p='relative'/>", "<!DOCTYPE r SYSTEM 'urn:dtd'><r/>", "<r>&missing;</r>", "\xef\xbb\xbf\xef\xbb\xbf<r/>", "<?xml version='1.0' encoding='bad'?><r/>"} {
			var out bytes.Buffer
			if err := c14n.WriteOctets(t.Context(), &out, strings.NewReader(bad), opt); err == nil || out.Len() != 0 {
				t.Fatal("invalid input", bad, err)
			}
		}
		opt.BaseURI = "https://example.test/doc"
		opt.EntityResolver = func(_ context.Context, system, base string) (io.ReadCloser, string, error) {
			if system != "urn:dtd" {
				t.Fatal(system)
			}
			return io.NopCloser(strings.NewReader("<!ATTLIST r a CDATA 'value'>")), "https://example.test/dtd", nil
		}
		var out bytes.Buffer
		if err := c14n.WriteOctets(t.Context(), &out, strings.NewReader("<!DOCTYPE r SYSTEM 'urn:dtd'><r/>"), opt); err != nil || out.String() != "<r a=\"value\"></r>" {
			t.Fatal(out.String(), err)
		}
	}
}

func TestCanonicalExtendedBase(t *testing.T) {
	d, err := document.Parse(t.Context(), []byte("<r xml:base='https://example.org/a b/' xml:id='root'><s xml:base='c d/../é f'/></r>"), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err = c14n.WriteElement(t.Context(), &out, d.Root().Children()[0], c14n.Options{Algorithm: c14n.Canonical11}); err != nil || out.String() != "<s xml:base=\"https://example.org/a b/é f\"></s>" {
		t.Fatal(out.String(), err)
	}
}
