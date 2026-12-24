package xades_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func checkBaseSignatureFormat(t *testing.T) (testcert.Chain, map[string][]byte) {
	t.Helper()
	chain, doc, _, _ := preparedLT(t)
	raw := mustXML(t, doc)
	cfg := validationProcesses(t, chain)
	out := map[string][]byte{"valid": raw}
	for _, local := range []string{"SignedInfo", "SignatureValue", "SignatureMethod", "CanonicalizationMethod", "Reference", "DigestMethod", "DigestValue", "Transforms"} {
		changed := bytes.ReplaceAll(raw, []byte("ds:"+local), []byte("ds:Missing"+local))
		if bytes.Equal(raw, changed) {
			t.Fatal(local)
		}
		out[local] = changed
	}
	for label, b := range out {
		parsed, err := document.Parse(t.Context(), b, document.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		selected := xmldsig.Signatures(parsed)[0]
		err = xmldsig.CheckSignatureFormat(t.Context(), parsed, selected)
		if label == "valid" && err != nil || label != "valid" && !errors.Is(err, xmldsig.ErrStructure) {
			t.Fatal(label, err)
		}
		for _, mode := range []xades.ValidationProcess{xades.ProcessCurrent, xades.ProcessWithTime, xades.ProcessHistorical} {
			result, report, err := cfg.Validate(t.Context(), mode, parsed, selected, chain.Leaf.Raw, testcert.Now(), xades.ValidationEvidence{})
			if label == "valid" {
				if result == nil || err != nil || report.Indication != xades.Passed {
					t.Fatal(label, mode, err)
				}
				continue
			}
			if result != nil || !errors.Is(err, xmldsig.ErrStructure) || report.Indication != xades.Failed || report.SubIndication != "FORMAT_FAILURE" {
				t.Fatal(label, mode, err, report)
			}
		}
	}
	return chain, out
}

func TestAdESBaseSignatureFormat(t *testing.T) {
	t.Parallel()
	_, _ = checkBaseSignatureFormat(t)
}

func TestAdESBaseFormatBoundaries(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	doc := basicDocument(t, chain)
	sig := xmldsig.Signatures(doc)[0]
	raw := mustXML(t, doc)
	for _, tc := range []struct {
		before, after string
		err           error
	}{
		{sig.Children()[1].Text(), "%%%%", xmldsig.ErrStructure},
		{"<ds:DigestValue>", "<ds:DigestValue>%%%%", xmldsig.ErrStructure},
		{"<ds:SignatureMethod Algorithm=", "<ds:SignatureMethod Unknown=", xmldsig.ErrStructure},
		{">123<", ">124<", nil},
		{"application/xml", "application/pdf", nil},
	} {
		changed := bytes.Replace(raw, []byte(tc.before), []byte(tc.after), 1)
		if bytes.Equal(raw, changed) {
			t.Fatal(tc.before)
		}
		other, err := document.Parse(t.Context(), changed, document.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		if err := xmldsig.CheckSignatureFormat(t.Context(), other, xmldsig.Signatures(other)[0]); !errors.Is(err, tc.err) {
			t.Fatal(tc.before, err)
		}
		if err := xmldsig.CheckSignatureFormat(t.Context(), other, sig); !errors.Is(err, xmldsig.ErrPolicy) {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := xmldsig.CheckSignatureFormat(ctx, doc, sig); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
