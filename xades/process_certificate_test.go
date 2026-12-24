package xades_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func keyInfoCopy(t *testing.T, chain testcert.Chain, covered bool) *document.Document {
	t.Helper()
	ki, err := document.Parse(t.Context(), []byte(`<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="certificate"><ds:X509Data><ds:X509Certificate>`+base64.StdEncoding.EncodeToString(chain.Leaf.Raw)+`</ds:X509Certificate></ds:X509Data></ds:KeyInfo>`), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	spec := xmldsig.SignatureTemplate{KeyInfo: ki, SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}}}
	if covered {
		spec.References = append(spec.References, xmldsig.ReferenceTemplate{URI: "#certificate"})
	}
	source := input(t)
	draft, sig, err := xmldsig.BuildTemplate(t.Context(), source, source.Root(), spec)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := xmldsig.SignTemplate(t.Context(), draft, sig, chain.LeafKey, xmldsig.TemplateSignOptions{Validation: xmldsig.SignatureOptions{RequiredElements: []document.Element{draft.Root()}}})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func checkSigningCertificateID(t *testing.T) (testcert.Chain, map[string]*document.Document) {
	t.Helper()
	chain, doc, _, _ := preparedLT(t)
	sig := xmldsig.Signatures(doc)[0]
	processes := validationProcesses(t, chain)
	for _, mode := range []xades.ValidationProcess{xades.ProcessCurrent, xades.ProcessWithTime, xades.ProcessHistorical} {
		for _, provided := range [][]byte{nil, chain.Leaf.Raw, chain.TSA.Raw} {
			result, report, err := processes.ValidateIdentified(t.Context(), mode, doc, sig, provided, testcert.Now(), xades.ValidationEvidence{})
			if bytes.Equal(provided, chain.TSA.Raw) {
				if result != nil || !errors.Is(err, xades.ErrNoSigningCertificate) || report.Indication != xades.Indeterminate || report.SubIndication != "NO_SIGNING_CERTIFICATE_FOUND" {
					t.Fatal(mode, err, report)
				}
			} else if result == nil || err != nil || report.Indication != xades.Passed {
				t.Fatal(mode, err, report)
			}
		}
	}
	docs := map[string]*document.Document{"direct": doc, "signed": keyInfoCopy(t, chain, true), "unsigned": keyInfoCopy(t, chain, false)}
	docs["later"] = historicalCounterBase(t, chain, xades.BaselineProperties{AdditionalCertificates: []xades.CertificateIdentifier{{DER: chain.Root.Raw, IncludeIssuerSerial: true}}})
	for _, tc := range []struct {
		label    string
		provided []byte
		index    int
	}{
		{"direct", nil, 1},
		{"later", chain.Root.Raw, 2},
		{"later", chain.TSA.Raw, -1},
		{"signed", nil, 0},
		{"signed", chain.TSA.Raw, -1},
		{"unsigned", nil, -1},
	} {
		selected := docs[tc.label]
		candidate, err := xades.IdentifySigningCertificate(t.Context(), selected, xmldsig.Signatures(selected)[0], tc.provided)
		if tc.index < 0 {
			if !errors.Is(err, xades.ErrNoSigningCertificate) || candidate != nil {
				t.Fatal(tc.label, err)
			}
			continue
		}
		want := chain.Leaf.Raw
		if tc.index == 2 {
			want = chain.Root.Raw
		}
		if err != nil || !bytes.Equal(candidate.DER, want) || candidate.Reference != tc.index || candidate.IssuerSerialWarning {
			t.Fatal(tc.label, err, candidate)
		}
		clear(candidate.DER)
	}
	return chain, docs
}

func TestAdESSigningCertificateID(t *testing.T) {
	t.Parallel()
	checkSigningCertificateID(t)
}

func TestAdESSigningCertificateTrust(t *testing.T) {
	t.Parallel()
	chain, doc, _, _ := preparedLT(t)
	foreign := validationProcesses(t, testcert.New(t))
	sig := xmldsig.Signatures(doc)[0]
	for _, mode := range []xades.ValidationProcess{xades.ProcessCurrent, xades.ProcessWithTime, xades.ProcessHistorical} {
		result, report, err := foreign.ValidateIdentified(t.Context(), mode, doc, sig, nil, testcert.Now(), xades.ValidationEvidence{})
		if result != nil || err == nil || report.Indication == xades.Passed || errors.Is(err, xades.ErrNoSigningCertificate) {
			t.Fatal("embedded certificate conferred trust or was not found", mode, err)
		}
	}
	encoded := base64.StdEncoding.EncodeToString(chain.Leaf.Raw)
	raw := bytes.Replace(mustXML(t, doc), []byte(encoded), nil, 1)
	broken, err := document.Parse(t.Context(), raw, document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if candidate, err := xades.IdentifySigningCertificate(t.Context(), broken, xmldsig.Signatures(broken)[0], nil); candidate != nil || !errors.Is(err, xades.ErrNoSigningCertificate) {
		t.Fatal("missing certificate", err)
	}
}

func TestAdESIssuerSerialWarning(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	doc := historicalCounterBase(t, chain, xades.BaselineProperties{AdditionalCertificates: []xades.CertificateIdentifier{{DER: chain.Root.Raw, IncludeIssuerSerial: true}}})
	raw := mustXML(t, doc)
	open, closeTag := []byte("<xades:IssuerSerialV2>"), []byte("</xades:IssuerSerialV2>")
	start := bytes.Index(raw, open)
	end := bytes.Index(raw, closeTag)
	if start < 0 || end < start {
		t.Fatal("issuer serial missing")
	}
	serial, err := base64.StdEncoding.DecodeString(string(raw[start+len(open) : end]))
	if err != nil {
		t.Fatal(err)
	}
	serial[len(serial)-1] ^= 2
	changed := bytes.Replace(raw, raw[start+len(open):end], []byte(base64.StdEncoding.EncodeToString(serial)), 1)
	other, err := document.Parse(t.Context(), changed, document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := xades.IdentifySigningCertificate(t.Context(), other, xmldsig.Signatures(other)[0], chain.Root.Raw)
	if err != nil || !candidate.IssuerSerialWarning || candidate.Reference != 2 || !bytes.Equal(candidate.DER, chain.Root.Raw) {
		t.Fatal(err, candidate)
	}
	// The warning concerns only the pre-validation hint. Tampering is still fatal.
	if result, err := xades.VerifyBaseline(t.Context(), other, xmldsig.Signatures(other)[0], chain.Leaf.Raw, xades.BaselineVerifyOptions{}); result != nil || !errors.Is(err, xmldsig.ErrDigest) {
		t.Fatal("accepted altered issuer", err)
	}
}
