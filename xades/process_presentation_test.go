package xades_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func presentationFields(fields []document.Element) string {
	names := make([]string, len(fields))
	for i, element := range fields {
		names[i] = element.Name().Local
	}
	return strings.Join(names, ",")
}

func checkPresentation(t *testing.T, chain testcert.Chain, raw []byte) []byte {
	t.Helper()
	now := testcert.Now()
	doc, err := document.Parse(t.Context(), raw, document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	selected := xmldsig.Signatures(doc)[0]
	processes := validationProcesses(t, chain)
	processes.PolicyID = "urn:test:trusted-lt"
	var invoice []byte
	for _, mode := range []xades.ValidationProcess{xades.ProcessCurrent, xades.ProcessWithTime, xades.ProcessHistorical} {
		_, report, err := processes.Validate(t.Context(), mode, doc, selected, chain.Leaf.Raw, now, xades.ValidationEvidence{})
		if err != nil {
			t.Fatal(mode, err)
		}
		view := report.Presentation()
		if view.Total != "TOTAL-PASSED" || view.PolicyID != processes.PolicyID || !view.VerificationTime.Equal(now) || !bytes.Equal(view.SignerDER, chain.Leaf.Raw) || view.Report.Selected != mode || view.Recovery != "" || view.Failure != nil {
			t.Fatal(mode, view.Total)
		}
		if view.SignerTime.IsZero() || mode == xades.ProcessWithTime && !view.SignerTime.Equal(now.Add(-time.Second)) || mode == xades.ProcessCurrent && !view.SignerTime.Equal(now) {
			t.Fatal(mode, view.SignerTime)
		}
		if len(view.SignerChainDER) != 2 || !bytes.Equal(view.SignerChainDER[0], chain.Leaf.Raw) || !bytes.Equal(view.SignerChainDER[1], chain.Root.Raw) || len(view.SignerStatus) != 1 || !bytes.Equal(view.SignerStatus[0].DER(), historicalEmbeddedCRL(t, doc)) {
			t.Fatal("wrong accepted path or status", mode)
		}
		clear(view.SignerChainDER[1])
		view.SignerStatus[0] = nil
		again := report.Presentation()
		if !bytes.Equal(again.SignerChainDER[1], chain.Root.Raw) || again.SignerStatus[0] == nil {
			t.Fatal("mutable chain or assertions")
		}
		signed, unsigned := presentationFields(view.SignedAttributes), presentationFields(view.UnsignedAttributes)
		if signed != "SigningTime,SigningCertificateV2,DataObjectFormat" || unsigned != "SignatureTimeStamp,TimeStampValidationData,CertificateValues,RevocationValues" {
			t.Fatal(signed, unsigned)
		}
		if len(view.References) != 2 || view.References[0].URI() != "#invoice-1" || view.References[1].Type() != xades.SignedPropertiesType {
			t.Fatal("incorrect reference data")
		}
		var buffer bytes.Buffer
		if _, err := view.References[0].WriteDigestInput(t.Context(), &buffer); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(buffer.Bytes(), []byte("Signature")) || !bytes.Contains(buffer.Bytes(), []byte(">123<")) || invoice != nil && !bytes.Equal(invoice, buffer.Bytes()) {
			t.Fatal("incorrect invoice")
		}
		invoice = buffer.Bytes()
		clear(view.SignerDER)
		clear(view.SignedAttributes)
		if !bytes.Equal(report.Presentation().SignerDER, chain.Leaf.Raw) || presentationFields(report.Presentation().SignedAttributes) != signed {
			t.Fatal("mutable presentation")
		}
	}
	return invoice
}

func TestAdESPresentation(t *testing.T) {
	t.Parallel()
	chain, doc, _, _ := preparedLT(t)
	raw := mustXML(t, doc)
	checkPresentation(t, chain, raw)
	processes := validationProcesses(t, chain)
	changed, err := document.Parse(t.Context(), bytes.Replace(raw, []byte(">123<"), []byte(">124<"), 1), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []xades.ValidationProcess{xades.ProcessCurrent, xades.ProcessWithTime, xades.ProcessHistorical} {
		_, failed, _ := processes.Validate(t.Context(), mode, changed, xmldsig.Signatures(changed)[0], chain.Leaf.Raw, testcert.Now(), xades.ValidationEvidence{})
		_, missing, _ := processes.ValidateIdentified(t.Context(), mode, doc, xmldsig.Signatures(doc)[0], chain.TSA.Raw, testcert.Now(), xades.ValidationEvidence{})
		a, b := failed.Presentation(), missing.Presentation()
		if a.Total != "TOTAL-FAILED" || !errors.Is(a.Failure, xmldsig.ErrDigest) || a.Report.SubIndication != "HASH_FAILURE" || a.Recovery != "" {
			t.Fatal(mode, a.Total, a.Failure)
		}
		if b.Total != "INDETERMINATE" || !strings.Contains(b.Recovery, "signing certificate") || b.Failure != nil || b.Report.SubIndication != "NO_SIGNING_CERTIFICATE_FOUND" {
			t.Fatal(mode, b.Total, b.Recovery)
		}
		for _, view := range []xades.ValidationPresentation{a, b} {
			if len(view.SignerChainDER)+len(view.SignerStatus)+len(view.SignerDER)+len(view.References)+len(view.SignedAttributes)+len(view.UnsignedAttributes) != 0 {
				t.Fatal("unverified signature exposed")
			}
		}
	}
}
