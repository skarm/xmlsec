package xades_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func issuedLT(t *testing.T) ([]byte, testcert.Chain, []byte) {
	t.Helper()
	c := testcert.New(t)
	ctx := t.Context()
	doc := basicDocument(t, c)
	sig := xmldsig.Signatures(doc)[0]
	at := testcert.Now()
	_, proof := archivePolicy(t, c)
	revoked := testcert.CRL(t, c, c.Leaf)
	evidence := xades.ValidationEvidence{Signer: proof, TSA: proof}
	transport := &archiveTransport{key: c.TSAKey, cert: c.TSA.Raw, root: c.Root.Raw, now: at.Add(-time.Second)}
	v := preservationValidator(t, c, xades.LevelLT, 0)
	for _, negative := range []struct {
		at     time.Time
		signer pki.Evidence
	}{{at, pki.Evidence{CRLs: [][]byte{revoked}}}, {at, pki.Evidence{}}, {c.Leaf.NotAfter, proof}} {
		if got, _, err := v.TimestampEnveloped(ctx, doc, sig, c.Leaf.Raw, negative.at, xades.ValidationEvidence{Signer: negative.signer, TSA: proof}, transport, timestamp.RequestOptions{}); err == nil || got != nil || transport.calls != 0 {
			t.Fatal("unacceptable signer reached TSA")
		}
	}
	lt, verified, err := v.TimestampEnveloped(ctx, doc, sig, c.Leaf.Raw, at, evidence, transport, timestamp.RequestOptions{})
	if err != nil || verified.Level() != xades.LevelLT || transport.calls != 1 {
		t.Fatal("issuance", err)
	}
	raw, err := lt.XML(ctx)
	if err != nil {
		t.Fatal(err)
	}
	altered := bytes.Replace(raw, []byte("<xades141:TimeStampValidationData"), []byte("<xades141:InvalidTimeStampValidationData"), 1)
	altered = bytes.Replace(altered, []byte("</xades141:TimeStampValidationData>"), []byte("</xades141:InvalidTimeStampValidationData>"), 1)
	invalid := baselineDocument(t, string(altered))
	if _, err := v.ValidateEnveloped(ctx, invalid, xmldsig.Signatures(invalid)[0], c.Leaf.Raw, at, evidence); err == nil {
		t.Fatal("invalid TSA data")
	}
	return raw, c, revoked
}

func TestIssueTimestampEnveloped(t *testing.T) {
	issuedLT(t)
}
