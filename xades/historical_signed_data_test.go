package xades //nolint:testpackage // Reuses independent sealing fixtures.

import (
	"crypto"
	"encoding/asn1"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestSealingSignedData(t *testing.T) {
	t.Parallel()
	for _, format := range []SealingEvidenceRecordFormat{SealingEvidenceDER, SealingEvidenceXML} {
		t.Run(string(format), func(t *testing.T) {
			t.Parallel()
			checkSignedDataRenewal(t, format)
		})
	}
}

func checkSignedDataRenewal(t *testing.T, format SealingEvidenceRecordFormat) {
	t.Helper()
	ctx := t.Context()
	f := newSealingFixture(t)
	leaf := f.chain.Leaf.Raw
	status := ValidationMaterial{CRLs: f.input.TSA.CRLs}
	f.input.TSA = pki.Evidence{}
	sig := xmldsig.Signatures(f.doc)[0]
	issuer, called := f.issuer(t, f.at.Add(-time.Minute), 1)
	options := SealingEvidenceRecordOptions{Format: format, SignedData: status}
	disabled := f.validator(t)
	if _, _, err := disabled.AddSealingEvidenceRecord(ctx, f.doc, sig, leaf, f.at, f.input, issuer, options); !errors.Is(err, ers.ErrPolicy) || *called != [32]byte{} {
		t.Fatal("implicit insertion", err)
	}

	f.cfg.EvidenceRecords.UseSignedDataRevocation = true
	v := f.validator(t)
	next, result, err := v.AddSealingEvidenceRecord(ctx, f.doc, sig, leaf, f.at, f.input, issuer, options)
	if err != nil {
		t.Fatal(err)
	}
	sig = xmldsig.Signatures(next)[0]
	if _, _, err := disabled.Validate(ctx, next, sig, leaf, f.at, f.input); err == nil {
		t.Fatal("accepted embedded revocation without opt-in")
	}

	ids := result.EvidenceRecords()[0].TokensSHA256()
	if ids[0] == *called {
		t.Fatal("retained original issuer digest")
	}
	issuer, _ = f.issuer(t, f.at.Add(-30*time.Second), 8)
	options.Parallel = true
	next, result, err = v.AddSealingEvidenceRecord(ctx, next, sig, leaf, f.at, f.input, issuer, options)
	if err != nil {
		t.Fatal(err)
	}
	sig = xmldsig.Signatures(next)[0]
	peer := result.EvidenceRecords()[1].InitialTokenSHA256()
	for i, hash := range []crypto.Hash{0, crypto.SHA384, 0} {
		issuer, _ := f.issuer(t, f.at.Add(time.Duration(i-4)*time.Second), int64(i+2))
		renew := SealingRenewalOptions{Hash: hash, SignedData: status, PreviousSignedData: ValidationMaterial{Certificates: [][]byte{f.chain.Root.Raw}}}
		next, result, err = v.RenewSealingEvidenceRecord(ctx, next, sig, leaf, f.at, f.input, issuer, renew)
		if err != nil {
			t.Fatal(i, err)
		}
		sig = xmldsig.Signatures(next)[0]
		if result.EvidenceRecords()[1].InitialTokenSHA256() != peer {
			t.Fatal("parallel peer changed")
		}
		updated := result.EvidenceRecords()[0].TokensSHA256()
		last := len(ids) - 1
		if len(updated) != len(ids)+1 || !slices.Equal(updated[:last], ids[:last]) || ids[last] == updated[last] {
			t.Fatal("wrong predecessor edited")
		}
		ids = updated
	}

	issuer, called = f.issuer(t, f.at.Add(-time.Second), 9)
	bad := SealingRenewalOptions{PreviousSignedData: ValidationMaterial{CRLs: [][]byte{{1}}}}
	if _, _, err := v.RenewSealingEvidenceRecord(ctx, next, sig, leaf, f.at, f.input, issuer, bad); err == nil || *called != [32]byte{} {
		t.Fatal("invalid material reached issuer", err)
	}
	options.Parallel = false
	next, result, err = v.AddSealingEvidenceRecord(ctx, next, sig, leaf, f.at, f.input, issuer, options)
	if err != nil || len(result.EvidenceRecords()) != 3 {
		t.Fatal("serial seal", err)
	}
	if _, _, err := v.Validate(ctx, next, xmldsig.Signatures(next)[0], leaf, f.at, f.input); err != nil {
		t.Fatal("historical replay", err)
	}
}

func TestSealingSignedDataStatus(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newSealingFixture(t)
	f.cfg.EvidenceRecords.UseSignedDataRevocation = true
	f.input.TSA = pki.Evidence{}
	c := f.chain
	sig := xmldsig.Signatures(f.doc)[0]
	issuer, _ := f.issuer(t, f.at.Add(-time.Minute), 1)
	bad := SealingEvidenceRecordOptions{SignedData: ValidationMaterial{CRLs: [][]byte{testcert.CRL(t, c, c.TSA)}}}
	if next, _, err := f.validator(t).AddSealingEvidenceRecord(ctx, f.doc, sig, c.Leaf.Raw, f.at, f.input, issuer, bad); err == nil || next != nil {
		t.Fatal("revoked TSA", err)
	}

	raw := sealingOCSP(t, f)
	var err error
	f.cfg.TSA, err = timestamp.NewVerifier(timestamp.Config{PKI: pki.Config{Roots: [][]byte{c.Root.Raw}, Revocation: pki.RequireOCSP}, AllowedPolicies: []asn1.ObjectIdentifier{sealingTSAPolicy()}})
	if err != nil {
		t.Fatal(err)
	}
	options := SealingEvidenceRecordOptions{SignedData: ValidationMaterial{OCSPResponses: [][]byte{raw}}}
	if _, _, err := f.validator(t).AddSealingEvidenceRecord(ctx, f.doc, sig, c.Leaf.Raw, f.at, f.input, issuer, options); err != nil {
		t.Fatal(err)
	}
}

func sealingOCSP(t *testing.T, f sealingFixture) []byte {
	t.Helper()
	ctx := t.Context()
	c := f.chain
	req, err := pki.CreateOCSPRequest(c.TSA.Raw, c.Root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pki.CreateOCSPResponse(ctx, req, c.TSA.Raw, c.Root.Raw, c.Root.Raw, c.RootKey, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: f.at, ThisUpdate: f.at.Add(-time.Hour), NextUpdate: f.at.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
