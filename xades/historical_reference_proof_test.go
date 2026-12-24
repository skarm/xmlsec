package xades //nolint:testpackage // Reuses a signed recursive Manifest and a directly sealed group.

import (
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"testing"
	"time"

	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestHistoricalPolicyProofCutoff(t *testing.T) {
	t.Parallel()
	f := newSealingFixture(t)
	doc, _ := f.manifestGroup(t, nil)
	issued := f.at.Add(-time.Minute)
	issuer, source := f.issuer(t, issued, 24)
	sealed, _, err := f.validator(t).AddSealingEvidenceRecord(t.Context(), doc, xmldsig.Signatures(doc)[0], f.chain.Leaf.Raw, f.at, f.input, issuer, SealingEvidenceRecordOptions{})
	if err != nil {
		t.Fatal(err)
	}
	at := issued.Add(time.Millisecond)
	data := f.cfg.Baseline.PolicyDocument
	id := sha256.Sum256(data)
	digest := sha512.Sum384(data)
	digestID := sha256.Sum256(digest[:])
	for _, tc := range []struct {
		cutoff         time.Time
		digest, object bool
	}{
		{at, false, false},
		{at.Add(time.Nanosecond), true, false},
		{f.at, true, false},
		{f.at.Add(time.Nanosecond), true, true},
	} {
		f.cfg.SignerPKI.CryptoConstraints = []pki.CryptoConstraint{{Hash: crypto.SHA384, ReliableUntil: tc.cutoff}}
		result, report, err := f.validator(t).Validate(t.Context(), sealed, xmldsig.Signatures(sealed)[0], f.chain.Leaf.Raw, f.at, f.input)
		var foundDigest, foundObject bool
		for _, fact := range report.Proofs() {
			if !fact.At.Equal(at) || fact.SourceSHA256 != hex.EncodeToString(source[:]) {
				continue
			}
			if fact.ObjectSHA256 == hex.EncodeToString(id[:]) && fact.Kind == "data" {
				foundObject = true
			}
			if fact.ObjectSHA256 == hex.EncodeToString(digestID[:]) && fact.Kind == "digest" {
				foundDigest = true
			}
		}
		if foundDigest != tc.digest || foundObject != tc.object || (result != nil) != tc.object || (err == nil) != tc.object {
			t.Fatalf("cutoff %v: digest %v object %v error %v", tc.cutoff, foundDigest, foundObject, err)
		}
	}
}
