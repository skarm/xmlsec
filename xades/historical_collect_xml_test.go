package xades //nolint:testpackage // Reuses independent signer, archive and distributed fixtures.

import (
	"crypto"
	"encoding/asn1"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestSealingCollectXMLTimestampEvidence(t *testing.T) {
	t.Parallel()
	for _, layout := range []string{"direct", "indirect", "mixed", "distributed"} {
		t.Run(layout, func(t *testing.T) {
			t.Parallel()
			var f sealingFixture
			switch layout {
			case "direct":
				f = newSealingFixture(t)
			case "indirect":
				f = newIndirectSealingFixture(t)
			default:
				f = distributedFixture(t, layout == "mixed")
			}
			if layout == "mixed" {
				var err error
				f.cfg.TSA, err = timestamp.NewVerifier(timestamp.Config{PKI: pki.Config{Roots: [][]byte{f.chain.Root.Raw}, Revocation: pki.RequireOCSP}, AllowedPolicies: []asn1.ObjectIdentifier{sealingTSAPolicy()}})
				if err != nil {
					t.Fatal(err)
				}
				earlier := f
				earlier.at = f.at.Add(-time.Minute)
				f.input.TSA = pki.Evidence{OCSPResponses: [][]byte{sealingOCSP(t, earlier)}}
			}
			checkXMLTimestampCollection(t, f)
		})
	}
}

func checkXMLTimestampCollection(t *testing.T, f sealingFixture) {
	t.Helper()
	ctx := t.Context()
	leaf := f.chain.Leaf.Raw
	ids := make([][32]byte, 0, 4)
	for i := range 2 {
		issuer, digest := f.issuer(t, f.at.Add(time.Duration(i-10)*time.Second), int64(i+1))
		options := SealingEvidenceRecordOptions{Format: SealingEvidenceXML, Parallel: i == 1, CollectTimestampEvidence: i == 0}
		next, result, err := f.validator(t).AddSealingEvidenceRecord(ctx, f.doc, xmldsig.Signatures(f.doc)[0], leaf, f.at, f.input, issuer, options)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, *digest)
		f.doc, f.cfg.Baseline.Indirect = next, result.Baseline().IndirectProperties()
	}
	for i, hash := range []crypto.Hash{0, crypto.SHA384} {
		issuer, digest := f.issuer(t, f.at.Add(time.Duration(i-6)*time.Second), int64(i+3))
		options := SealingRenewalOptions{RecordIndex: 1, Hash: hash, CollectPreviousEvidence: true, CollectTimestampEvidence: i == 0}
		next, result, err := f.validator(t).RenewSealingEvidenceRecord(ctx, f.doc, xmldsig.Signatures(f.doc)[0], leaf, f.at, f.input, issuer, options)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, *digest)
		f.doc, f.cfg.Baseline.Indirect = next, result.Baseline().IndirectProperties()
	}
	issuer, digest := f.issuer(t, f.at.Add(-time.Second), 5)
	options := SealingEvidenceRecordOptions{Format: SealingEvidenceXML, CollectPreviousEvidence: true, TimestampEvidence: ValidationMaterial{CRLs: f.input.TSA.CRLs, OCSPResponses: f.input.TSA.OCSPResponses}}
	next, result, err := f.validator(t).AddSealingEvidenceRecord(ctx, f.doc, xmldsig.Signatures(f.doc)[0], leaf, f.at, f.input, issuer, options)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.Baseline.Indirect = result.Baseline().IndirectProperties()
	replay, _, err := f.validator(t).Validate(ctx, next, xmldsig.Signatures(next)[0], leaf, f.at, ValidationEvidence{Signer: f.input.Signer})
	if err != nil {
		t.Fatal("replay without detached TSA evidence", err)
	}
	records := replay.EvidenceRecords()
	if len(records) != 3 || !slices.Equal(records[0].TokensSHA256(), ids[:1]) || !slices.Equal(records[1].TokensSHA256(), ids[1:]) || records[2].InitialTokenSHA256() != *digest {
		t.Fatal("collection changed RFC 3161 token identities")
	}
}

func TestSealingCollectXMLPolicy(t *testing.T) {
	t.Parallel()
	f := newSealingFixture(t)
	ctx := t.Context()
	f.cfg.EvidenceRecords.UseSignedDataRevocation = true
	issuer, called := f.issuer(t, f.at.Add(-time.Minute), 1)
	sig := xmldsig.Signatures(f.doc)[0]
	data := ValidationMaterial{CRLs: f.input.TSA.CRLs}
	for _, opts := range []SealingEvidenceRecordOptions{
		{CollectTimestampEvidence: true},
		{TimestampEvidence: data},
		{CollectPreviousEvidence: true},
		{Format: SealingEvidenceXML, CollectPreviousEvidence: true, Parallel: true},
		{Format: SealingEvidenceXML, CollectTimestampEvidence: true, TimestampEvidence: data},
		{Format: SealingEvidenceXML, CollectTimestampEvidence: true, CollectSignedData: true},
		{Format: SealingEvidenceXML, CollectPreviousEvidence: true, CollectPreviousSignedData: true},
		{Format: SealingEvidenceXML, CollectPreviousEvidence: true},
	} {
		out, result, err := f.validator(t).AddSealingEvidenceRecord(ctx, f.doc, sig, f.chain.Leaf.Raw, f.at, f.input, issuer, opts)
		if !errors.Is(err, ers.ErrPolicy) || out != nil || result != nil || *called != [32]byte{} {
			t.Fatal("invalid option reached issuer", err)
		}
	}
}

func TestXMLCollectionWithSignedData(t *testing.T) {
	t.Parallel()
	f := newSealingFixture(t)
	ctx := t.Context()
	f.cfg.EvidenceRecords.UseSignedDataRevocation = true
	issuer, _ := f.issuer(t, f.at.Add(-time.Minute), 1)
	sig := xmldsig.Signatures(f.doc)[0]
	data := ValidationMaterial{CRLs: f.input.TSA.CRLs}
	options := SealingEvidenceRecordOptions{Format: SealingEvidenceXML}
	doc, _, err := f.validator(t).AddSealingEvidenceRecord(ctx, f.doc, sig, f.chain.Leaf.Raw, f.at, f.input, issuer, options)
	if err != nil {
		t.Fatal(err)
	}
	issuer, called := f.issuer(t, f.at.Add(-time.Second), 2)
	for _, bad := range []SealingRenewalOptions{
		{CollectPreviousEvidence: true, PreviousEvidence: data},
		{CollectPreviousEvidence: true, PreviousSignedData: data},
		{CollectTimestampEvidence: true, SignedData: data},
		{CollectTimestampEvidence: true, CollectSignedData: true},
	} {
		out, result, err := f.validator(t).RenewSealingEvidenceRecord(ctx, doc, xmldsig.Signatures(doc)[0], f.chain.Leaf.Raw, f.at, f.input, issuer, bad)
		if !errors.Is(err, ers.ErrPolicy) || out != nil || result != nil || *called != [32]byte{} {
			t.Fatal("conflicting renewal reached issuer", err)
		}
	}
	renewal := SealingRenewalOptions{CollectPreviousSignedData: true, PreviousEvidence: data, CollectSignedData: true, TimestampEvidence: data}
	next, _, err := f.validator(t).RenewSealingEvidenceRecord(ctx, doc, xmldsig.Signatures(doc)[0], f.chain.Leaf.Raw, f.at, f.input, issuer, renewal)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.validator(t).Validate(ctx, next, xmldsig.Signatures(next)[0], f.chain.Leaf.Raw, f.at, ValidationEvidence{Signer: f.input.Signer}); err != nil {
		t.Fatal(err)
	}
}
