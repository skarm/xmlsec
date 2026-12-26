package xades //nolint:testpackage // Reuses independent signer, archive and distributed fixtures.

import (
	"bytes"
	"crypto"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/skarm/xmlsec/xmldsig"
)

func TestRenewSealingEvidenceRecord(t *testing.T) {
	t.Parallel()
	for _, format := range []SealingEvidenceRecordFormat{SealingEvidenceDER, SealingEvidenceXML} {
		for _, placement := range []string{"direct", "external", "mixed"} {
			t.Run(string(format)+"/"+placement, func(t *testing.T) {
				t.Parallel()
				f := newSealingFixture(t)
				if placement != "direct" {
					f = distributedFixture(t, placement == "mixed")
				}
				checkSealingRenewal(t, f, format)
			})
		}
	}
}

func checkSealingRenewal(t *testing.T, f sealingFixture, format SealingEvidenceRecordFormat) {
	t.Helper()
	ctx := t.Context()
	der := f.chain.Leaf.Raw
	sig := xmldsig.Signatures(f.doc)[0]
	var before *HistoricalResult
	for i := range 2 {
		issuer, _ := f.issuer(t, f.at.Add(time.Duration(i-10)*time.Second), int64(i+1))
		next, result, err := f.validator(t).AddSealingEvidenceRecord(ctx, f.doc, sig, der, f.at, f.input, issuer, SealingEvidenceRecordOptions{Format: format, Parallel: i > 0})
		if err != nil {
			t.Fatal(err)
		}
		f.doc, sig, before = next, xmldsig.Signatures(next)[0], result
		f.cfg.Baseline.Indirect = result.Baseline().IndirectProperties()
	}
	original, err := f.doc.XML(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prior := f.doc
	initial := before.EvidenceRecords()
	invalid := []SealingRenewalOptions{{RecordIndex: -1}, {RecordIndex: 2}, {Hash: crypto.SHA1}}
	if format == SealingEvidenceDER {
		invalid = append(invalid, SealingRenewalOptions{PreviousEvidence: ValidationMaterial{CRLs: f.input.TSA.CRLs}})
	}
	for _, bad := range invalid {
		issuer, called := f.issuer(t, f.at.Add(-6*time.Second), 3)
		next, result, err := f.validator(t).RenewSealingEvidenceRecord(ctx, f.doc, sig, der, f.at, f.input, issuer, bad)
		if !errors.Is(err, ErrEvidenceRecord) || *called != [32]byte{} || next != nil || result != nil {
			t.Fatal("invalid renewal reached issuer", bad, err)
		}
	}

	for i, hash := range []crypto.Hash{0, crypto.SHA384, 0} {
		options := SealingRenewalOptions{Hash: hash, RecordIndex: 1}
		if format == SealingEvidenceXML {
			if i == 0 {
				options.PreviousEvidence = ValidationMaterial{CRLs: f.input.TSA.CRLs}
			}
			options.TimestampEvidence = ValidationMaterial{Certificates: [][]byte{f.chain.TSA.Raw}, CRLs: f.input.TSA.CRLs}
		}
		issuer, _ := f.issuer(t, f.at.Add(time.Duration(i-5)*time.Second), int64(i+4))
		next, result, err := f.validator(t).RenewSealingEvidenceRecord(ctx, f.doc, sig, der, f.at, f.input, issuer, options)
		if err != nil {
			t.Fatal(i, err)
		}
		if f.cfg.Baseline.Indirect != nil && next != f.doc {
			t.Fatal("changed the signature document")
		}
		records := result.EvidenceRecords()
		if len(records) != 2 || !slices.Equal(records[0].TokensSHA256(), initial[0].TokensSHA256()) || len(records[1].TokensSHA256()) != i+2 || records[1].InitialTokenSHA256() != initial[1].InitialTokenSHA256() {
			t.Fatal("changed sibling, initial token or chain length")
		}
		f.doc, sig = next, xmldsig.Signatures(next)[0]
		f.cfg.Baseline.Indirect = result.Baseline().IndirectProperties()
	}
	unchanged, err := prior.XML(ctx)
	if err != nil || !bytes.Equal(unchanged, original) {
		t.Fatal("modified original signature", err)
	}
	issuer, _ := f.issuer(t, f.at.Add(-time.Second), 9)
	_, result, err := f.validator(t).AddSealingEvidenceRecord(ctx, f.doc, sig, der, f.at, f.input, issuer, SealingEvidenceRecordOptions{Format: format})
	if err != nil || len(result.EvidenceRecords()) != 3 {
		t.Fatal("sealing renewed group", err)
	}
}

func TestSealingRenewalBudget(t *testing.T) {
	t.Parallel()
	f := newSealingFixture(t)
	f.cfg.MaxTimestamps = 1
	v := f.validator(t)
	issuer, _ := f.issuer(t, f.at.Add(-5*time.Second), 1)
	next, _, err := v.AddSealingEvidenceRecord(t.Context(), f.doc, xmldsig.Signatures(f.doc)[0], f.chain.Leaf.Raw, f.at, f.input, issuer, SealingEvidenceRecordOptions{})
	if err != nil {
		t.Fatal(err)
	}
	issuer, called := f.issuer(t, f.at.Add(-time.Second), 2)
	_, _, err = v.RenewSealingEvidenceRecord(t.Context(), next, xmldsig.Signatures(next)[0], f.chain.Leaf.Raw, f.at, f.input, issuer, SealingRenewalOptions{})
	if !errors.Is(err, ErrEvidenceRecord) || *called != [32]byte{} {
		t.Fatal("budget", err)
	}
}
