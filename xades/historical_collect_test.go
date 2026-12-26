package xades //nolint:testpackage // Reuses independent sealing fixtures and verifies peer bindings.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestCollectSealingPeers(t *testing.T) {
	t.Parallel()
	for _, format := range []SealingEvidenceRecordFormat{SealingEvidenceDER, SealingEvidenceXML} {
		for _, layout := range []string{"direct", "indirect", "mixed", "distributed"} {
			t.Run(string(format)+"/"+layout, func(t *testing.T) {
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
				status := ValidationMaterial{CRLs: f.input.TSA.CRLs}
				if layout == "mixed" {
					var err error
					f.cfg.TSA, err = timestamp.NewVerifier(timestamp.Config{PKI: pki.Config{Roots: [][]byte{f.chain.Root.Raw}, Revocation: pki.RequireOCSP}, AllowedPolicies: []asn1.ObjectIdentifier{sealingTSAPolicy()}})
					if err != nil {
						t.Fatal(err)
					}
					earlier := f
					earlier.at = f.at.Add(-time.Minute)
					f.input.TSA = pki.Evidence{OCSPResponses: [][]byte{sealingOCSP(t, earlier)}}
					status = ValidationMaterial{OCSPResponses: f.input.TSA.OCSPResponses}
				}
				checkCollectedPeers(t, f, format, status)
			})
		}
	}
}

func checkCollectedPeers(t *testing.T, f sealingFixture, format SealingEvidenceRecordFormat, status ValidationMaterial) {
	t.Helper()
	ctx := t.Context()
	leaf := f.chain.Leaf.Raw
	f.cfg.EvidenceRecords.UseSignedDataRevocation = true
	f.input.TSA.Intermediates = [][]byte{leaf}
	var original []byte
	for i := range 2 {
		issuer, _ := f.issuer(t, f.at.Add(time.Duration(i-5)*time.Second), int64(i+1))
		capture := ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
			raw, err := issuer.Issue(ctx, imprint)
			if i == 0 {
				original = raw
			}
			return raw, err
		})
		next, result, err := f.validator(t).AddSealingEvidenceRecord(ctx, f.doc, xmldsig.Signatures(f.doc)[0], leaf, f.at, f.input, capture, SealingEvidenceRecordOptions{Format: format, Parallel: i > 0})
		if err != nil {
			t.Fatal(err)
		}
		f.doc, f.cfg.Baseline.Indirect = next, result.Baseline().IndirectProperties()
	}

	issuer, _ := f.issuer(t, f.at.Add(-3*time.Second), 3)
	renew := SealingRenewalOptions{RecordIndex: 1, Hash: crypto.SHA384}
	if format == SealingEvidenceXML {
		// XMLERS requires protected status for the first timestamp already
		// at renewal. Collection cannot backdate this proof.
		renew.PreviousSignedData = status
	}

	next, before, err := f.validator(t).RenewSealingEvidenceRecord(ctx, f.doc, xmldsig.Signatures(f.doc)[0], leaf, f.at, f.input, issuer, renew)
	if err != nil {
		t.Fatal(err)
	}
	f.doc, f.cfg.Baseline.Indirect = next, before.Baseline().IndirectProperties()
	sig := xmldsig.Signatures(next)[0]
	v := f.validator(t)
	issuer, called := f.issuer(t, f.at.Add(-time.Second), 4)
	options := SealingEvidenceRecordOptions{Format: format, CollectPreviousSignedData: true, CollectSignedData: true}
	local := ValidationEvidence{Signer: f.input.Signer}
	if out, result, err := v.AddSealingEvidenceRecord(ctx, next, sig, leaf, f.at, local, issuer, options); err == nil || out != nil || result != nil || *called != [32]byte{} {
		t.Fatal("missing peer evidence reached issuer", err)
	}

	source, err := evidence.NewObservation(ctx, evidence.Timestamp, original, evidence.Provenance{})
	if err != nil {
		t.Fatal(err)
	}
	stale := f.input
	stale.TSA.Sources = []*evidence.Observation{source}
	if _, _, err := v.Validate(ctx, next, sig, leaf, f.at, stale); err != nil {
		t.Fatal("original observation", err)
	}
	if out, result, err := v.AddSealingEvidenceRecord(ctx, next, sig, leaf, f.at, stale, issuer, options); err == nil || out != nil || result != nil || *called != [32]byte{} {
		t.Fatal("stale observation reached issuer", err)
	}

	out, after, err := v.AddSealingEvidenceRecord(ctx, next, sig, leaf, f.at, f.input, issuer, options)
	if err != nil {
		t.Fatal(err)
	}
	old, _, err := v.Validate(ctx, next, sig, leaf, f.at, f.input)
	if err != nil {
		t.Fatal(err)
	}
	for i, peer := range before.EvidenceRecords() {
		ids := peer.TokensSHA256()
		updated := after.EvidenceRecords()[i].TokensSHA256()
		last := len(ids) - 1
		if !slices.Equal(ids, old.EvidenceRecords()[i].TokensSHA256()) || len(ids) != len(updated) || !slices.Equal(ids[:last], updated[:last]) || ids[last] == updated[last] {
			t.Fatal("wrong peer edit", i)
		}
	}
	f.cfg.Baseline.Indirect = after.Baseline().IndirectProperties()
	if _, _, err := f.validator(t).Validate(ctx, out, xmldsig.Signatures(out)[0], leaf, f.at, local); err != nil {
		t.Fatal("replay without detached TSA evidence", err)
	}

	token, err := timestamp.ParseToken(ctx, original)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := token.WithValidationData(ctx, sealingMaterial(status))
	if err != nil || sha256.Sum256(expected.DER()) != after.EvidenceRecords()[0].InitialTokenSHA256() {
		t.Fatal("collector copied unselected material or omitted selected status", err)
	}
	if f.cfg.Baseline.Indirect == nil {
		checkCollectedRollback(t, f, out, before, after, format, original, expected.DER())
	}
}

func TestCollectSealingPolicy(t *testing.T) {
	t.Parallel()
	f := newSealingFixture(t)
	ctx := t.Context()
	sig := xmldsig.Signatures(f.doc)[0]
	issuer, called := f.issuer(t, f.at.Add(-time.Minute), 1)
	for _, enabled := range []bool{false, true} {
		f.cfg.EvidenceRecords.UseSignedDataRevocation = enabled
		for _, parallel := range []bool{true, false} {
			options := SealingEvidenceRecordOptions{CollectPreviousSignedData: true, Parallel: parallel}
			if out, result, err := f.validator(t).AddSealingEvidenceRecord(ctx, f.doc, sig, f.chain.Leaf.Raw, f.at, f.input, issuer, options); !errors.Is(err, ers.ErrPolicy) || out != nil || result != nil || *called != [32]byte{} {
				t.Fatal("invalid collection reached issuer", err)
			}
		}
	}
}

// Restore a valid original peer. Detached evidence still authenticates it,
// but the serial seal must reject the missing collected data.
func checkCollectedRollback(t *testing.T, f sealingFixture, out *document.Document, before, after *HistoricalResult, format SealingEvidenceRecordFormat, original, updated []byte) {
	t.Helper()
	ctx := t.Context()
	if format == SealingEvidenceDER {
		first := func(result *HistoricalResult) []byte {
			t.Helper()
			child := result.Baseline().UnsignedSignatureProperties()[0].Children()[0]
			raw, err := sealingRecordBytes(ctx, child, maximumSealingBytes)
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}
		original, updated = first(before), first(after)
	}
	wire, err := out.XML(ctx)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(raw []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(raw)) }
	changed := bytes.Replace(wire, encode(updated), encode(original), 1)
	if bytes.Equal(wire, changed) {
		t.Fatal("missing updated peer")
	}
	doc, err := document.Parse(ctx, changed, document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if accepted, _, err := f.validator(t).Validate(ctx, doc, xmldsig.Signatures(doc)[0], f.chain.Leaf.Raw, f.at, f.input); accepted != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatal("serial seal failed to bind collected evidence", err)
	}
}

func TestCollectRenewal(t *testing.T) {
	t.Parallel()
	for _, format := range []SealingEvidenceRecordFormat{SealingEvidenceDER, SealingEvidenceXML} {
		t.Run(string(format), func(t *testing.T) {
			t.Parallel()
			f := newIndirectSealingFixture(t)
			f.cfg.EvidenceRecords.UseSignedDataRevocation = true
			ctx := t.Context()
			leaf := f.chain.Leaf.Raw
			sig := xmldsig.Signatures(f.doc)[0]
			local := ValidationEvidence{Signer: f.input.Signer}
			var peer [sha256.Size]byte
			var initial []byte
			for i := range 2 {
				issue, _ := f.issuer(t, f.at.Add(time.Duration(i-5)*time.Second), int64(i+1))
				capture := ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
					raw, err := issue.Issue(ctx, imprint)
					initial = raw
					return raw, err
				})
				_, result, err := f.validator(t).AddSealingEvidenceRecord(ctx, f.doc, sig, leaf, f.at, f.input, capture, SealingEvidenceRecordOptions{Format: format, Parallel: i > 0, CollectSignedData: i == 0})
				if err != nil {
					t.Fatal(err)
				}
				f.cfg.Baseline.Indirect = result.Baseline().IndirectProperties()
				if i == 0 {
					peer = result.EvidenceRecords()[0].InitialTokenSHA256()
					if _, _, err := f.validator(t).Validate(ctx, f.doc, sig, leaf, f.at, local); err != nil {
						t.Fatal(err)
					}
				}
			}

			source, err := evidence.NewObservation(ctx, evidence.Timestamp, initial, evidence.Provenance{})
			if err != nil {
				t.Fatal(err)
			}
			stale := f.input
			stale.TSA.Sources = []*evidence.Observation{source}
			renew := SealingRenewalOptions{RecordIndex: 1, CollectPreviousSignedData: true, CollectSignedData: true}
			issuer, called := f.issuer(t, f.at.Add(-3*time.Second), 3)
			if out, result, err := f.validator(t).RenewSealingEvidenceRecord(ctx, f.doc, sig, leaf, f.at, stale, issuer, renew); err == nil || out != nil || result != nil || *called != [32]byte{} {
				t.Fatal("edited observation reached issuer", err)
			}
			foreign := newSealingFixture(t)
			other, _ := foreign.issuer(t, f.at.Add(-3*time.Second), 3)
			attempts := 0
			untrusted := ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
				attempts++
				return other.Issue(ctx, imprint)
			})
			if out, result, err := f.validator(t).RenewSealingEvidenceRecord(ctx, f.doc, sig, leaf, f.at, f.input, untrusted, renew); !errors.Is(err, ers.ErrTrust) || out != nil || result != nil || attempts != 1 {
				t.Fatal("untrusted successor", attempts, err)
			}

			var ids [][sha256.Size]byte
			for i, hash := range []crypto.Hash{0, crypto.SHA384} {
				renew.Hash = hash
				issue, digest := f.issuer(t, f.at.Add(time.Duration(i-3)*time.Second), int64(i+3))
				calls := 0
				count := ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
					calls++
					return issue.Issue(ctx, imprint)
				})
				out, result, err := f.validator(t).RenewSealingEvidenceRecord(ctx, f.doc, sig, leaf, f.at, f.input, count, renew)
				if err != nil || calls != 1 || out != f.doc {
					t.Fatal("renewal", calls, err)
				}
				records := result.EvidenceRecords()
				next := records[1].TokensSHA256()
				if records[0].InitialTokenSHA256() != peer || len(next) != i+2 || next[0] == sha256.Sum256(initial) || next[len(next)-1] == *digest || !slices.Equal(ids, next[:len(ids)]) {
					t.Fatal("unexpected token edits")
				}
				ids = next
				f.cfg.Baseline.Indirect = result.Baseline().IndirectProperties()
				if _, _, err := f.validator(t).Validate(ctx, out, sig, leaf, f.at, local); err != nil {
					t.Fatal("detached status required", err)
				}
			}
		})
	}
}

func TestCollectIssuedFailure(t *testing.T) {
	t.Parallel()
	f := newSealingFixture(t)
	ctx := t.Context()
	leaf := f.chain.Leaf.Raw
	sig := xmldsig.Signatures(f.doc)[0]
	for _, format := range []SealingEvidenceRecordFormat{SealingEvidenceDER, SealingEvidenceXML} {
		issue, _ := f.issuer(t, f.at.Add(-time.Minute), 1)
		calls := 0
		issuer := ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
			calls++
			return issue.Issue(ctx, imprint)
		})
		for _, enabled := range []bool{false, true} {
			f.cfg.EvidenceRecords.UseSignedDataRevocation = enabled
			var explicit ValidationMaterial
			if enabled {
				explicit.CRLs = f.input.TSA.CRLs
			}
			options := SealingEvidenceRecordOptions{Format: format, CollectSignedData: true, SignedData: explicit}
			v := f.validator(t)
			if out, result, err := v.AddSealingEvidenceRecord(ctx, f.doc, sig, leaf, f.at, f.input, issuer, options); !errors.Is(err, ers.ErrPolicy) || out != nil || result != nil || calls != 0 {
				t.Fatal("issue policy", err)
			}
			for _, renew := range []SealingRenewalOptions{{CollectPreviousSignedData: true, PreviousSignedData: explicit}, {CollectSignedData: true, SignedData: explicit}} {
				if out, result, err := v.RenewSealingEvidenceRecord(ctx, f.doc, sig, leaf, f.at, f.input, issuer, renew); !errors.Is(err, ers.ErrPolicy) || out != nil || result != nil || calls != 0 {
					t.Fatal("renewal policy", err)
				}
			}
		}
		local := ValidationEvidence{Signer: f.input.Signer}
		if out, result, err := f.validator(t).AddSealingEvidenceRecord(ctx, f.doc, sig, leaf, f.at, local, issuer, SealingEvidenceRecordOptions{Format: format, CollectSignedData: true}); !errors.Is(err, ers.ErrTrust) || out != nil || result != nil || calls != 1 {
			t.Fatal("missing TSA evidence", calls, err)
		}
	}
}
