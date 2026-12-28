package xades //nolint:testpackage // Reuses the internal issuer and token imprint controls.

import (
	"bytes"
	"crypto"
	"testing"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xmldsig"
)

func (f sealingFixture) timedSource(t *testing.T) (*document.Document, SealingTimestampData) {
	t.Helper()
	ctx := t.Context()
	sig := xmldsig.Signatures(f.doc)[0]
	value, err := childNamed(sig, ds(historicalSignatureValueElement))
	if err != nil {
		t.Fatal(err)
	}
	imprint, err := timestamp.ImprintFor(ctx, sealingTestCanonical(t, value, c14n.Exclusive), crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	issuer, _ := f.issuer(t, f.at.Add(-time.Hour), 90)
	token, err := issuer.Issue(ctx, imprint)
	if err != nil {
		t.Fatal(err)
	}
	timed, _, err := AttachSignatureTimestamp(ctx, f.doc, sig, f.chain.Leaf.Raw, token, AddTimestampOptions{Validation: TimedOptions{At: f.at, TSA: f.cfg.TSA, Evidence: f.input.TSA}})
	if err != nil {
		t.Fatal(err)
	}
	layout, err := baselineLayoutFor(xmldsig.Signatures(timed)[0])
	if err != nil {
		t.Fatal(err)
	}
	stamp := layout.unsigned.Children()[0].Children()[0]
	return timed, SealingTimestampData{Timestamp: stamp, Material: ValidationMaterial{Certificates: [][]byte{f.chain.TSA.Raw}, CRLs: f.input.TSA.CRLs}}
}

func TestHistoricalSealingTimestampData(t *testing.T) {
	t.Parallel()
	f := newSealingFixture(t)
	doc, item := f.timedSource(t)
	sig := xmldsig.Signatures(doc)[0]
	original, err := doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.validator(t)
	for _, options := range []SealingEvidenceRecordOptions{
		{},
		{ValidationData: []SealingTimestampData{{Timestamp: sig, Material: item.Material}}},
		{ValidationData: []SealingTimestampData{{Timestamp: item.Timestamp}}},
		{ValidationData: []SealingTimestampData{item, item}},
		{ValidationData: []SealingTimestampData{item}, Parallel: true},
	} {
		issuer, called := f.issuer(t, f.at.Add(-time.Minute), 91)
		if next, result, err := cfg.AddSealingEvidenceRecord(t.Context(), doc, sig, f.chain.Leaf.Raw, f.at, f.input, issuer, options); err == nil || next != nil || result != nil || *called != [32]byte{} {
			t.Fatal("invalid insertion reached issuer", err)
		}
	}
	issuer, _ := f.issuer(t, f.at.Add(-time.Minute), 92)
	// The validator needs the embedded status information to pass.
	next, result, err := cfg.AddSealingEvidenceRecord(t.Context(), doc, sig, f.chain.Leaf.Raw, f.at, ValidationEvidence{}, issuer, SealingEvidenceRecordOptions{ValidationData: []SealingTimestampData{item}})
	if err != nil || next == nil {
		t.Fatal(err)
	}
	entries := result.Baseline().UnsignedSignatureProperties()
	if len(entries) != 3 || entries[2].Name() != sealingName(sealingProperty) {
		t.Fatal("wrong placement")
	}
	data, err := ReadValidationData(t.Context(), entries[1], ValidationDataOptions{Generating: true})
	if err != nil || !data.Timestamp.Same(entries[0]) || len(data.Material.CRLs) != 1 || !bytes.Equal(data.Material.CRLs[0], item.Material.CRLs[0]) {
		t.Fatal("wrong binding", err)
	}
	after, err := doc.XML(t.Context())
	if err != nil || !bytes.Equal(original, after) {
		t.Fatal("source changed", err)
	}
}

func TestHistoricalSealingContentData(t *testing.T) {
	t.Parallel()
	f := newSealingFixture(t)
	ctx := t.Context()
	raw := []byte(`<payload ID="data">time evidence</payload>`)
	source, err := document.Parse(ctx, raw, document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	imprint, err := timestamp.ImprintFor(ctx, raw, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	tsa, _ := f.issuer(t, f.at.Add(-time.Hour), 90)
	token, err := tsa.Issue(ctx, imprint)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"content", "", "not valid"} {
		doc, baseline, err := SignBaseline(ctx, source, source.Root(), f.chain.LeafKey, f.chain.Leaf.Raw, BaselineSignOptions{
			Template:   xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "data-ref", URI: "#data", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}, {Algorithm: c14n.Exclusive}}}}},
			Properties: BaselineProperties{SigningTime: f.at.Add(-time.Minute), DataTimestamps: []DataTimestampProperty{{ID: id, TokenDER: token}}},
		})
		if id == "not valid" {
			if doc != nil || err == nil {
				t.Fatal("invalid Id")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		stamp := baseline.DataTimestamps()[0].Element()
		issuer, called := f.issuer(t, f.at.Add(-time.Second), 91)
		options := SealingEvidenceRecordOptions{ValidationData: []SealingTimestampData{{Timestamp: stamp, Material: ValidationMaterial{CRLs: f.input.TSA.CRLs}}}}
		f.cfg.RequireDataTimestamp = true
		sealed, result, err := f.validator(t).AddSealingEvidenceRecord(ctx, doc, xmldsig.Signatures(doc)[0], f.chain.Leaf.Raw, f.at, ValidationEvidence{}, issuer, options)
		if id == "" {
			if sealed != nil || err == nil || *called != [32]byte{} {
				t.Fatal("missing timestamp Id")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		property := result.Baseline().UnsignedSignatureProperties()[0]
		read, err := ReadValidationData(ctx, property, ValidationDataOptions{Generating: true})
		if err != nil || !read.Timestamp.Same(result.Baseline().DataTimestamps()[0].Element()) {
			t.Fatal("wrong signed timestamp association", err)
		}
	}
}

func TestFirstSealSignerValidation(t *testing.T) {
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
				ctx := t.Context()
				sig := xmldsig.Signatures(f.doc)[0]
				issuer, called := f.issuer(t, f.at.Add(-time.Minute), 1)
				options := SealingEvidenceRecordOptions{Format: format, SignerValidation: ValidationMaterial{CRLs: f.input.Signer.CRLs}}
				v := f.validator(t)
				if out, result, err := v.AddSealingEvidenceRecord(ctx, f.doc, sig, f.chain.Leaf.Raw, f.at, f.input, issuer, options); err == nil || out != nil || result != nil || *called != [32]byte{} {
					t.Fatal("detached signer evidence accepted", err)
				}
				next, result, err := v.AddSealingEvidenceRecord(ctx, f.doc, sig, f.chain.Leaf.Raw, f.at, ValidationEvidence{}, issuer, options)
				if err != nil {
					t.Fatal(err)
				}
				crls := result.Baseline().SignerValidation().CRLs
				if len(crls) != 1 || !bytes.Equal(crls[0], f.input.Signer.CRLs[0]) {
					t.Fatal("missing signer revocation data")
				}
				f.cfg.Baseline.Indirect = result.Baseline().IndirectProperties()
				selected := xmldsig.Signatures(next)[0]
				if _, _, err := f.validator(t).Validate(ctx, next, selected, f.chain.Leaf.Raw, f.at, ValidationEvidence{}); err != nil {
					t.Fatal(err)
				}
				issuer, called = f.issuer(t, f.at.Add(-time.Second), 2)
				if out, result, err := f.validator(t).AddSealingEvidenceRecord(ctx, next, selected, f.chain.Leaf.Raw, f.at, ValidationEvidence{}, issuer, options); err == nil || out != nil || result != nil || *called != [32]byte{} {
					t.Fatal("late signer evidence reached issuer", err)
				}
			})
		}
	}
}

func TestFirstSealEmbeddedSignerAndTimestamp(t *testing.T) {
	t.Parallel()
	f := newSealingFixture(t)
	ctx := t.Context()
	f.cfg.EvidenceRecords.RequireEmbeddedValidation = true
	doc, item := f.timedSource(t)
	// Signer and TSA use the same issuer. Store its CRL only once.
	item.Material.CRLs = nil
	opts := SealingEvidenceRecordOptions{
		Format: SealingEvidenceXML, SignerValidation: ValidationMaterial{CRLs: f.input.Signer.CRLs},
		ValidationData: []SealingTimestampData{item}, CollectTimestampEvidence: true,
	}
	sig := xmldsig.Signatures(doc)[0]
	issuer, called := f.issuer(t, f.at.Add(-time.Minute), 1)
	bad := opts
	bad.SignerValidation = ValidationMaterial{CRLs: [][]byte{{0x30, 0}}}
	if out, result, err := f.validator(t).AddSealingEvidenceRecord(ctx, doc, sig, f.chain.Leaf.Raw, f.at, ValidationEvidence{}, issuer, bad); err == nil || out != nil || result != nil || *called != [32]byte{} {
		t.Fatal("invalid CRL reached issuer", err)
	}
	next, result, err := f.validator(t).AddSealingEvidenceRecord(ctx, doc, sig, f.chain.Leaf.Raw, f.at, ValidationEvidence{}, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	entries := result.Baseline().UnsignedSignatureProperties()
	if len(entries) != 4 || entries[1].Name() != name141(nameTimeStampValidationData) || entries[2].Name() != name(nameRevocationValues) || entries[3].Name() != sealingName(sealingProperty) {
		t.Fatal("wrong placement")
	}
	if _, _, err := f.validator(t).Validate(ctx, next, xmldsig.Signatures(next)[0], f.chain.Leaf.Raw, f.at, ValidationEvidence{}); err != nil {
		t.Fatal(err)
	}
}
