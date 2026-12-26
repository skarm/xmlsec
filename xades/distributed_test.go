package xades //nolint:testpackage // Reuses the historical sealing fixture.

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"testing"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xmldsig"
)

func distributedFixture(t *testing.T, mixed bool) sealingFixture {
	t.Helper()
	return distributedSignature(t, newSealingFixture(t), mixed)
}

func distributedSignature(t *testing.T, f sealingFixture, mixed bool) sealingFixture {
	t.Helper()
	ctx := t.Context()
	payload, err := document.Parse(ctx, []byte(`<payload ID="data">hello</payload>`), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	primary := &PropertyLocation{SignatureURI: "sig.xml", PropertiesURI: "signed.xml#qp"}
	expected := "signed.xml#signed"
	if mixed {
		primary = nil
		expected = "#signed"
	}
	doc, base, err := SignBaseline(ctx, payload, payload.Root(), f.chain.LeafKey, f.chain.Leaf.Raw, BaselineSignOptions{
		Indirect: primary, SignedPropertiesID: "signed",
		EvidenceLocations: []PropertyLocation{{"sig.xml", "one.xml#first"}, {"sig.xml", "two.xml#second"}},
		Template:          xmldsig.SignatureTemplate{ID: "sig", SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "invoice", URI: "#data", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}}},
		Properties:        BaselineProperties{SigningTime: f.at.Add(-time.Hour), DataObjects: []DataObjectFormat{{ObjectReference: "#invoice", MIMEType: "application/xml"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.Claims = HistoricalClaimConstraints{ObjectReference: "#invoice", MIMEType: "application/xml"}
	f.cfg.Baseline.Indirect = base.IndirectProperties()
	f.cfg.Baseline.Signature.ExpectedURIs = []string{"#data", expected}
	f.doc = doc
	return f
}

func TestDistributedSeals(t *testing.T) {
	for _, format := range []SealingEvidenceRecordFormat{SealingEvidenceDER, SealingEvidenceXML} {
		for _, mixed := range []bool{false, true} {
			name := string(format) + "/external"
			if mixed {
				name = string(format) + "/mixed"
			}
			t.Run(name, func(t *testing.T) {
				ctx := t.Context()
				f := distributedFixture(t, mixed)
				sig := xmldsig.Signatures(f.doc)[0]
				original := f.cfg.Baseline.Indirect
				at := f.at.Add(-15 * time.Second)
				for i, parallel := range []bool{false, true, false, false} {
					issuer, _ := f.issuer(t, at.Add(time.Duration(i)*time.Second), int64(i+1))
					next, result, err := f.validator(t).AddSealingEvidenceRecord(ctx, f.doc, sig, f.chain.Leaf.Raw, f.at, f.input, issuer, SealingEvidenceRecordOptions{Format: format, Parallel: parallel})
					if err != nil {
						t.Fatalf("step %d: %v", i, err)
					}
					if next != f.doc || len(result.EvidenceRecords()) != i+1 {
						t.Fatal("unexpected output")
					}
					binding := result.Baseline().IndirectProperties()
					if !original.Evidence[0].Reserved || binding.Evidence[0].Reserved || binding.Evidence[1].Reserved != (i < 2) {
						t.Fatal("wrong placement")
					}
					binding.Evidence[0].Document = nil
					f.cfg.Baseline.Indirect = result.Baseline().IndirectProperties()
				}
				final := f.cfg.Baseline.Indirect
				good := f.validator(t)
				reject := func(b *IndirectProperties, doc *document.Document) {
					t.Helper()
					f.cfg.Baseline.Indirect = b
					if got, _, err := f.validator(t).Validate(ctx, doc, xmldsig.Signatures(doc)[0], f.chain.Leaf.Raw, f.at, f.input); err == nil || got != nil {
						t.Fatal("invalid layout accepted")
					}
				}
				if mixed {
					raw, err := f.doc.XML(ctx)
					if err != nil {
						t.Fatal(err)
					}
					start := bytes.Index(raw, []byte("<xades:QualifyingProperties "))
					end := bytes.Index(raw, []byte("</xades:QualifyingProperties>")) + len("</xades:QualifyingProperties>")
					if start < 0 || end <= start {
						t.Fatal("missing direct properties")
					}
					moved := bytes.Clone(raw[start:end])
					rest := append(bytes.Clone(raw[:start]), raw[end:]...)
					doc, err := document.Parse(ctx, bytes.Replace(rest, []byte("</ds:Object>"), append(moved, []byte("</ds:Object>")...), 1), document.DefaultLimits())
					if err != nil {
						t.Fatal(err)
					}
					reject(final, doc)
				}
				b := final.clone()
				b.Evidence = b.Evidence[:1]
				reject(b, f.doc)
				b = final.clone()
				b.Evidence[0], b.Evidence[1] = b.Evidence[1], b.Evidence[0]
				reject(b, f.doc)
				for i := range final.Evidence {
					b = final.clone()
					b.Evidence[i].Document = original.Evidence[i].Document
					reject(b, f.doc)
					raw, err := final.Evidence[i].Document.XML(ctx)
					if err != nil {
						t.Fatal(err)
					}
					b.Evidence[i].Document, err = document.Parse(ctx, bytes.Replace(raw, []byte("sig.xml#sig"), []byte("sig.xml#other"), 1), document.DefaultLimits())
					if err != nil {
						t.Fatal(err)
					}
					reject(b, f.doc)
					b.Evidence[i].Document, err = document.Parse(ctx, bytes.Replace(raw, []byte("</xadesen:SealingEvidenceRecords>"), []byte(" </xadesen:SealingEvidenceRecords>"), 1), document.DefaultLimits())
					if err != nil {
						t.Fatal(err)
					}
					reject(b, f.doc)
				}
				final.Evidence[0].Document = nil
				if got, _, err := good.Validate(ctx, f.doc, sig, f.chain.Leaf.Raw, f.at, f.input); err != nil || len(got.EvidenceRecords()) != 4 {
					t.Fatal("validator snapshot", err)
				}
			})
		}
	}
}

func TestDistributedArchiveTimestamp(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		f := distributedFixture(t, mixed)
		ctx := t.Context()
		sig := xmldsig.Signatures(f.doc)[0]
		base, err := VerifyBaseline(ctx, f.doc, sig, f.chain.Leaf.Raw, f.cfg.Baseline)
		if err != nil {
			t.Fatal(err)
		}
		var input bytes.Buffer
		for _, ref := range base.Basic().Signature().References() {
			if _, err := ref.WriteCanonicalizedInput(ctx, &input, reference.Transform{Algorithm: c14n.Exclusive}); err != nil {
				t.Fatal(err)
			}
		}
		for _, part := range sig.Children() {
			if part.Name() != ds("Object") || !mixed {
				input.Write(sealingTestCanonical(t, part, c14n.Exclusive))
			}
		}
		imprint, err := timestamp.ImprintFor(ctx, input.Bytes(), crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		issuer, _ := f.issuer(t, f.at.Add(-time.Hour), 22)
		raw, err := issuer.Issue(ctx, imprint)
		if err != nil {
			t.Fatal(err)
		}
		slot := &f.cfg.Baseline.Indirect.Evidence[0]
		wire := `<x:QualifyingProperties xmlns:x="` + Namespace + `" xmlns:a="` + Namespace141 + `" xmlns:ds="` + xmldsig.Namespace + `" Target="sig.xml#sig" Id="first"><x:UnsignedProperties><x:UnsignedSignatureProperties><a:ArchiveTimeStamp><ds:CanonicalizationMethod Algorithm="` + c14n.Exclusive + `"/><x:EncapsulatedTimeStamp>` + base64.StdEncoding.EncodeToString(raw) + `</x:EncapsulatedTimeStamp></a:ArchiveTimeStamp></x:UnsignedSignatureProperties></x:UnsignedProperties></x:QualifyingProperties>`
		slot.Document, err = document.Parse(ctx, []byte(wire), document.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		slot.Reserved = false
		policy := f.cfg.EvidenceRecords
		f.cfg.EvidenceRecords = nil
		f.cfg.RequireAllTimestamps = true
		for _, mode := range []ValidationProcess{ProcessCurrent, ProcessWithTime, ProcessHistorical} {
			result, report, err := f.validator(t).ValidateProcess(ctx, mode, f.doc, sig, f.chain.Leaf.Raw, f.at, f.input)
			if mode != ProcessHistorical {
				if err == nil || result != nil {
					t.Fatal("archive accepted outside historical scope")
				}
				continue
			}
			if err != nil || result == nil || len(report.Timestamps()) != 1 || report.Timestamps()[0].Indication != Passed {
				t.Fatalf("%v %v %v %+v", mixed, mode, err, report.Timestamps())
			}
		}
		f.cfg.EvidenceRecords = policy
		issuer, _ = f.issuer(t, f.at.Add(-time.Minute), 23)
		stamp := slot.Document.Root().Children()[0].Children()[0].Children()[0]
		opts := SealingEvidenceRecordOptions{ValidationData: []SealingTimestampData{{Timestamp: stamp, Material: ValidationMaterial{CRLs: f.input.TSA.CRLs}}}}
		_, result, err := f.validator(t).AddSealingEvidenceRecord(ctx, f.doc, sig, f.chain.Leaf.Raw, f.at, f.input, issuer, opts)
		if err != nil {
			t.Fatal(err)
		}
		entries := result.Baseline().UnsignedSignatureProperties()
		if len(entries) != 3 || entries[1].Name() != name141(nameTimeStampValidationData) || entries[2].Name() != sealingName(sealingProperty) {
			t.Fatal("missing validation material")
		}
	}
}
