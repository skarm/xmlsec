package xades //nolint:testpackage // Checks representation and graph identity for embedded records.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xmldsig"
)

type sealingFixture struct {
	doc   *document.Document
	chain testcert.Chain
	input ValidationEvidence
	cfg   HistoricalConfig
	at    time.Time
}

func newSealingFixture(t *testing.T) sealingFixture {
	t.Helper()

	ctx := t.Context()
	at := testcert.Now()
	chain := testcert.New(t)
	payload, err := document.Parse(ctx, []byte(`<payload ID="document" xml:lang="en"><item>sealed payload</item></payload>`), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}

	doc, _, err := SignBasicEnveloped(ctx, payload, chain.LeafKey, chain.Leaf.Raw, SignOptions{
		SignatureMethod: xmldsig.ECDSASHA256, ClaimedSigningTime: at.Add(-time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	pkiConfig := pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireCRL}
	tsa, err := timestamp.NewVerifier(timestamp.Config{PKI: pkiConfig, AllowedPolicies: []asn1.ObjectIdentifier{sealingTSAPolicy()}})
	if err != nil {
		t.Fatal(err)
	}

	proof := pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}

	return sealingFixture{
		doc: doc, chain: chain, input: ValidationEvidence{Signer: proof, TSA: proof}, at: at,
		cfg: HistoricalConfig{SignerPKI: pki.HistoricalConfig{PKI: pkiConfig}, TSA: tsa, EvidenceRecords: &HistoricalEvidenceRecordPolicy{Require: true}},
	}
}

func sealingTSAPolicy() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
}

func (f sealingFixture) issuer(t *testing.T, at time.Time, serial int64) (ers.TokenIssuer, *[sha256.Size]byte) {
	t.Helper()

	var digest [sha256.Size]byte

	issuer := ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		request, err := timestamp.CreateImprintRequest(imprint, timestamp.RequestOptions{})
		if err != nil {
			return nil, err
		}

		accuracy := time.Millisecond
		response, err := timestamp.IssueResponse(ctx, request.DER(), f.chain.TSAKey, f.chain.TSA.Raw, timestamp.IssueOptions{
			Policy: sealingTSAPolicy(), SerialNumber: big.NewInt(serial), GenTime: at, Accuracy: &accuracy,
		})
		if err != nil {
			return nil, err
		}

		parsed, err := timestamp.ParseResponse(ctx, response)
		if err != nil {
			return nil, err
		}

		raw := parsed.TokenDER()
		digest = sha256.Sum256(raw)

		return raw, nil
	})

	return issuer, &digest
}

func (f sealingFixture) validator(t *testing.T) *HistoricalValidator {
	t.Helper()

	validator, err := NewHistoricalValidator(f.cfg)
	if err != nil {
		t.Fatal(err)
	}

	return validator
}

func TestHistoricalSealingEvidenceRecords(t *testing.T) {
	t.Parallel()

	for _, format := range []SealingEvidenceRecordFormat{SealingEvidenceDER, SealingEvidenceXML} {
		t.Run(string(format), func(t *testing.T) {
			t.Parallel()

			f := newSealingFixture(t)
			validator := f.validator(t)
			ctx := t.Context()
			original := xmldsig.Signatures(f.doc)[0]

			if got, _, err := validator.Validate(ctx, f.doc, original, f.chain.Leaf.Raw, f.at, f.input); got != nil || !errors.Is(err, ErrEvidenceRecord) {
				t.Fatalf("missing required sealing record = %v, %v", got, err)
			}

			initialTime := f.at.Add(-15 * time.Second)
			issuer, firstID := f.issuer(t, initialTime, 1)
			first, verified, err := validator.AddSealingEvidenceRecord(ctx, f.doc, original, f.chain.Leaf.Raw, f.at, f.input, issuer, SealingEvidenceRecordOptions{Format: format})
			if err != nil {
				t.Fatal(err)
			}

			checkSealingResult(t, verified, initialTime.Add(time.Millisecond), *firstID, 1)

			issuer, _ = f.issuer(t, initialTime.Add(time.Second), 2)
			next, result, err := validator.AddSealingEvidenceRecord(ctx, first, xmldsig.Signatures(first)[0], f.chain.Leaf.Raw, f.at, f.input, issuer, SealingEvidenceRecordOptions{Format: format, Hash: crypto.SHA384})
			if err != nil {
				t.Fatal(err)
			}

			checkSealingResult(t, result, initialTime.Add(time.Millisecond), *firstID, 2)

			var raw bytes.Buffer
			if _, err := next.WriteXML(ctx, &raw, 1<<20); err != nil {
				t.Fatal(err)
			}

			// A serial record covers the exact preceding property encoding.
			tampered, err := document.Parse(ctx, bytes.Replace(raw.Bytes(), []byte("</xadesen:SealingEvidenceRecords>"), []byte(" </xadesen:SealingEvidenceRecords>"), 1), document.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}

			got, _, err := validator.Validate(ctx, tampered, xmldsig.Signatures(tampered)[0], f.chain.Leaf.Raw, f.at, f.input)
			if got != nil || !errors.Is(err, ers.ErrBinding) {
				t.Fatalf("changed preceding property = %v, %v", got, err)
			}

			if current, _, err := validator.Validate(ctx, f.doc, original, f.chain.Leaf.Raw, f.at, f.input); current != nil || !errors.Is(err, ErrEvidenceRecord) {
				t.Fatalf("sealing mutated the original snapshot = %v, %v", current, err)
			}

			f.cfg.EvidenceRecords = nil
			withoutPolicy := f.validator(t)
			if current, _, err := withoutPolicy.Validate(ctx, next, xmldsig.Signatures(next)[0], f.chain.Leaf.Raw, f.at, f.input); current != nil || !errors.Is(err, ErrProfile) {
				t.Fatalf("evidence record accepted without policy = %v, %v", current, err)
			}
		})
	}
}

func checkSealingResult(t *testing.T, result *HistoricalResult, when time.Time, initial [sha256.Size]byte, count int) {
	t.Helper()

	records := result.EvidenceRecords()
	if len(records) != count || records[0].InitialTokenSHA256() != initial || !records[0].ProofTime().Equal(when) {
		t.Fatalf("accepted records = %v, want %d beginning with the exact emitted token at %v", records, count, when)
	}

	report := result.Report()
	if !report.BestSignatureTime().Equal(when) {
		t.Fatalf("signature proof time = %v, want %v", report.BestSignatureTime(), when)
	}

	if !slices.ContainsFunc(report.Proofs(), func(proof HistoricalProof) bool {
		return proof.Kind == "signature" && proof.SourceSHA256 == hex.EncodeToString(initial[:]) && proof.At.Equal(when)
	}) {
		t.Fatal("proof graph lacks signature proof with the exact initial token")
	}
}

func TestHistoricalSealingRejectsFormatAndBudgetBeforeRequester(t *testing.T) {
	t.Parallel()

	f := newSealingFixture(t)
	f.cfg.MaxTimestamps = 1
	validator := f.validator(t)
	issuer, _ := f.issuer(t, f.at.Add(-time.Minute), 1)
	sealed, _, err := validator.AddSealingEvidenceRecord(t.Context(), f.doc, xmldsig.Signatures(f.doc)[0], f.chain.Leaf.Raw, f.at, f.input, issuer, SealingEvidenceRecordOptions{})
	if err != nil {
		t.Fatal(err)
	}

	selected := xmldsig.Signatures(sealed)[0]
	noCall := ers.TokenIssuerFunc(func(context.Context, timestamp.Imprint) ([]byte, error) {
		t.Fatal("invalid augmentation reached TSA callback")
		return nil, timestamp.ErrPolicy
	})

	for _, test := range []struct {
		format SealingEvidenceRecordFormat
		want   error
	}{
		{SealingEvidenceXML, ErrEvidenceRecord},
		{SealingEvidenceDER, historical.ErrLimit},
	} {
		got, result, err := validator.AddSealingEvidenceRecord(t.Context(), sealed, selected, f.chain.Leaf.Raw, f.at, f.input, noCall, SealingEvidenceRecordOptions{Format: test.format})
		if got != nil || result != nil || !errors.Is(err, test.want) {
			t.Fatalf("invalid augmentation %v: document=%v result=%v err=%v", test.format, got, result, err)
		}
	}
}

func TestHistoricalAttachIndependentRecordBindsSelectedSignature(t *testing.T) {
	t.Parallel()

	f := newSealingFixture(t)
	validator := f.validator(t)
	ctx := t.Context()
	selected := xmldsig.Signatures(f.doc)[0]
	issuer, _ := f.issuer(t, f.at.Add(-time.Minute), 1)
	record, err := ers.IssueDER(ctx, [][]byte{[]byte("a different data group")}, crypto.SHA256, issuer, ers.VerifyOptions{
		Verifier: f.cfg.TSA, Now: f.at, Evidence: f.input.TSA,
	})
	if err != nil {
		t.Fatal(err)
	}

	got, result, err := validator.AttachSealingEvidenceRecord(ctx, f.doc, selected, f.chain.Leaf.Raw, f.at, f.input, SealingEvidenceDER, record)
	if got != nil || result != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("sealing record for other objects = %v, %v, %v", got, result, err)
	}

	sealed, _, err := validator.AddSealingEvidenceRecord(ctx, f.doc, selected, f.chain.Leaf.Raw, f.at, f.input, issuer, SealingEvidenceRecordOptions{})
	if err != nil {
		t.Fatal(err)
	}

	var raw bytes.Buffer
	if _, err := sealed.WriteXML(ctx, &raw, 1<<20); err != nil {
		t.Fatal(err)
	}

	const closeSeal = "</xadesen:SealingEvidenceRecords>"
	certValue := "<xades:CertificateValues><xades:EncapsulatedX509Certificate>" + base64.StdEncoding.EncodeToString(f.chain.Root.Raw) + "</xades:EncapsulatedX509Certificate></xades:CertificateValues>"
	badPosition := strings.Replace(raw.String(), closeSeal, closeSeal+certValue, 1)
	tampered, err := document.Parse(ctx, []byte(badPosition), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}

	if result, _, err := validator.Validate(ctx, tampered, xmldsig.Signatures(tampered)[0], f.chain.Leaf.Raw, f.at, f.input); result != nil || !errors.Is(err, ErrEvidenceRecord) {
		t.Fatalf("property after seal accepted = %v, %v", result, err)
	}
}

func TestHistoricalSealingEvidenceManifestGroup(t *testing.T) {
	t.Parallel()

	t.Run("explicit Exclusive canonicalization", func(t *testing.T) {
		t.Parallel()
		checkHistoricalSealingManifestGroup(t, []reference.Transform{{Algorithm: c14n.Exclusive}}, c14n.Exclusive)
	})
	t.Run("implicit Canonical XML 1.0", func(t *testing.T) {
		t.Parallel()
		checkHistoricalSealingManifestGroup(t, nil, c14n.Canonical10)
	})
}

func checkHistoricalSealingManifestGroup(t *testing.T, transforms []reference.Transform, leafCanonicalization string) {
	t.Helper()

	f := newSealingFixture(t)
	ctx := t.Context()
	doc, baseline := f.manifestGroup(t, transforms)
	source := doc

	// Build the ETSI group independently of the sealing adapter: two SignedInfo
	// references, SignedInfo and SignatureValue, both manifest-bearing Objects,
	// and the known bytes of the recursively verified leaf.
	selected := baseline.Basic().Signature().Signature()
	group := [][]byte{sealingTestCanonical(t, source.Root().Children()[0], leafCanonicalization)}
	for _, ref := range baseline.Basic().Signature().References() {
		group = append(group, sealingTestCanonical(t, ref.Target(), c14n.Exclusive))
	}

	for _, element := range selected.Children() {
		if element.Name().Local == "SignedInfo" || element.Name().Local == "SignatureValue" || element.Name().Local == "KeyInfo" {
			group = append(group, sealingTestCanonical(t, element, c14n.Exclusive))
		}

		if element.Name().Local == "Object" && len(element.Children()) == 1 && element.Children()[0].Name().Local == "Manifest" {
			group = append(group, sealingTestCanonical(t, element, c14n.Exclusive))
		}
	}

	issuer, id := f.issuer(t, f.at.Add(-time.Minute), 1)
	options := ers.VerifyOptions{Verifier: f.cfg.TSA, Now: f.at, Evidence: f.input.TSA}
	independent, err := ers.IssueDER(ctx, group, crypto.SHA256, issuer, options)
	if err != nil {
		t.Fatal(err)
	}

	validator := f.validator(t)
	sealed, verified, err := validator.AttachSealingEvidenceRecord(ctx, doc, selected, f.chain.Leaf.Raw, f.at, f.input, SealingEvidenceDER, independent)
	if err != nil || sealed == nil {
		t.Fatalf("attach independently constructed Manifest record = %v, %v", sealed, err)
	}

	checkSealingResult(t, verified, f.at.Add(-time.Minute).Add(time.Millisecond), *id, 1)
	missingLeaf, err := ers.IssueDER(ctx, group[1:], crypto.SHA256, issuer, options)
	if err != nil {
		t.Fatal(err)
	}

	if got, result, err := validator.AttachSealingEvidenceRecord(ctx, doc, selected, f.chain.Leaf.Raw, f.at, f.input, SealingEvidenceDER, missingLeaf); got != nil || result != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("record missing Manifest leaf = %v, %v, %v", got, result, err)
	}
}

func sealingTestCanonical(t *testing.T, element document.Element, method string) []byte {
	t.Helper()

	var output bytes.Buffer
	if err := c14n.WriteElement(t.Context(), &output, element, c14n.Options{Algorithm: method}); err != nil {
		t.Fatal(err)
	}

	return output.Bytes()
}

func TestHistoricalSerialSealingRetainsExpiredPredecessorTrust(t *testing.T) {
	t.Parallel()

	for _, format := range []SealingEvidenceRecordFormat{SealingEvidenceDER, SealingEvidenceXML} {
		t.Run(string(format), func(t *testing.T) {
			t.Parallel()
			t.Run("direct", func(t *testing.T) { checkHistoricalSerialSealing(t, format, newSealingFixture(t)) })
			t.Run("indirect", func(t *testing.T) { checkHistoricalSerialSealing(t, format, newIndirectSealingFixture(t)) })
		})
	}
}

func checkHistoricalSerialSealing(t *testing.T, format SealingEvidenceRecordFormat, f sealingFixture) {
	t.Helper()

	ctx := t.Context()
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(9), ThisUpdate: f.at.Add(-2 * time.Hour), NextUpdate: f.at.Add(time.Hour),
	}, f.chain.Root, f.chain.RootKey)
	if err != nil {
		t.Fatal(err)
	}

	f.input.Signer.CRLs = [][]byte{crl}
	f.input.TSA.CRLs = [][]byte{crl}
	withStatus := addSealingFixtureRevocation(t, f)
	if f.cfg.Baseline.Indirect == nil {
		f.doc = withStatus
	} else {
		f.cfg.Baseline.Indirect.Document = withStatus
	}

	expired := f
	expired.chain.TSAKey = testcert.Key(t)
	template := *f.chain.TSA
	template.SerialNumber = big.NewInt(19)
	template.NotAfter = f.at.Add(-15 * time.Minute)
	template.ExtraExtensions = f.chain.TSA.Extensions
	expired.chain.TSA = testcert.Issue(t, &template, f.chain.Root, expired.chain.TSAKey.Public(), f.chain.RootKey)

	validator := f.validator(t)
	firstTime := f.at.Add(-30 * time.Minute)
	sealTime := f.at.Add(-16 * time.Minute)
	firstIssuer, firstID := expired.issuer(t, firstTime, 11)
	initial, firstResult, err := validator.AddSealingEvidenceRecord(ctx, f.doc, xmldsig.Signatures(f.doc)[0], f.chain.Leaf.Raw, sealTime, f.input, firstIssuer, SealingEvidenceRecordOptions{Format: format})
	if err != nil {
		t.Fatal(err)
	}

	f.cfg.Baseline.Indirect = firstResult.Baseline().IndirectProperties()
	validator = f.validator(t)
	selected := xmldsig.Signatures(initial)[0]
	if result, _, err := validator.Validate(ctx, initial, selected, f.chain.Leaf.Raw, f.at, f.input); result != nil || !errors.Is(err, ers.ErrTrust) {
		t.Fatalf("expired initial record = %v, %v", result, err)
	}

	secondIssuer, _ := f.issuer(t, f.at.Add(-20*time.Minute), 12)
	renewed, secondResult, err := validator.AddSealingEvidenceRecord(ctx, initial, selected, f.chain.Leaf.Raw, sealTime, f.input, secondIssuer, SealingEvidenceRecordOptions{Format: format})
	if err != nil {
		t.Fatal(err)
	}

	latest := f
	latest.cfg.Baseline.Indirect = secondResult.Baseline().IndirectProperties()
	result, _, err := latest.validator(t).Validate(ctx, renewed, xmldsig.Signatures(renewed)[0], f.chain.Leaf.Raw, f.at, f.input)
	if err != nil {
		t.Fatal(err)
	}

	checkSealingResult(t, result, firstTime.Add(time.Millisecond), *firstID, 2)
	checkLateSerialSeal(t, validator, f, initial, selected, format)
}

func checkLateSerialSeal(t *testing.T, validator *HistoricalValidator, f sealingFixture, initial *document.Document, selected document.Element, format SealingEvidenceRecordFormat) {
	t.Helper()

	// A successor minted after predecessor expiration does not recover it,
	// even when its independently issued record covers the exact object group.
	ctx := t.Context()
	baseline, err := VerifyBaseline(ctx, initial, selected, f.chain.Leaf.Raw, f.cfg.Baseline)
	if err != nil {
		t.Fatal(err)
	}

	prepared, err := validator.prepareSealingIssuance(ctx, baseline, f.input)
	if err != nil {
		t.Fatal(err)
	}

	group, _, err := sealingGroup(ctx, baseline, prepared.objects, prepared.unsigned, document.Element{})
	if err != nil {
		t.Fatal(err)
	}

	lateIssuer, _ := f.issuer(t, f.at.Add(-10*time.Minute), 13)
	options := ers.VerifyOptions{Verifier: f.cfg.TSA, Now: f.at, Evidence: f.input.TSA}
	late, err := issueSealingRecord(ctx, SealingEvidenceRecordOptions{Format: format}, options, group, lateIssuer)
	if err != nil {
		t.Fatal(err)
	}

	if doc, result, err := validator.AttachSealingEvidenceRecord(ctx, initial, selected, f.chain.Leaf.Raw, f.at, f.input, format, late); doc != nil || result != nil || !errors.Is(err, ers.ErrTrust) {
		t.Fatalf("successor issued after predecessor expiration = %v, %v, %v", doc, result, err)
	}
}

func addSealingFixtureRevocation(t *testing.T, f sealingFixture) *document.Document {
	t.Helper()

	ctx := t.Context()
	draft, unsigned, err := f.validator(t).sealingDraft(ctx, f.doc, xmldsig.Signatures(f.doc)[0])
	if err != nil {
		t.Fatal(err)
	}

	values, err := makeRevocationValues(ctx, f.input.TSA)
	if err != nil {
		t.Fatal(err)
	}

	add(unsigned, values)

	result, err := publishDraft(ctx, draft)
	if err != nil {
		t.Fatal(err)
	}

	return result
}

func TestHistoricalParallelSealingRecords(t *testing.T) {
	t.Parallel()

	f := newSealingFixture(t)
	first, original, initial := sealingFixtureWire(t, f, 1, SealingEvidenceDER)
	_, second, _ := sealingFixtureWire(t, f, 2, SealingEvidenceDER)
	_, xml, _ := sealingFixtureWire(t, f, 3, SealingEvidenceXML)

	for _, test := range []struct {
		name   string
		second string
		max    int
		want   error
	}{
		{name: "two independent DER records", second: second},
		{name: "same initial token twice", second: original, want: ErrHistorical},
		{name: "mixed record encodings", second: xml, want: ers.ErrFormat},
		{name: "aggregate timestamp limit", second: second, max: 1, want: historical.ErrLimit},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			const end = "</xadesen:SealingEvidenceRecords>"
			combined, err := document.Parse(t.Context(), []byte(strings.Replace(first, end, test.second+end, 1)), document.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}

			fixture := f
			fixture.cfg.MaxTimestamps = test.max
			result, _, err := fixture.validator(t).Validate(t.Context(), combined, xmldsig.Signatures(combined)[0], f.chain.Leaf.Raw, f.at, f.input)
			if !errors.Is(err, test.want) || (result == nil) != (test.want != nil) {
				t.Fatalf("parallel records = %v, %v, want %v", result, err, test.want)
			}

			if test.want == nil {
				checkSealingResult(t, result, f.at.Add(-19*time.Second+time.Millisecond), initial, 2)
			}
		})
	}
}

func sealingFixtureWire(t *testing.T, f sealingFixture, serial int64, format SealingEvidenceRecordFormat) (string, string, [sha256.Size]byte) {
	t.Helper()

	ctx := t.Context()
	issuer, id := f.issuer(t, f.at.Add(time.Duration(serial-20)*time.Second), serial)
	sealed, _, err := f.validator(t).AddSealingEvidenceRecord(ctx, f.doc, xmldsig.Signatures(f.doc)[0], f.chain.Leaf.Raw, f.at, f.input, issuer, SealingEvidenceRecordOptions{Format: format})
	if err != nil {
		t.Fatal(err)
	}

	var buffer bytes.Buffer
	if _, err := sealed.WriteXML(ctx, &buffer, 1<<20); err != nil {
		t.Fatal(err)
	}

	const start = `<xadesen:SealingEvidenceRecords xmlns:xadesen="` + SealingEvidenceNamespace + `">`
	const end = "</xadesen:SealingEvidenceRecords>"
	_, body, found := strings.Cut(buffer.String(), start)
	body, _, closed := strings.Cut(body, end)
	if !found || !closed || body == "" {
		t.Fatalf("no sealing property in test output: %s", buffer.String())
	}

	return buffer.String(), body, *id
}

func (f *sealingFixture) manifestGroup(t *testing.T, transforms []reference.Transform) (*document.Document, *BaselineResult) {
	t.Helper()
	ctx := t.Context()
	const object = `<payload ID="leaf">authenticated manifest data</payload>`
	source, err := document.Parse(ctx, []byte(`<r ID="manifest-source" xmlns:unused="urn:manifest-context">`+object+`</r>`), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}

	f.cfg.Baseline = BaselineVerifyOptions{PolicyDocument: []byte("manifest policy"), Signature: xmldsig.SignatureOptions{Manifests: xmldsig.ManifestPolicy{Mode: xmldsig.ManifestRecursive}}}
	doc, baseline, err := SignBaseline(ctx, source, source.Root(), f.chain.LeafKey, f.chain.Leaf.Raw, BaselineSignOptions{
		Template: xmldsig.SignatureTemplate{
			SignatureMethod: xmldsig.ECDSASHA256, Canonicalization: reference.Transform{Algorithm: c14n.Exclusive},
			References: []xmldsig.ReferenceTemplate{{ID: "top-ref", URI: "#top", Type: xmldsig.ManifestType}},
			Objects: []xmldsig.ObjectTemplate{
				{Manifest: &xmldsig.ManifestTemplate{ID: "top", References: []xmldsig.ReferenceTemplate{{ID: "nested-ref", URI: "#nested", Type: xmldsig.ManifestType}}}},
				{Manifest: &xmldsig.ManifestTemplate{ID: "nested", References: []xmldsig.ReferenceTemplate{{ID: "leaf-ref", URI: "#leaf", Transforms: transforms}}}},
			},
		},
		Properties: BaselineProperties{SigningTime: f.at.Add(-time.Hour), Policy: &SignaturePolicy{Identifier: ObjectIdentifier{Identifier: "urn:manifest-policy"}, DigestMethod: xmldsig.SHA384}}, Validation: f.cfg.Baseline,
	})
	if err != nil {
		t.Fatal(err)
	}

	return doc, baseline
}

func TestHistoricalLocalDigestManifest(t *testing.T) {
	t.Parallel()
	f := newSealingFixture(t)
	doc, _ := f.manifestGroup(t, nil)
	options := f.cfg.Baseline
	options.Signature.Manifests = xmldsig.ManifestPolicy{}
	options.Signature.VerifyLocalDigestsFirst = true
	accepted, err := VerifyBaseline(t.Context(), doc, xmldsig.Signatures(doc)[0], f.chain.Leaf.Raw, options)
	if err != nil || len(accepted.Basic().Signature().Manifests()) != 2 {
		t.Fatal("missing recursive verification", err)
	}
	raw, err := doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	altered := bytes.Replace(raw, []byte("authenticated manifest data"), []byte("other manifest data"), 1)
	changed, err := document.Parse(t.Context(), altered, document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	result, err := VerifyBaseline(t.Context(), changed, xmldsig.Signatures(changed)[0], f.chain.Leaf.Raw, options)
	failure, ok := errors.AsType[*xmldsig.ManifestReferenceError](err)
	if result != nil || !errors.Is(err, xmldsig.ErrDigest) || !ok || failure.Reference.URI != "#leaf" {
		t.Fatal("nested reference", err)
	}
}

func TestIndirectSealingEvidenceRecords(t *testing.T) {
	t.Parallel()
	for _, format := range []SealingEvidenceRecordFormat{SealingEvidenceDER, SealingEvidenceXML} {
		t.Run(string(format), func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			f := newIndirectSealingFixture(t)
			doc := f.doc
			original := f.validator(t)
			selected := xmldsig.Signatures(doc)[0]
			at := f.at.Add(-15 * time.Second)
			var initial [sha256.Size]byte
			for i := range 2 {
				issuer, digest := f.issuer(t, at.Add(time.Duration(i)*time.Second), int64(i+1))
				next, result, err := f.validator(t).AddSealingEvidenceRecord(ctx, doc, selected, f.chain.Leaf.Raw, f.at, f.input, issuer, SealingEvidenceRecordOptions{Format: format})
				if err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					initial = *digest
				}
				checkSealingResult(t, result, at.Add(time.Millisecond), initial, i+1)
				props := result.Baseline().IndirectProperties()
				if next != doc || props.Document == f.cfg.Baseline.Indirect.Document {
					t.Fatal("wrong edited snapshot")
				}
				f.cfg.Baseline.Indirect = props
			}
			if got, _, err := original.Validate(ctx, doc, selected, f.chain.Leaf.Raw, f.at, f.input); got != nil || !errors.Is(err, ErrEvidenceRecord) {
				t.Fatal("original changed", err)
			}
			raw, err := f.cfg.Baseline.Indirect.Document.XML(ctx)
			if err != nil {
				t.Fatal(err)
			}
			f.cfg.Baseline.Indirect.Document, err = document.Parse(ctx, bytes.Replace(raw, []byte("</xadesen:SealingEvidenceRecords>"), []byte(" </xadesen:SealingEvidenceRecords>"), 1), document.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			if got, _, err := f.validator(t).Validate(ctx, doc, selected, f.chain.Leaf.Raw, f.at, f.input); got != nil || !errors.Is(err, ers.ErrBinding) {
				t.Fatal("changed preceding record", err)
			}
		})
	}
}

func newIndirectSealingFixture(t *testing.T) sealingFixture {
	t.Helper()
	ctx := t.Context()
	f := newSealingFixture(t)
	payload, err := document.Parse(ctx, []byte(`<payload ID="data">hello</payload>`), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	doc, baseline, err := SignBaseline(ctx, payload, payload.Root(), f.chain.LeafKey, f.chain.Leaf.Raw, BaselineSignOptions{
		Indirect: &PropertyLocation{SignatureURI: "sig.xml", PropertiesURI: "other.xml#qp"}, SignedPropertiesID: "signed",
		Template:   xmldsig.SignatureTemplate{ID: "sig", SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "invoice", URI: "#data", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}}},
		Properties: BaselineProperties{SigningTime: f.at.Add(-time.Hour)},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.Baseline.Indirect = baseline.IndirectProperties()
	f.cfg.Baseline.Signature.ExpectedURIs = []string{"#data", "other.xml#signed"}
	f.doc = doc
	return f
}
