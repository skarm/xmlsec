package xades //nolint:testpackage // Checks property placement against the native sealing issuer.

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestHistoricalParallelIssuance(t *testing.T) {
	t.Parallel()
	for _, format := range []SealingEvidenceRecordFormat{SealingEvidenceDER, SealingEvidenceXML} {
		t.Run(string(format), func(t *testing.T) {
			t.Parallel()
			f := newSealingFixture(t)
			validator := f.validator(t)
			doc := f.doc
			opts := SealingEvidenceRecordOptions{Format: format, Parallel: true}
			issuer, token := f.issuer(t, f.at.Add(-50*time.Second), 1)
			if result, verified, err := validator.AddSealingEvidenceRecord(t.Context(), doc, xmldsig.Signatures(doc)[0], f.chain.Leaf.Raw, f.at, f.input, issuer, opts); result != nil || verified != nil || !errors.Is(err, ErrEvidenceRecord) || *token != [32]byte{} {
				t.Fatal("missing parallel property reached issuer", err)
			}
			for i, parallel := range []bool{false, true, false, true} {
				opts.Parallel = parallel
				issuer, _ := f.issuer(t, f.at.Add(time.Duration(i-10)*time.Second), int64(i+2))
				original, err := doc.XML(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				next, result, err := validator.AddSealingEvidenceRecord(t.Context(), doc, xmldsig.Signatures(doc)[0], f.chain.Leaf.Raw, f.at, f.input, issuer, opts)
				if err != nil {
					t.Fatal(err)
				}
				unchanged, err := doc.XML(t.Context())
				if err != nil || !bytes.Equal(unchanged, original) {
					t.Fatalf("step %d changed source: %v", i, err)
				}
				properties := result.Baseline().UnsignedSignatureProperties()
				if len(result.EvidenceRecords()) != i+1 || len(properties) != i/2+1 || len(properties[i/2].Children()) != i%2+1 || len(properties[0].Children()) != min(i+1, 2) {
					t.Fatalf("step %d: unexpected grouping", i)
				}
				doc = next
			}
		})
	}
}

func TestHistoricalParallelSyntax(t *testing.T) {
	t.Parallel()
	f := newSealingFixture(t)
	raw, body, _ := sealingFixtureWire(t, f, 1, SealingEvidenceDER)
	_, other, _ := sealingFixtureWire(t, f, 2, SealingEvidenceXML)
	const end = "</xadesen:SealingEvidenceRecords>"
	const start = `<xadesen:SealingEvidenceRecords xmlns:xadesen="` + SealingEvidenceNamespace + `">`
	for _, replacement := range []string{"", body + other, body + end + start + other, body + "text", body + end + start} {
		input := strings.Replace(raw, body, replacement, 1)
		doc, err := document.Parse(t.Context(), []byte(input), document.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		result, _, err := f.validator(t).Validate(t.Context(), doc, xmldsig.Signatures(doc)[0], f.chain.Leaf.Raw, f.at, f.input)
		if result != nil || !errors.Is(err, ers.ErrFormat) {
			t.Fatalf("invalid format: %v", err)
		}
	}
}
