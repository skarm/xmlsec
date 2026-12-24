package xades_test

import (
	"bytes"
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func archivedSeal(t *testing.T) ([]byte, testcert.Chain) {
	t.Helper()
	c, lt, _, v := preparedLT(t)
	ctx := t.Context()
	at := testcert.Now().Add(2 * time.Second)
	server := &archiveTransport{key: c.TSAKey, cert: c.TSA.Raw, root: c.Root.Raw, now: testcert.Now()}
	archived, _, err := v.AddArchiveTimestamp(ctx, lt, xmldsig.Signatures(lt)[0], c.Leaf.Raw, at, server, xades.AddArchiveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	zero := time.Duration(0)
	history, err := xades.NewHistoricalValidator(xades.HistoricalConfig{SignerPKI: pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.Root.Raw}, Revocation: pki.RequireCRL}}, TSA: mustTSA(t, c), MissingTSAAccuracy: &zero, RequireAllTimestamps: true, EvidenceRecords: &xades.HistoricalEvidenceRecordPolicy{Require: true}})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	issuer := ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		calls++
		req, err := timestamp.CreateImprintRequest(imprint, timestamp.RequestOptions{})
		if err != nil {
			return nil, err
		}
		acc := time.Millisecond
		reply, err := timestamp.IssueResponse(ctx, req.DER(), c.TSAKey, c.TSA.Raw, timestamp.IssueOptions{Policy: tsaPolicy(), SerialNumber: big.NewInt(17), GenTime: testcert.Now().Add(time.Second), Accuracy: &acc})
		if err != nil {
			return nil, err
		}
		response, err := timestamp.ParseResponse(ctx, reply)
		if err != nil {
			return nil, err
		}
		return response.TokenDER(), nil
	})
	if _, _, err := v.SealArchivedEnveloped(ctx, lt, xmldsig.Signatures(lt)[0], c.Leaf.Raw, at, history, issuer, xades.SealingEvidenceRecordOptions{}); err == nil || calls != 0 {
		t.Fatal("unarchived")
	}
	before, err := archived.XML(ctx)
	if err != nil {
		t.Fatal(err)
	}
	legacy := bytes.ReplaceAll(before, []byte("xades141:ArchiveTimeStamp"), []byte("xades:ArchiveTimeStamp"))
	if bytes.Equal(legacy, before) {
		t.Fatal("missing archive")
	}
	oldDoc := baselineDocument(t, string(legacy))
	if _, _, err := v.SealArchivedEnveloped(ctx, oldDoc, xmldsig.Signatures(oldDoc)[0], c.Leaf.Raw, at, history, issuer, xades.SealingEvidenceRecordOptions{}); err == nil || calls != 0 {
		t.Fatal("unsupported legacy preservation reached issuer")
	}
	oldRaw, err := oldDoc.XML(ctx)
	if err != nil || !bytes.Equal(oldRaw, legacy) {
		t.Fatal("legacy input modified", err)
	}
	doc, result, err := v.SealArchivedEnveloped(ctx, archived, xmldsig.Signatures(archived)[0], c.Leaf.Raw, at, history, issuer, xades.SealingEvidenceRecordOptions{})
	if err != nil || calls != 1 || len(result.EvidenceRecords()) != 1 {
		t.Fatal("archive sealing", err, calls)
	}
	raw, err := doc.XML(ctx)
	if err != nil {
		t.Fatal(err)
	}
	old, err := archived.XML(ctx)
	if err != nil || !bytes.Equal(old, before) {
		t.Fatal("modified original archive")
	}
	mutated := bytes.Replace(raw, []byte("</xades141:ArchiveTimeStamp>"), []byte(" </xades141:ArchiveTimeStamp>"), 1)
	if bytes.Equal(mutated, raw) {
		t.Fatal("mutation missed")
	}
	changed := baselineDocument(t, string(mutated))
	if _, _, err := history.Validate(ctx, changed, xmldsig.Signatures(changed)[0], c.Leaf.Raw, at, xades.ValidationEvidence{}); err == nil {
		t.Fatal("prior archive changed")
	}
	return raw, c
}

func TestArchivedSeal(t *testing.T) {
	archivedSeal(t)
}
