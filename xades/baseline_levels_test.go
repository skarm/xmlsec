package xades_test

import (
	"bytes"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func baselineLevels(t *testing.T) ([][]byte, testcert.Chain) {
	t.Helper()
	c, lt, r, v := preparedLT(t)
	ctx := t.Context()
	bb := basicDocument(t, c)
	at := testcert.Now()
	server := &archiveTransport{key: c.TSAKey, cert: c.TSA.Raw, root: c.Root.Raw, now: at}
	proof := r.EmbeddedMaterial()
	evidence := xades.ValidationEvidence{}
	evidence.Signer.CRLs = proof.CRLs
	evidence.TSA.CRLs = proof.CRLs
	bt, _, err := preservationValidator(t, c, xades.LevelBT, 0).TimestampEnveloped(ctx, bb, xmldsig.Signatures(bb)[0], c.Leaf.Raw, at, evidence, server, timestamp.RequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	lta, _, err := v.AddArchiveTimestamp(ctx, lt, xmldsig.Signatures(lt)[0], c.Leaf.Raw, at, server, xades.AddArchiveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	checks := xades.BaselineServices{Signer: xades.ValidationMaterial{Certificates: [][]byte{c.Leaf.Raw, c.Root.Raw}, CRLs: proof.CRLs}, Timestamps: xades.ValidationMaterial{Certificates: [][]byte{c.TSA.Raw}, CRLs: proof.CRLs}}
	levels := []xades.Level{xades.LevelBB, xades.LevelBT, xades.LevelLT, xades.LevelLTA}
	result := make([][]byte, 0, len(levels))
	for i, doc := range []*document.Document{bb, bt, lt, lta} {
		base, err := xades.VerifyBaseline(ctx, doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, xades.BaselineVerifyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for j, level := range levels {
			warnings, err := xades.CheckBaselineRequirements(ctx, base, level, checks)
			if (err == nil) != (j <= i) || j < i && len(warnings) == 0 || j == i && len(warnings) != 0 {
				t.Fatal(i, j, warnings, err)
			}
		}
		if i >= 2 {
			wrong := checks
			wrong.Timestamps.Certificates = [][]byte{testcert.New(t).TSA.Raw}
			if _, err := xades.CheckBaselineRequirements(ctx, base, levels[i], wrong); err == nil {
				t.Fatal("unrelated TSA evidence")
			}
		}
		raw, err := doc.XML(ctx)
		if err != nil {
			t.Fatal(err)
		}
		result = append(result, raw)
	}
	return result, c
}

func TestBaselineRequirements(t *testing.T) {
	levels, c := baselineLevels(t)
	raw := bytes.ReplaceAll(levels[2], []byte("TimeStampValidationData"), []byte("AnyValidationData"))
	doc := baselineDocument(t, string(raw))
	base, err := xades.VerifyBaseline(t.Context(), doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, xades.BaselineVerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	required := xades.BaselineServices{Signer: base.SignerValidation(), Timestamps: xades.ValidationMaterial{Certificates: [][]byte{c.TSA.Raw}, CRLs: base.SignerValidation().CRLs}}
	if _, err := xades.CheckBaselineRequirements(t.Context(), base, xades.LevelLT, required); err == nil {
		t.Fatal("validation set omitted selected signer")
	}
	required.Signer.Certificates = append(required.Signer.Certificates, c.Leaf.Raw)
	if _, err := xades.CheckBaselineRequirements(t.Context(), base, xades.LevelLT, required); err != nil {
		t.Fatal(err)
	}
	const end = "</xades:UnsignedSignatureProperties>"
	for _, local := range []string{"CompleteRevocationRefs", "CompleteCertificateRefsV2", "AttributeCertificateRefsV2", "AttributeRevocationRefs", "SigAndRefsTimeStampV2", "RefsOnlyTimeStampV2"} {
		ns := xades.Namespace141
		if local == "CompleteRevocationRefs" || local == "AttributeRevocationRefs" {
			ns = xades.Namespace
		}
		extra := []byte("<p:" + local + " xmlns:p=\"" + ns + "\"/>" + end)
		changed := baselineDocument(t, string(bytes.Replace(raw, []byte(end), extra, 1)))
		got, err := xades.VerifyBaseline(t.Context(), changed, xmldsig.Signatures(changed)[0], c.Leaf.Raw, xades.BaselineVerifyOptions{})
		if err == nil {
			if _, err := xades.CheckBaselineRequirements(t.Context(), got, xades.LevelLT, required); err == nil {
				t.Fatal("forbidden LT property", local)
			}
		}
	}
}
