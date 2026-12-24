package xades_test

import (
	"bytes"
	"crypto"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func baselineMulti(t *testing.T) ([]byte, testcert.Chain) {
	t.Helper()
	chain := testcert.New(t)
	tsa := timeOptions(t, chain)
	server := &localTSA{chain: chain}
	src := input(t)
	opts := xades.BaselineSignOptions{
		Template:   xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "invoice-ref", URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}}},
		Properties: xades.BaselineProperties{SigningTime: testcert.Now()},
	}
	raw, err := src.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	tokens := make([][]byte, 0, 4)
	for _, individual := range []bool{false, true} {
		data := raw
		var refs []string
		if individual {
			data = bytes.Repeat(raw, 2)
			refs = []string{"#invoice-ref", "#invoice-ref"}
		}
		for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384} {
			q, err := timestamp.CreateRequest(t.Context(), data, timestamp.RequestOptions{Hash: h, Policy: tsaPolicy()})
			if err != nil {
				t.Fatal(err)
			}
			stamp, err := tsa.TSA.Fetch(t.Context(), server, q, tsa.At, tsa.Evidence)
			if err != nil {
				t.Fatal(err)
			}
			tokens = append(tokens, stamp.TokenDER())
		}
		opts.Properties.DataTimestamps = append(opts.Properties.DataTimestamps, xades.DataTimestampProperty{Individual: individual, ObjectReferences: refs, TokenDER: tokens[len(tokens)-2], AdditionalTokensDER: tokens[len(tokens)-1:]})
	}
	doc, r, err := xades.SignBaseline(t.Context(), src, src.Root(), chain.LeafKey, chain.Leaf.Raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	stamps := r.DataTimestamps()
	if len(stamps) != 4 || !stamps[0].Element().Same(stamps[1].Element()) || stamps[1].Element().Same(stamps[2].Element()) || !stamps[2].Element().Same(stamps[3].Element()) {
		t.Fatal("container grouping")
	}
	for _, stamp := range []xades.DataTimestamp{stamps[0], stamps[2]} {
		if err := xades.CheckTimestampImprints(t.Context(), stamp.Element(), xades.TimestampInputs{Includes: xades.IncludeOptions{Signature: r.Basic().Signature()}}); err != nil {
			t.Fatal(err)
		}
	}
	for i, v := range stamps {
		var input bytes.Buffer
		if _, err := v.WriteImprintInput(t.Context(), &input); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(v.TokenDER(), tokens[i]) || !bytes.Equal(input.Bytes(), bytes.Repeat(raw, 1+i/2)) {
			t.Fatal("imprint input", i, input.String(), string(raw))
		}
		imprint, err := timestamp.ImprintFor(t.Context(), input.Bytes(), v.Token().UnverifiedInfo().Imprint().Hash)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tsa.TSA.Verify(t.Context(), v.Token(), timestamp.Expectation{Imprint: imprint}, tsa.At, tsa.Evidence); err != nil {
			t.Fatal(err)
		}
	}
	opts.Validation.DataTimestamps.MaxTimestamps = 3
	if result, err := xades.VerifyBaseline(t.Context(), doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, opts.Validation); err == nil || result != nil {
		t.Fatal("verification ignored cumulative limit")
	}
	calls := 0
	reject := func() {
		t.Helper()
		if d, _, err := xades.SignBaseline(t.Context(), src, src.Root(), baselineRecordingSigner{Signer: chain.LeafKey, calls: &calls}, chain.Leaf.Raw, opts); err == nil || calls != 0 || d != nil {
			t.Fatal("invalid additional token reached private signing")
		}
	}
	reject()
	opts.Validation.DataTimestamps.MaxTimestamps = 4
	opts.Properties.DataTimestamps[1].AdditionalTokensDER = [][]byte{{1}}
	reject()
	signed, err := doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return signed, chain
}

func TestBaselineMultipleContentTokens(t *testing.T) {
	baselineMulti(t)
}
