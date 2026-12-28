package ers_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

func TestCollectXMLTimestampEvidence(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newXMLERSFixture(t)
	objects := []ers.XMLObject{{Data: []byte("archive")}}
	at := testcert.Now().Add(-time.Hour)
	opts := f.options(at, nil)
	// An omitted TSA certificate must be selected. A spare certificate
	// supplied as a candidate must stay out of the archive.
	opts.Issuer = ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		return f.issueToken(ctx, imprint, at, true)
	})
	v := f.verify
	v.Evidence.Intermediates = [][]byte{f.chain.TSA.Raw, f.chain.Leaf.Raw}
	opts.Verification = v
	raw, err := ers.IssueXML(ctx, objects, opts)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := ers.VerifyXML(ctx, raw, objects, v)
	if err != nil {
		t.Fatal(err)
	}
	ids := verified.TokensSHA256()
	if got, err := ers.CollectXMLTimestampEvidence(ctx, raw, objects, [][32]byte{{}}, v); !errors.Is(err, ers.ErrBinding) || got != nil {
		t.Fatal("wrong pin", err)
	}
	if got, err := ers.CollectXMLTimestampEvidence(ctx, raw, []ers.XMLObject{{Data: []byte("other")}}, ids, v); !errors.Is(err, ers.ErrBinding) || got != nil {
		t.Fatal("wrong object", err)
	}
	edited, err := ers.CollectXMLTimestampEvidence(ctx, raw, objects, ids, v)
	if err != nil {
		t.Fatal(err)
	}
	count := func(data []byte) int { return bytes.Count(edited, []byte(base64.StdEncoding.EncodeToString(data))) }
	if count(f.chain.TSA.Raw) != 1 || count(f.chain.Leaf.Raw) != 0 || count(v.Evidence.CRLs[0]) != 1 {
		t.Fatal("incorrect selected evidence")
	}
	v.Evidence = pki.Evidence{}
	replay, err := ers.VerifyXML(ctx, edited, objects, v)
	if err != nil || replay.InitialTokenSHA256() != ids[0] {
		t.Fatal("token changed or evidence missing", err)
	}
	again, err := ers.CollectXMLTimestampEvidence(ctx, edited, objects, ids, v)
	if err != nil || !bytes.Equal(again, edited) {
		t.Fatal("repeated collection changed the record", err)
	}
}
