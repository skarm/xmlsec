package ers_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

func TestSignedDataUpdateBinding(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	chain := testcert.New(t)
	at := testcert.Now()
	opts := derERSVerifier(t, chain, at)
	objects := [][]byte{[]byte("archive")}
	issuer := derERSTimestampSigner(chain, at.Add(-time.Hour))
	var raw []byte
	record, err := ers.IssueDER(ctx, objects, crypto.SHA256, ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		var err error
		raw, err = issuer.Issue(ctx, imprint)
		return raw, err
	}), opts)
	if err != nil {
		t.Fatal(err)
	}
	update := ers.SignedDataUpdate{Evidence: opts.Evidence}
	reject := ers.TokenIssuerFunc(func(context.Context, timestamp.Imprint) ([]byte, error) {
		t.Fatal("invalid update reached issuer")
		return nil, nil
	})
	if _, err := update.RenewDER(ctx, record, objects, 0, reject, opts); !errors.Is(err, ers.ErrPolicy) {
		t.Fatal(err)
	}
	opts.UseSignedDataRevocation = true
	if got, err := ers.CollectDER(ctx, record, objects, [][32]byte{{}}, opts); !errors.Is(err, ers.ErrBinding) || got != nil {
		t.Fatal("accepted other DER peer", err)
	}
	if _, err := update.RenewDER(ctx, record, objects, 0, reject, opts); !errors.Is(err, ers.ErrBinding) {
		t.Fatal(err)
	}
	update.TokenSHA256 = sha256.Sum256(raw)
	for _, bad := range []pki.Evidence{{CRLs: [][]byte{{0x30, 0}}}, {OCSPResponses: [][]byte{{0x30, 0}}}, {Intermediates: [][]byte{{0x30, 0}}}} {
		broken := update
		broken.Evidence = bad
		if _, err := broken.RenewDER(ctx, record, objects, 0, reject, opts); !errors.Is(err, ers.ErrFormat) {
			t.Fatal(err)
		}
	}

	token, err := timestamp.ParseToken(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	enriched, err := token.WithValidationData(ctx, opts.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(enriched.DER())
	next, err := update.RenewDER(ctx, record, objects, 0, ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		if !bytes.Equal(imprint.Digest, want[:]) {
			t.Fatal("wrong predecessor imprint")
		}
		return issuer.Issue(ctx, imprint)
	}), opts)
	if err != nil {
		t.Fatal(err)
	}
	crl := opts.Evidence.CRLs[0]
	changed := bytes.Clone(crl)
	changed[len(changed)-1] ^= 1
	tampered := bytes.Replace(next, crl, changed, 1)
	if _, err := ers.VerifyDER(ctx, tampered, objects, opts); !errors.Is(err, ers.ErrBinding) {
		t.Fatal("covered status was not bound to renewal", err)
	}
	opts.Evidence = pki.Evidence{}
	result, err := ers.VerifyDER(ctx, next, objects, opts)
	if err != nil || result.InitialTokenSHA256() != want {
		t.Fatal("missing embedded proof", err)
	}
	if _, err := update.RenewDER(ctx, next, objects, crypto.SHA384, reject, opts); !errors.Is(err, ers.ErrBinding) {
		t.Fatal("stale pin", err)
	}
}

func TestXMLSignedDataUpdateBinding(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newXMLERSFixture(t)
	objects := []ers.XMLObject{{Data: []byte("archive")}}
	record, err := ers.IssueXML(ctx, objects, f.options(testcert.Now().Add(-time.Hour), nil))
	if err != nil {
		t.Fatal(err)
	}
	opts := f.options(testcert.Now().Add(-time.Minute), func(timestamp.Imprint) { t.Fatal("invalid update reached issuer") })
	opts.PreviousSignedData = &ers.SignedDataUpdate{Evidence: f.verify.Evidence}
	if _, err := ers.RenewXML(ctx, record, objects, opts); !errors.Is(err, ers.ErrPolicy) {
		t.Fatal(err)
	}
	opts.Verification.UseSignedDataRevocation = true
	if got, err := ers.CollectXML(ctx, record, objects, [][32]byte{{}}, opts.Verification); !errors.Is(err, ers.ErrBinding) || got != nil {
		t.Fatal("accepted other XML peer", err)
	}
	if _, err := ers.IssueXML(ctx, objects, opts); !errors.Is(err, ers.ErrPolicy) {
		t.Fatal(err)
	}
	if _, err := ers.RenewXML(ctx, record, objects, opts); !errors.Is(err, ers.ErrBinding) {
		t.Fatal(err)
	}
}
