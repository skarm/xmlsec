package ers_test

import (
	"bytes"
	"context"
	"crypto"
	"encoding/asn1"
	"errors"
	"os"
	"testing"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/timestamp"
)

func TestCMSRecordBudgetBeforeIssue(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	raw, err := os.ReadFile("../../cms/testdata/countersignature-dotnet.der")
	if err != nil {
		t.Fatal(err)
	}
	opts, issuer := testAlternative(t, false)
	first, err := ers.IssueCMS(ctx, raw, nil, crypto.SHA256, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ers.IssueCMS(ctx, first, nil, crypto.SHA512, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.MaxTimestamps = 2
	called := false
	blocked := ers.TokenIssuerFunc(func(context.Context, timestamp.Imprint) ([]byte, error) {
		called = true
		return nil, errors.New("unexpected issue")
	})
	if got, err := ers.IssueCMS(ctx, second, nil, crypto.SHA512, blocked, opts); got != nil || !errors.Is(err, ers.ErrLimit) || called {
		t.Error("exceeded aggregate budget during insertion", err)
	}
	for _, hash := range []crypto.Hash{0, crypto.SHA384} {
		if got, err := ers.RenewCMS(ctx, second, nil, hash, blocked, opts); got != nil || !errors.Is(err, ers.ErrLimit) || called {
			t.Error("exceeded aggregate budget during renewal", err)
		}
	}
	opts.MaxTimestamps = 3
	if got, err := ers.RenewCMS(ctx, second, nil, 0, issuer, opts); got == nil || err != nil {
		t.Fatal("exact aggregate budget", err)
	}
}

func TestCMSRecordTransfer(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	chain := testcert.New(t)
	message := []byte("separate archive")
	signed, err := cms.Sign(ctx, message, []cms.Signer{
		{Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw, SubjectKeyIdentifier: true},
		{Key: chain.TSAKey, CertificateDER: chain.TSA.Raw},
	}, cms.SignOptions{Detached: true})
	if err != nil {
		t.Fatal(err)
	}
	env, err := cms.Envelop(ctx, message, []cms.KeyTransportRecipient{{KEK: &cms.KEK{ID: []byte("kek"), Key: make([]byte, 32)}}}, cms.EncryptionOptions{Detached: true})
	if err != nil {
		t.Fatal(err)
	}
	ski := der.Wrap(asn1.ClassContextSpecific, 0, false, chain.Leaf.SubjectKeyId)
	for _, tc := range []struct{ raw, content, pin []byte }{
		{signed, message, ski}, {signed, nil, ski}, {env.DER, nil, nil}, {env.DER, env.DetachedCiphertext, nil},
	} {
		opts, issuer := testAlternative(t, false)
		record, err := ers.IssueCMSRecord(ctx, tc.raw, tc.content, crypto.SHA256, issuer, opts)
		if err != nil {
			t.Fatal(err)
		}
		embedded := opts
		embedded.CMSFirstSignerID = tc.pin
		wire, err := ers.EmbedCMSRecord(ctx, record, tc.raw, tc.content, embedded)
		if err != nil {
			t.Fatal(err)
		}
		for i, hash := range []crypto.Hash{0, crypto.SHA384, 0, crypto.SHA512, 0} {
			if i%2 == 0 {
				wire, err = ers.RenewCMS(ctx, wire, tc.content, hash, issuer, embedded)
				if err != nil {
					t.Fatal(err)
				}
			}
			rec, projection, err := ers.ExtractCMSRecord(ctx, wire, tc.content, embedded)
			if err != nil || !bytes.Equal(projection, tc.raw) {
				t.Fatal("failed to restore CMS", err)
			}
			again, err := ers.EmbedCMSRecord(ctx, rec, projection, tc.content, embedded)
			if err != nil || !bytes.Equal(again, wire) {
				t.Fatal("failed to restore ER attribute", err)
			}
			if i%2 != 0 {
				rec, err = ers.RenewCMSRecord(ctx, rec, projection, tc.content, hash, issuer, opts)
				if err != nil {
					t.Fatal(err)
				}
				wire, err = ers.EmbedCMSRecord(ctx, rec, projection, tc.content, embedded)
				if err != nil {
					t.Fatal(err)
				}
			}
			got, err := ers.VerifyCMSRecord(ctx, rec, projection, tc.content, opts)
			if err != nil || len(got.TokensSHA256()) != i+2 {
				t.Fatal("incomplete timestamp history", err)
			}
		}
	}
}

func TestCMSRecordTransferRejects(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	raw, err := os.ReadFile("../../cms/testdata/countersignature-dotnet.der")
	if err != nil {
		t.Fatal(err)
	}
	opts, issuer := testAlternative(t, false)
	record, err := ers.IssueCMSRecord(ctx, raw, nil, crypto.SHA256, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := ers.EmbedCMSRecord(ctx, record, raw, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	multiple, err := ers.IssueCMS(ctx, sealed, nil, crypto.SHA512, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	altered := bytes.Replace(sealed, []byte("Independent"), []byte("independent"), 1)
	for _, input := range [][]byte{raw, multiple, altered} {
		if r, c, e := ers.ExtractCMSRecord(ctx, input, nil, opts); r != nil || c != nil || e == nil {
			t.Fatal("released unverified history", e)
		}
	}
	noList, err := ers.IssueDER(ctx, [][]byte{raw}, crypto.SHA256, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ rec, data, content []byte }{
		{record, sealed, nil}, {record, raw, []byte("Independent .NET countersignature fixture")}, {noList, raw, nil}, {record[:len(record)-1], raw, nil}, {nil, raw, nil},
	} {
		if value, e := ers.EmbedCMSRecord(ctx, tc.rec, tc.data, tc.content, opts); value != nil || e == nil {
			t.Fatal("accepted invalid transfer", e)
		}
	}
}
