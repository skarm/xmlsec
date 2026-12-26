package ers_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
)

func TestCMSRecordVersionZero(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), KeyUsage: x509.KeyUsageKeyEncipherment,
		NotBefore: testcert.Now().Add(-time.Hour), NotAfter: testcert.Now().Add(time.Hour),
	}
	cert := testcert.Issue(t, template, template, key.Public(), key)
	env, err := cms.Envelop(ctx, []byte("archived"), []cms.KeyTransportRecipient{{CertificateDER: cert.Raw}}, cms.EncryptionOptions{Detached: true})
	if err != nil {
		t.Fatal(err)
	}
	opts, issuer := testAlternative(t, false)
	if got, err := ers.IssueCMS(ctx, env.DER, nil, 0, issuer, opts); got != nil || !errors.Is(err, ers.ErrPolicy) {
		t.Fatalf("embedded v0: %v", err)
	}

	if got, err := ers.IssueCMSRecord(ctx, env.DER, env.DetachedCiphertext[1:], 0, issuer, opts); got != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("partial ciphertext block: %v", err)
	}

	original := bytes.Clone(env.DER)
	for _, content := range [][]byte{nil, env.DetachedCiphertext} {
		record, err := ers.IssueCMSRecord(ctx, env.DER, content, 0, issuer, opts)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(original)
		if !bytes.Contains(record, der.Octets(digest[:])) {
			t.Fatal("missing original ContentInfo digest")
		}
		for _, hash := range []crypto.Hash{0, crypto.SHA384, 0, crypto.SHA512, 0} {
			record, err = ers.RenewCMSRecord(ctx, record, env.DER, content, hash, issuer, opts)
			if err != nil {
				t.Fatal(err)
			}
		}
		result, err := ers.VerifyCMSRecord(ctx, record, original, content, opts)
		if err != nil || len(result.TokensSHA256()) != 6 || !bytes.Equal(original, env.DER) {
			t.Fatalf("renewal history: %v", err)
		}
		wrong := env.DetachedCiphertext
		if content != nil {
			wrong = nil
		}
		if result, err := ers.VerifyCMSRecord(ctx, record, original, wrong, opts); result != nil || !errors.Is(err, ers.ErrBinding) {
			t.Fatalf("different selection: %v", err)
		}
	}
}

func TestCMSRecordSignedSelection(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	chain := testcert.New(t)
	opts, issuer := testAlternative(t, false)
	content := []byte("signed bytes")
	signers := []cms.Signer{{Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw}, {Key: chain.TSAKey, CertificateDER: chain.TSA.Raw}}
	raw, err := cms.Sign(ctx, content, signers, cms.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	record, err := ers.IssueCMSRecord(ctx, raw, content, 0, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ers.VerifyCMSRecord(ctx, record, raw, content, opts); err != nil {
		t.Fatal(err)
	}
	if got, err := ers.IssueCMSRecord(ctx, raw, []byte("wrong"), 0, issuer, opts); got != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("different signed bytes: %v", err)
	}
	generic, err := ers.IssueDER(ctx, [][]byte{raw}, 0, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ers.VerifyCMSRecord(ctx, generic, raw, nil, opts); got != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("accepted omitted first list: %v", err)
	}
	single, err := cms.Sign(ctx, content, signers[:1], cms.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	embedded, err := ers.IssueCMS(ctx, single, nil, 0, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ers.IssueCMSRecord(ctx, embedded, nil, 0, issuer, opts); got != nil || !errors.Is(err, ers.ErrPolicy) {
		t.Fatalf("embedded ER: %v", err)
	}
}

func TestCMSRecordEncryptedMetadata(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	opts, issuer := testAlternative(t, false)
	plain := []byte("archived")
	meta := cms.Attribute{OID: asn1.ObjectIdentifier{1, 2, 3, 4}, ValuesDER: [][]byte{der.Octets([]byte("original metadata"))}}
	out, err := cms.Encrypt(ctx, plain, make([]byte, 32), cms.EncryptionOptions{UnprotectedAttributes: []cms.Attribute{meta}})
	if err != nil {
		t.Fatal(err)
	}
	record, err := ers.IssueCMSRecord(ctx, out.DER, nil, 0, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ers.VerifyCMSRecord(ctx, record, out.DER, nil, opts); err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(out.DER, []byte("original metadata"), []byte("modified metadata"), 1)
	if got, err := ers.RenewCMSRecord(ctx, record, changed, nil, 0, issuer, opts); got != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("modified metadata: %v", err)
	}
	if got, err := ers.IssueCMSRecord(ctx, out.DER, plain, 0, issuer, opts); got != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("accepted plaintext: %v", err)
	}
}
