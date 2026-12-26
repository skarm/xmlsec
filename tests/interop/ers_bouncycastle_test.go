//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	bin "encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/timestamp"
)

// Test-only protocol with fixed SHA-256, one-second accuracy, and an
// out-of-band Ed25519 pin. The signed claim is exactly 40 bytes.
func ersEd25519Pin(pub ed25519.PublicKey) *ers.AlternativeTimestamp {
	oid := asn1.ObjectIdentifier{1, 2, 3, 4, 101}
	return &ers.AlternativeTimestamp{ContentType: oid, Verify: func(_ context.Context, token []byte, now time.Time) (ers.TimestampAssertion, error) {
		var wrapped struct {
			Type   asn1.ObjectIdentifier
			Signed []byte `asn1:"explicit,tag:0"`
		}
		var fail ers.TimestampAssertion
		if err := der.Unmarshal(token, &wrapped); err != nil || len(wrapped.Signed) != 40+ed25519.SignatureSize ||
			!bytes.Equal(token, der.Seq(der.OID(oid), der.Ctx(0, der.Octets(wrapped.Signed)))) {
			return fail, ers.ErrFormat
		}
		claim := wrapped.Signed[:40]
		at := time.Unix(int64(bin.BigEndian.Uint64(claim)), 0)
		accuracy := time.Second
		if !ed25519.Verify(pub, claim, wrapped.Signed[40:]) || at.Add(accuracy).After(now) {
			return fail, ers.ErrTrust
		}
		return ers.TimestampAssertion{Generation: at, Accuracy: &accuracy, Imprint: timestamp.Imprint{Hash: crypto.SHA256, Digest: claim[8:]}}, nil
	}}
}

func TestERSBouncyCastle(t *testing.T) {
	selected(t, "opensaml")
	f := newERSFixture(t)
	ctx := t.Context()
	pair := archiveGCMVector(t)
	params := der.Seq(der.Octets([]byte{1}), der.Octets(make([]byte, 12)))
	f.verify.Encryption = &ers.Encryption{Type: asn1.ObjectIdentifier{1, 2, 3, 4, 100}, ParameterSequenceDER: params, Provider: pair}
	objects := [][]byte{pair.plain}
	rfc, err := ers.IssueDER(ctx, objects, crypto.SHA256, f.options(t, 1, crypto.SHA256).Issuer, f.verify)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(f.work, "go-ts.der"), rfc)
	write(t, filepath.Join(f.work, "go-tsa.der"), f.credentials.TSA.Raw)

	opts := issueGoAlternative(t, f, objects)

	cp := f.work + string(os.PathListSeparator) + os.Getenv("OPENSAML_CLASSPATH")
	command(t, f.interopFixture, true, nil, "javac", "-cp", cp, "-d", f.work, filepath.Join(f.interopFixture.root, "tests/interop/testdata/ERSOracle.java"))
	command(t, f.interopFixture, true, nil, "java", "-cp", cp, "ERSOracle", f.work, strconv.FormatInt(opts.Now.Unix(), 10))
	theirs := read(t, filepath.Join(f.work, "jdk-alt.der"))
	if _, err := ers.VerifyDER(ctx, theirs, objects, f.verify); err == nil {
		t.Fatal("default RFC 3161 verifier accepted alternative")
	}
	if _, err := ers.VerifyDER(ctx, theirs, objects, opts); !errors.Is(err, ers.ErrTrust) {
		t.Fatal("wrong TSA pin", err)
	}
	peer, err := x509.ParsePKIXPublicKey(read(t, filepath.Join(f.work, "jdk-key.der")))
	if err != nil {
		t.Fatal(err)
	}
	peerKey, ok := peer.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("JDK TSA key %T", peer)
	}
	opts.Alternative = ersEd25519Pin(peerKey)
	result, err := ers.VerifyDER(ctx, theirs, objects, opts)
	if err != nil || len(result.TokensSHA256()) != 2 || !result.ProofTime().Equal(opts.Now.Add(-59*time.Second)) {
		t.Fatal("JDK proof", err)
	}
	_, last := lastERSStamp(t, theirs)
	if result.TokensSHA256()[1] != sha256.Sum256(last) {
		t.Fatal("wrong renewal identity")
	}
	recovered, err := ers.RecoverDER(ctx, theirs, [][]byte{pair.sealed}, opts)
	if err != nil || len(recovered) != 1 || !bytes.Equal(recovered[0], pair.plain) {
		t.Fatal("JDK recovery", err)
	}
	invalid := read(t, filepath.Join(f.work, "jdk-bad.der"))
	if out, err := ers.RecoverDER(ctx, invalid, [][]byte{pair.sealed}, opts); out != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatal("wrong signed renewal imprint", err)
	}
	modified := bytes.Clone(params)
	modified[len(modified)-1] ^= 1
	if _, err := ers.VerifyDER(ctx, bytes.Replace(theirs, params, modified, 1), objects, opts); !errors.Is(err, ers.ErrPolicy) {
		t.Fatal("metadata mismatch", err)
	}
	theirs[len(theirs)-1] ^= 1
	if _, err := ers.VerifyDER(ctx, theirs, objects, opts); !errors.Is(err, ers.ErrTrust) {
		t.Fatal("bad signature", err)
	}
}

func issueGoAlternative(t *testing.T, f ersFixture, objects [][]byte) ers.VerifyOptions {
	t.Helper()
	ctx := t.Context()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(f.work, "go-key.der"), spki)
	opts := ers.VerifyOptions{Now: f.verify.Now, Encryption: f.verify.Encryption, Alternative: ersEd25519Pin(pub)}
	at := opts.Now.Unix() - 60
	issuer := ers.TokenIssuerFunc(func(_ context.Context, imprint timestamp.Imprint) ([]byte, error) {
		if imprint.Hash != crypto.SHA256 {
			return nil, ers.ErrPolicy
		}
		claim := append(bin.BigEndian.AppendUint64(nil, uint64(at)), imprint.Digest...)
		at += 10
		claim = append(claim, ed25519.Sign(key, claim)...)
		return der.Seq(der.OID(opts.Alternative.ContentType), der.Ctx(0, der.Octets(claim))), nil
	})
	ours, err := ers.IssueDER(ctx, objects, crypto.SHA256, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	ours, err = ers.RenewTimestampDERWithObjects(ctx, ours, objects, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(f.work, "go-alt.der"), ours)
	return opts
}
