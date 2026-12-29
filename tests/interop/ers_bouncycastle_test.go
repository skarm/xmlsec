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

// Test-only protocol with one-second accuracy and out-of-band Ed25519
// pins. The signed claim length distinguishes SHA-256, SHA-384 and SHA-512.
// The mixed-provider exchange uses the Java key only for the middle chain.
func ersEd25519Pin(pub, middle ed25519.PublicKey) *ers.AlternativeTimestamp {
	oid := asn1.ObjectIdentifier{1, 2, 3, 4, 101}
	return &ers.AlternativeTimestamp{ContentType: oid, Verify: func(_ context.Context, token []byte, now time.Time) (ers.TimestampAssertion, error) {
		var wrapped struct {
			Type   asn1.ObjectIdentifier
			Signed []byte `asn1:"explicit,tag:0"`
		}
		var fail ers.TimestampAssertion
		if err := der.Unmarshal(token, &wrapped); err != nil ||
			!bytes.Equal(token, der.Seq(der.OID(oid), der.Ctx(0, der.Octets(wrapped.Signed)))) {
			return fail, ers.ErrFormat
		}
		key := pub
		var algorithm crypto.Hash
		switch len(wrapped.Signed) - 8 - ed25519.SignatureSize {
		case 32:
			algorithm = crypto.SHA256
		case 48:
			algorithm, key = crypto.SHA384, middle
		case 64:
			algorithm = crypto.SHA512
		default:
			return fail, ers.ErrFormat
		}
		claim := wrapped.Signed[:8+algorithm.Size()]
		at := time.Unix(int64(bin.BigEndian.Uint64(claim)), 0)
		accuracy := time.Second
		if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, claim, wrapped.Signed[len(claim):]) || at.Add(accuracy).After(now) {
			return fail, ers.ErrTrust
		}
		return ers.TimestampAssertion{Generation: at, Accuracy: &accuracy, Imprint: timestamp.Imprint{Hash: algorithm, Digest: claim[8:]}}, nil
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

	opts, key := issueGoAlternative(t, f, objects)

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
	checkDERHandover(t, f, key, peerKey, cp, pair)
	opts.Alternative = ersEd25519Pin(peerKey, nil)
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

func issueGoAlternative(t *testing.T, f ersFixture, objects [][]byte) (ers.VerifyOptions, ed25519.PrivateKey) {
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
	opts := ers.VerifyOptions{Now: f.verify.Now, Encryption: f.verify.Encryption, Alternative: ersEd25519Pin(pub, nil)}
	issuer := derAlternativeIssuer(opts, key, opts.Now.Unix()-60)
	ours, err := ers.IssueDER(ctx, objects, crypto.SHA256, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	ours, err = ers.RenewTimestampDERWithObjects(ctx, ours, objects, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(f.work, "go-alt.der"), ours)
	return opts, key
}

func derAlternativeIssuer(opts ers.VerifyOptions, key ed25519.PrivateKey, at int64) ers.TokenIssuer {
	return ers.TokenIssuerFunc(func(_ context.Context, imprint timestamp.Imprint) ([]byte, error) {
		claim := append(bin.BigEndian.AppendUint64(nil, uint64(at)), imprint.Digest...)
		at += 10
		claim = append(claim, ed25519.Sign(key, claim)...)
		return der.Seq(der.OID(opts.Alternative.ContentType), der.Ctx(0, der.Octets(claim))), nil
	})
}

func checkDERHandover(t *testing.T, f ersFixture, key ed25519.PrivateKey, peer ed25519.PublicKey, cp string, pair archiveVector) {
	t.Helper()
	ctx := t.Context()
	opts := ers.VerifyOptions{Now: f.verify.Now, Encryption: f.verify.Encryption, Alternative: ersEd25519Pin(key.Public().(ed25519.PublicKey), peer)}
	wire := read(t, filepath.Join(f.work, "jdk-extended.der"))
	objects := [][]byte{pair.plain}
	prior, err := ers.VerifyDER(ctx, wire, objects, opts)
	if err != nil || len(prior.TokensSHA256()) != 4 {
		t.Fatal("Java SHA-384 renewal", err)
	}
	broken := read(t, filepath.Join(f.work, "jdk-truncated.der"))
	if result, err := ers.VerifyDER(ctx, broken, objects, opts); result != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatal("signed hash renewal omitting the prior sequence", err)
	}

	// The third chain is renewed from ciphertext alone. The key holder
	// independently authenticates the result and opens the archived input.
	public := opts
	profile := *opts.Encryption
	profile.Provider, profile.CiphertextOnly = nil, true
	public.Encryption = &profile
	ciphertext := [][]byte{pair.sealed}
	issuer := derAlternativeIssuer(opts, key, opts.Now.Unix()-20)
	wire, err = ers.RenewHashTreeDER(ctx, wire, ciphertext, crypto.SHA512, issuer, public)
	if err != nil {
		t.Fatal(err)
	}
	wire, err = ers.RenewTimestampDERWithObjects(ctx, wire, ciphertext, issuer, public)
	if err != nil {
		t.Fatal(err)
	}
	result, err := ers.VerifyDER(ctx, wire, objects, opts)
	if err != nil || len(result.TokensSHA256()) != 6 || !result.ProofTime().Equal(prior.ProofTime()) || !result.LastTime().Equal(opts.Now.Add(-10*time.Second)) {
		t.Fatal("Go SHA-512 renewal", err)
	}
	for i, id := range prior.TokensSHA256() {
		if result.TokensSHA256()[i] != id {
			t.Fatal("initial token changed", i)
		}
	}
	recovered, err := ers.RecoverDER(ctx, wire, ciphertext, opts)
	if err != nil || len(recovered) != 1 || !bytes.Equal(recovered[0], pair.plain) {
		t.Fatal("mixed provider recovery", err)
	}
	write(t, filepath.Join(f.work, "go-final.der"), wire)
	command(t, f.interopFixture, true, nil, "java", "-cp", cp, "ERSOracle", f.work, strconv.FormatInt(opts.Now.Unix(), 10), "final")
}
