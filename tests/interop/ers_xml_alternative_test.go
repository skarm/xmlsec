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
	"encoding/base64"
	bin "encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/timestamp"
)

const (
	xmlTSAType    = "urn:test:xmlers:ed25519"
	xmlProofStart = `<t:Proof xmlns:t="` + xmlTSAType + `">`
	xmlProofEnd   = "</t:Proof>"
)

// Test protocol with one-second accuracy. The signed claim is epoch seconds
// followed by the digest. Its length unambiguously selects SHA-256, SHA-384 or SHA-512.
func xmlTSAPin(key ed25519.PublicKey) *ers.AlternativeTimestamp {
	return &ers.AlternativeTimestamp{XMLType: xmlTSAType, Verify: func(_ context.Context, token []byte, now time.Time) (ers.TimestampAssertion, error) {
		var fail ers.TimestampAssertion
		data, ok := bytes.CutPrefix(token, []byte(xmlProofStart))
		if !ok {
			return fail, ers.ErrFormat
		}
		data, ok = bytes.CutSuffix(data, []byte(xmlProofEnd))
		if !ok {
			return fail, ers.ErrFormat
		}
		signed, err := base64.StdEncoding.Strict().DecodeString(string(data))
		if err != nil || base64.StdEncoding.EncodeToString(signed) != string(data) {
			return fail, ers.ErrFormat
		}
		var h crypto.Hash
		switch len(signed) - 8 - ed25519.SignatureSize {
		case 32:
			h = crypto.SHA256
		case 48:
			h = crypto.SHA384
		case 64:
			h = crypto.SHA512
		default:
			return fail, ers.ErrFormat
		}
		claim := signed[:8+h.Size()]
		generation := time.Unix(int64(bin.BigEndian.Uint64(claim)), 0)
		accuracy := time.Second
		if !ed25519.Verify(key, claim, signed[len(claim):]) || generation.Add(accuracy).After(now) {
			return fail, ers.ErrTrust
		}
		return ers.TimestampAssertion{Generation: generation, Accuracy: &accuracy, Imprint: timestamp.Imprint{Hash: h, Digest: claim[8:]}}, nil
	}}
}

func issueXMLAlternative(t *testing.T, dir string, objects []ers.XMLObject, opts ers.VerifyOptions, key ed25519.PrivateKey) {
	t.Helper()
	at := opts.Now.Unix() - 60
	issuer := ers.TokenIssuerFunc(func(_ context.Context, imprint timestamp.Imprint) ([]byte, error) {
		claim := append(bin.BigEndian.AppendUint64(nil, uint64(at)), imprint.Digest...)
		at += 10
		claim = append(claim, ed25519.Sign(key, claim)...)
		return []byte(xmlProofStart + base64.StdEncoding.EncodeToString(claim) + xmlProofEnd), nil
	})
	issue := ers.XMLIssueOptions{Verification: opts, Issuer: issuer, Hash: crypto.SHA256}
	wire, err := ers.IssueXML(t.Context(), objects, issue)
	if err != nil {
		t.Fatal(err)
	}
	for _, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA384, crypto.SHA512, crypto.SHA512} {
		issue.Hash = hash
		wire, err = ers.RenewXML(t.Context(), wire, objects, issue)
		if err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(dir, "go.xml"), wire)
}

func TestERSXMLAlternativeJDK(t *testing.T) {
	selected(t, "opensaml")
	for _, profile := range []string{"base64", "element"} {
		t.Run(profile, func(t *testing.T) {
			checkXMLAlternativeJDK(t, profile)
		})
	}
}

func checkXMLAlternativeJDK(t *testing.T, profile string) {
	t.Helper()
	f := newInteropFixture(t)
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
	pair := archiveGCMVector(t)
	objects := []ers.XMLObject{{Data: pair.plain}}
	opts := ers.VerifyOptions{Now: testcert.Now(), Alternative: xmlTSAPin(pub), Encryption: &ers.Encryption{
		Type: asn1.ObjectIdentifier{1, 2, 3, 4, 99}, Parameters: []byte("fixed-gcm-128-vector"), Provider: pair,
	}}
	if profile == "element" {
		opts.Encryption.Type = asn1.ObjectIdentifier{1, 2, 3, 4, 102}
		opts.Encryption.Parameters = nil
		opts.Encryption.ParameterXML = []byte(`<Profile xmlns="urn:example:archive" ref="key-1" rev="2"><Nonce>AAAAAAAAAAAAAAAA</Nonce></Profile>`)
	}
	public := opts
	metadata := *opts.Encryption
	metadata.Provider = nil
	metadata.CiphertextOnly = true
	public.Encryption = &metadata
	issueXMLAlternative(t, f.work, []ers.XMLObject{{Data: pair.sealed}}, public, key)
	cp := f.work + string(os.PathListSeparator) + os.Getenv("OPENSAML_CLASSPATH")
	command(t, f, true, nil, "javac", "-cp", cp, "-d", f.work, filepath.Join(f.root, "tests/interop/testdata/ERSXMLOracle.java"))
	command(t, f, true, nil, "java", "-cp", cp, "ERSXMLOracle", f.work, strconv.FormatInt(opts.Now.Unix()-60, 10), profile)
	wire := read(t, filepath.Join(f.work, "jdk.xml"))
	if _, err := ers.VerifyXML(ctx, wire, objects, opts); !errors.Is(err, ers.ErrTrust) {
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
	opts.Alternative = xmlTSAPin(peerKey)
	result, err := ers.VerifyXML(ctx, wire, objects, opts)
	if err != nil || len(result.TokensSHA256()) != 6 || result.LastHash() != crypto.SHA512 || !result.ProofTime().Equal(opts.Now.Add(-59*time.Second)) || !result.LastTime().Equal(opts.Now.Add(-10*time.Second)) {
		t.Fatal("JDK proof", err)
	}
	proofs := bytes.Split(wire, []byte(xmlProofStart))
	if len(proofs) != 7 {
		t.Fatal("JDK proof count")
	}
	for i, id := range result.TokensSHA256() {
		body, _, _ := bytes.Cut(proofs[i+1], []byte(xmlProofEnd))
		if id != sha256.Sum256([]byte(xmlProofStart+string(body)+xmlProofEnd)) {
			t.Fatalf("JDK token identity %d", i)
		}
	}
	ciphertext := read(t, filepath.Join(f.work, "jdk.bin"))
	public.Alternative = opts.Alternative
	if check, e := ers.VerifyXML(ctx, wire, []ers.XMLObject{{Data: ciphertext}}, public); e != nil || !check.LastTime().Equal(result.LastTime()) {
		t.Fatal("ciphertext verification", e)
	}
	recovered, err := ers.RecoverXML(ctx, wire, [][]byte{ciphertext}, opts)
	if err != nil || len(recovered) != 1 || !bytes.Equal(recovered[0], pair.plain) {
		t.Fatal("JDK recovery", err)
	}
	checkXMLAlternativeFailures(t, f.work, wire, ciphertext, opts)
}

func checkXMLAlternativeFailures(t *testing.T, dir string, wire, ciphertext []byte, opts ers.VerifyOptions) {
	t.Helper()
	reject := func(name string, record, data []byte, want error) {
		t.Helper()
		if out, err := ers.RecoverXML(t.Context(), record, [][]byte{data}, opts); out != nil || !errors.Is(err, want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	reject("incomplete signed history", read(t, filepath.Join(dir, "short-history.xml")), ciphertext, ers.ErrBinding)
	reject("wrong signed renewal", read(t, filepath.Join(dir, "wrong-link.xml")), ciphertext, ers.ErrBinding)
	metadata := base64.StdEncoding.EncodeToString(opts.Encryption.Parameters)
	if opts.Encryption.ParameterXML != nil {
		metadata = "key-1"
	}
	reject("parameters", bytes.Replace(wire, []byte(metadata), []byte("AQID"), 1), ciphertext, ers.ErrPolicy)
	reject("method", bytes.Replace(wire, []byte(opts.Encryption.Type.String()), []byte("1.2.3.4.98"), 1), ciphertext, ers.ErrPolicy)
	modified := bytes.Clone(ciphertext)
	modified[0] ^= 1
	reject("ciphertext", wire, modified, ers.ErrBinding)
	damaged := bytes.Clone(wire)
	pos := bytes.LastIndex(damaged, []byte(xmlProofEnd)) - 8
	if damaged[pos] == 'A' {
		damaged[pos] = 'B'
	} else {
		damaged[pos] = 'A'
	}
	reject("signature", damaged, ciphertext, ers.ErrTrust)
}
