//go:build interop

package interop_test

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/der"
)

func TestERSEnvelopedOpenSSL(t *testing.T) {
	f := nativeERSFixture(t)
	ctx := t.Context()
	plain := []byte("archived CMS\x00payload")
	kek := &cms.KEK{ID: []byte("archive"), Key: bytes.Repeat([]byte{7}, 32)}
	args := []string{"-secretkey", hex.EncodeToString(kek.Key), "-secretkeyid", hex.EncodeToString(kek.ID)}
	raw, _ := command(t, f.interopFixture, true, plain, "openssl", append([]string{"cms", "-encrypt", "-binary", "-aes256", "-outform", "DER"}, args...)...)
	var wire struct {
		Type asn1.ObjectIdentifier
		Body struct {
			Version    int
			Recipients asn1.RawValue
			Content    struct {
				Type       asn1.ObjectIdentifier
				Algorithm  asn1.RawValue
				Ciphertext []byte `asn1:"tag:0"`
			}
		} `asn1:"explicit,tag:0"`
	}
	if err := der.Unmarshal(raw, &wire); err != nil || wire.Body.Version != 2 || len(wire.Body.Content.Ciphertext) == 0 {
		t.Fatal("OpenSSL envelope", err)
	}
	external := wire.Body.Content.Ciphertext
	for _, content := range [][]byte{nil, external} {
		sealed, err := ers.IssueCMS(ctx, raw, content, crypto.SHA256, f.options(t, 1, crypto.SHA256).Issuer, f.verify)
		if err != nil {
			t.Fatal(err)
		}
		renewed := renewERSEnvelope(t, f, raw, sealed, content)
		for _, data := range [][]byte{sealed, renewed} {
			got, _ := command(t, f.interopFixture, true, data, "openssl", append([]string{"cms", "-decrypt", "-binary", "-inform", "DER"}, args...)...)
			if !bytes.Equal(plain, got) {
				t.Fatal("OpenSSL plaintext mismatch")
			}
		}
	}
	if out, err := ers.IssueCMS(ctx, raw, plain, crypto.SHA256, f.options(t, 1, crypto.SHA256).Issuer, f.verify); !errors.Is(err, ers.ErrBinding) || out != nil {
		t.Fatal("accepted plaintext in place of embedded ciphertext", err)
	}
}

func envelopeStamp(t *testing.T, data []byte, external bool) ([]byte, []byte) {
	t.Helper()
	env, err := cms.ParseEnvelopedData(t.Context(), data, cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	arc := 49
	if external {
		arc = 50
	}
	for _, attr := range env.UnprotectedAttributes() {
		if attr.OID.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, arc}) && len(attr.ValuesDER) == 1 {
			return lastERSStamp(t, attr.ValuesDER[0])
		}
	}
	t.Fatal("missing embedded EvidenceRecord")
	return nil, nil
}

// Recompute the three inputs from the original ContentInfo, optional
// ciphertext, and exact prior sequence. OpenSSL checks the RFC 3161 tokens.
func renewERSEnvelope(t *testing.T, f ersFixture, raw, sealed, content []byte) []byte {
	t.Helper()
	ctx := t.Context()
	at := strconv.FormatInt(f.verify.Now.Unix(), 10)
	_, first := envelopeStamp(t, sealed, content != nil)
	input := raw
	if content != nil {
		a, b := sha256.Sum256(raw), sha256.Sum256(content)
		input = sortedERSInput([][]byte{a[:], b[:]})
	}
	checkERSBinding(t, f.interopFixture, first, f.root, at, input)
	next, err := ers.RenewCMS(ctx, sealed, content, 0, f.options(t, 2, crypto.SHA256).Issuer, f.verify)
	if err != nil {
		t.Fatal(err)
	}
	sequence, second := envelopeStamp(t, next, content != nil)
	checkERSBinding(t, f.interopFixture, second, f.root, at, first)
	renewed, err := ers.RenewCMS(ctx, next, content, crypto.SHA512, f.options(t, 3, crypto.SHA512).Issuer, f.verify)
	if err != nil {
		t.Fatal(err)
	}
	_, third := envelopeStamp(t, renewed, content != nil)
	previous := sha512.Sum512(sequence)
	pair := func(data []byte) []byte {
		leaf := sha512.Sum512(data)
		return bytes.Join([][]byte{leaf[:], previous[:]}, nil)
	}
	input = pair(raw)
	if content != nil {
		a, b := sha512.Sum512(input), sha512.Sum512(pair(content))
		input = sortedERSInput([][]byte{a[:], b[:]})
	}
	checkERSBinding(t, f.interopFixture, third, f.root, at, input)
	results, err := ers.VerifyCMS(ctx, renewed, content, f.verify)
	if err != nil || len(results) != 1 || len(results[0].TokensSHA256()) != 3 {
		t.Fatal("renewed envelope", err)
	}
	return renewed
}

func TestERSEnvelopedBouncyCastle(t *testing.T) {
	selected(t, "opensaml")
	f := newERSFixture(t)
	ctx := t.Context()
	plain := []byte("separately archived ciphertext")
	kek := &cms.KEK{ID: []byte("group"), Key: bytes.Repeat([]byte{9}, 32)}
	metadata := cms.Attribute{OID: asn1.ObjectIdentifier{1, 2, 3, 4, 125}, ValuesDER: [][]byte{der.Octets([]byte("retained"))}}
	env, err := cms.Envelop(ctx, plain, []cms.KeyTransportRecipient{{KEK: kek}}, cms.EncryptionOptions{Detached: true, UnprotectedAttributes: []cms.Attribute{metadata}})
	if err != nil {
		t.Fatal(err)
	}
	content := env.DetachedCiphertext
	record, err := ers.IssueDER(ctx, [][]byte{env.DER, content}, crypto.SHA256, f.options(t, 1, crypto.SHA256).Issuer, f.verify)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(f.work, "original.der"), env.DER)
	write(t, filepath.Join(f.work, "record.der"), record)
	cp := f.work + string(os.PathListSeparator) + os.Getenv("OPENSAML_CLASSPATH")
	command(t, f.interopFixture, true, nil, "javac", "-cp", cp, "-d", f.work, filepath.Join(f.interopFixture.root, "tests/interop/testdata/ERSEnvelope.java"))
	command(t, f.interopFixture, true, nil, "java", "-cp", cp, "ERSEnvelope", f.work, "insert")
	sealed := read(t, filepath.Join(f.work, "embedded.der"))
	if got, err := ers.EmbedCMSRecord(ctx, record, env.DER, content, f.verify); err != nil || !bytes.Equal(got, sealed) {
		t.Fatal("BC and Go disagree on envelope placement", err)
	}
	if rec, raw, err := ers.ExtractCMSRecord(ctx, sealed, content, f.verify); err != nil || !bytes.Equal(rec, record) || !bytes.Equal(raw, env.DER) {
		t.Fatal("failed to restore BC envelope and record", err)
	}
	renewed := renewERSEnvelope(t, f, env.DER, sealed, content)
	write(t, filepath.Join(f.work, "renewed.der"), renewed)
	command(t, f.interopFixture, true, nil, "java", "-cp", cp, "ERSEnvelope", f.work, "project")
	parsed, err := cms.ParseEnvelopedData(ctx, renewed, cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := parsed.DecryptUnauthenticated(ctx, cms.KeyTransportKey{KEK: kek}, content)
	if err != nil || !bytes.Equal(plain, got) {
		t.Fatal("detached plaintext", err)
	}
	changed := bytes.Clone(content)
	changed[0] ^= 1
	if out, err := ers.RenewCMS(ctx, renewed, changed, 0, f.options(t, 4, crypto.SHA512).Issuer, f.verify); !errors.Is(err, ers.ErrBinding) || out != nil {
		t.Fatal("renewed modified ciphertext", err)
	}
	altered := bytes.Replace(renewed, []byte("retained"), []byte("replaced"), 1)
	if out, err := ers.VerifyCMS(ctx, altered, content, f.verify); !errors.Is(err, ers.ErrBinding) || out != nil {
		t.Fatal("accepted changed metadata", err)
	}
}

func TestERSEnvelopedVersionZeroOpenSSL(t *testing.T) {
	f := nativeERSFixture(t)
	ctx := t.Context()
	key := cmsOpenSSLRecipient(t, f.interopFixture, generateKey(t, f.work, nameRSASHA256), 1)
	raw, _ := command(t, f.interopFixture, true, []byte("issuer and serial"), "openssl", "cms", "-encrypt", "-binary", "-aes256", "-outform", "DER",
		"-recip", key.certificate, "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256")
	if _, err := cms.ParseEnvelopedData(ctx, raw, cms.Limits{}); err != nil {
		t.Fatal(err)
	}
	opt := f.options(t, 1, crypto.SHA256)
	if out, err := ers.IssueCMS(ctx, raw, nil, opt.Hash, opt.Issuer, f.verify); !errors.Is(err, ers.ErrPolicy) || out != nil {
		t.Fatal("changed v0 to embed an attribute", err)
	}
	record, err := ers.IssueCMSRecord(ctx, raw, nil, opt.Hash, opt.Issuer, f.verify)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := ers.EmbedCMSRecord(ctx, record, raw, nil, f.verify); !errors.Is(err, ers.ErrPolicy) || out != nil {
		t.Fatal("changed v0 to embed a separate record", err)
	}
	checkSeparateCMS(t, f, raw, nil)
}

func TestERSSeparateEncryptedDataOpenSSL(t *testing.T) {
	f := nativeERSFixture(t)
	key := hex.EncodeToString(randomBytes(t, 32))
	plain := []byte("separate archive of CMS EncryptedData")
	raw, _ := command(t, f.interopFixture, true, plain, "openssl", "cms", "-EncryptedData_encrypt", "-binary", "-aes256", "-secretkey", key, "-outform", "DER")
	var wire struct {
		Type asn1.ObjectIdentifier
		Body struct {
			Version int
			Content struct {
				Type       asn1.ObjectIdentifier
				Algorithm  asn1.RawValue
				Ciphertext []byte `asn1:"tag:0"`
			}
		} `asn1:"explicit,tag:0"`
	}
	if err := der.Unmarshal(raw, &wire); err != nil || len(wire.Body.Content.Ciphertext) == 0 {
		t.Fatal("OpenSSL EncryptedData", err)
	}
	checkSeparateCMS(t, f, raw, wire.Body.Content.Ciphertext)
	got, _ := command(t, f.interopFixture, true, raw, "openssl", "cms", "-EncryptedData_decrypt", "-binary", "-secretkey", key, "-inform", "DER")
	if !bytes.Equal(got, plain) {
		t.Fatal("changed encrypted payload")
	}
}

// Check the initial tree, a timestamp renewal, a hash-tree renewal and
// another timestamp renewal against independently reconstructed inputs.
func checkSeparateCMS(t *testing.T, f ersFixture, raw, content []byte) {
	t.Helper()
	ctx := t.Context()
	original := bytes.Clone(raw)
	at := strconv.FormatInt(f.verify.Now.Unix(), 10)
	record, err := ers.IssueCMSRecord(ctx, raw, content, crypto.SHA256, f.options(t, 1, crypto.SHA256).Issuer, f.verify)
	if err != nil {
		t.Fatal(err)
	}
	input := original
	if content != nil {
		a, b := sha256.Sum256(original), sha256.Sum256(content)
		input = sortedERSInput([][]byte{a[:], b[:]})
	}
	_, token := lastERSStamp(t, record)
	checkERSBinding(t, f.interopFixture, token, f.root, at, input)
	for i, hash := range []crypto.Hash{0, crypto.SHA512, 0} {
		algorithm := crypto.SHA512
		if i == 0 {
			algorithm = crypto.SHA256
		}
		seq, prev := lastERSStamp(t, record)
		record, err = ers.RenewCMSRecord(ctx, record, raw, content, hash, f.options(t, int64(i+2), algorithm).Issuer, f.verify)
		if err != nil {
			t.Fatal(err)
		}
		_, token = lastERSStamp(t, record)
		input = prev
		if hash != 0 {
			history := sha512.Sum512(seq)
			pair := func(data []byte) []byte {
				leaf := sha512.Sum512(data)
				return append(leaf[:], history[:]...)
			}
			input = pair(original)
			if content != nil {
				a, b := sha512.Sum512(input), sha512.Sum512(pair(content))
				input = sortedERSInput([][]byte{a[:], b[:]})
			}
		}
		checkERSBinding(t, f.interopFixture, token, f.root, at, input)
	}
	got, err := ers.VerifyCMSRecord(ctx, record, original, content, f.verify)
	if err != nil || len(got.TokensSHA256()) != 4 || !bytes.Equal(raw, original) {
		t.Fatal("separate CMS history", err)
	}
}
