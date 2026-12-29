//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"strconv"
	"testing"
	"time"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/timestamp"
)

// A fixed AES-GCM known-answer pair. Reproduction is defined only for the
// archived input. Neither direction can select arbitrary data or a new key.
type archiveVector struct {
	plain, sealed []byte
}

func (v archiveVector) Reencrypt(_ context.Context, i int, data []byte) ([]byte, error) {
	if i != 0 || !bytes.Equal(data, v.plain) {
		return nil, ers.ErrBinding
	}

	return bytes.Clone(v.sealed), nil
}

func (v archiveVector) Open(_ context.Context, i int, data []byte) ([]byte, error) {
	if i != 0 || !bytes.Equal(data, v.sealed) {
		return nil, ers.ErrBinding
	}

	return bytes.Clone(v.plain), nil
}

func TestERSEncryptedOpenSSL(t *testing.T) {
	f := nativeERSFixture(t)
	ctx := t.Context()
	at := strconv.FormatInt(f.verify.Now.Unix(), 10)
	pair := archiveGCMVector(t)
	ciphertext := pair.sealed
	f.verify.Encryption = &ers.Encryption{Type: asn1.ObjectIdentifier{1, 2, 3, 4, 99}, Parameters: []byte("fixed-gcm-128-vector"), Provider: pair}
	opt := f.options(t, 1, crypto.SHA256)
	record, err := ers.IssueDER(ctx, [][]byte{pair.plain}, opt.Hash, opt.Issuer, f.verify)
	if err != nil {
		t.Fatal(err)
	}
	_, token := lastERSStamp(t, record)
	checkERSBinding(t, f.interopFixture, token, f.root, at, ciphertext)
	record = checkEncryptedRenewals(t, f, pair, record, at)
	recovered, err := ers.RecoverDER(ctx, record, [][]byte{ciphertext}, f.verify)
	if err != nil || len(recovered) != 1 || !bytes.Equal(recovered[0], pair.plain) {
		t.Fatal("DER recovery", err)
	}

	record, err = ers.IssueXML(ctx, []ers.XMLObject{{Data: pair.plain}}, f.options(t, 2, crypto.SHA256))
	if err != nil {
		t.Fatal(err)
	}
	checkNativeXMLERSImprint(t, f.interopFixture, record, 0, 0, f.root, at, ciphertext)
	recovered, err = ers.RecoverXML(ctx, record, [][]byte{ciphertext}, f.verify)
	if err != nil || len(recovered) != 1 || !bytes.Equal(recovered[0], pair.plain) {
		t.Fatal("XML recovery", err)
	}
}

// Only the ciphertext is available to the renewing service. Rebuild the
// two hash-tree inputs directly from the DER sequences on the wire.
func checkEncryptedRenewals(t *testing.T, f ersFixture, pair archiveVector, record []byte, at string) []byte {
	t.Helper()
	ctx := t.Context()
	public := f.verify
	profile := *public.Encryption
	profile.Provider, profile.CiphertextOnly = nil, true
	public.Encryption = &profile
	ciphertext := [][]byte{pair.sealed}
	for i, hash := range []crypto.Hash{0, crypto.SHA384, 0, crypto.SHA512} {
		sequence, input := lastERSStamp(t, record)
		serial := int64(i + 3)
		issuer := nativeXMLERSIssuer(t, f.credentials, f.policy, serial, f.verify.Now.Add(time.Duration(serial-7)*time.Second))
		var err error
		if hash == 0 {
			record, err = ers.RenewTimestampDERWithObjects(ctx, record, ciphertext, issuer, public)
		} else {
			md := hash.New()
			md.Write(pair.sealed)
			data := md.Sum(nil)
			md.Reset()
			md.Write(sequence)
			input = md.Sum(data)
			record, err = ers.RenewHashTreeDER(ctx, record, ciphertext, hash, issuer, public)
		}
		if err != nil {
			t.Fatal(err)
		}
		_, token := lastERSStamp(t, record)
		checkERSBinding(t, f.interopFixture, token, f.root, at, input)
	}
	return record
}

func TestERSCMSOpenSSL(t *testing.T) {
	f := nativeERSFixture(t)
	raw := read(t, "../../cms/testdata/countersignature-dotnet.der")
	sealed := sealCMSAndCheckImprint(t, f, raw)
	for _, container := range [][]byte{raw, sealed} {
		data, _ := command(t, f.interopFixture, true, container, "openssl", "cms", flagVerify, flagBinary, "-inform", "DER", "-noverify")
		if string(data) != "Independent .NET countersignature fixture" {
			t.Fatal("CMS content changed")
		}
	}
}

func TestERSCMSMultiSignerOpenSSL(t *testing.T) {
	f := nativeERSFixture(t)
	raw, content, sid, firstCert := ersMultiSigner(t, f)
	checkSeparateCMS(t, f, raw, content)
	f.verify.CMSFirstSignerID = sid
	sealed := sealCMSAndCheckImprint(t, f, raw)
	renewed, err := ers.RenewCMS(t.Context(), sealed, nil, 0, f.options(t, 2, crypto.SHA256).Issuer, f.verify)
	if err != nil {
		t.Fatal(err)
	}
	// The shorter ECDSA SignerInfo moves past RSA when the ER is added.
	for i, container := range [][]byte{raw, sealed, renewed} {
		parsed, err := cms.Parse(t.Context(), container, cms.Limits{})
		if err != nil || parsed.SignerCount() != 2 || !parsed.MatchesSigner(min(i, 1), firstCert) {
			t.Fatal("unexpected SignerInfos order", i, err)
		}
		data, _ := command(t, f.interopFixture, true, container, "openssl", "cms", flagVerify, flagBinary, "-inform", "DER", "-noverify")
		if !bytes.Equal(data, content) {
			t.Fatal("CMS content changed")
		}
	}
}

func sealCMSAndCheckImprint(t *testing.T, f ersFixture, raw []byte) []byte {
	t.Helper()
	at := strconv.FormatInt(f.verify.Now.Unix(), 10)
	var token []byte
	opt := f.options(t, 1, crypto.SHA256)
	issuer := ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		data, err := opt.Issuer.Issue(ctx, imprint)
		token = bytes.Clone(data)
		return data, err
	})
	sealed, err := ers.IssueCMS(t.Context(), raw, nil, opt.Hash, issuer, f.verify)
	if err != nil || len(token) == 0 || bytes.Count(sealed, token) != 1 {
		t.Fatal("embedded ERS token", err)
	}
	// OpenSSL checks the timestamp against the complete unmodified CMS
	// container before checking either signature.
	checkERSBinding(t, f.interopFixture, token, f.root, at, raw)
	return sealed
}

func archiveGCMVector(t *testing.T) archiveVector {
	t.Helper()
	ciphertext, err := hex.DecodeString("0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf")
	if err != nil {
		t.Fatal(err)
	}
	return archiveVector{plain: make([]byte, 16), sealed: ciphertext}
}

func ersMultiSigner(t *testing.T, f ersFixture) ([]byte, []byte, []byte, []byte) {
	t.Helper()
	dir := t.TempDir()
	first := generateKey(t, dir, nameECDSASHA256)
	second := generateKey(t, dir, nameRSASHA256)
	tpl := *second.cert
	tpl.SerialNumber = big.NewInt(2)
	_, _, secondPEM := certificateFiles(t, dir, "second", &tpl, &tpl, second.signer, second.signer)
	content := []byte("OpenSSL multi-signer CMS")
	raw, _ := command(t, f.interopFixture, true, content, "openssl", "cms", "-sign", "-binary", "-nodetach", "-nosmimecap", "-outform", "DER",
		"-signer", first.certificate, "-inkey", first.private, "-signer", secondPEM, "-inkey", second.private)
	serial, err := asn1.Marshal(first.cert.SerialNumber)
	if err != nil {
		t.Fatal(err)
	}
	return raw, content, der.Seq(first.cert.RawIssuer, serial), first.cert.Raw
}
