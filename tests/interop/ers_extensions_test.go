//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto"
	"encoding/asn1"
	"encoding/hex"
	"strconv"
	"testing"

	"github.com/skarm/xmlsec/evidence/ers"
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
	ciphertext, err := hex.DecodeString("0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf")
	if err != nil {
		t.Fatal(err)
	}
	pair := archiveVector{plain: make([]byte, 16), sealed: ciphertext}
	f.verify.Encryption = &ers.Encryption{Type: asn1.ObjectIdentifier{1, 2, 3, 4, 99}, Parameters: []byte("fixed-gcm-128-vector"), Provider: pair}
	opt := f.options(t, 1, crypto.SHA256)
	record, err := ers.IssueDER(ctx, [][]byte{pair.plain}, opt.Hash, opt.Issuer, f.verify)
	if err != nil {
		t.Fatal(err)
	}
	_, token := lastERSStamp(t, record)
	checkERSBinding(t, f.interopFixture, token, f.root, at, ciphertext)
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

func TestERSCMSOpenSSL(t *testing.T) {
	f := nativeERSFixture(t)
	raw := read(t, "../../cms/testdata/countersignature-dotnet.der")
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
	// OpenSSL checks the timestamp against the complete unmodified .NET
	// container. Independently reverify the CMS signature after insertion.
	checkERSBinding(t, f.interopFixture, token, f.root, at, raw)
	for _, container := range [][]byte{raw, sealed} {
		data, _ := command(t, f.interopFixture, true, container, "openssl", "cms", flagVerify, flagBinary, "-inform", "DER", "-noverify")
		if string(data) != "Independent .NET countersignature fixture" {
			t.Fatal("CMS content changed")
		}
	}
}
