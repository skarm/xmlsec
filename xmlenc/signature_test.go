package xmlenc_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xmlenc"
)

func TestSignatureKeyInfo(t *testing.T) {
	master := bytes.Repeat([]byte{0x93}, 32)
	expected := bytes.Repeat([]byte{0x52}, 32)
	wrapped := graphWrap(t, expected, master, "master", "", "key", nil)
	params := xmlenc.ConcatKDFParameters{AlgorithmID: append([]byte{0}, []byte("algorithm")...), PartyUInfo: append([]byte{0}, []byte("party-u")...), PartyVInfo: append([]byte{0}, []byte("party-v")...)}
	derived, err := xmlenc.BuildDerivedKey(t.Context(), xmlenc.DerivedKeyOptions{Parameters: params, MasterKeyName: "master"})
	if err != nil {
		t.Fatal(err)
	}
	// Independent OpenSSL SSKDF/SHA-256 output.
	vector, err := hex.DecodeString("decd092d8d48598e451375077940a69c91f27e53faa451bfd3eef6d0dec2a780")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		d       *document.Document
		key     []byte
		options xmlenc.KeyGraphOptions
	}{
		{wrapped, expected, xmlenc.KeyGraphOptions{Keys: []xmlenc.KeyGraphKey{{Name: "master", Algorithm: xmlenc.AES256KeyWrap, Secret: master}}}},
		{derived, vector, xmlenc.KeyGraphOptions{Keys: []xmlenc.KeyGraphKey{{Name: "master", Algorithm: xmlenc.ConcatKDF, Secret: []byte("secret")}}, ConcatKDF: &params}},
	} {
		build := func(extra string) document.Element {
			raw := `<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` + graphXML(t, tc.d) + extra + `</ds:KeyInfo>`
			doc, err := document.Parse(t.Context(), []byte(raw), document.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			return doc.Root()
		}
		info := build("")
		if err := xmlenc.CheckHMACKeyInfo(t.Context(), info, tc.key, tc.options); err != nil {
			t.Fatal(err)
		}
		wrong := bytes.Clone(tc.key)
		wrong[0] ^= 1
		if xmlenc.CheckHMACKeyInfo(t.Context(), info, wrong, tc.options) == nil || xmlenc.CheckHMACKeyInfo(t.Context(), build("<ds:KeyName>extra</ds:KeyName>"), tc.key, tc.options) == nil || xmlenc.CheckHMACKeyInfo(t.Context(), info, tc.key, xmlenc.KeyGraphOptions{}) == nil {
			t.Fatal("unbound key")
		}
	}
}
