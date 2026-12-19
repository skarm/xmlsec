package xmldsig_test

import (
	"bytes"
	"crypto"
	"crypto/fips140"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/xmldsig"
)

func esignMethods() map[string]crypto.Hash {
	return map[string]crypto.Hash{
		xmldsig.ESIGNSHA1:   crypto.SHA1,
		xmldsig.ESIGNSHA224: crypto.SHA224,
		xmldsig.ESIGNSHA256: crypto.SHA256,
		xmldsig.ESIGNSHA384: crypto.SHA384,
		xmldsig.ESIGNSHA512: crypto.SHA512,
	}
}

func TestESIGNMethods(t *testing.T) {
	const prefix = "http://www.w3.org/2001/04/xmldsig-more#esign-"
	msg := []byte("<SignedInfo/>")
	for method, want := range esignMethods() {
		if method != prefix+strings.Replace(want.String(), "SHA-", "sha", 1) {
			t.Fatal(method)
		}
		if fips140.Enabled() {
			if _, err := xmldsig.SignESIGN(method, msg, nil); !errors.Is(err, xmldsig.ErrPolicy) {
				t.Fatal(err)
			}
			if err := xmldsig.VerifyESIGN(method, msg, nil, nil); !errors.Is(err, xmldsig.ErrPolicy) {
				t.Fatal(err)
			}
			continue
		}
		value, err := xmldsig.SignESIGN(method, msg, func(h crypto.Hash, input []byte) ([]byte, error) {
			if h != want || !bytes.Equal(input, msg) {
				t.Fatal(method, h, input)
			}
			return []byte{1}, nil
		})
		if err != nil || !bytes.Equal(value, []byte{1}) {
			t.Fatal(value, err)
		}
		err = xmldsig.VerifyESIGN(method, msg, value, func(h crypto.Hash, input, sig []byte) error {
			if h != want || !bytes.Equal(input, msg) || !bytes.Equal(sig, value) {
				t.Fatal(method, h, input, sig)
			}
			return xmldsig.ErrSignature
		})
		if !errors.Is(err, xmldsig.ErrSignature) {
			t.Fatal(err)
		}
	}
}

func TestESIGNRejects(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("ESIGN is disabled in FIPS mode")
	}
	const method = xmldsig.ESIGNSHA256
	info, backing := []byte("info"), []byte("value")
	result, signErr := xmldsig.SignESIGN(method, info, func(_ crypto.Hash, p []byte) ([]byte, error) {
		p[0] = 0
		return backing, nil
	})
	if signErr != nil {
		t.Fatal(signErr)
	}
	backing[0] = 0
	if err := xmldsig.VerifyESIGN(method, info, result, func(_ crypto.Hash, p, v []byte) error {
		p[0], v[0] = 0, 0
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if string(info) != "info" || string(result) != "value" {
		t.Fatal("provider shares caller buffers")
	}
	if _, err := xmldsig.SignESIGN(method, nil, nil); !errors.Is(err, xmldsig.ErrKey) {
		t.Fatal(err)
	}
	if err := xmldsig.VerifyESIGN(method, nil, nil, nil); !errors.Is(err, xmldsig.ErrKey) {
		t.Fatal(err)
	}
	if _, err := xmldsig.SignESIGN(method+" ", nil, nil); !errors.Is(err, xmldsig.ErrAlgorithm) {
		t.Fatal(err)
	}
	if err := xmldsig.VerifyESIGN(xmldsig.RSASHA256, nil, nil, nil); !errors.Is(err, xmldsig.ErrAlgorithm) {
		t.Fatal(err)
	}
	if _, err := xmldsig.SignESIGN(method, nil, func(crypto.Hash, []byte) ([]byte, error) { return nil, nil }); !errors.Is(err, xmldsig.ErrSignature) {
		t.Fatal(err)
	}
	got, err := xmldsig.SignESIGN(method, nil, func(crypto.Hash, []byte) ([]byte, error) { return []byte{1}, xmldsig.ErrKey })
	if got != nil || !errors.Is(err, xmldsig.ErrKey) {
		t.Fatal(got, err)
	}
	if err := xmldsig.VerifyESIGN(method, nil, nil, func(crypto.Hash, []byte, []byte) error { return nil }); !errors.Is(err, xmldsig.ErrSignature) {
		t.Fatal(err)
	}
}
