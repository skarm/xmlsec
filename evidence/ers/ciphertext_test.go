package ers_test

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/evidence/ers"
)

func TestCiphertextOnly(t *testing.T) {
	ctx := t.Context()
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	owner := &archiveGCM{aead: gcm, plain: [][]byte{[]byte("object"), {}}}
	sealed := make([][]byte, len(owner.plain))
	for i, p := range owner.plain {
		sealed[i], err = owner.Reencrypt(ctx, i, p)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, xml := range []bool{false, true} {
		opts, issuer := testAlternative(t, xml)
		param := []byte("archive-1")
		opts.Encryption = &ers.Encryption{Type: derERSPolicy(), Parameters: param, CiphertextOnly: true}
		private := opts
		private.Encryption = &ers.Encryption{Type: derERSPolicy(), Parameters: param, Provider: owner}
		issue := ers.XMLIssueOptions{Verification: opts, Issuer: issuer}
		objects := []ers.XMLObject{{Data: sealed[0]}, {Data: sealed[1]}}
		var record []byte
		recoverGroup := ers.RecoverDER
		if xml {
			recoverGroup = ers.RecoverXML
			record, err = ers.IssueXML(ctx, objects, issue)
		} else {
			record, err = ers.IssueDER(ctx, sealed, crypto.SHA256, issuer, opts)
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range []crypto.Hash{0, crypto.SHA512, 0} {
			if xml {
				issue.Hash = h
				record, err = ers.RenewXML(ctx, record, objects, issue)
			} else if h == 0 {
				record, err = ers.RenewTimestampDERWithObjects(ctx, record, sealed, issuer, opts)
			} else {
				record, err = ers.RenewHashTreeDER(ctx, record, sealed, h, issuer, opts)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if got, e := recoverGroup(ctx, record, sealed, opts); got != nil || !errors.Is(e, ers.ErrPolicy) {
			t.Fatal("recovered without provider", e)
		}
		got, e := recoverGroup(ctx, record, sealed, private)
		if e != nil || len(got) != 2 || !bytes.Equal(got[0], owner.plain[0]) || len(got[1]) != 0 {
			t.Fatal("owner recovery", e)
		}
		verify := func(o ers.VerifyOptions, b []byte) error {
			if xml {
				_, e := ers.VerifyXML(ctx, record, []ers.XMLObject{{Data: b}, objects[1]}, o)
				return e
			}
			_, e := ers.VerifyDER(ctx, record, [][]byte{b, sealed[1]}, o)
			return e
		}
		if e := verify(opts, sealed[0]); e != nil {
			t.Fatal(e)
		}
		if e := verify(opts, nil); !errors.Is(e, ers.ErrPolicy) {
			t.Fatal("empty ciphertext", e)
		}
		if e := verify(opts, owner.plain[0]); !errors.Is(e, ers.ErrBinding) {
			t.Fatal("substituted object", e)
		}
		opts.Encryption.Parameters = []byte("archive-2")
		if e := verify(opts, sealed[0]); !errors.Is(e, ers.ErrPolicy) {
			t.Fatal("wrong metadata", e)
		}
		opts.Encryption.Parameters = param
		opts.Encryption.Provider = owner
		if e := verify(opts, sealed[0]); !errors.Is(e, ers.ErrPolicy) {
			t.Fatal("ambiguous profile", e)
		}
	}
}
