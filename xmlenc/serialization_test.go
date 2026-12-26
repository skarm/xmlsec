package xmlenc_test

import (
	"bytes"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xmlenc"
)

func TestContentSerialization(t *testing.T) {
	ctx := t.Context()
	secret := bytes.Repeat([]byte{9}, 24)
	for _, body := range []string{"", "text", "<!--keep--><b/>"} {
		src := parse(t, []byte("<a>"+body+"</a>"))
		opts := xmlenc.SymmetricOptions{Data: xmlenc.CipherOptions{DataAlgorithm: xmlenc.AES192GCM, Serialization: xmlenc.SerializationOptions{DataKeySize: true, EmptyContentCDATA: true}}}
		encrypted, sel, err := xmlenc.EncryptContentWithKey(ctx, src, src.Root(), secret, opts)
		if err != nil {
			t.Fatal(err)
		}
		wire := xmlBytes(t, encrypted)
		if bytes.Count(wire, []byte("<xenc:KeySize>192</xenc:KeySize>")) != 1 {
			t.Fatal("missing data key size")
		}
		opts.Data.Serialization = xmlenc.SerializationOptions{}
		restored, _, err := xmlenc.DecryptContentWithKey(ctx, encrypted, sel, secret, opts, xmlenc.DecryptOptions{})
		if err != nil {
			t.Fatal(err)
		}
		sameXML(t, src, restored)
		if body != "" {
			continue
		}
		opts.Data.MaxPlaintextBytes = 11
		if out, _, err := xmlenc.DecryptContentWithKey(ctx, encrypted, sel, secret, opts, xmlenc.DecryptOptions{}); err == nil || out != nil {
			t.Fatal("ignored CDATA size on decryption")
		}
		if _, _, err := xmlenc.EncryptContentWithKey(ctx, src, src.Root(), secret, opts); err != nil {
			t.Fatal(err)
		}
		opts.Data.Serialization.EmptyContentCDATA = true
		if out, _, err := xmlenc.EncryptContentWithKey(ctx, src, src.Root(), secret, opts); !errors.Is(err, xmlenc.ErrPolicy) || out != nil {
			t.Fatal("ignored CDATA size", err)
		}
		opts.Data.MaxPlaintextBytes = 12
		if _, _, err := xmlenc.EncryptContentWithKey(ctx, src, src.Root(), secret, opts); err != nil {
			t.Fatal(err)
		}
	}
}

func TestScheduledXML(t *testing.T) {
	k := key(t)
	src := parse(t, []byte("<a><b/><c/></a>"))
	options := xmlenc.RSAOptions{Serialization: xmlenc.SerializationOptions{DataKeySize: true, TransportKeySize: true, EmptyContentCDATA: true}}
	for _, content := range []bool{false, true} {
		encrypt := xmlenc.EncryptElement
		if content {
			encrypt = xmlenc.EncryptContent
		}
		doc, sel, err := encrypt(t.Context(), src, src.Root().Children()[0], &k.PublicKey, options)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Count(xmlBytes(t, doc), []byte("<xenc:KeySize>")) != 2 {
			t.Fatal("missing sizes")
		}
		synctest.Test(t, func(t *testing.T) {
			for _, delay := range []time.Duration{0, 3 * time.Second} {
				s, err := xmlenc.NewScheduledRecipient(deferredRecipient{Decrypter: k, delay: delay}, time.Second, 1)
				if err != nil {
					t.Fatal(err)
				}
				decrypt := s.DecryptElement
				if content {
					decrypt = s.DecryptContent
				}
				for _, handle := range []document.Element{sel, src.Root()} {
					start := time.Now()
					got, restored, e := decrypt(t.Context(), doc, handle)
					if time.Since(start) != time.Second {
						t.Fatal("wrong schedule")
					}
					if delay == 0 && handle.Same(sel) {
						if e != nil || !restored.Same(got.Root().Children()[0]) {
							t.Fatal("wrong restored selection", e)
						}
						sameXML(t, src, got)
					} else if got != nil || restored.Valid() || !errors.Is(e, xmlenc.ErrDecrypt) {
						t.Fatal("unexpected output", e)
					}
				}
				if delay > 0 {
					time.Sleep(delay)
					synctest.Wait()
				}
			}
		})
	}
}
