package xmlenc_test

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skarm/xmlsec/xmlenc"
)

type deferredRecipient struct {
	crypto.Decrypter
	delay time.Duration
	fail  bool
}

func (d deferredRecipient) Decrypt(r io.Reader, b []byte, o crypto.DecrypterOpts) ([]byte, error) {
	time.Sleep(d.delay)
	if d.fail {
		return nil, io.ErrUnexpectedEOF
	}
	return d.Decrypter.Decrypt(r, b, o)
}

func TestScheduledRecipient(t *testing.T) {
	k := key(t)
	plain := []byte("scheduled")
	doc, err := xmlenc.EncryptBytes(t.Context(), plain, &k.PublicKey, xmlenc.RSAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		label string
		delay time.Duration
		fail  bool
	}{
		{"on-time", time.Second, false},
		{"immediate error", 0, true},
		{"deferred error", time.Second, true},
		{"late", 5 * time.Second, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const window = 2 * time.Second
				s, err := xmlenc.NewScheduledRecipient(deferredRecipient{k, tc.delay, tc.fail}, window, 1)
				if err != nil {
					t.Fatal(err)
				}
				start := time.Now()
				out, err := s.DecryptBytes(t.Context(), doc)
				if time.Since(start) != window {
					t.Fatal("release outside scheduled tick")
				}
				if tc.fail || tc.delay >= window {
					if !isDecryptFailure(out, err) {
						t.Fatal(err)
					}
				} else if err != nil || !bytes.Equal(plain, out) {
					t.Fatal(err)
				}
				start = time.Now()
				out, err = s.DecryptBytes(t.Context(), nil)
				if time.Since(start) != window || !isDecryptFailure(out, err) {
					t.Fatal("format or capacity bypass", err)
				}
				if tc.delay > window {
					time.Sleep(tc.delay)
					synctest.Wait()
				}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if data, e := s.DecryptBytes(ctx, doc); data != nil || !errors.Is(e, context.Canceled) {
					t.Fatal(e)
				}
			})
		})
	}
}
