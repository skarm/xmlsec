package xmlenc_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/xmlenc"
)

func TestEXIOctetStream(t *testing.T) {
	t.Parallel()

	// EXIficient 1.0.7 schema-less encoding of <cipher-test>EXI round trip</cipher-test>.
	fixture, err := hex.DecodeString("804318da5c1a195c8b5d195cdd31045584920726f756e6420747269700")
	if err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()
	key := bytes.Repeat([]byte{9}, 32)
	options := xmlenc.SymmetricOptions{Data: xmlenc.CipherOptions{OctetStreamType: xmlenc.EXIType}}
	graph := xmlenc.KeyGraphOptions{Data: options.Data, Keys: []xmlenc.KeyGraphKey{{Algorithm: xmlenc.AES256GCM, Secret: key}}}

	for _, style := range []struct {
		name   string
		stream []byte
	}{
		{"without cookie", fixture},
		{"with cookie", append([]byte("$EXI"), fixture...)},
	} {
		t.Run(style.name, func(t *testing.T) {
			t.Parallel()

			encrypted, err := xmlenc.EncryptBytesWithKey(ctx, style.stream, key, options)
			if err != nil {
				t.Fatal(err)
			}

			raw, err := encrypted.XML(ctx)
			if err != nil || !bytes.Contains(raw, []byte(`Type="`+xmlenc.EXIType+`"`)) {
				t.Fatalf("EXI Type absent from %s: %v", raw, err)
			}

			if got, err := xmlenc.DecryptBytesWithKey(ctx, encrypted, key, options, xmlenc.DecryptOptions{}); err != nil || !bytes.Equal(got, style.stream) {
				t.Fatalf("decrypt EXI = %x, %v", got, err)
			}

			if got, err := xmlenc.DecryptBytesWithKeyGraph(ctx, encrypted, encrypted.Root(), graph); err != nil || !bytes.Equal(got, style.stream) {
				t.Fatalf("graph decrypt EXI = %x, %v", got, err)
			}

			if got, err := xmlenc.DecryptBytesWithKey(ctx, encrypted, key, xmlenc.SymmetricOptions{}, xmlenc.DecryptOptions{}); got != nil || err == nil {
				t.Fatalf("decrypt unselected EXI = %x, %v", got, err)
			}

			wrongType := parse(t, []byte(strings.Replace(string(raw), xmlenc.EXIType, xmlenc.ContentType, 1)))
			if got, err := xmlenc.DecryptBytesWithKeyGraph(ctx, wrongType, wrongType.Root(), graph); got != nil || err == nil {
				t.Fatalf("graph decrypt mismatched type = %x, %v", got, err)
			}
		})
	}
}

func TestEXIOctetStreamPolicy(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	key := bytes.Repeat([]byte{9}, 32)
	options := xmlenc.SymmetricOptions{Data: xmlenc.CipherOptions{OctetStreamType: xmlenc.EXIType}}
	const invalid = "<root/>"

	for _, stream := range [][]byte{nil, []byte(invalid), []byte("$EXI"), []byte("$EXI\xc0")} {
		if got, err := xmlenc.EncryptBytesWithKey(ctx, stream, key, options); got != nil || !errors.Is(err, xmlenc.ErrPolicy) {
			t.Fatalf("encrypt invalid header %x = %v, %v", stream, got, err)
		}
	}

	if got, err := xmlenc.EncryptDocumentWithKey(ctx, parse(t, []byte(invalid)), key, options); got != nil || !errors.Is(err, xmlenc.ErrPolicy) {
		t.Fatalf("encrypt XML as EXI = %v, %v", got, err)
	}

	opaque, err := xmlenc.EncryptBytesWithKey(ctx, []byte(invalid), key, xmlenc.SymmetricOptions{})
	if err != nil {
		t.Fatal(err)
	}

	raw, err := opaque.XML(ctx)
	if err != nil {
		t.Fatal(err)
	}

	mislabeled := parse(t, []byte(strings.Replace(string(raw), "<xenc:EncryptedData", `<xenc:EncryptedData Type="`+xmlenc.EXIType+`"`, 1)))
	if got, err := xmlenc.DecryptBytesWithKey(ctx, mislabeled, key, options, xmlenc.DecryptOptions{}); got != nil || !errors.Is(err, xmlenc.ErrDecrypt) {
		t.Fatalf("decrypt authenticated invalid EXI header = %x, %v", got, err)
	}
}
