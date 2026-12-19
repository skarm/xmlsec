package c14n_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf16"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
)

const (
	minimalBody     = "<!--α-->\r\n<r z='&#x41;'  a=\"&amp;\" >\r<![CDATA[x\r\ny]]><e />\r\r\n\n☕😀a\u0301\ufeff&#13;</r>\r"
	minimalExpected = "<!--α-->\n<r z='&#x41;'  a=\"&amp;\" >\n<![CDATA[x\ny]]><e />\n\n\n☕😀a\u0301\ufeff&#13;</r>\n"
)

func minimalInputs() [][]byte {
	src := func(label string) string {
		return "<?xml version='1.0'\r\n\tencoding = \"" + label + "\"  standalone='yes' ?>\r\n" + minimalBody
	}
	inputs := make([][]byte, 0, 6)
	inputs = append(inputs, []byte(src("UTF-8")), []byte("\uFEFF"+src("UTF-8")))
	for _, order := range []binary.AppendByteOrder{binary.LittleEndian, binary.BigEndian} {
		label := "UTF-16LE"
		if order == binary.BigEndian {
			label = "UTF-16BE"
		}
		for _, data := range []string{"\uFEFF" + src("UTF-16"), src(label)} {
			var buf []byte
			for _, u := range utf16.Encode([]rune(data)) {
				buf = order.AppendUint16(buf, u)
			}
			inputs = append(inputs, buf)
		}
	}
	return inputs
}

func TestMinimal(t *testing.T) {
	if c14n.Minimal != "http://www.w3.org/2000/09/xmldsig#minimal" {
		t.Fatal(c14n.Minimal)
	}
	const want = "<?xml version='1.0'  standalone='yes' ?>\n" + minimalExpected
	for _, data := range minimalInputs() {
		var buf bytes.Buffer
		err := c14n.WriteMinimal(t.Context(), &buf, iotest.OneByteReader(bytes.NewReader(data)), document.Limits{}, len(want))
		if err != nil || buf.String() != want {
			t.Fatalf("%v: %q, want %q", err, buf.String(), want)
		}
	}
	for _, src := range []string{`<?xml-stylesheet encoding='UTF-8'?><r/>`, `<?xml version='1.0'?><r encoding='keep'/>`, `<r><!--encoding='UTF-8'--><e></e></r>`} {
		var buf bytes.Buffer
		if err := c14n.WriteMinimal(t.Context(), &buf, strings.NewReader(src), document.Limits{}, 0); err != nil || buf.String() != src {
			t.Fatal(err, buf.String())
		}
	}
}

type minimalShortWriter struct{}

func (minimalShortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestMinimalRejectsInvalidInput(t *testing.T) {
	for _, src := range []string{"", "<r/><r/>", "<r>&e;</r>", "<e>\xff</e>", "\xff\xfe\x00", `<?xml version='1.0' encoding='UTF-16'?><e/>`, `<?xml version="1.0" encoding="windows-1252"?><r/>`, `<!DOCTYPE r><r/>`} {
		var buf bytes.Buffer
		if err := c14n.WriteMinimal(t.Context(), &buf, strings.NewReader(src), document.Limits{}, 0); err == nil || buf.Len() != 0 {
			t.Fatal(src, buf.String(), err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	limits := document.DefaultLimits()
	limits.MaxBytes = 3
	const root = "<r/>"
	for _, tc := range []struct {
		ctx    context.Context
		dst    io.Writer
		src    io.Reader
		limits document.Limits
		max    int
		want   error
	}{
		{ctx, io.Discard, strings.NewReader(root), document.Limits{}, 0, context.Canceled},
		{t.Context(), io.Discard, strings.NewReader(root), limits, 0, document.ErrLimit},
		{t.Context(), io.Discard, strings.NewReader(root), document.Limits{}, 3, document.ErrLimit},
		{t.Context(), minimalShortWriter{}, strings.NewReader(root), document.Limits{}, 0, io.ErrShortWrite},
		{t.Context(), io.Discard, io.MultiReader(strings.NewReader(root), iotest.ErrReader(io.ErrUnexpectedEOF)), document.Limits{}, 0, io.ErrUnexpectedEOF},
	} {
		if err := c14n.WriteMinimal(tc.ctx, tc.dst, tc.src, tc.limits, tc.max); !errors.Is(err, tc.want) {
			t.Fatal(err, tc.want)
		}
	}
}
