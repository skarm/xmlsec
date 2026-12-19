package c14n

import (
	"bytes"
	"context"
	"io"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/xmlchar"

	"golang.org/x/text/encoding/unicode"
)

// Minimal identifies Minimal Canonicalization (RFC 3075 §6.5.1, RFC 9231 §2.4).
// It operates on original octets and is available through [WriteMinimal].
const Minimal = "http://www.w3.org/2000/09/xmldsig#minimal"

// WriteMinimal validates a bounded XML 1.0 document and writes UTF-8 without
// a BOM or encoding declaration. Only line endings and the EncodingDecl
// production change. Comments, whitespace, references, attribute spelling,
// Unicode normalization form and empty-element syntax remain intact.
// The document security profile accepts UTF-8 and UTF-16 and rejects DTDs.
// Zero limits select document defaults and zero maxOutputBytes selects 32 MiB.
// Neither stream is closed. Discard partial output on any error.
func WriteMinimal(ctx context.Context, dst io.Writer, src io.Reader, limits document.Limits, maxOutputBytes int) error {
	if ctx == nil || nilcheck.IsNil(dst) || nilcheck.IsNil(src) {
		return document.ErrMalformed
	}

	if limits == (document.Limits{}) {
		limits = document.DefaultLimits()
	}

	if err := limits.Validate(); err != nil {
		return err
	}

	if maxOutputBytes < 0 {
		return document.ErrLimit
	}

	if maxOutputBytes == 0 {
		maxOutputBytes = 32 << 20
	}

	// Retain original octets during validation. A parsed snapshot cannot
	// reproduce entity spellings or distinguish short and paired tags.
	var raw bytes.Buffer

	input := &streamio.Reader{Context: ctx, Source: src, Limit: int64(limits.MaxBytes), LimitError: document.ErrLimit}
	if _, err := document.ParseReader(ctx, io.TeeReader(input, &raw), limits); err != nil {
		return err
	}

	data, err := minimalUTF8(raw.Bytes())
	if err != nil {
		return err
	}

	data = removeEncodingDecl(data)
	data = normalizeMinimalLines(data)

	output := streamio.Writer{Context: ctx, Target: dst, Limit: int64(maxOutputBytes), LimitError: document.ErrLimit}
	if _, err := output.Write(data); err != nil {
		return err
	}

	return ctx.Err()
}

// The XML parser has already checked the declaration, byte order, Unicode
// scalar values and decoded byte limit. A BOM-less UTF-16 input must start
// with its explicit endian-specific XML declaration.
func minimalUTF8(data []byte) ([]byte, error) {
	switch {
	case bytes.HasPrefix(data, []byte(lexicon.BOMUTF16BE)), bytes.HasPrefix(data, []byte(lexicon.BOMUTF16LE)):
		return unicode.UTF16(unicode.BigEndian, unicode.ExpectBOM).NewDecoder().Bytes(data)
	case bytes.HasPrefix(data, []byte{0, '<', 0, '?'}):
		return unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM).NewDecoder().Bytes(data)
	case bytes.HasPrefix(data, []byte{'<', 0, '?', 0}):
		return unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewDecoder().Bytes(data)
	default:
		return bytes.TrimPrefix(data, []byte(lexicon.BOMUTF8)), nil
	}
}

func removeEncodingDecl(data []byte) []byte {
	const xmlStart = "<?xml"
	if len(data) <= len(xmlStart) || !bytes.HasPrefix(data, []byte(xmlStart)) || !xmlchar.IsSpace(rune(data[len(xmlStart)])) {
		return data
	}

	decl, _, _ := bytes.Cut(data, []byte("?>"))

	i := bytes.Index(decl, []byte("encoding"))
	if i < 0 {
		return data
	}
	// EncodingDecl includes the leading XML whitespace, but any whitespace
	// introducing standalone or preceding the terminator belongs to XMLDecl.
	start := len(bytes.TrimRight(decl[:i], lexicon.XMLWhitespace))
	quote := i + bytes.IndexAny(decl[i:], "'\"")
	end := quote + 2 + bytes.IndexByte(decl[quote+1:], decl[quote])

	return append(data[:start], data[end:]...)
}

func normalizeMinimalLines(data []byte) []byte {
	n := 0

	afterCR := false
	for _, b := range data {
		if b == '\n' && afterCR {
			afterCR = false
			continue
		}

		afterCR = b == '\r'
		if afterCR {
			b = '\n'
		}

		data[n] = b
		n++
	}

	return data[:n]
}
