package timestamp

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net/mail"
	"strings"

	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/streamio"
)

// MessageKind selects the expected RFC 3161 transport object.
type MessageKind uint8

const (
	// Query identifies a DER request (.tsq).
	Query MessageKind = iota + 1
	// Reply identifies a DER response (.tsr), including rejection responses.
	Reply
	mimeLine      = 76
	maxMailHeader = 8192
)

func (k MessageKind) format() (string, string, int) {
	switch k {
	case Query:
		return timestampQueryMediaType, "stamp.tsq", maximumRequestBytes
	case Reply:
		return timestampReplyMediaType, "stamp.tsr", maximumResponseBytes
	default:
		return "", "", 0
	}
}

// ReadFileMessage reads exactly one DER object. A rejection is valid transport
// data. The caller must still verify the response against the original request.
func ReadFileMessage(ctx context.Context, src io.Reader, k MessageKind) ([]byte, error) {
	if ctx == nil || nilcheck.IsNil(src) {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	switch k {
	case Query:
		b, err := io.ReadAll(&streamio.Reader{Context: ctx, Source: src, Limit: maximumRequestBytes, LimitError: ErrPolicy})
		if err != nil {
			return nil, err
		}

		if _, err := parseOwnedRequest(b); err != nil {
			return nil, err
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}

		return b, nil
	case Reply:
		r, err := ParseResponseReader(ctx, src)

		var rejection *ResponseError
		if err != nil && !errors.As(err, &rejection) {
			return nil, err
		}

		return r.DER(), nil
	default:
		return nil, ErrPolicy
	}
}

// EncodeMailMessage produces a single MIME body part with a fixed safe file
// name. Addressing, delivery and envelope headers belong to the caller.
func EncodeMailMessage(ctx context.Context, k MessageKind, der []byte) ([]byte, error) {
	checked, err := ReadFileMessage(ctx, bytes.NewReader(der), k)
	if err != nil {
		return nil, err
	}

	typ, file, _ := k.format()

	var out bytes.Buffer
	out.WriteString("MIME-Version: 1.0\r\nContent-Type: " + typ + "; name=" + file + "\r\nContent-Disposition: attachment; filename=" + file + "\r\nContent-Transfer-Encoding: base64\r\n\r\n")

	encoded := base64.StdEncoding.EncodeToString(checked)
	for len(encoded) > 0 {
		n := min(mimeLine, len(encoded))
		out.WriteString(encoded[:n])
		out.WriteString("\r\n")

		encoded = encoded[n:]
	}

	return out.Bytes(), nil
}

// DecodeMailMessage accepts one bounded base64 MIME part. File names never
// select a path or override the expected media type.
func DecodeMailMessage(ctx context.Context, k MessageKind, raw []byte) ([]byte, error) {
	typ, _, limit := k.format()
	if ctx == nil || limit == 0 {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if len(raw) > maxMailHeader+2*limit {
		return nil, ErrPolicy
	}

	header := raw[:min(len(raw), maxMailHeader)]
	if !bytes.Contains(header, []byte("\r\n\r\n")) && !bytes.Contains(header, []byte("\n\n")) {
		return nil, ErrFormat
	}

	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil || len(msg.Header["Content-Type"]) != 1 || len(msg.Header["Content-Transfer-Encoding"]) != 1 || !strings.EqualFold(msg.Header.Get("Content-Transfer-Encoding"), "base64") {
		return nil, ErrFormat
	}

	got, _, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || got != typ {
		return nil, ErrFormat
	}

	body, err := io.ReadAll(msg.Body)
	if err != nil {
		return nil, err
	}

	decoded, err := base64.StdEncoding.Strict().DecodeString(string(body))
	if err != nil {
		return nil, ErrFormat
	}

	return ReadFileMessage(ctx, bytes.NewReader(decoded), k)
}
