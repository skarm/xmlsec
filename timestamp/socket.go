package timestamp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"unicode/utf8"

	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/streamio"
)

// ErrPoll indicates that the peer returned a polling error. The caller can
// inspect the untrusted diagnostic in the received frame.
var ErrPoll = errors.New("timestamp polling failed")

// SocketFlag identifies an RFC 3161 section 3.3 frame.
type SocketFlag byte

const (
	// SocketMessage starts a transaction.
	SocketMessage SocketFlag = iota
	// SocketPollReply defers the initial reply.
	SocketPollReply
	// SocketPollRequest requests a previously deferred result.
	SocketPollRequest
	// SocketComplete ends polling without a message.
	SocketComplete
	// SocketPartial carries a receipt and a new polling reference.
	SocketPartial
	// SocketFinal carries the final reply.
	SocketFinal
	// SocketError carries an untrusted diagnostic in response to polling.
	SocketError
	socketHeader  = 5
	pollFields    = 8
	maxDiagnostic = 4096
)

// SocketFrame represents a single message. Data contains DER for messages
// and UTF-8 bytes for diagnostics. RetryAfter is in seconds.
type SocketFrame struct {
	Flag                  SocketFlag
	Reference, RetryAfter uint32
	Data                  []byte
}

func (f SocketFrame) validate(ctx context.Context) error {
	if ctx == nil {
		return ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if f.Flag != SocketPartial && f.Flag != SocketPollReply {
		if f.RetryAfter != 0 || f.Flag != SocketPollRequest && f.Reference != 0 {
			return ErrFormat
		}
	}

	switch f.Flag {
	case SocketMessage, SocketPartial, SocketFinal:
		k := Reply
		if f.Flag == SocketMessage {
			k = Query
		}

		_, err := ReadFileMessage(ctx, bytes.NewReader(f.Data), k)

		return err
	case SocketPollRequest, SocketPollReply, SocketComplete:
		if len(f.Data) != 0 {
			return ErrFormat
		}
	case SocketError:
		if len(f.Data) == 0 || len(f.Data) > maxDiagnostic || !utf8.Valid(f.Data) {
			return ErrFormat
		}
	default:
		return ErrFormat
	}

	return nil
}

// Encode returns a length-prefixed network-order frame.
func (f SocketFrame) Encode(ctx context.Context) ([]byte, error) {
	if err := f.validate(ctx); err != nil {
		return nil, err
	}

	out := make([]byte, socketHeader, socketHeader+pollFields+len(f.Data))

	out[4] = byte(f.Flag)
	switch f.Flag {
	case SocketComplete:
		out = append(out, 0)
	case SocketPollRequest:
		out = binary.BigEndian.AppendUint32(out, f.Reference)
	case SocketPartial, SocketPollReply:
		out = binary.BigEndian.AppendUint32(out, f.Reference)
		out = binary.BigEndian.AppendUint32(out, f.RetryAfter)
	}

	out = append(out, f.Data...)
	binary.BigEndian.PutUint32(out, uint32(len(out)-4)) // #nosec G115 -- validate bounds DER to 16 MiB.

	return out, nil
}

func socketSize(flag SocketFlag, n uint32) bool {
	switch flag {
	case SocketMessage:
		return n > 0 && n <= maximumRequestBytes
	case SocketPollRequest:
		return n == 4
	case SocketPollReply:
		return n == pollFields
	case SocketComplete:
		return n == 1
	case SocketPartial:
		return n > pollFields && n <= maximumResponseBytes+pollFields
	case SocketFinal:
		return n > 0 && n <= maximumResponseBytes
	case SocketError:
		return n > 0 && n <= maxDiagnostic
	default:
		return false
	}
}

// ReadSocketFrame consumes one bounded frame. The caller sets connection
// deadlines and closes the stream on errors.
func ReadSocketFrame(ctx context.Context, r io.Reader) (SocketFrame, error) {
	if ctx == nil || nilcheck.IsNil(r) {
		return SocketFrame{}, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return SocketFrame{}, err
	}

	r = &streamio.Reader{Context: ctx, Source: r, Limit: socketHeader + pollFields + maximumResponseBytes, LimitError: ErrPolicy}

	var h [socketHeader]byte
	if _, err := io.ReadFull(r, h[:4]); err != nil {
		return SocketFrame{}, err
	}

	n := binary.BigEndian.Uint32(h[:4])
	if n == 0 {
		return SocketFrame{}, ErrFormat
	}

	if _, err := io.ReadFull(r, h[4:]); err != nil {
		return SocketFrame{}, err
	}

	f := SocketFrame{Flag: SocketFlag(h[4])}
	if !socketSize(f.Flag, n-1) {
		return SocketFrame{}, ErrFormat
	}

	data := make([]byte, n-1)
	if _, err := io.ReadFull(r, data); err != nil {
		return SocketFrame{}, err
	}

	switch f.Flag {
	case SocketComplete:
		if data[0] != 0 {
			return SocketFrame{}, ErrFormat
		}
	case SocketPollRequest:
		f.Reference = binary.BigEndian.Uint32(data)
	case SocketPartial, SocketPollReply:
		f.Reference = binary.BigEndian.Uint32(data)
		f.RetryAfter = binary.BigEndian.Uint32(data[4:])
		f.Data = data[pollFields:]
	default:
		f.Data = data
	}

	if err := f.validate(ctx); err != nil {
		return SocketFrame{}, err
	}

	return f, nil
}

// NextPoll checks the reply to a sent frame and returns the next polling
// request, or nil on completion. The caller controls delays, deadlines and
// the number of polls. Diagnostic and partial data never establish trust.
func (f SocketFrame) NextPoll(ctx context.Context, reply SocketFrame) (*SocketFrame, error) {
	if err := f.validate(ctx); err != nil {
		return nil, err
	}

	if err := reply.validate(ctx); err != nil {
		return nil, err
	}

	if f.Flag != SocketMessage && f.Flag != SocketPollRequest {
		return nil, ErrFormat
	}

	switch reply.Flag {
	case SocketPollReply:
		if f.Flag != SocketMessage {
			return nil, ErrFormat
		}
	case SocketPartial:
	case SocketComplete, SocketFinal:
		return nil, nil
	case SocketError:
		if f.Flag != SocketPollRequest {
			return nil, ErrFormat
		}

		return nil, ErrPoll
	default:
		return nil, ErrFormat
	}

	return &SocketFrame{Flag: SocketPollRequest, Reference: reply.Reference}, nil
}
