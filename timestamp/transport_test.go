package timestamp_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/skarm/xmlsec/timestamp"
)

func TestTimestampTransports(t *testing.T) {
	ctx := t.Context()
	q, err := timestamp.CreateRequest(ctx, []byte("test"), timestamp.RequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	rejection := []byte{0x30, 5, 0x30, 3, 2, 1, 2}
	for kind, data := range map[timestamp.MessageKind][]byte{timestamp.Query: q.DER(), timestamp.Reply: rejection} {
		mime, e := timestamp.EncodeMailMessage(ctx, kind, data)
		if e != nil {
			t.Fatal(e)
		}
		got, e := timestamp.DecodeMailMessage(ctx, kind, mime)
		if e != nil || !bytes.Equal(got, data) {
			t.Fatal(e)
		}
		for _, bad := range [][]byte{append(bytes.Clone(mime), '!'), append([]byte("Content-Type: text/plain\r\n"), mime...), bytes.Replace(mime, []byte("base64"), []byte("binary"), 1)} {
			if _, e = timestamp.DecodeMailMessage(ctx, kind, bad); e == nil {
				t.Fatal("invalid MIME")
			}
		}
		if _, e = timestamp.ReadFileMessage(ctx, bytes.NewReader(append(bytes.Clone(data), 0)), kind); e == nil {
			t.Fatal("trailing data")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	if b, e := timestamp.ReadFileMessage(canceled, cancelReader{q.DER(), cancel}, timestamp.Query); b != nil || !errors.Is(e, context.Canceled) {
		t.Fatal("canceled query", e)
	}
	if b, e := timestamp.ReadFileMessage(ctx, stalledReader{}, timestamp.Query); b != nil || !errors.Is(e, io.ErrNoProgress) {
		t.Fatal("stalled query", e)
	}
	if _, e := timestamp.ReadSocketFrame(ctx, stalledReader{}); !errors.Is(e, io.ErrNoProgress) {
		t.Fatal("stalled frame", e)
	}
	start := timestamp.SocketFrame{Flag: timestamp.SocketMessage, Data: q.DER()}
	poll := timestamp.SocketFrame{Flag: timestamp.SocketPollReply, Reference: 42, RetryAfter: 30}
	part := timestamp.SocketFrame{Flag: timestamp.SocketPartial, Reference: 51, RetryAfter: 10, Data: rejection}
	end := timestamp.SocketFrame{Flag: timestamp.SocketFinal, Data: rejection}
	fail := timestamp.SocketFrame{Flag: timestamp.SocketError, Data: []byte("unknown")}
	next, e := start.NextPoll(ctx, poll)
	if e != nil || next == nil || next.Reference != 42 {
		t.Fatal(e)
	}
	if last, err := next.NextPoll(ctx, fail); last != nil || !errors.Is(err, timestamp.ErrPoll) {
		t.Fatal("polling failure", err)
	}
	again, e := next.NextPoll(ctx, part)
	if e != nil || again == nil || again.Reference != 51 {
		t.Fatal(e)
	}
	if last, e := again.NextPoll(ctx, end); last != nil || e != nil {
		t.Fatal(e)
	}
	if _, e = next.NextPoll(ctx, poll); e == nil {
		t.Fatal("repeated deferral")
	}
	if _, e = start.NextPoll(ctx, fail); e == nil {
		t.Fatal("premature error")
	}
	for _, f := range []timestamp.SocketFrame{start, poll, *next, part, end, fail, {Flag: timestamp.SocketComplete}} {
		b, e := f.Encode(ctx)
		if e != nil {
			t.Fatal(e)
		}
		got, e := timestamp.ReadSocketFrame(ctx, bytes.NewReader(b))
		if e != nil || got.Flag != f.Flag || got.Reference != f.Reference || got.RetryAfter != f.RetryAfter || !bytes.Equal(got.Data, f.Data) {
			t.Fatal(e)
		}
		if _, e = timestamp.ReadSocketFrame(ctx, bytes.NewReader(b[:len(b)-1])); e == nil {
			t.Fatal("truncated")
		}
	}
	for _, raw := range [][]byte{{0, 0, 0, 0}, {255, 255, 255, 255, 1}, {0, 0, 0, 2, 3, 1}, {0, 0, 0, 1, 7}} {
		if _, e = timestamp.ReadSocketFrame(ctx, bytes.NewReader(raw)); e == nil {
			t.Fatal(raw)
		}
	}
}

type cancelReader struct {
	data   []byte
	cancel context.CancelFunc
}

func (r cancelReader) Read(p []byte) (int, error) { r.cancel(); return copy(p, r.data), io.EOF }

type stalledReader struct{}

func (stalledReader) Read([]byte) (int, error) { return 0, nil }
