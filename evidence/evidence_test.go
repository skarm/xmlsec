package evidence_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/evidence"
)

func TestObservationSnapshotsUntrustedBytesAndMetadata(t *testing.T) {
	raw := []byte("untrusted original bytes")
	expected := bytes.Clone(raw)
	redirects := []string{"https://evidence.test/final"}
	at := time.Unix(1700000000, 0).In(time.FixedZone("offset", 3600))
	item, err := evidence.NewObservation(t.Context(), evidence.CRL, raw, evidence.Provenance{URI: "https://evidence.test/first", Redirects: redirects, RetrievedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	clear(raw)
	redirects[0] = "https://changed.test/"
	output := item.Bytes()
	output[0] ^= 1
	metadata := item.Provenance()
	metadata.Redirects[0] = "https://changed-again.test/"
	if !bytes.Equal(item.Bytes(), expected) || item.DigestSHA256() != sha256.Sum256(expected) || item.Kind() != evidence.CRL || item.Size() != len(expected) {
		t.Fatal("mutable or reencoded observation")
	}
	if got := item.Provenance(); got.Redirects[0] != "https://evidence.test/final" || !got.RetrievedAt.Equal(at) || got.RetrievedAt.Location() != time.UTC {
		t.Fatal("provenance snapshot", got)
	}
	digest := sha256.Sum256(expected)
	if item.FingerprintSHA256() != hex.EncodeToString(digest[:]) || !item.Valid() {
		t.Fatal("missing acquisition identity")
	}
}

func TestObservationReaderTerminalErrors(t *testing.T) {
	failure := errors.New("terminal failure")
	for _, terminal := range []error{failure, errors.Join(io.EOF, failure)} {
		input := terminalReader{data: []byte("complete"), terminal: terminal}
		if item, err := evidence.ReadObservation(t.Context(), evidence.Timestamp, &input, evidence.Provenance{}, 8); item != nil || !errors.Is(err, failure) {
			t.Fatal("published failed acquisition", item, err)
		}
	}
	for _, tc := range []struct {
		input string
		limit int
		want  error
	}{{"", 1, evidence.ErrInput}, {"12345", 4, evidence.ErrLimit}, {"x", 0, evidence.ErrLimit}} {
		if item, err := evidence.ReadObservation(t.Context(), evidence.CRL, strings.NewReader(tc.input), evidence.Provenance{}, tc.limit); item != nil || !errors.Is(err, tc.want) {
			t.Fatal(item, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if item, err := evidence.NewObservation(ctx, evidence.CRL, []byte("x"), evidence.Provenance{}); item != nil || !errors.Is(err, context.Canceled) {
		t.Fatal(item, err)
	}
	if item, err := evidence.NewObservation(t.Context(), "unknown", []byte("x"), evidence.Provenance{}); item != nil || !errors.Is(err, evidence.ErrInput) {
		t.Fatal(item, err)
	}
}

type terminalReader struct {
	data     []byte
	terminal error
}

func (r *terminalReader) Read(p []byte) (int, error) {
	n := copy(p, r.data)
	r.data = r.data[n:]
	if len(r.data) == 0 {
		return n, r.terminal
	}
	return n, nil
}

func TestStoreRepeatableReadsAndReclaimedBudget(t *testing.T) {
	store, err := evidence.NewStore(t.TempDir(), 12)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	first, err := store.PutReader(t.Context(), evidence.OCSP, strings.NewReader("original"), evidence.Provenance{}, 12)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		reader, err := first.Open(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(reader)
		err = errors.Join(err, reader.Close())
		if err != nil || string(got) != "original" || first.DigestSHA256() != sha256.Sum256(got) {
			t.Fatal("changed replay", string(got), err)
		}
	}
	if item, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader("extra"), evidence.Provenance{}, 5); item != nil || !errors.Is(err, evidence.ErrLimit) {
		t.Fatal("aggregate budget bypass", item, err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader("123456789012"), evidence.Provenance{}, 12)
	if err != nil {
		t.Fatal("record close did not release budget", err)
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := next.Open(t.Context()); err == nil {
		t.Fatal("closed store reopened a record")
	}
}

func BenchmarkObservation(b *testing.B) {
	for _, size := range []int{256, 4096, 1 << 20} {
		raw := bytes.Repeat([]byte("x"), size)
		b.Run(stringSize(size), func(b *testing.B) {
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				item, err := evidence.NewObservation(b.Context(), evidence.CRL, raw, evidence.Provenance{})
				if err != nil || item.Size() != size {
					b.Fatal(err)
				}
			}
		})
	}
}

func stringSize(size int) string {
	switch size {
	case 256:
		return "256B"
	case 4096:
		return "4KiB"
	default:
		return "1MiB"
	}
}

func TestEvidenceObservationOwnership(t *testing.T) {
	input := []byte("unverified certificate")
	want := bytes.Clone(input)
	redirects := []string{"https://evidence.test/final"}
	when := time.Date(2026, 10, 1, 12, 0, 0, 0, time.FixedZone("host", 7200))
	item, err := evidence.NewObservation(t.Context(), evidence.Certificate, input, evidence.Provenance{URI: "https://evidence.test/cert", Redirects: redirects, RetrievedAt: when})
	if err != nil {
		t.Fatal(err)
	}
	clear(input)
	redirects[0] = "https://attacker.test/"
	clear(item.Bytes())
	item.Provenance().Redirects[0] = "https://attacker.test/"
	if !item.Valid() || item.Size() != len(want) || item.Kind() != evidence.Certificate || !bytes.Equal(item.Bytes(), want) || item.DigestSHA256() != sha256.Sum256(want) || item.Provenance().Redirects[0] != "https://evidence.test/final" || !item.Provenance().RetrievedAt.Equal(when) || item.Provenance().RetrievedAt.Location() != time.UTC {
		t.Fatal("observation did not preserve its owned bytes and metadata")
	}
	for _, zero := range []*evidence.Observation{nil, {}} {
		if zero.Valid() || zero.Size() != 0 || zero.Kind() != "" || zero.Bytes() != nil || zero.DigestSHA256() != [32]byte{} || zero.FingerprintSHA256() != "" || zero.Provenance().URI != "" {
			t.Fatal("zero observation is usable")
		}
	}
	for _, raw := range []string{"relative", "https://user:password@evidence.test/", "https://evidence.test/\x01"} {
		if _, err := evidence.NewObservation(t.Context(), evidence.CRL, want, evidence.Provenance{URI: raw}); !errors.Is(err, evidence.ErrInput) {
			t.Fatal(raw, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := evidence.NewObservation(ctx, evidence.CRL, want, evidence.Provenance{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestReadObservation(t *testing.T) {
	input := []byte("unverified")
	want := bytes.Clone(input)
	redirects := []string{"https://evidence.test/final"}
	source := bytes.NewReader(input)
	closed := false
	reader := &callbackBody{read: func(p []byte) (int, error) {
		redirects[0] = "https://attacker.test/"
		return source.Read(p)
	}, close: func() error { closed = true; return nil }}
	item, err := evidence.ReadObservation(t.Context(), evidence.CRL, reader, evidence.Provenance{Redirects: redirects}, len(input))
	if err != nil {
		t.Fatal(err)
	}
	clear(input)
	clear(item.Bytes())
	if closed || !bytes.Equal(item.Bytes(), want) || item.DigestSHA256() != sha256.Sum256(want) || item.Provenance().Redirects[0] != "https://evidence.test/final" {
		t.Fatal("reader observation lost ownership")
	}
	failure := errors.New("source failed")
	for _, tc := range []struct {
		name  string
		src   io.Reader
		limit int
		want  error
	}{
		{"empty", strings.NewReader(""), 1, evidence.ErrInput},
		{"overflow", strings.NewReader("ab"), 1, evidence.ErrLimit},
		{"zero limit", strings.NewReader("a"), 0, evidence.ErrLimit},
		{"large limit", strings.NewReader("a"), 64<<20 + 1, evidence.ErrLimit},
		{"nil", nil, 1, evidence.ErrInput},
		{"typed nil", (*bytes.Reader)(nil), 1, evidence.ErrInput},
		{"terminal failure", &callbackBody{read: func(p []byte) (int, error) { p[0] = 'a'; return 1, failure }}, 1, failure},
		{"joined EOF", &callbackBody{read: func(p []byte) (int, error) { p[0] = 'a'; return 1, errors.Join(io.EOF, failure) }}, 1, failure},
		{"invalid count", &callbackBody{read: func(p []byte) (int, error) { return len(p) + 1, nil }}, 1, io.ErrShortBuffer},
		{"stalled", &callbackBody{read: func([]byte) (int, error) { return 0, nil }}, 1, io.ErrNoProgress},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := evidence.ReadObservation(t.Context(), evidence.CRL, tc.src, evidence.Provenance{}, tc.limit); got != nil || !errors.Is(err, tc.want) {
				t.Fatal(got, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	reader.read = func(p []byte) (int, error) { cancel(); p[0] = 'a'; return 1, io.EOF }
	if got, err := evidence.ReadObservation(ctx, evidence.CRL, reader, evidence.Provenance{}, 1); got != nil || !errors.Is(err, context.Canceled) || closed {
		t.Fatal(got, err, closed)
	}
	reader.read = func([]byte) (int, error) { t.Fatal("invalid metadata consumed source"); return 0, nil }
	for _, p := range []evidence.Provenance{{URI: "relative"}, {Redirects: []string{"relative"}}, {Redirects: make([]string, 11)}} {
		if got, err := evidence.ReadObservation(t.Context(), evidence.CRL, reader, p, 1); got != nil || err == nil {
			t.Fatal(got, err)
		}
	}
	if got, err := evidence.ReadObservation(nil, evidence.CRL, reader, evidence.Provenance{}, 1); got != nil || !errors.Is(err, evidence.ErrInput) {
		t.Fatal(got, err)
	}
	if got, err := evidence.ReadObservation(t.Context(), "invalid", reader, evidence.Provenance{}, 1); got != nil || !errors.Is(err, evidence.ErrInput) {
		t.Fatal(got, err)
	}
}

type callbackBody struct {
	read  func([]byte) (int, error)
	close func() error
}

func (r *callbackBody) Read(p []byte) (int, error) { return r.read(p) }

func (r *callbackBody) Close() error { return r.close() }
