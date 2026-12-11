package evidence_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skarm/xmlsec/evidence"
)

func TestRecordRetainsMetadataAndRejectsNewReadersAfterStoreClose(t *testing.T) {
	t.Parallel()

	store, err := evidence.NewStore(t.TempDir(), 32)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	const data = "fixture evidence"
	const next = "https://example.test/next"
	redirects := []string{next}
	at := time.Unix(1700000000, 0)
	record, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader(data), evidence.Provenance{Redirects: redirects, RetrievedAt: at}, 32)
	if err != nil {
		t.Fatal(err)
	}
	redirects[0] = "https://example.test/changed"
	provenance := record.Provenance()
	if len(provenance.Redirects) != 1 {
		t.Fatalf("redirects = %v, want one", provenance.Redirects)
	}
	provenance.Redirects[0] = "https://example.test/other"
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if reader, err := record.Open(ctx); reader != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("Open with canceled context = (%v, %v), want no reader and cancellation", reader, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := record.Close(); err != nil {
			t.Errorf("record Close after store Close: %v", err)
		}
	}
	if reader, err := record.Open(t.Context()); reader != nil || !errors.Is(err, evidence.ErrResource) || !errors.Is(err, os.ErrClosed) {
		t.Errorf("Open after store Close = (%v, %v), want no reader and closed resource error", reader, err)
	}
	digest := sha256.Sum256([]byte(data))
	if record.Size() != len(data) || record.Kind() != evidence.CRL || record.DigestSHA256() != digest || record.FingerprintSHA256() != hex.EncodeToString(digest[:]) {
		t.Error("record lost byte identity after close")
	}
	got := record.Provenance()
	if len(got.Redirects) != 1 || got.Redirects[0] != next || !got.RetrievedAt.Equal(at) {
		t.Errorf("record provenance after close = %+v, want original redirect and retrieval time", got)
	}
}

func TestStoreRejectsMissingParentAndCanceledAcquisition(t *testing.T) {
	t.Parallel()

	parent := t.TempDir()
	if store, err := evidence.NewStore(filepath.Join(parent, "missing"), 8); store != nil || !errors.Is(err, evidence.ErrResource) || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("NewStore = (%v, %v), want no store and missing directory error", store, err)
	}
	store, err := evidence.NewStore(parent, 8)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if record, err := store.PutReader(canceled, evidence.CRL, strings.NewReader("data"), evidence.Provenance{}, 8); record != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("PutReader with canceled context = (%v, %v), want no record and cancellation", record, err)
	}
	record, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader("fullsize"), evidence.Provenance{}, 8)
	if err != nil {
		t.Fatalf("canceled write took storage budget: %v", err)
	}
	reader, err := record.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(reader)
	if err = errors.Join(err, reader.Close()); err != nil || string(got) != "fullsize" {
		t.Errorf("record bytes = (%q, %v), want fullsize", got, err)
	}
}

func TestStoreKeepsRelativeParentAcrossWorkingDirectoryChanges(t *testing.T) {
	parent := t.TempDir()
	t.Chdir(parent)
	store, err := evidence.NewStore(".", 16)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})

	const contents = "evidence"
	first, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader(contents), evidence.Provenance{}, len(contents))
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	reader, err := first.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(reader)
	if err := errors.Join(err, reader.Close()); err != nil || string(got) != contents {
		t.Fatalf("record = (%q, %v), want %q", got, err, contents)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader(contents), evidence.Provenance{}, len(contents)); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
		t.Errorf("original parent after Close = (%v, %v), want empty directory", entries, err)
	}
}

func TestRecordOpensThroughOriginalAbsoluteDirectoryPath(t *testing.T) {
	t.Parallel()

	parent := t.TempDir()
	target := filepath.Join(parent, "target", "child")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	// Keep the absolute caller path as written so the filesystem resolves the
	// parent of the symlink target.
	alternate := link + string(filepath.Separator) + ".."
	store, err := evidence.NewStore(alternate, 16)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})

	const contents = "sample evidence"
	record, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader(contents), evidence.Provenance{}, len(contents))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := record.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(reader)
	if err := errors.Join(err, reader.Close(), record.Close()); err != nil || string(got) != contents {
		t.Fatalf("record = (%q, %v), want %q", got, err, contents)
	}
}

func TestRecordCopiesShareClose(t *testing.T) {
	t.Parallel()

	const contents = "evidence"

	store, err := evidence.NewStore(t.TempDir(), int64(len(contents)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})

	record, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader(contents), evidence.Provenance{}, len(contents))
	if err != nil {
		t.Fatal(err)
	}
	copyOfRecord := *record
	closed := make(chan error, 1)
	go func() { closed <- copyOfRecord.Close() }()
	if err := errors.Join(record.Close(), <-closed); err != nil {
		t.Fatalf("closing both handles: %v", err)
	}

	for _, handle := range []*evidence.Record{record, &copyOfRecord} {
		reader, err := handle.Open(t.Context())
		if reader != nil {
			t.Error("closed record opened a reader", reader.Close())
		}
		if !errors.Is(err, os.ErrClosed) {
			t.Errorf("Open after Close: %v, want %v", err, os.ErrClosed)
		}
	}

	replacement, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader(contents), evidence.Provenance{}, len(contents))
	if err != nil {
		t.Fatalf("replacement write could not reuse released storage: %v", err)
	}
	if _, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader("x"), evidence.Provenance{}, 1); !errors.Is(err, evidence.ErrLimit) {
		t.Fatalf("store accepted more than its capacity: %v", err)
	}
	if err := replacement.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestEvidenceStore(t *testing.T) {
	parent := t.TempDir()
	store, err := evidence.NewStore(parent, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	raw := bytes.Repeat([]byte("exact signed bytes"), 1024)
	provenance := evidence.Provenance{URI: "https://evidence.test/crl", Redirects: []string{"https://evidence.test/final"}}
	item, err := store.PutReader(t.Context(), evidence.CRL, bytes.NewReader(raw), provenance, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	provenance.Redirects[0] = "changed"
	if item.Size() != len(raw) || item.Kind() != evidence.CRL || item.DigestSHA256() != sha256.Sum256(raw) || item.Provenance().Redirects[0] != "https://evidence.test/final" {
		t.Fatal("metadata ownership")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			reader, err := item.Open(t.Context())
			if err != nil {
				t.Error(err)
				return
			}
			got, err := io.ReadAll(reader)
			err = errors.Join(err, reader.Close())
			if err != nil || !bytes.Equal(got, raw) {
				t.Errorf("repeatable read: %v", err)
			}
		})
	}
	wg.Wait()
	canceled, cancel := context.WithCancel(t.Context())
	reader, err := item.Open(canceled)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := reader.Read(make([]byte, 1)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if err := item.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := item.Open(t.Context()); !errors.Is(err, os.ErrClosed) {
		t.Fatal(err)
	}
	if err := item.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader("x"), evidence.Provenance{}, 1); !errors.Is(err, os.ErrClosed) {
		t.Fatal(err)
	}
	files, err := os.ReadDir(parent)
	if err != nil || len(files) != 0 {
		t.Fatal("store retained files", err)
	}
}

func TestEvidenceStoreFailures(t *testing.T) {
	store, err := evidence.NewStore(t.TempDir(), 4)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	late := errors.New("late source error")
	for _, tc := range []struct {
		name    string
		reader  io.Reader
		maximum int
		want    error
	}{
		{"empty", strings.NewReader(""), 4, evidence.ErrInput},
		{"overflow", strings.NewReader("12345"), 4, evidence.ErrLimit},
		{"late", &callbackBody{read: func(p []byte) (int, error) { return copy(p, "1234"), late }}, 4, late},
		{"no progress", &callbackBody{read: func([]byte) (int, error) { return 0, nil }}, 4, io.ErrNoProgress},
		{"invalid count", &callbackBody{read: func(p []byte) (int, error) { return len(p) + 1, nil }}, 4, io.ErrShortBuffer},
		{"budget", strings.NewReader("a"), 5, evidence.ErrLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.PutReader(t.Context(), evidence.CRL, tc.reader, evidence.Provenance{}, tc.maximum)
			if got != nil || !errors.Is(err, tc.want) {
				t.Fatal(got, err)
			}
			// Every failed write must release its reservation and file.
			good, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader("1234"), evidence.Provenance{}, 4)
			if err != nil {
				t.Fatal(err)
			}
			if err := good.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
	first, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader("1234"), evidence.Provenance{}, 4)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader("a"), evidence.Provenance{}, 1); got != nil || !errors.Is(err, evidence.ErrLimit) {
		t.Fatal(got, err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkEvidenceStorage(b *testing.B) {
	for _, size := range []int{256, 16 << 10, 8 << 20} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			raw := bytes.Repeat([]byte("x"), size)
			store, err := evidence.NewStore(b.TempDir(), 64<<20)
			if err != nil {
				b.Fatal(err)
			}
			defer store.Close()
			for _, mode := range []string{"memory", "file", "memory_then_file"} {
				b.Run(mode, func(b *testing.B) {
					b.ReportAllocs()
					b.SetBytes(int64(size))
					for b.Loop() {
						var source io.Reader = struct{ io.Reader }{bytes.NewReader(raw)}
						if mode == "memory" {
							item, err := evidence.ReadObservation(b.Context(), evidence.CRL, source, evidence.Provenance{}, size)
							if err != nil || item.Size() != size {
								b.Fatal(err)
							}
							continue
						}
						if mode == "memory_then_file" {
							item, err := evidence.ReadObservation(b.Context(), evidence.CRL, source, evidence.Provenance{}, size)
							if err != nil {
								b.Fatal(err)
							}
							source = bytes.NewReader(item.Bytes())
						}
						record, err := store.PutReader(b.Context(), evidence.CRL, source, evidence.Provenance{}, size)
						if err != nil || record.Size() != size {
							b.Fatal(err)
						}
						if err := record.Close(); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		})
	}
}

func TestEvidenceStoreShutdownDuringWrite(t *testing.T) {
	parent := t.TempDir()
	store, err := evidence.NewStore(parent, 8)
	if err != nil {
		t.Fatal(err)
	}
	first := true
	var shutdownError error
	input := &callbackBody{read: func(p []byte) (int, error) {
		if first {
			first = false
			shutdownError = store.Close()
			return copy(p, "bytes"), nil
		}
		return 0, io.EOF
	}}
	if got, err := store.PutReader(t.Context(), evidence.CRL, input, evidence.Provenance{}, 8); got != nil || !errors.Is(err, os.ErrClosed) {
		t.Fatal(got, err)
	}
	if shutdownError != nil && !errors.Is(shutdownError, evidence.ErrResource) {
		t.Fatal(shutdownError)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(parent)
	if err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}

func TestEvidenceStoreConcurrentLifecycle(t *testing.T) {
	store, err := evidence.NewStore(t.TempDir(), 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var wg sync.WaitGroup
	for worker := range 16 {
		wg.Go(func() {
			raw := strings.Repeat(strconv.Itoa(worker)+"bytes", 256)
			for range 8 {
				item, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader(raw), evidence.Provenance{}, 8<<10)
				if err != nil {
					t.Error(err)
					return
				}
				reader, err := item.Open(t.Context())
				if err != nil {
					t.Error(err)
					return
				}
				data, err := io.ReadAll(reader)
				err = errors.Join(err, reader.Close(), item.Close())
				if err != nil || string(data) != raw {
					t.Errorf("concurrent replay %v", err)
					return
				}
			}
		})
	}
	wg.Wait()
	// A full-budget reservation is possible after all workers release records.
	item, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader("x"), evidence.Provenance{}, 64<<20)
	if err != nil {
		t.Fatal("reservation leak", err)
	}
	if err := item.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestEvidenceStoreRecordLimitAndCancellation(t *testing.T) {
	store, err := evidence.NewStore(t.TempDir(), 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	items := make([]*evidence.Record, 0, 64)
	for range 64 {
		item, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader("x"), evidence.Provenance{}, 1)
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, item)
	}
	if item, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader("x"), evidence.Provenance{}, 1); item != nil || !errors.Is(err, evidence.ErrLimit) {
		t.Fatal(item, err)
	}
	for _, item := range items {
		if err := item.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for _, terminal := range []error{nil, io.EOF} {
		ctx, cancel := context.WithCancel(t.Context())
		input := &callbackBody{read: func(p []byte) (int, error) { cancel(); return copy(p, "x"), terminal }}
		if item, err := store.PutReader(ctx, evidence.CRL, input, evidence.Provenance{}, 1); item != nil || !errors.Is(err, context.Canceled) {
			t.Fatal(item, err)
		}
	}
}

func TestEvidenceStoreFailedCleanupStopsAcquisition(t *testing.T) {
	parent := t.TempDir()
	store, err := evidence.NewStore(parent, 4)
	if err != nil {
		t.Fatal(err)
	}
	directories, err := os.ReadDir(parent)
	if err != nil || len(directories) != 1 {
		t.Fatal(err)
	}
	directory := filepath.Join(parent, directories[0].Name())
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	late := errors.New("read failed")
	var blocker *os.File
	t.Cleanup(func() {
		if blocker != nil {
			if err := blocker.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	input := &callbackBody{read: func(p []byte) (int, error) {
		files, err := os.ReadDir(directory)
		if err != nil || len(files) != 1 {
			t.Fatal(err)
		}
		path := filepath.Join(directory, files[0].Name())
		// Force a real cleanup failure under each platform's file semantics.
		if runtime.GOOS == "windows" {
			blocker, err = os.Open(path) // An additional Windows handle denies deletion.
			if err != nil {
				t.Fatal(err)
			}
		} else {
			// A nonempty directory cannot be unlinked even by privileged test users.
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(path, "occupied"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return copy(p, "x"), late
	}}
	item, err := store.PutReader(t.Context(), evidence.CRL, input, evidence.Provenance{}, 4)
	var cleanup *os.PathError
	if item != nil || !errors.Is(err, late) || !errors.As(err, &cleanup) || cleanup.Op != "remove" {
		t.Fatal(item, err)
	}
	if item, err := store.PutReader(t.Context(), evidence.CRL, strings.NewReader("x"), evidence.Provenance{}, 1); item != nil || !errors.Is(err, os.ErrClosed) {
		t.Fatal("failed cleanup permitted another acquisition", item, err)
	}
	if blocker != nil {
		if err := blocker.Close(); err != nil {
			t.Fatal(err)
		}
		blocker = nil
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	directories, err = os.ReadDir(parent)
	if err != nil || len(directories) != 0 {
		t.Fatal("close did not retry cleanup", directories, err)
	}
}
