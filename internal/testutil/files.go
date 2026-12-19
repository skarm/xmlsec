package testutil

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

const (
	fixtureFileMode = 0o600
)

// WriteFile writes a fixture into an existing directory and returns its path.
func WriteFile(t testing.TB, dir, name string, contents []byte) string {
	t.Helper()

	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, contents, fixtureFileMode); err != nil {
		t.Fatal(err)
	}

	return path
}

// WriteJSON marshals a fixture and writes it into an existing directory.
func WriteJSON(t testing.TB, dir, name string, value any) string {
	t.Helper()

	contents, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}

	return WriteFile(t, dir, name, contents)
}

// PKIXVectors holds the public inputs produced by testdata/pkix-review.
type PKIXVectors map[string][]byte

// ReadPKIXVectors reads the complete gzip stream, including its checksum.
func ReadPKIXVectors(t testing.TB, root string) PKIXVectors {
	t.Helper()

	raw, err := fs.ReadFile(os.DirFS(root), "testdata/pkix-review/vectors.json.gz")
	if err != nil {
		t.Fatal(err)
	}

	reader, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reader.Close(); err != nil {
			t.Error(err)
		}
	}()

	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}

	var vectors PKIXVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}

	return vectors
}

// Get returns an owned fixture and fails the test for an unknown label.
func (v PKIXVectors) Get(t testing.TB, label string) []byte {
	t.Helper()

	if len(v[label]) == 0 {
		t.Fatal("missing fixture", label)
	}

	return bytes.Clone(v[label])
}

// PKIXProfileFile loads a public OpenSSL fixture for certificate and CMS tests.
func PKIXProfileFile(t testing.TB, root, name string) []byte {
	t.Helper()

	raw, err := fs.ReadFile(os.DirFS(filepath.Join(root, "testdata", "pkix-profile")), name)
	if err != nil {
		t.Fatal(err)
	}

	return raw
}
