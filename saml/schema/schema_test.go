package schema_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/skarm/xmlsec/saml/schema"
)

func TestSources(t *testing.T) {
	t.Parallel()
	if _, err := schema.Compile(t.Context(), nil); !errors.Is(err, schema.ErrSource) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := schema.Compile(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := new(schema.Set).Validate(t.Context(), nil); !errors.Is(err, schema.ErrSource) {
		t.Fatal(err)
	}
}

func sources(t *testing.T) map[string][]byte {
	t.Helper()
	dir := os.Getenv("SAML_SCHEMA_DIR")
	if dir == "" {
		t.Skip("set SAML_SCHEMA_DIR to the published OASIS and W3C files")
	}
	files := map[string][]byte{}
	for name := range schema.Digests() {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		files[name] = data
	}
	return files
}

func load(t *testing.T) *schema.Set {
	t.Helper()
	files := sources(t)
	set, err := schema.Compile(t.Context(), files)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		files[name] = data[1:]
		if _, err := schema.Compile(t.Context(), files); !errors.Is(err, schema.ErrSource) {
			t.Fatal(name, err)
		}
		files[name] = data
	}
	return set
}
func TestCompile(t *testing.T) { load(t) }
