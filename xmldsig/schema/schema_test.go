package schema_test

import (
	"os"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xmldsig/schema"
)

func TestWrongSchema(t *testing.T) {
	if _, err := schema.Compile(t.Context(), nil, nil); err == nil {
		t.Fatal("unrecognized schema")
	}
}

func load(t *testing.T, path string) []byte {
	t.Helper()
	if path == "" {
		t.Skip("set XMLDSIG_SCHEMA and XMLDSIG11_SCHEMA to the original W3C schemas")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func grammar(t *testing.T, check func(*testing.T, document.Name, string, bool)) {
	lines := strings.Split(strings.TrimSpace(string(load(t, "testdata/grammar.tsv"))), "\n")
	if len(lines) != 78 {
		t.Fatal(len(lines))
	}
	for i, line := range lines {
		f := strings.SplitN(line, "\t", 3)
		t.Run(f[0], func(t *testing.T) { check(t, document.Name{Space: f[1], Local: f[0]}, f[2], i%2 == 0) })
	}
}

func TestGrammar(t *testing.T) {
	s, err := schema.Compile(t.Context(), load(t, os.Getenv("XMLDSIG_SCHEMA")), load(t, os.Getenv("XMLDSIG11_SCHEMA")))
	if err != nil {
		t.Fatal(err)
	}
	grammar(t, func(t *testing.T, n document.Name, xml string, want bool) {
		d, err := document.Parse(t.Context(), []byte(xml), document.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.ValidateType(t.Context(), d, n)
		if (err == nil) != want {
			t.Errorf("%v want valid=%t", err, want)
		}
	})
}
