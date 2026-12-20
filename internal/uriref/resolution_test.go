package uriref_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/internal/uriref"
)

// The independent TSV uses uriparser 0.9.9 on RFC 3986 §5.4's base.
// Its output deliberately retains separate empty delimiters.
func TestURIParserVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/uriparser.tsv")
	if err != nil {
		t.Fatal(err)
	}
	base, err := uriref.Base("http://a/b/c/d;p?q")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	const examples = 42
	const contracts = 62
	if len(lines) != 1+2*contracts+examples {
		t.Fatal(len(lines))
	}
	counts := map[string]int{}
	for _, line := range lines[1:] {
		fields := strings.Split(strings.TrimSuffix(line, "\r"), "\t")
		if len(fields) != 4 {
			t.Fatal(line)
		}
		id, value, accept, want := fields[0], fields[1], fields[2], fields[3]
		switch accept {
		case "true":
			counts[id] |= 1
		case "false":
			counts[id] |= 2
		default:
			t.Fatal(line)
		}
		t.Run(id, func(t *testing.T) {
			err := uriref.Validate(value)
			got, resolveErr := uriref.Resolve(value, base, "", nil)
			if accept == "false" {
				if !errors.Is(err, uriref.Err) || !errors.Is(resolveErr, uriref.Err) {
					t.Fatalf("accepted %q: %v, %v", value, err, resolveErr)
				}
				return
			}
			if err != nil || resolveErr != nil || want != "-" && got != want {
				t.Fatalf("%q: got %q, want %q (%v, %v)", value, got, want, err, resolveErr)
			}
		})
	}
	if len(counts) != contracts {
		t.Fatal(len(counts))
	}
	for id, mask := range counts {
		if mask != 3 {
			t.Fatal("missing paired vector", id)
		}
	}
}

func TestAuthorityBoundary(t *testing.T) {
	base, err := uriref.Base("mem:/a/doc")
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"..//host/x", "/.//authority", "#xpointer(id(\"x\"))", "//[::1%25zone]", "//[bad]", "//[127.0.0.1]"} {
		if _, err := uriref.Resolve(value, base, "", nil); !errors.Is(err, uriref.Err) {
			t.Fatal(value, err)
		}
	}
	for _, raw := range []string{"a?x=%ff", "//u%3a@h%65:99/x#", "%252f", "//[vF.name:1]:90/p", "//host:", "//%61/"} {
		got, err := uriref.Resolve(raw, base, "", nil)
		if err != nil || !strings.HasSuffix(got, raw) {
			t.Fatal(raw, got, err)
		}
	}
}
