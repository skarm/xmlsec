package main

import (
	"maps"
	"os"
	"strings"
	"testing"
)

// A successful traversal alone doesn't check any verdict. Require the exact
// set of reviewed exceptions, including edition, publisher expectation and
// path. Keep differences separate from successful binary comparisons.
func TestXSDCatalogReview(t *testing.T) {
	s := reviewSuite(t)
	pending := map[string]int{}
	for _, file := range []string{"xsd-open-cases.tsv", "xsd-skipped.tsv"} {
		raw, err := os.ReadFile("../../../docs/" + file)
		if err != nil {
			t.Fatal(err)
		}
		_, rows, _ := strings.Cut(string(raw), "\n")
		for line := range strings.Lines(rows) {
			f := strings.Split(line, "\t")
			if len(f) < 8 {
				t.Fatal(line)
			}
			status := f[6]
			if file == "xsd-open-cases.tsv" {
				status, f = f[0], f[1:]
			}
			pending[status+"\t"+strings.Join(f[:5], "\t")]++
		}
	}
	counts := map[string]int{}
	err := s.schemas(t.Context(), func(o observation) {
		counts[o.edition+" "+o.status]++
		if o.status == "ok" {
			return
		}
		if o.want == "" {
			o.want = "-"
		}
		row := strings.Join([]string{o.status, o.edition, o.ref, o.entry.Name, o.want, o.href}, "\t")
		if pending[row] == 0 {
			t.Fatalf("unreviewed observation %s: %v", row, o.err)
		}
		pending[row]--
	})
	if err != nil {
		t.Fatal(err)
	}
	for row, count := range pending {
		if count != 0 {
			t.Errorf("missing %d observations: %s", count, row)
		}
	}
	want := map[string]int{
		"1.0 ok": 39431, "1.0 FAIL": 11, "1.0 input": 10, "1.0 unscored": 80, "1.0 unassessed": 11, "1.0 skip": 10,
		"1.1 ok": 41552, "1.1 FAIL": 35, "1.1 input": 10, "1.1 unscored": 59, "1.1 unassessed": 11, "1.1 skip": 6,
	}
	if !maps.Equal(counts, want) {
		t.Fatalf("catalog counts %v, want %v", counts, want)
	}
}
