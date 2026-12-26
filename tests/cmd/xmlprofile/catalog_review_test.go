package main

import (
	"io"
	"maps"
	"os"
	"testing"
)

// A successful traversal alone doesn't check any verdict. Require the exact
// set of reviewed exceptions, including edition, publisher expectation and
// path. Keep differences separate from successful binary comparisons.
func TestXSDCatalogReview(t *testing.T) {
	s := reviewSuite(t)
	counts, err := s.review(t.Context(), os.DirFS("../../../docs"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{
		"1.0 ok": 39431, "1.0 FAIL": 11, "1.0 input": 10, "1.0 unscored": 80, "1.0 unassessed": 11, "1.0 skip": 10,
		"1.1 ok": 41552, "1.1 FAIL": 35, "1.1 input": 10, "1.1 unscored": 59, "1.1 unassessed": 11, "1.1 skip": 6,
	}
	if !maps.Equal(counts, want) {
		t.Fatalf("catalog counts %v, want %v", counts, want)
	}
}
