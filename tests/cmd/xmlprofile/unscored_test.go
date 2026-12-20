package main

import (
	"bytes"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/xsd"
)

// Run both editions of each affected group. Pair entries by position within
// the group, since the same name and path can occur under different schemas.
func TestXSDUnscored(t *testing.T) {
	s := reviewSuite(t)
	data, err := os.ReadFile("../../../docs/xsd-skipped.tsv")
	if err != nil {
		t.Fatal(err)
	}
	pending := map[string]string{}
	sets := map[string]bool{}
	for line := range strings.Lines(string(data)) {
		row := strings.TrimRight(line, "\r\n")
		f := strings.Split(row, "\t")
		if len(f) != 8 {
			t.Fatal(row)
		}
		if f[6] != "unscored" {
			continue
		}
		key := strings.Join(f[:7], "\t")
		if _, ok := pending[key]; ok {
			t.Fatal("duplicate observation", row)
		}
		pending[key] = f[7]
		sets[f[1]] = true
	}
	if len(pending) != 139 {
		t.Fatal("unexpected unscored inventory", len(pending))
	}
	counts := map[string]int{}
	for _, ref := range slices.Sorted(maps.Keys(sets)) {
		var catalog set
		if err := s.readXML(ref, &catalog); err != nil {
			t.Fatal(err)
		}
		for _, g := range catalog.Groups {
			if !needsProbe(catalog, g) {
				continue
			}
			var results [2][]observation
			for i, v := range []string{"1.0", edition11} {
				if catalog.includes(g, v) {
					s.runGroup(t.Context(), ref, g, v, func(o observation) { results[i] = append(results[i], o) })
				}
			}
			for i, rows := range results {
				for j, o := range rows {
					if o.status != "unscored" {
						continue
					}
					// Count the catalog independently of which subtests -run selects.
					row := probeRow(o)
					want, ok := pending[row]
					if !ok {
						t.Fatal("unexpected observation", row)
					}
					delete(pending, row)
					reason := exclusionCategory(t, g, o, results[1-i], j)
					counts[reason]++
					t.Run(o.edition+"/"+o.entry.Name+"/"+g.Schema.Name, func(t *testing.T) {
						probe := unscoredProbe(t, o, rows[0])
						if probe != want {
							t.Fatalf("%s: got %s, want %s", row, probe, want)
						}
						switch reason {
						case "unicode":
							checkUnicodeProbe(t, s, g, o, probe)
						case "indeterminate":
							checkIndeterminate(t, s, o)
						}
					})
				}
			}
		}
	}
	for row := range pending {
		t.Error("missing observation", row)
	}
	want := map[string]int{"unicode": 16, "indeterminate": 30, "conflict": 12, "unscored": 2, "ok": 77, "FAIL": 2}
	if !maps.Equal(counts, want) {
		t.Fatal(counts)
	}
}

func probeRow(o observation) string {
	want := o.want
	if want == "" {
		want = "-"
	}
	return strings.Join([]string{o.edition, o.ref, o.entry.Name, want, o.href, o.reason, o.status}, "\t")
}

func exclusionCategory(t *testing.T, g group, o observation, other []observation, j int) string {
	t.Helper()
	if o.want == "" && o.entry.expected("Unicode_4.0.0") != "" {
		return "unicode"
	}
	if strings.HasPrefix(o.reason, "indeterminate") {
		if o.want != "indeterminate" {
			t.Fatal(o.want)
		}
		return "indeterminate"
	}
	// The edc group requires 1.1 but all twelve instance tests require 1.0.
	if len(other) == 0 {
		if g.Version != edition11 || o.entry.Version != "1.0" || len(g.Schema.Schemas) != 1 || g.Schema.Schemas[0].Href != "../wgData/sg/edc.xsd" {
			t.Fatal("unexpected edition conflict", o)
		}
		return "conflict"
	}
	if j >= len(other) || other[j].href != o.href || other[j].entry.Name != o.entry.Name {
		t.Fatal("edition group mismatch", o)
	}
	peer := other[j]
	switch peer.status {
	case "ok":
		return peer.status
	case "FAIL":
		if peer.edition != "1.0" || (peer.entry.Name != "attP031.i" && peer.entry.Name != "e1bis.xml") {
			t.Fatal(peer)
		}
	case "unscored":
		if peer.want != "indeterminate" || peer.entry.Version != peer.edition {
			t.Fatal(peer)
		}
	default:
		t.Fatal(peer)
	}
	return peer.status
}

func checkIndeterminate(t *testing.T, s suite, o observation) {
	t.Helper()
	var before, after string
	switch o.entry.Name {
	case "addB064", "addD003":
		if o.err == nil || !strings.Contains(o.err.Error(), "}anyType'") {
			t.Fatal(o.err)
		}
		before, after = `name="anyType"`, `name="reviewType"`
	case "elemZ031":
		before, after = "79228162514264337593543950335", "2"
	default:
		return
	}
	file := path.Join("xsdtests", path.Dir(o.ref), o.href)
	raw := bytes.ReplaceAll(reviewBytes(t, s, file), []byte(before), []byte(after))
	_, err := xsd.Compile(t.Context(), residualDocument(t, file, raw), s.options(file, o.edition, false))
	if o.entry.Name == "elemZ031" {
		checkValidity(t, err, xsd.ErrSchema, true)
		return
	}
	// Renaming anyType exposes the next built-in type collision.
	checkValidity(t, err, xsd.ErrSchema, false)
	if !strings.Contains(err.Error(), "}string'") {
		t.Fatal(err)
	}
}

func needsProbe(catalog set, g group) bool {
	for _, v := range []string{"1.0", edition11} {
		if !catalog.includes(g, v) {
			continue
		}
		if g.Schema.Name != "" && g.Schema.unscored(v, g.Schema.expected(v)) != "" {
			return true
		}
		for _, inst := range g.Instances {
			if inst.unscored(v, inst.expected(v)) != "" {
				return true
			}
		}
	}
	return false
}

func unscoredProbe(t *testing.T, o, principal observation) string {
	t.Helper()
	_, stage, _ := strings.Cut(o.reason, " / ")
	switch stage {
	case "input":
		if !errors.Is(o.err, fs.ErrNotExist) {
			t.Fatal(o.err)
		}
		return "input"
	case "skip":
		if o.err != nil || len(principal.entry.Schemas) == 0 {
			t.Fatal("unexpected block", o)
		}
		checkValidity(t, principal.err, xsd.ErrSchema, false)
		return "blocked"
	case "":
		if o.err == nil {
			return "valid"
		}
		kind := xsd.ErrValidation
		if len(o.entry.Schemas) > 0 {
			kind = xsd.ErrSchema
		}
		checkValidity(t, o.err, kind, false)
		return "invalid"
	default:
		t.Fatal("unexpected assessment stage", stage)
	}
	return ""
}

func checkUnicodeProbe(t *testing.T, s suite, g group, o observation, probe string) {
	t.Helper()
	early, late := o.entry.expected("Unicode_4.0.0"), o.entry.expected("Unicode_6.0.0")
	if early == late || o.want != "" || (o.edition == "1.0" && probe != early) || (o.edition == edition11 && probe != late) {
		t.Fatal(early, late, probe)
	}
	// The two labels are Unicode versions, never defaults for XSD editions.
	// Replace the disputed characters with stable digit and punctuation controls.
	file := path.Join("xsdtests", path.Dir(o.ref), o.href)
	principal := path.Join("xsdtests", path.Dir(o.ref), g.Schema.Schemas[0].Href)
	schema, err := xsd.Compile(t.Context(), residualDocument(t, principal, reviewBytes(t, s, principal)), s.options(principal, o.edition, false))
	if err != nil {
		t.Fatal(err)
	}
	raw := reviewBytes(t, s, file)
	chars := regexp.MustCompile(`&#x(?:136[9A-F]|137[01]|0BE6|023F);`)
	count := 1
	if o.entry.Name == "reZ004v.v" {
		count = 9
	}
	if len(chars.FindAll(raw, -1)) != count {
		t.Fatal("unexpected character references", file)
	}
	for _, sub := range []string{"0", "!"} {
		edited := chars.ReplaceAll(raw, []byte(sub))
		_, err = schema.Validate(t.Context(), residualDocument(t, file, edited))
		checkValidity(t, err, xsd.ErrValidation, (sub == "0") != strings.HasPrefix(o.entry.Name, "reT"))
	}
}
