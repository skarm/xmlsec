//go:build interop

package transform_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

// Saxon-HE executes the same stylesheet in memory. StAX independently
// computes the result with a forward cursor and a single group accumulator.
func TestStreamHostsSaxonStAX(t *testing.T) {
	cp, java := saxonRuntime(t)
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	input, want := streamRows()
	malformed := input + "<tail/>"
	unsorted := strings.Replace(input, `k="180"`, `k="0"`, 1)
	src := write("input.xml", input)
	out, err := exec.CommandContext(t.Context(), java, "testdata/StreamGroups.java", src, write("malformed.xml", malformed), write("unsorted.xml", unsorted)).CombinedOutput()
	if err != nil {
		t.Fatalf("StAX: %v\n%s", err, out)
	}
	rows := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(rows) != 3 || rows[0] != want || !strings.HasSuffix(rows[1], "invalid") || !strings.HasSuffix(rows[2], "unsorted") {
		t.Fatalf("StAX output %q", out)
	}
	for host, style := range streamHosts() {
		t.Run(host, func(t *testing.T) {
			write("input.xml", input)
			entry := "-it:start"
			if host == "principal" {
				entry = "-s:" + src
			}
			args := []string{"-cp", cp, "net.sf.saxon.Transform", "-xsl:" + write("style.xsl", style), entry}
			peer, err := exec.CommandContext(t.Context(), java, args...).Output()
			if err != nil {
				t.Fatalf("Saxon: %v", err)
			}
			got, err := runStreamHost(t, host, style, input)
			if err != nil || got != rows[0] || got != string(peer) {
				t.Fatalf("streamed %q, %v, Saxon %q", got, err, peer)
			}
			if got, err = runStreamHost(t, host, style, malformed); err == nil || got != "" {
				t.Fatal("malformed tail accepted")
			}
			if host == "merge" {
				write("input.xml", unsorted)
				failure, peerErr := exec.CommandContext(t.Context(), java, args...).CombinedOutput()
				_, err = runStreamHost(t, host, style, unsorted)
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTDE2220" || peerErr == nil || !bytes.Contains(failure, []byte("XTDE2220")) {
					t.Fatalf("late key inversion: %v, Saxon %v %s", err, peerErr, failure)
				}
			}
		})
	}
}
