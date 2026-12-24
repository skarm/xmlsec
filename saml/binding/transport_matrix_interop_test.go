//go:build interop

package binding_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestTransportMatrixJDK(t *testing.T) {
	dir := t.TempDir()
	for label, record := range transportSamples(t) {
		for ext, raw := range map[string][]byte{".http": record.request, ".server": record.serverHello} {
			if err := os.WriteFile(filepath.Join(dir, label+ext), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if out, err := exec.CommandContext(t.Context(), "java", "testdata/TransportMatrix.java", dir).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}
