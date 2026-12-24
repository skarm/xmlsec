//go:build interop

package proxy_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

func TestWebProxyJDK(t *testing.T) {
	t.Parallel()
	exerciseProxy(t, func(t *testing.T, fx proxyFixture, forms ...[]byte) {
		dir := t.TempDir()
		for i, raw := range append(forms, fx.certificates...) {
			if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if out, err := exec.CommandContext(t.Context(), "java", "testdata/ProxyExchange.java", dir).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	})
}
