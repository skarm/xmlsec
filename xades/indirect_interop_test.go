//go:build interop

package xades_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestIndirectPropertiesJDK(t *testing.T) {
	doc, leaf, _ := indirectFixture(t)
	raw, err := doc.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	checkIndirectJDK(t, raw, leaf, []byte(indirectXML))
}

func TestIndirectBaselineJDK(t *testing.T) {
	doc, chain, props := indirectBaseline(t, nil)
	checkIndirectJDK(t, mustXML(t, doc), chain.Leaf.Raw, mustXML(t, props.Document))
}

func checkIndirectJDK(t *testing.T, raw, leaf, other []byte) {
	t.Helper()
	parent, parentKey, child, childKey := detachedCounterFixture(t)
	dir := t.TempDir()
	for file, contents := range map[string][]byte{"sig.xml": raw, "parent.xml": parent, "parent.der": parentKey, "child.xml": child, "child.der": childKey, "leaf.der": leaf, "other.xml": other} {
		if err := os.WriteFile(filepath.Join(dir, file), contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	exports := []string{"--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security=ALL-UNNAMED", "--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security.c14n=ALL-UNNAMED"}
	if out, err := exec.CommandContext(t.Context(), "javac", append(exports, "-d", dir, "testdata/BaselineProperties.java", "testdata/BaselineValidation.java", "testdata/IndirectProperties.java")...).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", append(exports, "-cp", dir, "IndirectProperties", dir)...).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
}
