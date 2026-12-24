//go:build interop

package xades_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRenewedManifestDigestsJDK(t *testing.T) {
	filtered, signer := signedPrograms(t)
	opc, cert := signedRelationships(t)
	raw, leaf, _, data := renewalFixture(t)
	dir := t.TempDir()
	for file, contents := range map[string][]byte{"programs.xml": filtered, "programs.der": signer, "rels.xml": []byte(relationshipsXML), "opc.xml": opc, "opc.der": cert, "sig.xml": raw, "legacy.xml": legacyRenewalXML(raw, "3"), "wrong.xml": legacyRenewalXML(raw, "4"), "leaf.der": leaf, "one": []byte(data["urn:one"]), "two": []byte(data["urn:two"])} {
		if err := os.WriteFile(filepath.Join(dir, file), contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	exports := []string{"--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security=ALL-UNNAMED", "--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security.c14n=ALL-UNNAMED"}
	if out, err := exec.CommandContext(t.Context(), "javac", append(exports, "-d", dir, "testdata/BaselineProperties.java", "testdata/RenewedDigests.java")...).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", append(exports, "-cp", dir, "RenewedDigests", dir)...).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
}
