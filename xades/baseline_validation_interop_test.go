//go:build interop

package xades_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/xades"
)

func TestValidationDataJDK(t *testing.T) {
	c := testcert.New(t)
	m := xades.ValidationMaterial{Certificates: [][]byte{c.TSA.Raw}, CRLs: [][]byte{testcert.CRL(t, c)}}
	dir := t.TempDir()
	write := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	paths, parent, counter := pathValues(t)
	write("paths.xml", paths)
	write("parent.der", parent.Leaf.Raw)
	write("counter.der", counter.Leaf.Raw)
	write("parent-ca.der", parent.Root.Raw)
	write("counter-ca.der", counter.Root.Raw)
	levels, chain := baselineLevels(t)
	write("levels.der", chain.Leaf.Raw)
	for i, raw := range levels {
		write("level"+strconv.Itoa(i)+".xml", raw)
	}
	before, after, old := legacyAugmented(t)
	write("legacy-before.xml", before)
	write("legacy-after.xml", after)
	write("legacy.der", old.Leaf.Raw)
	write("legacy-root.der", old.Root.Raw)
	rev, signer, aa, verify := revRefsFixture(t)
	write("refs.xml", rev)
	write("refs.der", signer.Leaf.Raw)
	write("Complete.der", signer.Root.Raw)
	write("Attribute.der", aa.Root.Raw)
	write("Complete.ocsp", verify.RevocationReferences.Complete.OCSPResponses[0])
	write("Attribute.ocsp", verify.RevocationReferences.Attribute.OCSPResponses[0])
	signed, leaf, authority, _ := attributeFixture(t)
	write("assertion.xml", signed)
	write("leaf.der", leaf)
	write("authority.der", authority.Root.Raw)
	write("root.der", c.Root.Raw)
	write("signer.der", c.Leaf.Raw)
	write("signer.xml", signerMaterialFixture(t, c, false))
	write("supplement.xml", signerMaterialFixture(t, c, true))
	write("tsa.der", c.TSA.Raw)
	for _, tc := range []struct{ name, uri, before string }{
		{"any", "", ""}, {"signed", "#data", ""}, {"adjacent", "", signatureStamp}, {"conflict", "#data", signatureStamp}, {"ignored", "#missing", ""}, {"external", "adjacent.xml#sig", ""},
	} {
		doc, _ := validationFixture(t, m, tc.name != "any", tc.uri, tc.before)
		raw, err := doc.XML(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		write(tc.name+".xml", raw)
	}
	if out, err := exec.CommandContext(t.Context(), "java", "testdata/BaselineValidation.java", dir).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
}
