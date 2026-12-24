//go:build interop

package xades_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/xades"
)

func TestOtherTimestampJDK(t *testing.T) {
	dir := t.TempDir()
	stamp := explicitXMLTokens(t)
	if err := xades.CheckTimestampImprints(t.Context(), stamp, xades.TimestampInputs{Includes: xades.IncludeOptions{IDRules: timestampIDs()}, XMLImprint: applicationImprint}); err != nil {
		t.Fatal(err)
	}
	source, _ := tree.Unwrap(stamp)
	raw, err := source.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "explicit.xml"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for i, method := range baselineMethods() {
		signed, result, err := signatureTimestampFixture(t, method, exampleXMLToken)
		if err != nil {
			t.Fatal(err)
		}
		stamp := result.UnsignedSignatureProperties()[0]
		var value bytes.Buffer
		if _, err := xades.WriteSignatureTimestampInput(t.Context(), &value, result.Basic().Signature(), stamp, xades.DataTimestampLimits{}); err != nil {
			t.Fatal(err)
		}
		signedXML, err := signed.XML(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		doc, objects := otherTimestamp(t, method)
		raw, err := doc.XML(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if _, err := xades.WriteOtherTimestampInput(t.Context(), &out, doc.Root(), objects, xades.DataTimestampLimits{}); err != nil {
			t.Fatal(err)
		}
		for ext, data := range map[string][]byte{".xml": raw, ".bin": out.Bytes(), ".signed.xml": signedXML, ".value": value.Bytes()} {
			if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)+ext), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if out, err := exec.CommandContext(t.Context(), "java", "testdata/OtherTimestamp.java", dir).CombinedOutput(); err != nil {
		t.Fatalf("JDK other timestamp: %v\n%s", err, out)
	}
}
