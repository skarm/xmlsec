//go:build interop

package transform_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestCompareSaxonStreamableForwardSelection(t *testing.T) {
	t.Run("forward-selection", testSaxonStreamableForwardSelection)
}

func testSaxonStreamableForwardSelection(t *testing.T) {
	classpath, java := saxonRuntime(t)
	const input = `<f:feed xmlns:f="urn:feed"><f:row label="r"><f:n>x</f:n></f:row><f:row label="s"><f:n>y</f:n><f:n>z</f:n></f:row></f:feed>`

	directory := t.TempDir()
	stylePath, inputPath := filepath.Join(directory, "stream.xsl"), filepath.Join(directory, "input.xml")
	if err := os.WriteFile(stylePath, []byte(forwardStreamStylesheet), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(inputPath, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}

	// Saxon HE executes the same stylesheet in grounded mode.
	expected, err := exec.CommandContext(t.Context(), java, "-cp", classpath, "net.sf.saxon.Transform", "-xsl:"+stylePath, "-s:"+inputPath).Output()
	if err != nil {
		t.Fatal(err)
	}

	sheet, err := engine(t, transform.Config{}).CompileStreamableXSLT(t.Context(), []byte(forwardStreamStylesheet), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if _, err := sheet.Write(t.Context(), &out, strings.NewReader(input), transform.StreamableOptions{}); err != nil || !bytes.Equal(out.Bytes(), expected) {
		t.Fatalf("streamed = %q, %v; Saxon grounded = %q", out.Bytes(), err, expected)
	}
}
