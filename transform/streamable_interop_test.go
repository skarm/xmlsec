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
	const input = `<f:feed xmlns:f="urn:feed"><f:row label="r"><f:n>x</f:n></f:row><f:row label="s"><f:n>y</f:n><f:n>z</f:n></f:row></f:feed>`

	compareSaxonForwardSelection(t, forwardStreamStylesheet, input)
}

func TestCompareSaxonStreamableBooleanPredicates(t *testing.T) {
	const selectRows = "/f:feed/f:row[empty(@f:kind) or (exists(@label) and 'yes' ne @f:kind) or not(@label)]"
	compareSaxonForwardSelection(t, strings.Replace(forwardStreamStylesheet, "/f:feed/f:row", selectRows, 1), compoundStreamInput)
}

func compareSaxonForwardSelection(t *testing.T, stylesheet, input string) {
	t.Helper()
	classpath, java := saxonRuntime(t)
	directory := t.TempDir()
	stylePath, inputPath := filepath.Join(directory, "stream.xsl"), filepath.Join(directory, "input.xml")
	if err := os.WriteFile(stylePath, []byte(stylesheet), 0o600); err != nil {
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

	sheet, err := engine(t, transform.Config{}).CompileStreamableXSLT(t.Context(), []byte(stylesheet), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if _, err := sheet.Write(t.Context(), &out, strings.NewReader(input), transform.StreamableOptions{}); err != nil || !bytes.Equal(out.Bytes(), expected) {
		t.Fatalf("streamed = %q, %v; Saxon grounded = %q", out.Bytes(), err, expected)
	}
}

func TestCompareSaxonStreamableSiblingFocus(t *testing.T) {
	compareSaxonForwardSelection(t, indexedStylesheet(), groupedStreamInput)
	compareSaxonForwardSelection(t, groupedStylesheet("[@label][position() ge 2][1]"), groupedStreamInput)
}

func TestCompareSaxonStreamablePrefixChains(t *testing.T) {
	for _, selection := range []string{
		selectedPrefix + "[2]",
		"/f:feed/f:batch[position() = 2 to 3]/f:g[@open='1'][position() mod 2 = 0]/f:row[1]",
		"copy-of(" + selectedPrefix + ")[last()]",
		"copy-of(" + selectedPrefix + ")[position() = last()-2 to last()-1]",
		"copy-of(" + selectedPrefix + ")[last()-2 to last() = position()]",
		"copy-of(" + selectedPrefix + ")[position() = last() to last()-1]",
		"copy-of(" + selectedPrefix + ")[position() != last()-1 to last()]",
		"copy-of(" + selectedPrefix + ")[position() > last()-2 to last()-1]",
		"copy-of(" + selectedPrefix + ")[last()-position() le 1]",
		"copy-of(" + selectedPrefix + ")[1 lt last()-position()]",
		"copy-of(" + selectedPrefix + ")[last()-position() = 1 to 2]",
		"copy-of(" + selectedPrefix + ")[last()-position() eq 0 or position() eq 1]",
		"copy-of(" + selectedPrefix + ")[last()-position() eq 1][last()]",
		"copy-of(" + selectedPrefix + ")[position() eq 1 or position() eq last()]",
		"copy-of(" + selectedPrefix + ")[position() ne last() and @label!='b']",
		"copy-of(" + selectedPrefix + ")[position() ge last()-2 and position() mod 2 = 0]",
		"copy-of(" + selectedPrefix + ")[not(position() eq last() or last()-2 eq position())]",
		"copy-of(" + selectedPrefix + ")[position() ge last()-7 and position() lt last()-1]",
		"copy-of(" + selectedPrefix + ")[position() eq last() or @label='a'][last()-1]",
		"copy-of(" + selectedPrefix + ")[position() eq last() or @label='a'][position() eq 2 and position() eq last()]",
		"copy-of(" + selectedPrefix + ")[@label!='b'][position() eq 2 or position() eq last()]",
		"copy-of(" + selectedPrefix + ")[last()-2]",
		"copy-of(" + selectedPrefix + ")[position() ge last()-4][position() le last()-1][last()]",
		"copy-of(" + selectedPrefix + ")[position() ge last()-2][position() ne 2][last()]",
		"copy-of(" + selectedPrefix + ")[position() mod 2 = 0 to 0][last()-1]",
		"copy-of(" + selectedPrefix + ")[position() ne last()-2][position() ge 2][1]",
		"copy-of(" + selectedPrefix + ")[last()-2 lt position()]",
		"copy-of(" + selectedPrefix + ")[position() != 1 to 2][2]",
		"copy-of(" + selectedPrefix + ")[position() ne last()]",
	} {
		compareSaxonForwardSelection(t, focusStyle(selection), nestedStreamInput)
	}
}
