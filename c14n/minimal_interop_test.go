//go:build interop

package c14n_test

import (
	"bytes"
	"encoding/base64"
	"os/exec"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
)

func TestMinimalJDK(t *testing.T) {
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip(err)
	}
	var input, want strings.Builder
	for _, data := range append(minimalInputs(), []byte(minimalBody), []byte(`<?xml-stylesheet encoding='UTF-8'?><e/>`)) {
		input.WriteString(base64.StdEncoding.EncodeToString(data) + "\n")
		var out bytes.Buffer
		if err := c14n.WriteMinimal(t.Context(), &out, bytes.NewReader(data), document.Limits{}, 0); err != nil {
			t.Fatal(err)
		}
		want.WriteString(base64.StdEncoding.EncodeToString(out.Bytes()) + "\n")
	}
	cmd := exec.CommandContext(t.Context(), java, "testdata/MinimalCanonicalization.java")
	cmd.Stdin = strings.NewReader(input.String())
	got, err := cmd.CombinedOutput()
	if err != nil || string(got) != want.String() {
		t.Fatalf("%v: %s, expected %s", err, got, want.String())
	}
}
