//go:build interop

package c14n_test

import (
	"bytes"
	"encoding/base64"
	"os/exec"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
)

func TestXML11CanonicalizationJDK(t *testing.T) {
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip(err)
	}
	algorithms := xml11Algorithms()
	args := make([]string, 0, 3+len(algorithms))
	args = append(args,
		"--add-exports=java.xml.crypto/com.sun.org.apache.xml.internal.security=ALL-UNNAMED",
		"--add-exports=java.xml.crypto/com.sun.org.apache.xml.internal.security.c14n=ALL-UNNAMED",
		"testdata/XML11Canonicalization.java",
	)
	cmd := exec.CommandContext(t.Context(), java, append(args, algorithms...)...)
	var input, want strings.Builder
	for _, tc := range xml11Inputs() {
		input.WriteString(base64.StdEncoding.EncodeToString([]byte(tc.source)) + "\n")
		for _, alg := range algorithms {
			var out bytes.Buffer
			opt := c14n.OctetOptions{Options: c14n.Options{AllowXML11: true, Algorithm: alg}}
			if err := c14n.WriteOctets(t.Context(), &out, strings.NewReader(tc.source), opt); err != nil {
				t.Fatal(err)
			}
			want.WriteString(base64.StdEncoding.EncodeToString(out.Bytes()) + "\n")
		}
	}
	cmd.Stdin = strings.NewReader(input.String())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	got, err := cmd.Output()
	if err != nil || strings.ReplaceAll(string(got), "\r\n", "\n") != want.String() {
		t.Fatalf("JDK %v %s\n%s\nwant %s", err, stderr.String(), got, want.String())
	}
}
