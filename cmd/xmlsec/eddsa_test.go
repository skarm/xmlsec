package main

import (
	"bytes"
	"crypto/fips140"
	"path/filepath"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/internal/testutil"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestExplicitEdDSASignatureMethods(t *testing.T) {
	t.Parallel()

	const rootName = "invoice"
	input := []byte(`<invoice ID="i">payment</invoice>`)
	for _, test := range []struct {
		keyAlgorithm string
		method       string
		context      string
	}{
		{keyAlgorithm: "ed25519", method: xmldsig.Ed25519ctx, context: "invoice signature"},
		{keyAlgorithm: "ed448", method: xmldsig.Ed448},
		{keyAlgorithm: "ed448", method: xmldsig.Ed448ph},
	} {
		t.Run(test.method, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			private := filepath.Join(dir, "private.pem")
			public := filepath.Join(dir, "public.pem")
			if fips140.Enabled() && test.keyAlgorithm == "ed448" {
				rejectCLI(t, nil, "key", "generate", "-algorithm", test.keyAlgorithm, "-out", private)
				return
			}

			cli(t, nil, "key", "generate", "-algorithm", test.keyAlgorithm, "-out", private)
			cli(t, nil, "key", "public", "-in", private, "-out", public)

			sign := []string{"signature", "sign", "-key", private, "-method", test.method, "-allowed-methods", test.method}
			verify := []string{"signature", "verify", "-key", public, "-root-local", rootName, "-allowed-methods", test.method}
			if test.context != "" {
				rejectCLI(t, input, sign...)
				sign = append(sign, "-ed25519-context", test.context)
				verify = append(verify, "-ed25519-context", test.context)
			}

			if fips140.Enabled() {
				rejectCLI(t, input, sign...)
				return
			}

			signed := cli(t, input, sign...)
			if !bytes.Contains(signed, []byte(test.method)) {
				t.Fatalf("signed XML did not contain %s", test.method)
			}

			cli(t, signed, verify...)
			checkEdDSAKeyInfoCLI(t, dir, private, public, test.method, test.context)
			if test.context != "" {
				verify[len(verify)-1] = "different application context"
				rejectCLI(t, signed, verify...)
			}
		})
	}
}

func checkEdDSAKeyInfoCLI(t *testing.T, dir, private, public, method, context string) {
	t.Helper()

	keyInfo := testutil.WriteFile(t, dir, "keyinfo.xml", cli(t, nil, "keyinfo", "build", "-key", public))
	content := "keyinfo sample"
	config := testutil.WriteJSON(t, dir, "template.json", templateConfig{
		Method: method, KeyInfoFile: keyInfo,
		References: []xmldsig.ReferenceTemplate{{URI: testObjectURI, Transforms: []reference.Transform{{Algorithm: c14n.Exclusive}}}},
		Objects:    []templateObject{{ID: testObjectID, Text: &content}},
	})
	raw := cli(t, nil, "signature", "build", "-config", config)
	sign := []string{"signature", "sign-template", "-key", private, "-signature-index", "0", "-require-id", testObjectID, "-allowed-methods", method}
	verify := []string{"signature", nameVerifyKeyInfo, "-key", public, "-signature-index", "0", "-expect-uri", testObjectURI, "-require-id", testObjectID, "-allowed-methods", method}
	if context != "" {
		sign = append(sign, "-ed25519-context", context)
		verify = append(verify, "-ed25519-context", context)
	}

	signed := cli(t, raw, sign...)
	cli(t, signed, verify...)
}
