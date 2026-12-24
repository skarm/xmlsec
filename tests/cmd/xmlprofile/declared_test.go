package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/xsd"
)

const declaredSchema = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
	<xs:element name="doc"><xs:complexType mixed="true"><xs:sequence>
		<xs:element name="e" minOccurs="0"><xs:complexType mixed="true"/></xs:element>
	</xs:sequence></xs:complexType></xs:element></xs:schema>`

// The attMd catalog has no schema for doc. Supplying only the element
// declarations lets us isolate each disputed attribute, including the
// nested case hidden by the two errors on doc in fixture 11.
func declaredCases(t *testing.T, s suite, test func(string, []byte, bool)) {
	t.Helper()
	attr := regexp.MustCompile(` xsi:[a-zA-Z]+="[^"]*"`)
	for index, count := range []int{1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 3} {
		file := fmt.Sprintf("test108565_%d.xml", index+1)
		raw := reviewBytes(t, s, "xsdtests/msData/attribute/"+file)
		if bytes.Contains(raw, []byte("<!DOCTYPE")) {
			t.Fatal("unexpected DTD in attMd", file)
		}
		clean := attr.ReplaceAll(raw, nil)
		test(file, raw, false)
		test("clean-"+file, clean, true)
		all := attr.FindAllIndex(raw, -1)
		if len(all) != count {
			t.Fatal("unexpected attMd attribute count", file, len(all))
		}
		if len(all) > 1 {
			for j, idx := range all {
				one := bytes.Join([][]byte{attr.ReplaceAll(raw[:idx[0]], nil), raw[idx[0]:idx[1]], attr.ReplaceAll(raw[idx[1]:], nil)}, nil)
				test(fmt.Sprintf("%d-%s", j, file), one, false)
			}
		}
	}
}

func TestXSDDeclaredAttributes(t *testing.T) {
	s := reviewSuite(t)
	for _, v := range []string{"1.0", edition11} {
		schema, err := xsd.Compile(t.Context(), residualDocument(t, "doc.xsd", []byte(declaredSchema)), s.options("doc.xsd", v, false))
		if err != nil {
			t.Fatal(err)
		}
		declaredCases(t, s, func(file string, b []byte, valid bool) {
			t.Run(v+"/"+file, func(t *testing.T) {
				_, err := schema.Validate(t.Context(), residualDocument(t, file, b))
				checkValidity(t, err, xsd.ErrValidation, valid)
				if !valid && !strings.Contains(err.Error(), "not allowed") {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestXSDDeclaredAttributesXerces(t *testing.T) {
	s := reviewSuite(t)
	cp := os.Getenv("XMLSEC_XERCES_CLASSPATH")
	if cp == "" {
		t.Skip("set XMLSEC_XERCES_CLASSPATH to the Xerces XSD 1.1 classpath")
	}
	dir := t.TempDir()
	write := func(file string, raw []byte) {
		if err := os.WriteFile(filepath.Join(dir, file), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("doc.xsd", []byte(declaredSchema))
	var cases, want strings.Builder
	for _, v := range []string{"1.0", edition11} {
		declaredCases(t, s, func(file string, b []byte, valid bool) {
			if v == "1.0" {
				write(file, b)
				fmt.Fprintln(&cases, file)
			}
			result := "invalid"
			if valid {
				result = "valid"
			}
			fmt.Fprintln(&want, v, file, result)
		})
	}
	write("cases", []byte(cases.String()))
	cmd := exec.CommandContext(t.Context(), "java", "-cp", cp, "testdata/DeclaredAttributes.java", dir)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil || strings.ReplaceAll(string(out), "\r\n", "\n") != want.String() {
		t.Fatalf("Xerces %v: %s\n%s", err, stderr.String(), out)
	}
}
