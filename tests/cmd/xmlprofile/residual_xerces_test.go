package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xsd"
)

// Replay the peer column independently of the Go verdict and publisher score.
// Pass bytes only, without the catalog directory or network access.
func TestXSDResidualXerces(t *testing.T) {
	s := reviewSuite(t)
	cp := os.Getenv("XMLSEC_XERCES_CLASSPATH")
	if cp == "" {
		t.Skip("set XMLSEC_XERCES_CLASSPATH to the Xerces XSD 1.1 classpath")
	}
	dir := t.TempDir()
	var input, want strings.Builder
	residualCases(t, s, func(t *testing.T, g group, instance test, row []string) {
		file := path.Join("xsdtests", path.Dir(row[2]), row[4])
		key := row[0]
		if key == "" || strings.Trim(key, "0123456789") != "" {
			t.Fatal("bad row number", key)
		}
		copyInput := func(source, ext string) {
			data := reviewBytes(t, s, source)
			if bytes.Contains(data, []byte("<!DOCTYPE")) {
				t.Fatal("unexpected DTD", source)
			}
			if err := os.WriteFile(filepath.Join(dir, key+ext), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		schema := file
		if instance.Name != "" {
			copyInput(file, ".xml")
			switch len(g.Schema.Schemas) {
			case 1:
				schema = path.Join("xsdtests", path.Dir(row[2]), g.Schema.Schemas[0].Href)
			case 0:
				// These Additional groups have only an instance with a root hint.
				root := residualDocument(t, file, reviewBytes(t, s, file)).Root()
				loc, ok := root.Attribute(document.Name{Space: xsd.InstanceNamespace, Local: "noNamespaceSchemaLocation"})
				if !ok {
					pairs, _ := root.Attribute(document.Name{Space: xsd.InstanceNamespace, Local: schemaHint})
					fields := strings.Fields(pairs)
					if len(fields) != 2 {
						t.Fatal("expected one root hint", file)
					}
					loc = fields[1]
				}
				if path.Base(loc) != loc || !strings.HasSuffix(loc, ".xsd") {
					t.Fatal("unexpected hint", loc)
				}
				schema = path.Join(path.Dir(file), loc)
			default:
				t.Fatal("expected one principal schema", file)
			}
		}
		copyInput(schema, ".xsd")
		if path.Base(schema) == "s3_10_6ii02.xsd" {
			for _, name := range []string{"s3_10_6ii02b.xsd", "s3_10_6ii02c.xsd"} {
				copyInput(path.Join(path.Dir(schema), name), "-"+name)
			}
		}
		fmt.Fprintln(&input, key, row[1], instance.Name != "")
		fmt.Fprintln(&want, key, row[9], row[10])
	})
	if t.Failed() {
		return
	}
	cmd := exec.CommandContext(t.Context(), "java", "-cp", cp, "testdata/ResidualCases.java", dir)
	cmd.Stdin = strings.NewReader(input.String())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil || strings.ReplaceAll(string(out), "\r\n", "\n") != want.String() {
		t.Fatalf("Xerces %v: %s\n%s\nwant %s", err, stderr.String(), out, want.String())
	}
}
