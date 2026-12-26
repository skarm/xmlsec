package main

import (
	"bytes"
	"encoding/base64"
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

// Keep an XML failure distinct from an invalid schema and from a validation
// result. The second input is the actual root hint, never a repaired schema.
func TestXSDInputStagesXerces(t *testing.T) {
	s := reviewSuite(t)
	cp := os.Getenv("XMLSEC_XERCES_CLASSPATH")
	if cp == "" {
		t.Skip("set XMLSEC_XERCES_CLASSPATH to the Xerces XSD 1.1 classpath")
	}
	rows, err := os.ReadFile("../../../docs/xsd-open-cases.tsv")
	if err != nil {
		t.Fatal(err)
	}
	var input, want strings.Builder
	var count int
	for line := range strings.Lines(string(rows)) {
		f := strings.Split(line, "\t")
		if f[0] != "input" {
			continue
		}
		count++
		v, ref, name, href := f[1], f[2], f[3], f[5]
		file := path.Join("xsdtests", path.Dir(ref), href)
		raw := reviewBytes(t, s, file)
		fmt.Fprint(&input, v, " ", base64.StdEncoding.EncodeToString(raw))
		stage := "compile"
		switch name {
		case "Negative":
			stage = "instance-xml"
		case "addB181.i": // embedded schema
		default:
			root := residualDocument(t, file, raw).Root()
			loc, ok := root.Attribute(document.Name{Space: xsd.InstanceNamespace, Local: "noNamespaceSchemaLocation"})
			if pairs, exists := root.Attribute(document.Name{Space: xsd.InstanceNamespace, Local: schemaHint}); exists {
				fields := strings.Fields(pairs)
				if len(fields) != 2 {
					t.Fatal(name, pairs)
				}
				loc, ok = fields[1], true
			}
			if !ok || path.Base(loc) != loc {
				t.Fatal(name, loc)
			}
			hint := reviewBytes(t, s, path.Join(path.Dir(file), loc))
			fmt.Fprint(&input, " ", base64.StdEncoding.EncodeToString(hint))
			if name != "addB120.i" && name != "addB191.v" {
				stage = "hint-xml"
			}
		}
		input.WriteByte('\n')
		fmt.Fprintln(&want, v, stage)
	}
	if count != 20 {
		t.Fatal(count)
	}
	cmd := exec.CommandContext(t.Context(), "java", "-cp", cp, "testdata/InputStages.java")
	cmd.Stdin = strings.NewReader(input.String())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil || strings.ReplaceAll(string(out), "\r\n", "\n") != want.String() {
		t.Fatalf("Xerces %v: %s\n%s\nwant %s", err, stderr.String(), out, want.String())
	}
}
