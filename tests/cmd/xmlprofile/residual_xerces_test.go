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
	var categories int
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
		control := "-"
		if row[5] == row[9] && row[10] == "validation" && strings.HasPrefix(instance.Name, "reJ") {
			control = "category"
			categories++
		}
		fmt.Fprintln(&input, key, row[1], instance.Name != "", control)
		fmt.Fprintln(&want, key, row[9], row[10])
	})
	if categories != 14 {
		t.Fatalf("expected 14 category comparisons, got %d", categories)
	}
	if t.Failed() {
		return
	}
	residualPeerControls(t, s, dir, &input, &want)
	checkXercesResults(t, cp, dir, &input, &want)
}

func checkXercesResults(t *testing.T, cp, dir string, input, want *strings.Builder) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "java", "-cp", cp, "testdata/ResidualCases.java", dir)
	cmd.Stdin = strings.NewReader(input.String())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil || strings.ReplaceAll(string(out), "\r\n", "\n") != want.String() {
		t.Fatalf("Xerces %v: %s\n%s\nwant %s", err, stderr.String(), out, want.String())
	}
}

// Isolate the other four disagreements with the publisher and Xerces.
// These synthetic controls are separate from the scored catalog copies.
func residualPeerControls(t *testing.T, s suite, dir string, input, want *strings.Builder) {
	t.Helper()
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">`
	const tail = `</xs:schema>`
	const month = head + `<xs:element name="m" type="xs:gMonth"/>` + tail
	const hint = head + `<xs:element name="root"/>` + tail
	const start = `<root xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:f="foo"><f:a xsi:schemaLocation="foo a.xsd"/>`
	const notation = head + `<xs:notation name="jpeg" public="image/jpeg"/>
        <xs:simpleType name="no"><xs:union memberTypes="xs:NOTATION"/></xs:simpleType>
        <xs:element name="n" type="no"/>` + tail
	for _, tc := range []struct {
		key, version, principal, instance, peer string
		goValid                                 bool
	}{
		{"month", edition11, month, "<m>--03--</m>", "valid", false},
		{"offset", edition11, month, "<m>--05---05:00</m>", "valid", false},
		{"current", edition11, month, "<m>--05-05:00</m>", "valid", true},
		{"range", edition11, month, "<m>--13--</m>", "invalid", false},
		{"same", "1.0", hint, start + `<c xsi:schemaLocation="foo a.xsd"/></root>`, "valid", false},
		{"changed", "1.0", hint, start + `<c xsi:schemaLocation="foo b.xsd"/></root>`, "valid", false},
		{"early", "1.0", hint, start + `<c/></root>`, "valid", true},
		{"notation", edition11, notation, "<n>jpeg</n>", "invalid", false},
	} {
		file := tc.key + ".xsd"
		schema, err := xsd.Compile(t.Context(), residualDocument(t, file, []byte(tc.principal)), s.options(file, tc.version, false))
		if tc.key == "notation" {
			checkValidity(t, err, xsd.ErrSchema, false)
		} else {
			checkValidity(t, err, xsd.ErrSchema, true)
			_, err = schema.Validate(t.Context(), residualDocument(t, tc.key+".xml", []byte(tc.instance)))
			checkValidity(t, err, xsd.ErrValidation, tc.goValid)
		}
		for ext, raw := range map[string]string{".xsd": tc.principal, ".xml": tc.instance} {
			if err := os.WriteFile(filepath.Join(dir, tc.key+ext), []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		fmt.Fprintln(input, tc.key, tc.version, true, "-")
		fmt.Fprintln(want, tc.key, tc.peer, "validation")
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

// These controls are independent of publisher scores. A QName-valued
// attribute uses the default namespace even if its own name is unqualified.
func TestXSDQNameValuesXerces(t *testing.T) {
	cp := os.Getenv("XMLSEC_XERCES_CLASSPATH")
	if cp == "" {
		t.Skip("set XMLSEC_XERCES_CLASSPATH to the Xerces XSD 1.1 classpath")
	}
	const source = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:q" xmlns:t="urn:q">
 <xs:element name="fixed" type="xs:QName" fixed="t:blue"/>
 <xs:element name="empty" type="xs:QName" fixed="blue"/>
 <xs:element name="enum"><xs:simpleType><xs:restriction base="xs:QName">
 <xs:enumeration xmlns="urn:q" value="blue"/></xs:restriction></xs:simpleType></xs:element>
 <xs:element name="attr"><xs:complexType><xs:attribute name="a" type="xs:QName" fixed="t:blue"/></xs:complexType></xs:element>
 <xs:element name="unique"><xs:complexType><xs:sequence>
 <xs:element name="v" type="xs:QName" maxOccurs="unbounded" form="qualified" xmlns="urn:q" default="blue"/>
 </xs:sequence></xs:complexType><xs:unique name="u"><xs:selector xpath="t:v"/><xs:field xpath="."/></xs:unique></xs:element>
 </xs:schema>`
	dir := t.TempDir()
	var input, want strings.Builder
	for _, edition := range []string{"1.0", edition11} {
		version := xsd.Version10
		if edition == edition11 {
			version = xsd.Version11
		}
		schema, err := xsd.Compile(t.Context(), residualDocument(t, "names.xsd", []byte(source)), xsd.CompileOptions{Version: version})
		if err != nil {
			t.Fatal(err)
		}
		for i, ns := range []string{"urn:q", "urn:other", ""} {
			match := ns == "urn:q"
			for _, tc := range []struct {
				name, instance string
				valid          bool
			}{
				{"fixed", `<t:fixed @>blue</t:fixed>`, match},
				{"empty", `<t:empty @>blue</t:empty>`, ns == ""},
				{"enum", `<t:enum @>blue</t:enum>`, match},
				{"attr", `<t:attr @ a="blue"/>`, match},
				{"unique", `<t:unique @><t:v>blue</t:v><t:v>t:blue</t:v></t:unique>`, !match},
				{"default", `<t:unique @><t:v/><t:v>blue</t:v></t:unique>`, !match},
			} {
				key := fmt.Sprintf("%s%d", tc.name, i)
				raw := strings.Replace(tc.instance, "@", `xmlns:t="urn:q" xmlns="`+ns+`"`, 1)
				_, err := schema.Validate(t.Context(), residualDocument(t, key+".xml", []byte(raw)))
				checkValidity(t, err, xsd.ErrValidation, tc.valid)
				for ext, data := range map[string]string{".xsd": source, ".xml": raw} {
					if err := os.WriteFile(filepath.Join(dir, key+ext), []byte(data), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				verdict := "invalid"
				if tc.valid {
					verdict = "valid"
				}
				fmt.Fprintln(&input, key, edition, true, "-")
				fmt.Fprintln(&want, key, verdict, "validation")
			}
		}
	}
	checkXercesResults(t, cp, dir, &input, &want)
}
