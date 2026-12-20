package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/resource"
	"github.com/skarm/xmlsec/xsd"
)

// Match original instance tests by set and path. Several Sun tests share
// the name Negative and multiple groups reuse the same instance file.
func TestXSDIncompleteAssessments(t *testing.T) {
	s := reviewSuite(t)
	sets := map[string]set{}
	counts := map[string]int{}
	seen := map[string]bool{}
	for _, register := range []string{"xsd-open-cases.tsv", "xsd-skipped.tsv"} {
		data, err := os.ReadFile("../../../docs/" + register)
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(data)) {
			f := strings.Split(line, "\t")
			if len(f) < 8 {
				t.Fatal(line)
			}
			status := f[6]
			if register == "xsd-open-cases.tsv" {
				status, f = f[0], f[1:]
			}
			if status != "input" && status != "unassessed" && status != "skip" {
				continue
			}
			v, ref, name, want, href := f[0], f[1], f[2], f[3], f[4]
			key := strings.Join([]string{v, ref, name, href}, "/")
			if seen[key] || want != "invalid" || (v != "1.0" && v != edition11) {
				t.Fatal("unexpected observation", key, want)
			}
			seen[key] = true
			counts[status]++
			catalog, ok := sets[ref]
			if !ok {
				if err := s.readXML(ref, &catalog); err != nil {
					t.Fatal(err)
				}
				sets[ref] = catalog
			}
			t.Run(status+"/"+v+"/"+name+"/"+path.Base(href), func(t *testing.T) {
				checkIncompleteInstance(t, s, catalog, status, ref, name, href, v)
			})
		}
	}
	if counts["input"] != 20 || counts["unassessed"] != 22 || counts["skip"] != 16 {
		t.Fatal(counts)
	}
}

func checkIncompleteInstance(t *testing.T, s suite, catalog set, status, ref, name, href, v string) {
	t.Helper()
	const want = "invalid"
	for _, g := range catalog.Groups {
		if !catalog.includes(g, v) {
			continue
		}
		for _, instance := range g.Instances {
			if instance.Name != name || instance.Instance.Href != href || instance.expected(v) != want || instance.unscored(v, want) != "" {
				continue
			}
			// Check the real diagnostic status before applying isolated controls.
			var matches int
			s.runGroup(t.Context(), ref, g, v, func(o observation) {
				if o.entry.Name == name && o.href == href {
					matches++
					if o.status != status {
						t.Fatalf("got %s, want %s: %v", o.status, status, o.err)
					}
				}
			})
			if matches != 1 {
				t.Fatal("expected one instance result", matches)
			}
			dir := path.Join("xsdtests", path.Dir(ref))
			file := path.Join(dir, href)
			raw := reviewBytes(t, s, file)
			switch status {
			case "input":
				checkInput(t, s, g, ref, file, v, name, raw)
			case "unassessed":
				if len(g.Schema.Schemas) != 0 || !strings.HasPrefix(name, "attMd") {
					t.Fatal("unexpected standalone group")
				}
				checkStandalone(t, s, ref, file, v, raw)
			case "skip":
				checkBlocked(t, s, g, ref, file, v, raw)
			}
			return
		}
	}
	t.Fatal("missing publisher case", ref, name, href, v)
}

func reviewBytes(t *testing.T, s suite, file string) []byte {
	t.Helper()
	data, err := s.root.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func checkStandalone(t *testing.T, s suite, ref, file, v string, raw []byte) {
	t.Helper()
	stripped := regexp.MustCompile(` xsi:[a-zA-Z]+="[^"]*"`).ReplaceAll(raw, nil)
	if bytes.Equal(raw, stripped) {
		t.Fatal("no disputed attributes")
	}
	for _, data := range [][]byte{raw, stripped} {
		for _, typed := range []bool{false, true} {
			input := data
			status, reason := "unassessed", "no governing declaration"
			if typed {
				input = bytes.Replace(data, []byte("<doc "), []byte(`<doc xsi:type="xs:anyType" `), 1)
				status, reason = "ok", builtinSource
			}
			got, why, err := s.assess(t.Context(), nil, nil, residualDocument(t, file, input), ref, file, v)
			if got != status || why != reason {
				t.Fatal(got, why, err)
			}
			checkValidity(t, err, xsd.ErrValidation, typed)
			if !typed && !strings.Contains(err.Error(), "No matching global declaration") {
				t.Fatal(err)
			}
		}
	}
}

func checkInput(t *testing.T, s suite, g group, ref, file, v, name string, raw []byte) {
	t.Helper()
	dir := path.Dir(file)
	if ref == "sunMeta/Wildcard.testSet" {
		_, err := s.load(t.Context(), dir, nil, file)
		checkValidity(t, err, document.ErrMalformed, false)
		fixes := map[string][2]string{
			"psContents00201m1_n.xml": {"2002-04-29", "2002-04-29</date>"},
			"psContents00301m2_n.xml": {"</date>", "</test:date>"},
			"psContents00302m2_n.xml": {`"2002"-04-29"`, `"2002-04-29"`},
		}
		edit, ok := fixes[path.Base(file)]
		if !ok || len(g.Schema.Schemas) != 1 {
			t.Fatal("unexpected Sun fixture")
		}
		principal := path.Join("xsdtests", path.Dir(ref), g.Schema.Schemas[0].Href)
		schema, err := xsd.Compile(t.Context(), residualDocument(t, principal, reviewBytes(t, s, principal)), s.options(principal, v, false))
		if err != nil {
			t.Fatal(err)
		}
		doc := residualDocument(t, file, bytes.Replace(raw, []byte(edit[0]), []byte(edit[1]), 1))
		_, err = schema.Validate(t.Context(), doc)
		checkValidity(t, err, xsd.ErrValidation, true)
		return
	}
	if len(g.Schema.Schemas) != 0 {
		t.Fatal("expected instance-only group")
	}
	doc := residualDocument(t, file, raw)
	status, why, err := s.assess(t.Context(), nil, nil, doc, ref, file, v)
	if status != inputError {
		t.Fatal(status, why, err)
	}
	if name == "addB181.i" {
		if why != "inline schema" {
			t.Fatal(why, err)
		}
		checkValidity(t, err, xsd.ErrSchema, false)
		data := bytes.Replace(raw, []byte("xsd:foo"), []byte("xsd:string"), 1)
		status, why, err = s.assess(t.Context(), nil, nil, residualDocument(t, file, data), ref, file, v)
		if status != skipped || why != "no inline instance" || err != nil {
			t.Fatal(status, why, err)
		}
		data = bytes.Replace(data, []byte("</assembly>"), []byte(`<foo xmlns="Lists">text</foo></assembly>`), 1)
		status, why, err = s.assess(t.Context(), nil, nil, residualDocument(t, file, data), ref, file, v)
		if status != "ok" || why != "inline schema" || err != nil {
			t.Fatal(status, why, err)
		}
		return
	}
	if name == "addB120.i" || name == "addB191.v" {
		if why != "local hints" {
			t.Fatal(why, err)
		}
		checkValidity(t, err, xsd.ErrSchema, false)
	} else {
		if why != "malformed hint target" {
			t.Fatal(why, err)
		}
		checkValidity(t, err, document.ErrMalformed, false)
	}
	checkHintControl(t, s, file, v, name, doc, raw)
}

func checkHintControl(t *testing.T, s suite, file, v, name string, doc *document.Document, raw []byte) {
	t.Helper()
	type repair struct{ hint, before, after string }
	fix, ok := map[string]repair{
		"addB063.i": {"test72702.imp", "not well-formed", ""},
		"addB120.i": {"test73456.xsd", `<xsd:attribute name="ATT" type="integer" use="optional" default="a"/>`, ""},
		"addB124.i": {"test79253.xsd", `<xsd:whitespace value="collapse">`, `<xsd:whiteSpace value="collapse"/>`},
		"addB138.i": {"test84002_a.xsd", `xmlns:f=""`, ""},
		"addB139.i": {"test84002_b.xsd", `xmlns:f=""`, ""},
		"addB191.v": {"addB191a.xsd", `<xs:complexType`, `<xs:import schemaLocation="addB191b.xsd"/><xs:complexType`},
	}[name]
	if !ok {
		t.Fatal("missing hint control")
	}
	principal := path.Join(path.Dir(file), fix.hint)
	data := bytes.Replace(reviewBytes(t, s, principal), []byte(fix.before), []byte(fix.after), 1)
	compile := func() (*xsd.Schema, error) {
		return xsd.Compile(t.Context(), residualDocument(t, principal, data), s.options(principal, v, false))
	}
	if name == "addB124.i" && v == "1.0" {
		_, err := compile()
		checkValidity(t, err, xsd.ErrSchema, false)
		data = bytes.Replace(data, []byte(` fixed="iid1"`), nil, 1)
	}
	if name == "addB138.i" {
		_, err := compile()
		checkValidity(t, err, xsd.ErrSchema, false)
		data = bytes.Replace(data, []byte(`targetNamespace=""`), nil, 1)
		data = bytes.Replace(data, []byte(`namespace=""`), []byte(`namespace="##local"`), 1)
	}
	schema, err := compile()
	if err != nil {
		t.Fatal(err)
	}
	_, err = schema.Validate(t.Context(), doc)
	switch name {
	case "addB063.i":
		// The root is unqualified and the sequence requires two children.
		// Supply an explicit built-in type for the strict wildcard.
		raw = []byte(`<a:root xmlns:a="http://importedXSD" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema"><item xsi:type="xs:string"/><e2/></a:root>`)
	case "addB124.i":
		raw = regexp.MustCompile(`att8="[^"]+"`).ReplaceAll(raw, []byte(`att8="1.234"`))
	case "addB138.i":
		data = bytes.Replace(data, []byte(`namespace="##local"`), []byte(`namespace="##local" processContents="skip"`), 1)
		var compileErr error
		schema, compileErr = compile()
		if compileErr != nil {
			t.Fatal(compileErr)
		}
	default:
		checkValidity(t, err, xsd.ErrValidation, true)
		return
	}
	checkValidity(t, err, xsd.ErrValidation, false)
	_, err = schema.Validate(t.Context(), residualDocument(t, file, raw))
	checkValidity(t, err, xsd.ErrValidation, true)
}

func checkBlocked(t *testing.T, s suite, g group, ref, file, v string, raw []byte) {
	t.Helper()
	if len(g.Schema.Schemas) != 1 {
		t.Fatal("expected a single principal schema")
	}
	principal := path.Join("xsdtests", path.Dir(ref), g.Schema.Schemas[0].Href)
	data := reviewBytes(t, s, principal)
	doc := residualDocument(t, file, raw)
	opts := s.options(principal, v, false)
	schema, err := xsd.Compile(t.Context(), residualDocument(t, principal, data), opts)
	checkValidity(t, err, xsd.ErrSchema, false)
	if schema != nil {
		t.Fatal("unexpected usable schema")
	}
	name := g.Schema.Name
	if strings.HasPrefix(ref, "ibmMeta/") {
		checkSchemaResidual(t, s, g, ref, v)
		return
	}
	switch name {
	case "schU3", "schU4", "schU5":
		// Retain the redefinition via d and h, removing the competing
		// redefinitions in b and f on the same include paths.
		first := "g-g1"
		if name == "schU3" {
			first = "c-g1"
		}
		if !strings.Contains(err.Error(), first) {
			t.Fatal(err)
		}
		remove := map[string]bool{}
		opts.Resolver = resource.ResolverFunc(func(ctx context.Context, id string) (io.ReadCloser, error) {
			if remove[id] {
				src, err := s.root.ReadFile(strings.TrimPrefix(id, origin))
				if err != nil {
					return nil, err
				}
				data := regexp.MustCompile(`(?s)<xsd:redefine .*?</xsd:redefine>`).ReplaceAll(src, nil)
				return io.NopCloser(bytes.NewReader(data)), nil
			}
			return s.schemaSource(ctx, id)
		})
		base := origin + path.Dir(principal) + "/" + name
		if name != "schU3" {
			remove[base+"_f.xsd"] = true
			_, err = xsd.Compile(t.Context(), residualDocument(t, principal, data), opts)
			checkValidity(t, err, xsd.ErrSchema, false)
			if !strings.Contains(err.Error(), "c-g1") {
				t.Fatal(err)
			}
		}
		remove[base+"_b.xsd"] = true
	case "over027.xsd":
		data = bytes.Replace(data, []byte(`type="xs:NOTATION"/>`), []byte(`><xs:simpleType><xs:restriction base="xs:NOTATION">
 <xs:enumeration value="foo"/><xs:enumeration value="bar"/>
 </xs:restriction></xs:simpleType></xs:attribute>`), 1)
	default:
		data = schemaControl(t, name, data)
	}
	schema, err = xsd.Compile(t.Context(), residualDocument(t, principal, data), opts)
	if err != nil {
		t.Fatal(err)
	}
	_, err = schema.Validate(t.Context(), doc)
	checkValidity(t, err, xsd.ErrValidation, strings.HasPrefix(name, "schU"))
	switch name {
	case "over027.xsd":
		raw = bytes.Replace(raw, []byte(`nota="bez"`), []byte(`nota="bar"`), 1)
	case "particlesZ001":
		raw = bytes.ReplaceAll(raw, []byte("<element/>"), nil)
		raw = bytes.Replace(raw, []byte("<annotation/>"), []byte("<annotation/><element/>"), 1)
	case "particlesZ007":
		if !strings.Contains(err.Error(), "--01--") {
			t.Fatal(err)
		}
		raw = []byte("<root><foo>text</foo></root>")
	case "ste110":
		data = bytes.Replace(data, []byte("</xsd:schema>"), []byte(`<xsd:element name="root" type="st"/></xsd:schema>`), 1)
		schema, err = xsd.Compile(t.Context(), residualDocument(t, principal, data), opts)
		if err != nil {
			t.Fatal(err)
		}
	default:
		return
	}
	_, err = schema.Validate(t.Context(), residualDocument(t, file, raw))
	checkValidity(t, err, xsd.ErrValidation, true)
}
