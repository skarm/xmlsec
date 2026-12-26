package main

import (
	"errors"
	"os"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/resource"
	"github.com/skarm/xmlsec/xsd"
)

func TestOfflineComposition(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	s := suite{root: root}
	if err = root.Mkdir("xsdtests", 0o700); err != nil {
		t.Fatal(err)
	}
	const header = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:a">`
	const tail = `</xs:schema>`
	for name, src := range map[string]string{
		"base.xsd":   header + `<xs:element name="x" type="xs:int"/>` + tail,
		"parent.xsd": header + `<xs:include schemaLocation="base.xsd"/>` + tail,
		"next.xsd":   header + `<xs:element name="y" type="xs:int"/>` + tail,
	} {
		if err = root.WriteFile("xsdtests/"+name, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d, err := s.compose(t.Context(), "xsdtests", []link{{"base.xsd"}, {"parent.xsd"}, {"next.xsd"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := len(d.Root().Children()); got != 2 {
		t.Fatal(got)
	}
	for _, loc := range []string{"base.xsd", "../base.xsd", "https://example.test/base.xsd", "%2fbase.xsd", "missing.xsd", "base.xsd#x", "base.xsd\u00a0"} {
		doc, err := (document.ParseOptions{}).ParseText(t.Context(), `<x xmlns="urn:a" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="urn:a `+loc+`">1</x>`)
		if err != nil {
			t.Fatal(err)
		}
		selected, _, err := s.instanceSchema(t.Context(), nil, nil, doc, "set.xml", "xsdtests/doc.xml", "1.0")
		if err != nil || (selected != nil) != (loc == "base.xsd") {
			t.Fatal(loc, err)
		}
		if selected != nil {
			if _, err = selected.Validate(t.Context(), doc); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestCatalogInternalEntities(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	s := suite{root: root}
	const prefix = `<!DOCTYPE schema [<!ENTITY x `
	const suffix = `>]><schema xmlns="http://www.w3.org/2001/XMLSchema"><element name="&x;"/></schema>`

	for _, value := range []string{`"test"`, `SYSTEM "external"`} {
		if err = root.WriteFile("a.xsd", []byte(prefix+value+suffix), 0o600); err != nil {
			t.Fatal(err)
		}

		src, e := s.schemaSource(t.Context(), origin+"a.xsd")
		if e != nil {
			if value == `"test"` {
				t.Fatal(e)
			}

			continue
		}

		doc, e := (document.ParseOptions{}).ParseReader(t.Context(), src)
		_ = src.Close()

		if e != nil || value != `"test"` {
			t.Fatal(value, e)
		}

		if got, _ := doc.Root().Children()[0].Attribute(document.Name{Local: "name"}); got != "test" {
			t.Fatal(got)
		}
	}
}

func TestStandaloneCatalog(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err = root.Mkdir("xsdtests", 0o700); err != nil {
		t.Fatal(err)
	}
	if err = root.WriteFile("xsdtests/broken.xsd", []byte("<bad>"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := suite{root: root}
	const head = `<r xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema"`
	const inline = `><xs:schema><xs:element name="x" type="xs:int"/></xs:schema>`
	for _, tc := range []struct {
		xml, status string
		rejected    bool
	}{
		{` xsi:type="xs:int">1`, "ok", false},
		{` xsi:type="xs:int">bad`, "ok", true},
		{` xsi:Type="xs:int">bad`, "unassessed", true},
		{inline + `<x>1</x>`, "ok", false},
		{inline + `<x>bad</x>`, "ok", true},
		{` xsi:noNamespaceSchemaLocation="broken.xsd">`, inputError, true},
		{` xsi:noNamespaceSchemaLocation="unknown.xsd">`, skipped, false},
	} {
		doc, err := (document.ParseOptions{}).ParseText(t.Context(), head+tc.xml+`</r>`)
		if err != nil {
			t.Fatal(err)
		}
		status, reason, err := s.assess(t.Context(), nil, nil, doc, "set.xml", "xsdtests/doc.xml", "1.0")
		if status != tc.status || (err != nil) != tc.rejected {
			t.Fatal(tc.xml, status, reason, err)
		}
	}
}

func TestEditionScoring(t *testing.T) {
	for _, tc := range []struct {
		version, want string
		scored        bool
	}{
		{"1.0 1.1", "valid", true}, {"1.1", "invalid", false}, {"", "indeterminate", false}, {"", "", false}, {"", "invalid", true},
	} {
		if ((test{Version: tc.version}).unscored("1.0", tc.want) == "") != tc.scored {
			t.Fatal(tc)
		}
	}
}

func TestPrincipalSchemaReachability(t *testing.T) {
	files := []string{"root", "a", "b"}
	deps := map[string][]string{"a": {"b"}, "b": {"a"}}
	if _, err := principalSchemas(files, deps); err == nil {
		t.Fatal("unreachable cycle silently omitted")
	}
	deps["root"] = []string{"a"}
	roots, err := principalSchemas(files, deps)
	if err != nil || len(roots) != 1 || roots[0] != "root" {
		t.Fatal(roots, err)
	}
}

func TestBlockedAssessment(t *testing.T) {
	for _, outer := range []error{xsd.ErrSchema, xsd.ErrValidation} {
		if assessmentBlocked(outer) {
			t.Fatal(outer)
		}
		for _, cause := range []error{xsd.ErrLimit, document.ErrLimit, resource.ErrPolicy, resource.ErrResource, xsd.ErrUnsupported} {
			if !assessmentBlocked(errors.Join(outer, cause)) {
				t.Fatal(outer, cause)
			}
		}
	}
}
