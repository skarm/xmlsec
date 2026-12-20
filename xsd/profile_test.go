package xsd_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/resource"
	"github.com/skarm/xmlsec/xsd"
)

func TestSchemaImportNamespace(t *testing.T) {
	const base = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:t="importNS"><xs:import namespace="importNS" schemaLocation="types.xsd"/><xs:element name="root" type="t:Count"/></xs:schema>`
	const imported = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:t="importNS" targetNamespace="importNS"><xs:simpleType name="Count"><xs:restriction base="xs:positiveInteger"/></xs:simpleType></xs:schema>`
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		parse := document.ParseOptions{Profile: document.DTDProfile}
		doc, e := parse.ParseText(t.Context(), base)
		if e != nil {
			t.Fatal(e)
		}
		body := imported
		opt := xsd.CompileOptions{Version: v, BaseURI: "https://example.test/a.xsd", Resolver: resource.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
			if uri != "https://example.test/types.xsd" {
				t.Fatal(uri)
			}
			return io.NopCloser(strings.NewReader(body)), nil
		})}
		s, e := xsd.Compile(t.Context(), doc, opt)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = s.Validate(t.Context(), xml(t, "<root>2</root>")); e != nil {
			t.Fatal(e)
		}
		if _, e = s.Validate(t.Context(), xml(t, "<root>0</root>")); !errors.Is(e, xsd.ErrValidation) {
			t.Fatal(e)
		}
		body = "<!DOCTYPE xs:schema>" + imported
		if _, e = xsd.Compile(t.Context(), doc, opt); e == nil {
			t.Fatal("DTD in imported schema")
		}
	}
}

func TestSchema11Boundaries(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><xs:element name="r"><xs:complexType>`
	const tail = `</xs:complexType></xs:element></xs:schema>`
	opt := xsd.CompileOptions{Version: xsd.Version11}
	for _, constraint := range []string{"default", "fixed"} {
		s := schema(t, head+`<xs:simpleContent><xs:extension base="xs:decimal"><xs:attribute ref="xsi:type" `+constraint+`="xs:integer"/></xs:extension></xs:simpleContent>`+tail, opt)
		r, e := s.Validate(t.Context(), xml(t, "<r>1.5</r>"))
		if e != nil {
			t.Fatal(e)
		}
		if _, ok := r.AugmentedDocument().Root().Attribute(document.Name{Space: xsd.InstanceNamespace, Local: "type"}); ok {
			t.Fatal("injected xsi:type")
		}
		if _, e = s.Validate(t.Context(), xml(t, "<r>bad</r>")); !errors.Is(e, xsd.ErrValidation) {
			t.Fatal(e)
		}
	}
	for _, minOccurs := range []string{"0", "1"} {
		choice := `<xs:choice minOccurs="` + minOccurs + `"/>`
		for _, model := range []string{choice, "<xs:sequence>" + choice + "</xs:sequence>"} {
			s := schema(t, head+model+tail, opt)
			if _, e := s.Validate(t.Context(), xml(t, "<r/>")); (e == nil) != (minOccurs == "0") {
				t.Fatal(model, e)
			}
		}
	}
	for _, pattern := range []string{`\p{Is}`, `\P{Is}`, `\P{IsNoSuchBlock}`, `[\P{IsNoSuchBlock}]`} {
		raw := `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="r"><xs:simpleType><xs:restriction base="xs:string"><xs:pattern value="` + pattern + `"/></xs:restriction></xs:simpleType></xs:element></xs:schema>`
		s, e := xsd.Compile(t.Context(), xml(t, raw), opt)
		if strings.Contains(pattern, "Is}") {
			if !errors.Is(e, xsd.ErrSchema) {
				t.Fatal(pattern, e)
			}
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		if _, e = s.Validate(t.Context(), xml(t, "<r>x</r>")); e != nil {
			t.Fatal(pattern, e)
		}
	}
}

func TestSchemaEffectiveParticles(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">`
	const tail = `</xs:schema>`
	const extension = `<xs:complexType name="d"><xs:complexContent><xs:extension base="b"><xs:all><xs:element name="x"/></xs:all></xs:extension></xs:complexContent></xs:complexType><xs:element name="root" type="d"/>`
	opt := xsd.CompileOptions{Version: xsd.Version11}
	s := schema(t, head+`<xs:complexType name="b"><xs:sequence/></xs:complexType>`+extension+tail, opt)
	if _, err := s.Validate(t.Context(), xml(t, "<root><x/></root>")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Validate(t.Context(), xml(t, "<root/>")); err == nil {
		t.Fatal("missing all member")
	}
	missing := `<xs:simpleType name="s"><xs:restriction><xs:simpleType><xs:list itemType="unknown"/></xs:simpleType></xs:restriction></xs:simpleType>`
	if _, err := xsd.Compile(t.Context(), xml(t, head+missing+tail), opt); !errors.Is(err, xsd.ErrSchema) {
		t.Fatal(err)
	}
	const restriction = `<xs:complexType name="b"><xs:sequence minOccurs="0" maxOccurs="0"><xs:element name="x"/></xs:sequence></xs:complexType><xs:complexType name="d"><xs:complexContent><xs:restriction base="b"><xs:sequence minOccurs="0" maxOccurs="0"><xs:element name="y"/></xs:sequence></xs:restriction></xs:complexContent></xs:complexType><xs:element name="root" type="d"/>`
	s = schema(t, head+restriction+tail, xsd.CompileOptions{})
	if _, err := s.Validate(t.Context(), xml(t, "<root><y/></root>")); err == nil {
		t.Fatal("prohibited group")
	}
}

func TestSchemaWildcardReachability(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="root"><xs:complexType>`
	const tail = `</xs:complexType></xs:element></xs:schema>`
	opt := xsd.CompileOptions{Version: xsd.Version11}
	for _, tc := range []struct{ model, good, bad string }{
		{`<xs:sequence><xs:any processContents="skip"/><xs:element name="x" type="xs:integer"/></xs:sequence>`, `<root><x>skip</x><x>1</x></root>`, `<root><x>1</x></root>`},
		{`<xs:sequence><xs:sequence><xs:any processContents="skip"/></xs:sequence><xs:element name="x" type="xs:integer"/></xs:sequence>`, `<root><x>skip</x><x>1</x></root>`, `<root><x>1</x></root>`},
		{`<xs:sequence><xs:any minOccurs="0" processContents="skip"/><xs:element name="x" type="xs:integer"/></xs:sequence>`, `<root><x>1</x></root>`, `<root><x>skip</x><x>1</x></root>`},
		{`<xs:attribute name="a" use="prohibited"/><xs:anyAttribute namespace="##local" processContents="lax"/>`, `<root a="ok"/>`, `<root xmlns:p="urn:p" p:a="no"/>`},
		{`<xs:attribute name="a" use="prohibited"/>`, `<root/>`, `<root a="no"/>`},
	} {
		s := schema(t, head+tc.model+tail, opt)
		if _, err := s.Validate(t.Context(), xml(t, tc.good)); err != nil {
			t.Fatal(tc.model, err)
		}
		if _, err := s.Validate(t.Context(), xml(t, tc.bad)); !errors.Is(err, xsd.ErrValidation) {
			t.Fatal(tc.model, err)
		}
	}

	s := schema(t, head+`<xs:attribute name="a" use="prohibited" type="xs:integer"/><xs:anyAttribute namespace="##local" processContents="skip"/>`+tail, opt)
	d := xml(t, `<root a="abc"/>`)
	result, err := s.Validate(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	if annotation, exists := result.Annotation(d.Root().AttributeNodes()[0]); exists {
		t.Fatalf("prohibited use annotated skipped attribute: %+v", annotation)
	}
}

func TestSchema11DerivedAttributesAndAll(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">`
	const tail = `</xs:schema>`
	opt := xsd.CompileOptions{Version: xsd.Version11}
	const base = `<xs:complexType name="b"><xs:anyAttribute processContents="skip"/></xs:complexType>`
	for _, kind := range []string{"restriction", "extension"} {
		s := schema(t, head+base+`<xs:element name="root"><xs:complexType><xs:complexContent><xs:`+kind+` base="b"/></xs:complexContent></xs:complexType></xs:element>`+tail, opt)
		if _, err := s.Validate(t.Context(), xml(t, "<root/>")); err != nil {
			t.Fatal(err)
		}
		_, err := s.Validate(t.Context(), xml(t, `<root a="1"/>`))
		if kind == "restriction" && !errors.Is(err, xsd.ErrValidation) || kind == "extension" && err != nil {
			t.Fatal(kind, err)
		}
	}
	for _, minOccurs := range []string{"", `minOccurs="1"`, `minOccurs="00"`} {
		raw := head + `<xs:complexType name="b"><xs:all maxOccurs="0" ` + minOccurs + `><xs:element name="x"/></xs:all></xs:complexType>` + tail
		_, err := xsd.Compile(t.Context(), xml(t, raw), opt)
		if minOccurs == `minOccurs="00"` && err != nil || minOccurs != `minOccurs="00"` && !errors.Is(err, xsd.ErrSchema) {
			t.Fatal(minOccurs, err)
		}
	}
}

func TestSchemaImportAssembly(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"`
	const tail = `</xs:schema>`
	const main = head + `><xs:import namespace="urn:a" schemaLocation="a.xsd"/><xs:import namespace="urn:a" schemaLocation="./a.xsd"/><xs:import namespace="urn:a" schemaLocation="b.xsd"/>` + tail
	const start = head + ` targetNamespace="urn:a">`
	const a = start + `<xs:element name="a" type="xs:string"/>` + tail
	const b = start + `<xs:element name="b" type="xs:int"/>` + tail
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		files := map[string]string{"a.xsd": a, "b.xsd": b}
		opt := xsd.CompileOptions{Version: v, BaseURI: "https://schemas.test/root.xsd", Resolver: resource.ResolverFunc(func(_ context.Context, id string) (io.ReadCloser, error) {
			data, ok := files[strings.TrimPrefix(id, "https://schemas.test/")]
			if !ok {
				return nil, resource.ErrPolicy
			}
			return io.NopCloser(strings.NewReader(data)), nil
		})}
		compiled := schema(t, main, opt)
		for _, instance := range []string{`<a xmlns="urn:a"/>`, `<b xmlns="urn:a">15</b>`} {
			if _, err := compiled.Validate(t.Context(), xml(t, instance)); err != nil {
				t.Fatal(v, err)
			}
		}
		if _, err := compiled.Validate(t.Context(), xml(t, `<b xmlns="urn:a">text</b>`)); !errors.Is(err, xsd.ErrValidation) {
			t.Fatal(v, err)
		}
		files["b.xsd"] = a
		if _, err := xsd.Compile(t.Context(), xml(t, main), opt); !errors.Is(err, xsd.ErrSchema) {
			t.Fatal("duplicate", v, err)
		}
		const use = `<xs:element xmlns:p="urn:b" name="a" type="p:Count"/>`
		const imp = `<xs:import namespace="urn:b" schemaLocation="b.xsd"/>`
		files["a.xsd"] = start + use + tail
		files["b.xsd"] = head + ` targetNamespace="urn:b"><xs:simpleType name="Count"><xs:restriction base="xs:integer"/></xs:simpleType>` + tail
		root := head + `><xs:import namespace="urn:a" schemaLocation="a.xsd"/>` + imp + tail
		if _, err := xsd.Compile(t.Context(), xml(t, root), opt); !errors.Is(err, xsd.ErrSchema) {
			t.Fatal("undeclared namespace", v, err)
		}
		files["a.xsd"] = start + imp + use + tail
		schema(t, root, opt)
	}
}

func TestSchemaRestrictionOrder(t *testing.T) {
	const a = `<xs:element name="a"/>`
	const b = `<xs:element name="b"/>`
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">`
	for _, kind := range []string{"choice", "all"} {
		start, end := "<xs:"+kind+">", "</xs:"+kind+">"
		prefix := head + `<xs:complexType name="b">` + start + a + b + end + `</xs:complexType><xs:complexType name="d"><xs:complexContent><xs:restriction base="b">` + start
		tail := end + `</xs:restriction></xs:complexContent></xs:complexType></xs:schema>`
		schema(t, prefix+a+b+tail, xsd.CompileOptions{})
		if _, err := xsd.Compile(t.Context(), xml(t, prefix+b+a+tail), xsd.CompileOptions{}); !errors.Is(err, xsd.ErrSchema) {
			t.Fatal(kind, err)
		}
		schema(t, prefix+b+a+tail, xsd.CompileOptions{Version: xsd.Version11})
		if kind == "choice" {
			schema(t, prefix+b+tail, xsd.CompileOptions{})
		}
	}
}

func TestSchemaUnknownXMLAttribute(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="r"><xs:complexType>`
	const tail = `</xs:complexType></xs:element></xs:schema>`
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		opt := xsd.CompileOptions{Version: v}
		d := xml(t, `<r xml:other="value"/>`)
		if _, err := schema(t, head+tail, opt).Validate(t.Context(), d); !errors.Is(err, xsd.ErrValidation) {
			t.Fatal(v, err)
		}
		if _, err := schema(t, head+`<xs:anyAttribute processContents="skip"/>`+tail, opt).Validate(t.Context(), d); err != nil {
			t.Fatal(v, err)
		}
	}
}

func TestSchemaChoiceSequenceMapping(t *testing.T) {
	const seq = `<xs:sequence><xs:element name="x"/><xs:element name="y"/></xs:sequence>`
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:complexType name="b"><xs:choice>`
	const middle = `<xs:element name="z"/></xs:choice></xs:complexType><xs:complexType name="d"><xs:complexContent><xs:restriction base="b"><xs:choice>`
	const tail = `</xs:choice></xs:restriction></xs:complexContent></xs:complexType></xs:schema>`
	one := strings.TrimPrefix(middle, `<xs:element name="z"/>`)
	schema(t, head+seq+one+seq+tail, xsd.CompileOptions{})
	schema(t, head+seq+one+"<xs:choice>"+seq+"</xs:choice>"+tail, xsd.CompileOptions{})

	input := xml(t, head+seq+middle+seq+tail)
	if _, err := xsd.Compile(t.Context(), input, xsd.CompileOptions{}); !errors.Is(err, xsd.ErrSchema) {
		t.Fatal(err)
	}
	if _, err := xsd.Compile(t.Context(), input, xsd.CompileOptions{Version: xsd.Version11}); err != nil {
		t.Fatal(err)
	}
}

func TestSchemaImportNoNamespace(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"`
	const tail = `</xs:schema>`
	const root = head + `><xs:import namespace="urn:a" schemaLocation="a.xsd"/><xs:element name="b"/>` + tail
	const start = head + ` targetNamespace="urn:a">`
	const use = `<xs:complexType name="c"><xs:sequence><xs:element ref="b"/></xs:sequence></xs:complexType>`
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		imported := start + use + tail
		opt := xsd.CompileOptions{Version: v, BaseURI: "https://schemas.test/root.xsd", Resolver: resource.ResolverFunc(func(_ context.Context, id string) (io.ReadCloser, error) {
			if id != "https://schemas.test/a.xsd" {
				return nil, resource.ErrPolicy
			}
			return io.NopCloser(strings.NewReader(imported)), nil
		})}
		if _, err := xsd.Compile(t.Context(), xml(t, root), opt); !errors.Is(err, xsd.ErrSchema) {
			t.Fatal("missing import", v, err)
		}
		imported = start + `<xs:import/>` + use + tail
		schema(t, root, opt)
	}
}

func TestSchemaChoiceMappingCount(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:complexType name="b"><xs:choice maxOccurs="`
	const tail = `"><xs:element name="x" minOccurs="0"/><xs:element name="y" minOccurs="0"/></xs:choice></xs:complexType><xs:complexType name="d"><xs:complexContent><xs:restriction base="b"><xs:sequence><xs:element name="x" minOccurs="0"/><xs:element name="y" minOccurs="0"/></xs:sequence></xs:restriction></xs:complexContent></xs:complexType></xs:schema>`
	schema(t, head+"2"+tail, xsd.CompileOptions{})
	if _, err := xsd.Compile(t.Context(), xml(t, head+"1"+tail), xsd.CompileOptions{}); !errors.Is(err, xsd.ErrSchema) {
		t.Fatal(err)
	}
}

func TestChoiceRestrictionOccurrenceGap(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
	<xs:complexType name="b"><xs:choice><xs:sequence maxOccurs="2">
	<xs:element name="x" minOccurs="2" maxOccurs="2"/>
	</xs:sequence></xs:choice></xs:complexType>
	<xs:complexType name="d"><xs:complexContent><xs:restriction base="b"><xs:choice>`
	const tail = `</xs:choice></xs:restriction></xs:complexContent></xs:complexType></xs:schema>`
	for _, n := range []string{"2", "3"} {
		src := head + `<xs:element name="x" minOccurs="` + n + `" maxOccurs="` + n + `"/>` + tail
		_, err := xsd.Compile(t.Context(), xml(t, src), xsd.CompileOptions{})
		if n == "2" && err != nil || n == "3" && !errors.Is(err, xsd.ErrSchema) {
			t.Fatal(n, err)
		}
	}
}

func TestChoiceSubstitutionRestriction(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
	<xs:element name="head"/><xs:element name="member" substitutionGroup="head"/>
	<xs:element name="other"/>
	<xs:complexType name="b"><xs:sequence><xs:element ref="head"/></xs:sequence></xs:complexType>
	<xs:complexType name="d"><xs:complexContent><xs:restriction base="b">
	<xs:sequence><xs:choice><xs:element ref="`
	const tail = `"/></xs:choice></xs:sequence></xs:restriction></xs:complexContent></xs:complexType></xs:schema>`
	schema(t, head+"member"+tail, xsd.CompileOptions{})
	if _, err := xsd.Compile(t.Context(), xml(t, head+"other"+tail), xsd.CompileOptions{}); !errors.Is(err, xsd.ErrSchema) {
		t.Fatal(err)
	}
}

func TestExactParticleBeyondInt64(t *testing.T) {
	const count = "100000000000000000000"
	const next = `<xs:element name="a"/>`
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		for _, tc := range []struct {
			maximum, following string
			valid              bool
		}{
			{count, next, true},
			{"00" + count, next, true},
			// A nonempty optional tail only conflicts when another a follows.
			{"100000000000000000001", "", true},
			{"100000000000000000001", next, false},
			{"unbounded", next, false},
			// Test the reversed range in isolation to rule out a UPA failure.
			{"99999999999999999999", "", false},
		} {
			source := `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
				<xs:element name="root"><xs:complexType><xs:sequence>
					<xs:element name="a" minOccurs="` + count + `" maxOccurs="` + tc.maximum + `"/>
					` + tc.following + `
				</xs:sequence></xs:complexType></xs:element></xs:schema>`
			schema, err := xsd.Compile(t.Context(), xml(t, source), xsd.CompileOptions{Version: v})
			if !tc.valid {
				if !errors.Is(err, xsd.ErrSchema) {
					t.Fatalf("version %v, %+v: %v", v, tc, err)
				}
				continue
			}
			if err != nil {
				t.Fatalf("version %v, %+v: %v", v, tc, err)
			}
			if _, err = schema.Validate(t.Context(), xml(t, `<root><a/><a/></root>`)); !errors.Is(err, xsd.ErrValidation) {
				t.Fatalf("version %v, %+v: short sequence: %v", v, tc, err)
			}
		}
	}
}
