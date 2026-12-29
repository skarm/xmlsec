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

func TestAbsentLocation(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">`
	const tail = `<xs:element name="root" type="xs:string"/></xs:schema>`
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		for _, declaration := range []string{`<xs:include schemaLocation="a"/>`, `<xs:import namespace="urn:a" schemaLocation="a"/>`, `<xs:redefine schemaLocation="a"><xs:annotation/></xs:redefine>`} {
			doc := xml(t, head+declaration+tail)
			for _, cause := range []error{xsd.ErrLocationAbsent, resource.ErrPolicy, io.ErrUnexpectedEOF, errors.Join(resource.ErrPolicy, xsd.ErrLocationAbsent)} {
				opt := xsd.CompileOptions{Version: v, BaseURI: "https://schemas.test/main", Resolver: resource.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) { return nil, cause })}
				_, err := xsd.Compile(t.Context(), doc, opt)
				if (err == nil) != (cause == xsd.ErrLocationAbsent) { //nolint:errorlint // Only the exact sentinel opts in.
					t.Fatal(v, declaration, cause, err)
				}
			}
		}
		opt := xsd.CompileOptions{Version: v, BaseURI: "https://schemas.test/main", Resolver: resource.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) { return nil, xsd.ErrLocationAbsent })}
		const unused = `<xs:include schemaLocation="a"/><xs:element name="e" type="Missing"/>`
		partial := schema(t, head+unused+tail, opt)
		if _, err := partial.Validate(t.Context(), xml(t, "<root/>")); err != nil {
			t.Fatal(err)
		}
		if _, err := partial.Validate(t.Context(), xml(t, "<e/>")); !errors.Is(err, xsd.ErrValidation) {
			t.Fatal(v, err)
		}
		for _, declaration := range []string{`<xs:redefine schemaLocation="a"><xs:attributeGroup name="g"/></xs:redefine>`, unused + `<xs:complexType name="requiresE"><xs:sequence><xs:element ref="e"/></xs:sequence></xs:complexType>`} {
			if _, err := xsd.Compile(t.Context(), xml(t, head+declaration+tail), opt); !errors.Is(err, xsd.ErrSchema) {
				t.Fatal(declaration, err)
			}
		}
	}
}

func TestLocationOrder(t *testing.T) {
	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="r"/></xs:schema>`
	const start = `<r xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:p="urn:p">`
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		s := schema(t, src, xsd.CompileOptions{Version: v})
		for _, before := range []string{"", `<p:a/>`, `<a p:a="v"/>`} {
			d := xml(t, start+before+`<p:b xsi:schemaLocation="urn:p x"/></r>`)
			_, err := s.Validate(t.Context(), d)
			if (err != nil) != (before != "" && v == xsd.Version10) {
				t.Fatal(before, v, err)
			}
		}
		_, err := s.Validate(t.Context(), xml(t, start+`<a xsi:noNamespaceSchemaLocation="x"/></r>`))
		if (err != nil) != (v == xsd.Version10) {
			t.Fatal(v, err)
		}
	}
}

func TestAbstractSubstitutionCompetition(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="head" type="xs:string"/><xs:element name="member" abstract="true" substitutionGroup="head"/>`
	const tail = `<xs:complexType name="T"><xs:choice><xs:element ref="head"/><xs:element name="member" type="xs:integer"/></xs:choice></xs:complexType></xs:schema>`
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		for _, abstract := range []string{"true", "false"} {
			d := xml(t, strings.Replace(head, "true", abstract, 1)+tail)
			_, err := xsd.Compile(t.Context(), d, xsd.CompileOptions{Version: v})
			if (err == nil) != (v == xsd.Version10 && abstract == "true") {
				t.Fatal(v, abstract, err)
			}
		}
	}
}

func TestReciprocalRedefine(t *testing.T) {
	part := func(other, own string) string {
		return `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:redefine schemaLocation="` + other + `"><xs:attributeGroup name="` + other + `"><xs:attribute name="n" type="xs:int"/></xs:attributeGroup></xs:redefine>
		<xs:attributeGroup name="` + own + `"><xs:attribute name="n"/></xs:attributeGroup>
		<xs:element name="` + own + `"><xs:complexType><xs:attributeGroup ref="` + other + `"/></xs:complexType></xs:element></xs:schema>`
	}
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		opt := xsd.CompileOptions{Version: v, BaseURI: "https://schemas.test/a", Resolver: resource.ResolverFunc(func(_ context.Context, id string) (io.ReadCloser, error) {
			if id != "https://schemas.test/b" {
				return nil, resource.ErrPolicy
			}
			return io.NopCloser(strings.NewReader(part("a", "b"))), nil
		})}
		s := schema(t, part("b", "a"), opt)
		for _, name := range []string{"a", "b"} {
			for _, value := range []string{"1", "bad"} {
				_, err := s.Validate(t.Context(), xml(t, `<`+name+` n="`+value+`"/>`))
				if (err == nil) != (value == "1") {
					t.Fatal(v, name, value, err)
				}
			}
		}
	}
}

func TestInstanceAttributeFields(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
	<xs:element name="root"><xs:complexType><xs:sequence>
	<xs:element name="item" nillable="true" maxOccurs="unbounded"><xs:complexType><xs:attribute name="n"/></xs:complexType></xs:element>
	<xs:any namespace="##other" processContents="skip" minOccurs="0" maxOccurs="unbounded"/>
	</xs:sequence></xs:complexType><xs:unique name="u"><xs:selector xpath="*"/><xs:field xpath="`
	const tail = `"/></xs:unique></xs:element></xs:schema>`
	for _, tc := range []struct {
		field, body string
		valid       bool
	}{
		{"@*", `<item n="1" xsi:nil="true"/>`, false},
		{"@*", `<item xsi:nil="true"/>`, true},
		{"@xsi:nil", `<item xsi:nil="1"/><item xsi:nil="true"/>`, false},
		{"@xsi:nil", `<item xsi:nil="1"/><item xsi:nil="false"/>`, true},
		{"@xsi:nil", `<item xsi:nil="1"/><p:x xsi:nil="1"/>`, true},
		{"@xsi:schemaLocation", `<item xsi:schemaLocation="urn:a  x"/><item xsi:schemaLocation="urn:a x"/>`, false},
	} {
		s := schema(t, head+tc.field+tail, xsd.CompileOptions{Version: xsd.Version11})
		_, err := s.Validate(t.Context(), xml(t, `<root xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:p="urn:p">`+tc.body+`</root>`))
		if (err == nil) != tc.valid {
			t.Error(tc, err)
		}
	}
}

func TestImportedNotationSources(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"`
	const end = `</xs:schema>`
	const root = head + `><xs:import namespace="urn:a" schemaLocation="a"/><xs:import namespace="urn:b" schemaLocation="b"/>` + end
	const notation = head + ` targetNamespace="urn:n"><xs:notation name="format" public="file"/>` + end
	for _, version := range []xsd.Version{xsd.Version10, xsd.Version11} {
		for _, location := range []string{"n", "second"} {
			files := map[string]string{
				"a": head + ` targetNamespace="urn:a"><xs:import namespace="urn:n" schemaLocation="n"/>` + end,
				"b": head + ` targetNamespace="urn:b"><xs:import namespace="urn:n" schemaLocation="` + location + `"/>` + end,
				"n": notation, "second": notation,
			}
			opts := xsd.CompileOptions{Version: version, BaseURI: "https://schemas.test/main", Resolver: resource.ResolverFunc(func(_ context.Context, id string) (io.ReadCloser, error) {
				data, ok := files[strings.TrimPrefix(id, "https://schemas.test/")]
				if !ok {
					return nil, resource.ErrPolicy
				}
				return io.NopCloser(strings.NewReader(data)), nil
			})}
			_, err := xsd.Compile(t.Context(), xml(t, root), opts)
			if location == "n" && err != nil || location != "n" && !errors.Is(err, xsd.ErrSchema) {
				t.Errorf("%v, %s: %v", version, location, err)
			}
		}
	}
}

// XSD 1.1 simple092 and simple093 prohibit a bare NOTATION item or
// member. particlesZ007 expects the opposite for the union. Test the
// edition boundary and a usable enumerated restriction independently.
func TestNotationCarriersByEdition(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:notation name="jpeg" public="image/jpeg"/>
		<xs:notation name="png" public="image/png"/>
		<xs:simpleType name="image"><xs:restriction base="xs:NOTATION">
			<xs:enumeration value="jpeg"/>
		</xs:restriction></xs:simpleType><xs:simpleType name="carrier">`
	const tail = `</xs:simpleType><xs:element name="doc" type="carrier"/></xs:schema>`
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		opts := xsd.CompileOptions{Version: v}
		for _, kind := range []string{`<xs:list itemType="image"/>`, `<xs:union memberTypes="image"/>`} {
			bare := strings.Replace(kind, `"image"`, `"xs:NOTATION"`, 1)
			_, err := xsd.Compile(t.Context(), xml(t, head+bare+tail), opts)
			if v == xsd.Version10 && err != nil || v == xsd.Version11 && !errors.Is(err, xsd.ErrSchema) {
				t.Fatal(v, bare, err)
			}
			s := schema(t, head+kind+tail, opts)
			for _, literal := range []string{"jpeg", "png", "undeclared"} {
				_, err := s.Validate(t.Context(), xml(t, "<doc>"+literal+"</doc>"))
				if literal == "jpeg" && err != nil || literal != "jpeg" && !errors.Is(err, xsd.ErrValidation) {
					t.Fatal(v, kind, literal, err)
				}
			}
			bad := strings.Replace(head, `value="jpeg"`, `value="missing"`, 1)
			if _, err := xsd.Compile(t.Context(), xml(t, bad+kind+tail), opts); !errors.Is(err, xsd.ErrSchema) {
				t.Fatal(v, kind, err)
			}
		}
	}
}

func TestNotationInstanceTypes(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:notation name="jpeg" public="image/jpeg"/>
		<xs:simpleType name="image"><xs:restriction base="xs:NOTATION">
			<xs:enumeration value="jpeg"/>
		</xs:restriction></xs:simpleType>`
	const tail = `<xs:element name="doc"/></xs:schema>`
	const start = `<doc xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="`
	check := func(s *xsd.Schema, typ, literal string, valid bool) {
		t.Helper()
		_, err := s.Validate(t.Context(), xml(t, start+typ+`">`+literal+`</doc>`))
		if valid && err != nil || !valid && !errors.Is(err, xsd.ErrValidation) {
			t.Errorf("%s(%q): want valid=%t, got %v", typ, literal, valid, err)
		}
	}
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		s := schema(t, head+tail, xsd.CompileOptions{Version: v})
		check(s, "image", "jpeg", true)
		check(s, "image", "undeclared", false)
		check(s, "xs:QName", "undeclared", true)
		check(s, "xs:NOTATION", "jpeg", false)
		check(s, "xs:NOTATION", "undeclared", false)
	}

	s := schema(t, head+`<xs:simpleType name="images"><xs:list itemType="xs:NOTATION"/></xs:simpleType>
		<xs:simpleType name="mixed"><xs:union memberTypes="xs:NOTATION xs:integer"/></xs:simpleType>`+tail, xsd.CompileOptions{Version: xsd.Version10})
	check(s, "images", "jpeg", false)
	check(s, "images", "undeclared", false)
	check(s, "images", "", true)
	check(s, "mixed", "jpeg", false)
	check(s, "mixed", "undeclared", false)
	check(s, "mixed", "42", true)
}

func gMonthOptions() []xsd.CompileOptions {
	return []xsd.CompileOptions{
		{Version: xsd.Version10},
		{Version: xsd.Version11},
		{Version: xsd.Version11, AllowLegacyGMonth: true},
	}
}

func TestGMonthUnionAnnotation(t *testing.T) {
	const source = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:simpleType name="monthOrText"><xs:union memberTypes="xs:gMonth xs:string"/></xs:simpleType>
		<xs:simpleType name="months"><xs:list itemType="monthOrText"/></xs:simpleType>
		<xs:simpleType name="restricted"><xs:restriction base="months"><xs:length value="1"/></xs:restriction></xs:simpleType>
		<xs:attribute name="month" type="monthOrText"/>
		<xs:element name="doc" type="months"/>
		<xs:element name="limited" type="restricted"/>
		<xs:element name="fallback" type="monthOrText" default="--03--"/>
	</xs:schema>`
	for _, opts := range gMonthOptions() {
		v := opts.Version
		s := schema(t, source, opts)
		check := func(raw string, want ...string) {
			t.Helper()
			doc := xml(t, raw)
			result, err := s.Validate(t.Context(), doc)
			if err != nil {
				t.Fatal(err)
			}
			a, ok := result.Annotation(doc.Root().Node())
			if !ok || !a.HasTypedValue || len(a.Values) != len(want) {
				t.Fatalf("%v %s: %+v", v, raw, a)
			}
			for i, typ := range want {
				if got := a.Values[i].Type.Local; got != typ {
					t.Errorf("%v %s item %d: got %s, want %s", v, raw, i, got, typ)
				}
			}
		}
		legacy := "string"
		if v == xsd.Version10 || opts.AllowLegacyGMonth {
			legacy = "gMonth"
		}
		check("<doc>--03-- --05---05:00 --03 --13--</doc>", legacy, legacy, "gMonth", "string")
		check("<limited>--03--</limited>", "string")
		check("<fallback/>", "string")
		attr, err := s.ValidateAttribute(t.Context(), document.Name{Local: "month"}, "--03--", nil)
		if err != nil || len(attr.Values) != 1 || attr.Values[0].Type.Local != legacy {
			t.Errorf("%v declared attribute: %+v, %v", v, attr, err)
		}
		cast, err := s.ValidateAttributeType(t.Context(), document.Name{Local: "monthOrText"}, "--03--", nil)
		if err != nil || len(cast.Values) != 1 || cast.Values[0].Type.Local != "string" {
			t.Errorf("%v cast: %+v, %v", v, cast, err)
		}
	}
}

func TestGMonthRestrictedFixedComparison(t *testing.T) {
	const source = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:simpleType name="monthOrText"><xs:union memberTypes="xs:gMonth xs:string"/></xs:simpleType>
		<xs:simpleType name="months"><xs:list itemType="monthOrText"/></xs:simpleType>
		<xs:simpleType name="limited"><xs:restriction base="months"><xs:length value="1"/></xs:restriction></xs:simpleType>
		<xs:simpleType name="patterned"><xs:restriction base="monthOrText"><xs:pattern value=".*"/></xs:restriction></xs:simpleType>
		<xs:simpleType name="nested"><xs:union memberTypes="patterned xs:integer"/></xs:simpleType>
		<xs:simpleType name="legacyList"><xs:restriction base="months"><xs:pattern value="..03.."/></xs:restriction></xs:simpleType>
		<xs:simpleType name="mixed"><xs:union memberTypes="legacyList months"/></xs:simpleType>
		<xs:element name="same" type="nested" fixed="--03--"/>
		<xs:element name="different" type="nested" fixed="--03"/>
		<xs:element name="cross" type="mixed" fixed="--03"/>
		<xs:element name="list" type="limited" fixed="--03--"/>
		<xs:element name="union" type="patterned" fixed="--03--"/>
		<xs:element name="modern" type="limited" fixed="--03"/>
		<xs:element name="plain" type="months" fixed="--03"/>
	</xs:schema>`
	for _, opts := range gMonthOptions() {
		v := opts.Version
		s := schema(t, source, opts)
		for _, name := range []string{"list", "union", "modern", "plain", "same", "different", "cross"} {
			_, err := s.Validate(t.Context(), xml(t, "<"+name+">--03--</"+name+">"))
			valid := name == "same" || name == "list" || name == "union" || name == "plain" && (v == xsd.Version10 || opts.AllowLegacyGMonth)
			if valid && err != nil || !valid && !errors.Is(err, xsd.ErrValidation) {
				t.Errorf("edition %v %s: valid=%t got %v", v, name, valid, err)
			}
		}
	}
}

func TestGMonthRestrictedUnique(t *testing.T) {
	const source = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:simpleType name="monthOrText"><xs:union memberTypes="xs:gMonth xs:string"/></xs:simpleType>
		<xs:simpleType name="months"><xs:list itemType="monthOrText"/></xs:simpleType>
		<xs:simpleType name="limited"><xs:restriction base="months"><xs:length value="1"/></xs:restriction></xs:simpleType>
		<xs:element name="root"><xs:complexType><xs:sequence>
		<xs:element name="m" type="limited" maxOccurs="unbounded"/></xs:sequence></xs:complexType>
		<xs:unique name="u"><xs:selector xpath="m"/><xs:field xpath="."/></xs:unique>
		</xs:element></xs:schema>`
	for _, opts := range gMonthOptions() {
		v := opts.Version
		for _, restricted := range []bool{false, true} {
			src := source
			if !restricted {
				src = strings.Replace(src, `type="limited"`, `type="months"`, 1)
			}
			s := schema(t, src, opts)
			for _, second := range []string{"--03", "--03--"} {
				_, err := s.Validate(t.Context(), xml(t, "<root><m>--03--</m><m>"+second+"</m></root>"))
				valid := second == "--03" && (restricted || v == xsd.Version11 && !opts.AllowLegacyGMonth)
				if valid && err != nil || !valid && !errors.Is(err, xsd.ErrValidation) {
					t.Errorf("edition %v restricted=%t second=%q valid=%t got %v", v, restricted, second, valid, err)
				}
			}
		}
	}
}

// A bare NOTATION member cannot claim a value merely because the
// notation exists. The following enumerated type or string may claim it.
func TestNotationUnionFallback(t *testing.T) {
	const source = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:notation name="jpeg" public="image/jpeg"/>
		<xs:notation name="png" public="image/png"/>
		<xs:simpleType name="image"><xs:restriction base="xs:NOTATION">
			<xs:enumeration value="jpeg"/>
		</xs:restriction></xs:simpleType>
		<xs:simpleType name="format"><xs:union memberTypes="xs:NOTATION image xs:string"/></xs:simpleType>
		<xs:simpleType name="formats"><xs:list itemType="format"/></xs:simpleType>
		<xs:element name="doc" type="formats"/>
	</xs:schema>`
	s := schema(t, source, xsd.CompileOptions{Version: xsd.Version10})
	const values = "jpeg png undeclared"
	doc := xml(t, "<doc>"+values+"</doc>")
	result, err := s.Validate(t.Context(), doc)
	if err != nil {
		t.Fatal(err)
	}
	a, ok := result.Annotation(doc.Root().Node())
	if !ok {
		t.Fatal("missing document annotation")
	}
	cast, err := s.ValidateAttributeType(t.Context(), document.Name{Local: "formats"}, values, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, annotation := range []xsd.Annotation{a, cast} {
		if len(annotation.Values) != 3 || annotation.Values[0].Type.Local != "image" || annotation.Values[0].QName.Local != "jpeg" || annotation.Values[1].Primitive.Local != "string" || annotation.Values[2].Primitive.Local != "string" {
			t.Errorf("unexpected active members: %+v", annotation.Values)
		}
	}
}

func TestLegacyGMonthInstanceOnly(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">`
	const tail = `</xs:schema>`
	const month = `<xs:element name="m" type="xs:gMonth"`
	const source = head + month + `/>
		<xs:attribute name="a" type="xs:gMonth" fixed="--03Z"/>
		<xs:element name="restricted"><xs:simpleType><xs:restriction base="xs:gMonth">
		<xs:pattern value=".*"/></xs:restriction></xs:simpleType></xs:element>` + tail
	for _, opts := range gMonthOptions() {
		s := schema(t, source, opts)
		legacy := opts.Version == xsd.Version10 || opts.AllowLegacyGMonth
		for raw, valid := range map[string]bool{
			"<m>--03</m>":                     true,
			"<m>--03--</m>":                   legacy,
			"<m> --05---05:00 </m>":           legacy,
			"<m>--12--+14:00</m>":             legacy,
			"<m>--12--+14:01</m>":             false,
			"<m>--00--</m>":                   false,
			"<m>--13--</m>":                   false,
			"<m>--03---</m>":                  false,
			"<restricted>--03--</restricted>": false,
		} {
			_, err := s.Validate(t.Context(), xml(t, raw))
			if valid && err != nil || !valid && !errors.Is(err, xsd.ErrValidation) {
				t.Errorf("%+v %s valid=%t got %v", opts, raw, valid, err)
			}
		}
		a, err := s.ValidateAttribute(t.Context(), document.Name{Local: "a"}, "--03--Z", nil)
		if legacy && err != nil || !legacy && !errors.Is(err, xsd.ErrValidation) {
			t.Errorf("%+v fixed attribute: %v", opts, err)
		}
		if legacy && (a.Normalized != "--03--Z" || len(a.Values) != 1 || a.Values[0].Lexical != "--03Z") {
			t.Errorf("%+v attribute annotation: %+v", opts, a)
		}
		for _, decl := range []string{
			month + ` default="--03--"/>`, month + ` fixed="--03--"/>`,
			`<xs:simpleType name="m"><xs:restriction base="xs:gMonth"><xs:enumeration value="--03--"/></xs:restriction></xs:simpleType>`,
		} {
			if _, err := xsd.Compile(t.Context(), xml(t, head+decl+tail), opts); !errors.Is(err, xsd.ErrSchema) {
				t.Errorf("%+v %s: %v", opts, decl, err)
			}
		}
	}
}
