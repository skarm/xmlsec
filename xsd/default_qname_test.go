package xsd_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xsd"
)

func TestNamespacedDefaultAttributeReusesInScopePrefix(t *testing.T) {
	t.Parallel()

	const namespace = "urn:default"
	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
		targetNamespace="urn:default" elementFormDefault="qualified" attributeFormDefault="qualified">
		<xs:element name="root"><xs:complexType>
			<xs:attribute name="value" type="xs:string" default="inserted"/>
		</xs:complexType></xs:element>
	</xs:schema>`

	s := schema(t, declaration, xsd.CompileOptions{Version: xsd.Version11})
	for _, test := range []struct {
		xml, want string
	}{
		{`<root xmlns="urn:default" xmlns:q="urn:default"/>`, "q"},
		{`<root xmlns="urn:default" xmlns:q="urn:other"/>`, "xsd1"},
	} {
		t.Run(test.want, func(t *testing.T) {
			t.Parallel()

			source := xml(t, test.xml)
			result, err := s.Validate(t.Context(), source)
			if err != nil {
				t.Fatal(err)
			}

			root := result.AugmentedDocument().Root()
			attrs := root.Attributes()
			if len(attrs) != 1 || attrs[0].Name != (document.Name{Space: namespace, Local: "value"}) ||
				attrs[0].Prefix != test.want || attrs[0].Value != "inserted" {
				t.Fatalf("default attribute = %+v; want %s:value='inserted'", attrs, test.want)
			}

			if uri, found := root.Namespace(test.want); !found || uri != namespace {
				t.Fatalf("default attribute namespace = %q, %t; want %s", uri, found, namespace)
			}
		})
	}
}

func TestQNameDefaultPreservesExistingListAndSimpleContent(t *testing.T) {
	t.Parallel()

	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:t="urn:qname" targetNamespace="urn:qname">
 <xs:simpleType name="Member"><xs:union memberTypes="xs:integer xs:QName"/></xs:simpleType>
 <xs:simpleType name="List"><xs:list itemType="t:Member"/></xs:simpleType>
 <xs:element name="root"><xs:complexType><xs:simpleContent><xs:extension base="t:List">
  <xs:attribute name="given" type="t:List"/>
  <xs:attribute name="omitted" type="xs:QName" default="fresh"/>
 </xs:extension></xs:simpleContent></xs:complexType></xs:element>
</xs:schema>`
	s := schema(t, declaration, xsd.CompileOptions{Version: xsd.Version11})
	d := xml(t, `<root xmlns="urn:qname" given="  known  2 other  ">first<!--comment-->Part 2 second</root>`)
	result, err := s.Validate(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}

	augmented := result.AugmentedDocument()
	raw, err := augmented.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	actual := string(raw)
	if !strings.Contains(actual, "first<!--comment-->Part 2 ") || !strings.Contains(actual, "  xsd1:known  2 xsd1:other  ") {
		t.Fatalf("lexical layout not preserved through namespace fixup: %s", actual)
	}

	revalidated, err := s.Validate(t.Context(), xml(t, actual))
	if err != nil {
		t.Fatal(err)
	}

	root := revalidated.Document().Root()
	for _, check := range []struct {
		actual xsd.Annotation
		first  string
		last   string
	}{
		{annotation(t, revalidated, root.Node()), "firstPart", "second"},
		{attributeAnnotation(t, revalidated, root, "given"), "known", "other"},
	} {
		a := check.actual
		if len(a.Values) != 3 || a.Values[0].QName != (document.Name{Space: "urn:qname", Local: check.first}) ||
			a.Values[1].Primitive.Local != "integer" || a.Values[2].QName != (document.Name{Space: "urn:qname", Local: check.last}) {
			t.Fatalf("QName values changed after materialization: %+v", a)
		}
	}

	added := attributeAnnotation(t, revalidated, root, "omitted")
	if len(added.Values) != 1 || added.Values[0].QName != (document.Name{Local: "fresh"}) {
		t.Fatalf("no-namespace default = %+v", added)
	}

	originalGiven, _ := d.Root().Attribute(document.Name{Local: "given"})
	if originalGiven != "  known  2 other  " {
		t.Fatalf("source attribute was modified: %q", originalGiven)
	}
}

func TestQNameDefaultPreservesDescendantScope(t *testing.T) {
	t.Parallel()

	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:t="urn:qname" targetNamespace="urn:qname" elementFormDefault="qualified">
 <xs:element name="root"><xs:complexType><xs:sequence>
  <xs:element name="child" type="xs:QName"/>
 </xs:sequence><xs:attribute name="default" type="xs:QName" default="fresh"/></xs:complexType></xs:element>
</xs:schema>`
	s := schema(t, declaration, xsd.CompileOptions{Version: xsd.Version11})
	d := xml(t, `<root xmlns="urn:qname"><child>preserved</child></root>`)
	result, err := s.Validate(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}

	child := result.AugmentedDocument().Root().Children()[0]
	a := annotation(t, result, child.Node())
	if scope, _ := child.Namespace(""); scope != "urn:qname" ||
		len(a.Values) != 1 || a.Values[0].QName != (document.Name{Space: "urn:qname", Local: "preserved"}) {
		t.Fatalf("descendant default namespace %q and annotation %+v", scope, a)
	}
}

func TestQNameDefaultRejectsUnrepresentableLexicalFacet(t *testing.T) {
	t.Parallel()

	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:t="urn:qname" targetNamespace="urn:qname">
 <xs:simpleType name="Bare"><xs:restriction base="xs:QName"><xs:pattern value="[a-z]{5}"/></xs:restriction></xs:simpleType>
 <xs:element name="root"><xs:complexType>
  <xs:attribute name="given" type="t:Bare"/>
  <xs:attribute name="default" type="xs:QName" default="fresh"/>
 </xs:complexType></xs:element>
</xs:schema>`
	s := schema(t, declaration, xsd.CompileOptions{Version: xsd.Version11})
	d := xml(t, `<root xmlns="urn:qname" given="known"/>`)
	if r, err := s.Validate(t.Context(), d); r != nil || !errors.Is(err, xsd.ErrUnsupported) {
		t.Fatalf("lexically incompatible representation = %v, %v", r, err)
	}
}

func annotation(t *testing.T, r *xsd.Result, node document.Node) xsd.Annotation {
	t.Helper()

	a, ok := r.Annotation(node)
	if !ok {
		t.Fatal("expected node annotation")
	}

	return a
}

func attributeAnnotation(t *testing.T, r *xsd.Result, elem document.Element, name string) xsd.Annotation {
	t.Helper()

	a, ok := r.Attribute(elem, document.Name{Local: name})
	if !ok {
		t.Fatalf("expected annotation of attribute %q", name)
	}

	return a
}

func TestQNameDefaultPreservesUnprefixedXSIType(t *testing.T) {
	t.Parallel()

	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:review">
 <xs:complexType name="Chooser"><xs:attribute name="label" type="xs:QName" default="unknown"/></xs:complexType>
 <xs:element name="review" type="xs:anyType"/>
</xs:schema>`
	const instance = `<review xmlns="urn:review" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Chooser"/>`
	s := schema(t, declaration, xsd.CompileOptions{})
	source := xml(t, instance)
	result, err := s.Validate(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}

	output := result.AugmentedDocument()
	root := output.Root()
	name := document.Name{Space: xsd.InstanceNamespace, Local: "type"}
	lexical, present := root.Attribute(name)
	prefix, local, qualified := strings.Cut(lexical, ":")
	ns, _ := root.Namespace(prefix)

	if !present || !qualified || local != "Chooser" || ns != "urn:review" {
		t.Fatalf("augmented xsi:type %q resolves to namespace %q", lexical, ns)
	}

	original, _ := source.Root().Attribute(name)
	if original != "Chooser" {
		t.Fatalf("source xsi:type changed to %q", original)
	}

	label := attributeAnnotation(t, result, root, "label")
	if len(label.Values) != 1 || label.Values[0].QName != (document.Name{Local: "unknown"}) {
		t.Fatalf("no-namespace default = %+v", label)
	}

	raw, err := output.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	reparsed := xml(t, string(raw))
	checked, err := s.Validate(t.Context(), reparsed)
	if err != nil {
		t.Fatal(err)
	}

	want := document.Name{Space: "urn:review", Local: "Chooser"}
	if got := annotation(t, checked, reparsed.Root().Node()).Type; got != want {
		t.Fatalf("revalidated type = %v, want %v", got, want)
	}
}
