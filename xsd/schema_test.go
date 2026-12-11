package xsd_test

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/resource"
	"github.com/skarm/xmlsec/xsd"
)

func xml(t *testing.T, data string) *document.Document {
	t.Helper()

	d, err := document.Parse(t.Context(), []byte(data), document.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	return d
}

func schema(t *testing.T, data string, opt xsd.CompileOptions) *xsd.Schema {
	t.Helper()

	s, err := xsd.Compile(t.Context(), xml(t, data), opt)
	if err != nil {
		t.Fatal(err)
	}

	return s
}

const typedSchema = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:t="urn:invoice" targetNamespace="urn:invoice" elementFormDefault="qualified">
  <xs:simpleType name="Amount"><xs:restriction base="xs:decimal"><xs:minExclusive value="0"/></xs:restriction></xs:simpleType>
  <xs:simpleType name="Codes"><xs:list itemType="xs:integer"/></xs:simpleType>
  <xs:element name="invoice">
    <xs:complexType><xs:sequence>
      <xs:element name="amount" type="t:Amount"/>
      <xs:element name="codes" type="t:Codes"/>
      <xs:element name="reference"><xs:simpleType><xs:union memberTypes="xs:integer xs:QName"/></xs:simpleType></xs:element>
      <xs:element name="description" type="xs:string" default="No description"/>
      <xs:element name="note" type="xs:token" nillable="true"/>
    </xs:sequence><xs:attribute name="approved" type="xs:boolean" default="0"/></xs:complexType>
  </xs:element>
</xs:schema>`

const validInvoice = `<invoice xmlns="urn:invoice" xmlns:p="urn:reference" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <amount> 2.50 </amount><codes> 1  2 </codes><reference>p:order</reference>
  <description/><note xsi:nil="true"/>
</invoice>`

func TestSchemaForSchemasTypeUsesBuiltinBase(t *testing.T) {
	t.Parallel()

	s := schema(t, `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="http://www.w3.org/2001/XMLSchema">
		<xs:simpleType name="exampleToken"><xs:restriction base="xs:token"><xs:enumeration value="example"/></xs:restriction></xs:simpleType>
		<xs:element name="example" type="xs:exampleToken"/>
	</xs:schema>`, xsd.CompileOptions{})
	doc := xml(t, `<xs:example xmlns:xs="http://www.w3.org/2001/XMLSchema"> example </xs:example>`)
	result, err := s.Validate(t.Context(), doc)
	if err != nil {
		t.Fatal(err)
	}

	got, ok := result.Annotation(doc.Root().Node())
	want := xsd.AtomicValue{
		Type:      document.Name{Space: xsd.Namespace, Local: "exampleToken"},
		Primitive: document.Name{Space: xsd.Namespace, Local: "token"},
		Lexical:   "example",
	}
	if !ok || len(got.Values) != 1 || got.Values[0] != want {
		t.Fatalf("annotation = %+v, want %+v", got, want)
	}
}

func TestSubstitutionGroupMembershipIncludesAbstractMembers(t *testing.T) {
	t.Parallel()

	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:element name="head" type="xs:string"/>
		<xs:element name="abstract" substitutionGroup="head" abstract="true"/>
		<xs:element name="leaf" substitutionGroup="abstract"/>
		<xs:element name="unrelated" type="xs:string"/>
	</xs:schema>`
	s := schema(t, src, xsd.CompileOptions{})
	head := document.Name{Local: "head"}

	for _, local := range []string{"abstract", "leaf"} {
		if !s.IsSubstitutionGroupMember(document.Name{Local: local}, head) {
			t.Errorf("%s is missing from the substitution group", local)
		}
	}
	if s.IsSubstitutionGroupMember(document.Name{Local: "unrelated"}, head) {
		t.Error("sharing a type does not establish substitution group membership")
	}
}

func TestIdentityConstraintXPathSubset(t *testing.T) {
	t.Parallel()

	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:p="urn:rows">
		<xs:element name="root">
			<xs:complexType><xs:sequence>
				<xs:element name="group"><xs:complexType><xs:sequence>
					<xs:element name="row" type="xs:integer" maxOccurs="unbounded"/>
				</xs:sequence></xs:complexType></xs:element>
			</xs:sequence></xs:complexType>
			<xs:unique name="rows"><xs:selector xpath=".//row | ./group/row/."/><xs:field xpath="."/></xs:unique>
		</xs:element>
	</xs:schema>`
	s := schema(t, src, xsd.CompileOptions{})
	valid := xml(t, `<root><group><row>1</row><row>2</row></group></root>`)
	if _, err := s.Validate(t.Context(), valid); err != nil {
		t.Fatal(err)
	}

	duplicate := xml(t, `<root><group><row>1</row><row>01</row></group></root>`)
	if _, err := s.Validate(t.Context(), duplicate); !errors.Is(err, xsd.ErrValidation) {
		t.Fatalf("duplicate numeric field = %v, want ErrValidation", err)
	}

	legacy := strings.Replace(src, ".//row | ./group/row/.", ".//p:\u00a0row", 1)
	schema(t, legacy, xsd.CompileOptions{})

	for _, invalid := range []string{"Q{}row", "row union group", "group//row", "self::node()"} {
		bad := strings.Replace(src, ".//row | ./group/row/.", invalid, 1)
		if _, err := xsd.Compile(t.Context(), xml(t, bad), xsd.CompileOptions{}); !errors.Is(err, xsd.ErrSchema) {
			t.Errorf("selector %q = %v, want ErrSchema", invalid, err)
		}
	}
}

func TestIdentityConstraintXPathDefaultNamespaces(t *testing.T) {
	t.Parallel()

	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
		targetNamespace="urn:rows" elementFormDefault="qualified">
		<xs:element name="root">
			<xs:complexType><xs:sequence>
				<xs:element name="row" maxOccurs="unbounded">
					<xs:complexType><xs:sequence>
						<xs:element name="value" type="xs:integer" form="unqualified"/>
					</xs:sequence></xs:complexType>
				</xs:element>
			</xs:sequence></xs:complexType>
			<xs:unique name="rows">
				<xs:selector xpath="row" xpathDefaultNamespace="##targetNamespace"/>
				<xs:field xpath="value" xpathDefaultNamespace="##local"/>
			</xs:unique>
		</xs:element>
	</xs:schema>`
	s := schema(t, src, xsd.CompileOptions{Version: xsd.Version11})

	valid := xml(t, `<p:root xmlns:p="urn:rows"><p:row><value>1</value></p:row><p:row><value>2</value></p:row></p:root>`)
	if _, err := s.Validate(t.Context(), valid); err != nil {
		t.Fatal(err)
	}

	duplicate := xml(t, `<p:root xmlns:p="urn:rows"><p:row><value>1</value></p:row><p:row><value>01</value></p:row></p:root>`)
	if _, err := s.Validate(t.Context(), duplicate); !errors.Is(err, xsd.ErrValidation) {
		t.Fatalf("duplicate numeric field = %v, want ErrValidation", err)
	}
}

func TestAssertionPreservesXMLIDLexicalValue(t *testing.T) {
	t.Parallel()

	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:element name="root"><xs:complexType>
			<xs:anyAttribute processContents="skip"/>
			<xs:assert test="string(@xml:id) = '  key  '"/>
		</xs:complexType></xs:element>
	</xs:schema>`
	s := schema(t, src, xsd.CompileOptions{Version: xsd.Version11})

	if _, err := s.Validate(t.Context(), xml(t, `<root xml:id="  key  "/>`)); err != nil {
		t.Fatal(err)
	}

	if _, err := s.Validate(t.Context(), xml(t, `<root xml:id="key"/>`)); !errors.Is(err, xsd.ErrValidation) {
		t.Fatalf("assertion with different lexical value = %v, want ErrValidation", err)
	}
}

func TestSchemaTracksImportedNoNamespace(t *testing.T) {
	t.Parallel()

	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:root">
		<xs:include schemaLocation="included.xsd"/>
		<xs:import schemaLocation="unqualified.xsd"/>
	</xs:schema>`
	opts := xsd.CompileOptions{
		BaseURI: "https://schemas.example/a/root.xsd",
		Resolver: resource.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
			switch uri {
			case "https://schemas.example/a/included.xsd":
				return io.NopCloser(strings.NewReader(`<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
					<xs:element name="adopted" type="xs:string"/>
				</xs:schema>`)), nil
			case "https://schemas.example/a/unqualified.xsd":
				return io.NopCloser(strings.NewReader(`<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
					<xs:element name="unqualified" type="xs:string"/>
				</xs:schema>`)), nil
			default:
				t.Fatalf("unexpected schema load %q", uri)
				return nil, resource.ErrPolicy
			}
		}),
	}
	s := schema(t, src, opts)
	if !s.HasNamespace("urn:root") || !s.HasNamespace("") {
		t.Fatal("configured root or imported namespace is missing")
	}

	if _, ok := s.LookupElement(document.Name{Local: "unqualified"}); !ok {
		t.Fatal("no-namespace import's declaration is missing")
	}
}

func TestImportedAttributeDefaultIsVisibleDuringValidation(t *testing.T) {
	t.Parallel()

	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:include schemaLocation="includeé.xsd"/>
		<xs:element name="root" type="Included"/>
	</xs:schema>`
	const included = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:complexType name="Included">
			<xs:attribute name="mode" default="on"/>
			<xs:assert test="@mode = 'on'"/>
		</xs:complexType>
	</xs:schema>`
	s := schema(t, src, xsd.CompileOptions{
		Version: xsd.Version11,
		BaseURI: "https://schemas.example/root.xsd",
		Resolver: resource.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
			if uri != "https://schemas.example/include%C3%A9.xsd" {
				t.Fatalf("unexpected schema load %q", uri)
			}
			return io.NopCloser(strings.NewReader(included)), nil
		}),
	})
	input := xml(t, `<root/>`)
	result, err := s.Validate(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}

	mode := document.Name{Local: "mode"}
	if _, ok := input.Root().Attribute(mode); ok {
		t.Fatal("validation modified the original snapshot")
	}
	if got, ok := result.AugmentedDocument().Root().Attribute(mode); !ok || got != "on" {
		t.Fatalf("augmented mode = %q, present = %t", got, ok)
	}
}

func TestXSD11FacetValuePresence(t *testing.T) {
	t.Parallel()

	const start = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
		xmlns:vc="http://www.w3.org/2007/XMLSchema-versioning" xmlns:f="urn:foreign">
		<xs:element name="root"><xs:simpleType><xs:restriction base="xs:string">`
	const end = `</xs:restriction></xs:simpleType></xs:element></xs:schema>`
	options := xsd.CompileOptions{Version: xsd.Version11}

	for _, facet := range []string{`<xs:enumeration/>`, `<xs:enumeration values="yes"/>`, `<xs:pattern f:value=""/>`} {
		s, err := xsd.Compile(t.Context(), xml(t, start+facet+end), options)
		if s != nil || !errors.Is(err, xsd.ErrSchema) || !strings.Contains(err.Error(), "'value' is required") {
			t.Errorf("Compile(%s) returned a schema: %t, error: %v, want a missing value error", facet, s != nil, err)
		}
	}

	for _, facet := range []string{
		`<xs:enumeration value=""/>`,
		`<xs:enumeration vc:minVersion="1.2"/>`,
		`<xs:assertion test="$value = ''"/>`,
	} {
		s := schema(t, start+facet+end, options)
		if _, err := s.Validate(t.Context(), xml(t, "<root/>")); err != nil {
			t.Errorf("Validate empty value with %s: %v", facet, err)
		}
	}
}

func TestSchemaPatternFacetsUseXMLSchemaGrammar(t *testing.T) {
	t.Parallel()

	s := schema(t, `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:element name="root">
			<xs:simpleType>
				<xs:restriction base="xs:string">
					<xs:pattern value="[a-z-[aeiou]]{1001}"/>
					<xs:pattern value="^literal$"/>
				</xs:restriction>
			</xs:simpleType>
		</xs:element>
	</xs:schema>`, xsd.CompileOptions{})
	for _, value := range []string{strings.Repeat("b", 1001), "^literal$"} {
		if _, err := s.Validate(t.Context(), xml(t, "<root>"+value+"</root>")); err != nil {
			t.Fatal(err)
		}
	}
	for _, value := range []string{strings.Repeat("b", 1000), strings.Repeat("a", 1001), "literal", "x^literal$"} {
		if _, err := s.Validate(t.Context(), xml(t, "<root>"+value+"</root>")); !errors.Is(err, xsd.ErrValidation) {
			t.Fatalf("pattern accepted an invalid value of length %d: %v", len(value), err)
		}
	}
}

func TestConditionalCompilationDoesNotPruneSourceSnapshot(t *testing.T) {
	t.Parallel()

	source := xml(t, `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
		xmlns:vc="http://www.w3.org/2007/XMLSchema-versioning">
		<xs:element name="always" type="xs:string"/>
		<xs:element name="v11" type="xs:string" vc:minVersion="1.1"/>
	</xs:schema>`)
	name := document.Name{Local: "v11"}
	for _, version := range []xsd.Version{xsd.Version10, xsd.Version11} {
		s, err := xsd.Compile(t.Context(), source, xsd.CompileOptions{Version: version})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := s.LookupElement(name); ok != (version == xsd.Version11) {
			t.Fatalf("v11 present = %t with version %v", ok, version)
		}
	}
}

func TestValidateTypedSnapshot(t *testing.T) {
	t.Parallel()

	s := schema(t, typedSchema, xsd.CompileOptions{})
	d := xml(t, validInvoice)
	result, err := s.Validate(t.Context(), d)
	if err != nil || result.Document() != d {
		t.Fatalf("valid invoice = %v, %v", result, err)
	}

	typ, ok := s.LookupType(document.Name{Space: "urn:invoice", Local: "Amount"})
	if !ok || typ.Base != (document.Name{Space: xsd.Namespace, Local: "decimal"}) {
		t.Fatalf("Amount declaration = %+v, %t", typ, ok)
	}

	root := d.Root()
	assertRoot, ok := result.Annotation(root.Node())
	if !ok || assertRoot.HasTypedValue {
		t.Fatalf("element-only root annotation = %+v, %t", assertRoot, ok)
	}

	children := root.Children()
	for i, want := range []struct {
		primitive string
		lexical   string
	}{
		{"decimal", "2.50"},
		{"integer", "1"},
		{"QName", "p:order"},
		{"string", "No description"},
	} {
		a, ok := result.Annotation(children[i].Node())
		if !ok || !a.HasTypedValue || len(a.Values) == 0 || a.Values[0].Primitive.Local != want.primitive || a.Values[0].Lexical != want.lexical {
			t.Fatalf("annotation for %s = %+v, want %+v", children[i].Name().Local, a, want)
		}

		if want.primitive == "QName" && a.Values[0].QName != (document.Name{Space: "urn:reference", Local: "order"}) {
			t.Fatalf("QName annotation = %+v", a.Values[0])
		}
	}

	list, _ := result.Annotation(children[1].Node())
	if len(list.Values) != 2 || list.Values[1].Lexical != "2" {
		t.Fatalf("list = %+v", list)
	}

	list.Values[1].Lexical = "replaced"
	still, _ := result.Annotation(children[1].Node())
	if still.Values[1].Lexical != "2" {
		t.Fatal("returned annotation changed the immutable result")
	}

	nilValue, ok := result.Annotation(children[4].Node())
	if !ok || !nilValue.Nilled || !nilValue.HasTypedValue || len(nilValue.Values) != 0 {
		t.Fatalf("nilled value = %+v, %t", nilValue, ok)
	}

	flag, ok := result.Attribute(root, document.Name{Local: "approved"})
	if !ok || !flag.Defaulted || len(flag.Values) != 1 || flag.Values[0].Lexical != "0" || len(root.Attributes()) != 0 {
		t.Fatalf("default attribute or immutable input = %+v, %t, %v", flag, ok, root.Attributes())
	}

	augmented := result.AugmentedDocument()
	created, ok := augmented.Root().Attribute(document.Name{Local: "approved"})
	stamped, typed := result.Annotation(augmented.Root().AttributeNodes()[0])

	if augmented == d || !ok || created != "0" || !typed || !stamped.Defaulted || augmented.Root().Children()[3].Text() != "No description" {
		t.Fatalf("materialized defaults = %v, %q, %+v", augmented == d, created, stamped)
	}

	if other := xml(t, validInvoice); other == d {
		t.Fatal("fixture unexpectedly returned the same snapshot")
	} else if _, ok := result.Annotation(other.Root().Node()); ok {
		t.Fatal("annotation accepted a node from a different XML snapshot")
	}

	for _, bad := range []string{
		strings.Replace(validInvoice, "2.50", "-1", 1),
		strings.ReplaceAll(validInvoice, "codes>", "unrecognized>"),
		strings.Replace(validInvoice, "p:order", "unbound:order", 1),
		strings.Replace(validInvoice, `xsi:nil="true"/>`, `xsi:nil="true">value</note>`, 1),
	} {
		if result, err := s.Validate(t.Context(), xml(t, bad)); result != nil || !errors.Is(err, xsd.ErrValidation) {
			t.Fatalf("accepted invalid invoice %s: %v, %v", bad, result, err)
		}
	}
}

func TestExplicitSchemaResourcePolicy(t *testing.T) {
	t.Parallel()

	const root = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:test" xmlns:t="urn:test"><xs:include schemaLocation="types.xsd"/><xs:element name="root" type="t:Kind"/></xs:schema>`
	const types = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:test"><xs:simpleType name="Kind"><xs:restriction base="xs:token"><xs:enumeration value="allowed"/></xs:restriction></xs:simpleType></xs:schema>`
	opts := xsd.CompileOptions{BaseURI: "https://schemas.test/main.xsd"}
	if s, err := xsd.Compile(t.Context(), xml(t, root), opts); s != nil || !errors.Is(err, xsd.ErrSchema) {
		t.Fatalf("unauthorized composition = %v, %v", s, err)
	}

	calls := 0
	opts.Resolver = resource.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
		calls++
		if uri != "https://schemas.test/types.xsd" {
			t.Fatalf("unexpected schema lookup %q", uri)
		}

		return io.NopCloser(strings.NewReader(types)), nil
	})

	s := schema(t, root, opts)
	const instance = `<root xmlns="urn:test" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="urn:other https://schemas.test/unsolicited.xsd"> allowed </root>`
	if got, err := s.Validate(t.Context(), xml(t, instance)); err != nil || got == nil || calls != 1 {
		t.Fatalf("explicit resolution and ignored hints = %v, %v, calls %d", got, err, calls)
	}

	opts.MaxSchemaDocuments = 1
	if s, err := xsd.Compile(t.Context(), xml(t, root), opts); s != nil || !errors.Is(err, xsd.ErrLimit) {
		t.Fatalf("schema count limit = %v, %v", s, err)
	}
}

func TestValidateExplicitNamedTypeAndVersion(t *testing.T) {
	t.Parallel()

	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:complexType name="Balance"><xs:attribute name="positive" type="xs:integer" use="required"/><xs:assert test="@positive gt 0"/></xs:complexType>
</xs:schema>`
	if s, err := xsd.Compile(t.Context(), xml(t, src), xsd.CompileOptions{}); s != nil || !errors.Is(err, xsd.ErrSchema) {
		t.Fatalf("XSD 1.0 accepted assertion = %v, %v", s, err)
	}

	s := schema(t, src, xsd.CompileOptions{Version: xsd.Version11})
	typeName := document.Name{Local: "Balance"}
	d := xml(t, `<constructed positive="3"/>`)
	result, err := s.ValidateType(t.Context(), d, typeName)
	if err != nil {
		t.Fatal(err)
	}

	a, ok := result.Annotation(d.Root().AttributeNodes()[0])
	if !ok || len(a.Values) != 1 || a.Values[0].Primitive.Local != "integer" {
		t.Fatalf("named type attribute = %+v, %t", a, ok)
	}

	if r, err := s.ValidateType(t.Context(), xml(t, `<constructed positive="-3"/>`), typeName); r != nil || !errors.Is(err, xsd.ErrValidation) {
		t.Fatalf("assertion negative = %v, %v", r, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if r, err := s.ValidateType(ctx, d, typeName); r != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("context cancellation = %v, %v", r, err)
	}
}

func TestAmbiguousAnonymousConditionalTypeDoesNotFabricateAnnotation(t *testing.T) {
	t.Parallel()

	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
 <xs:element name="root" type="xs:string">
   <xs:alternative test="true()"><xs:simpleType><xs:restriction base="xs:string"><xs:whiteSpace value="collapse"/></xs:restriction></xs:simpleType></xs:alternative>
 </xs:element>
</xs:schema>`
	s := schema(t, declaration, xsd.CompileOptions{Version: xsd.Version11})
	d := xml(t, `<root> a  b </root>`)
	result, err := s.Validate(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}

	if a, exists := result.Annotation(d.Root().Node()); exists {
		t.Fatalf("ambiguous anonymous type acquired guessed metadata: %+v", a)
	}
}

func TestSchemaValidationOfExpandedEntities(t *testing.T) {
	t.Parallel()

	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="inventory">
    <xs:complexType>
      <xs:sequence>
        <xs:element name="row" maxOccurs="unbounded">
          <xs:complexType>
            <xs:attribute name="id" type="xs:integer" use="required"/>
            <xs:attribute name="file" type="xs:ENTITY" use="required"/>
          </xs:complexType>
        </xs:element>
      </xs:sequence>
      <xs:assert test="count(row) = 2"/>
    </xs:complexType>
    <xs:key name="unique-row"><xs:selector xpath="row"/><xs:field xpath="@id"/></xs:key>
  </xs:element>
</xs:schema>`
	const declarations = `<!DOCTYPE inventory [
  <!NOTATION csv SYSTEM "csv">
  <!ENTITY data SYSTEM "data.csv" NDATA csv>
  <!ENTITY first "<row id='1' file='data'/>">
  <!ENTITY second "<row id='2' file='data'/>">
  <!ENTITY missing "<row id='2' file='absent'/>">
]>`

	s := schema(t, src, xsd.CompileOptions{Version: xsd.Version11})
	parser := document.ParseOptions{Profile: document.DTDProfile}

	for _, tc := range []struct {
		name, rows string
		valid      bool
	}{
		{name: "expanded rows", rows: "&first;&second;", valid: true},
		{name: "assertion sees expanded count", rows: "&first;"},
		{name: "key sees expanded attributes", rows: "&first;&first;"},
		{name: "ENTITY requires an unparsed declaration", rows: "&first;&missing;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			doc, err := parser.ParseText(t.Context(), declarations+"<inventory>"+tc.rows+"</inventory>")
			if err != nil {
				t.Fatal(err)
			}

			result, err := s.Validate(t.Context(), doc)
			if tc.valid {
				if err != nil || result == nil {
					t.Fatalf("validation = %v, %v; want a valid document", result, err)
				}
			} else if result != nil || !errors.Is(err, xsd.ErrValidation) {
				t.Fatalf("validation = %v, %v; want invalid document", result, err)
			}
		})
	}
}

func TestExplicitTypeValidationDoesNotReadGlobalDefault(t *testing.T) {
	t.Parallel()

	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="value" type="xs:string" default="DEFAULT"/>
</xs:schema>`
	s := schema(t, declaration, xsd.CompileOptions{})
	d := xml(t, `<value/>`)
	r, err := s.ValidateType(t.Context(), d, document.Name{Space: xsd.Namespace, Local: "string"})
	if err != nil {
		t.Fatal(err)
	}

	a, exists := r.Annotation(r.AugmentedDocument().Root().Node())
	if !exists || a.Defaulted || len(a.Values) != 1 || a.Values[0].Lexical != "" || r.AugmentedDocument().Root().Text() != "" {
		t.Fatalf("explicit type validation inherited a declaration: %+v", a)
	}
}

func TestSkipWildcardDoesNotAnnotateGlobalAttribute(t *testing.T) {
	t.Parallel()

	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:typed">
  <xs:attribute name="value" type="xs:integer"/>
  <xs:element name="root"><xs:complexType><xs:anyAttribute processContents="skip"/></xs:complexType></xs:element>
</xs:schema>`
	s := schema(t, declaration, xsd.CompileOptions{})
	d := xml(t, `<t:root xmlns:t="urn:typed" t:value="unassessed"/>`)
	r, err := s.Validate(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}

	if a, exists := r.Annotation(d.Root().AttributeNodes()[0]); exists {
		t.Fatalf("wildcard granted a type to an unassessed attribute: %+v", a)
	}
}

func TestFixedWildcardSequenceAnnotatesOnlyAssessedPositions(t *testing.T) {
	t.Parallel()
	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="known" type="xs:integer"/>
  <xs:element name="root"><xs:complexType><xs:sequence>
    <xs:sequence minOccurs="2" maxOccurs="2"><xs:any processContents="skip"/></xs:sequence>
    <xs:any minOccurs="2" maxOccurs="2" processContents="lax"/>
  </xs:sequence></xs:complexType></xs:element>
</xs:schema>`
	s := schema(t, declaration, xsd.CompileOptions{})
	doc := xml(t, `<root xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <unknown xsi:type="xs:integer">1</unknown><!-- a comment has no particle position -->
  <known xsi:type="xs:integer">2</known><?middle keep?>
  <unknown xsi:type="xs:integer">3</unknown><known xsi:type="xs:integer">4</known>
</root>`)
	result, err := s.Validate(t.Context(), doc)
	if err != nil {
		t.Fatal(err)
	}
	integer := document.Name{Space: xsd.Namespace, Local: "integer"}
	for i, child := range result.AugmentedDocument().Root().Children() {
		annotation, assessed := result.Annotation(child.Node())
		if i < 2 && assessed {
			t.Errorf("skip position %d acquired annotation %+v", i, annotation)
		}
		if i >= 2 && (!assessed || annotation.Type != integer) {
			t.Errorf("lax position %d = %+v, %t; want %v", i, annotation, assessed, integer)
		}
	}
}

func TestFixedWildcardPositionBeforeExplicitElement(t *testing.T) {
	t.Parallel()
	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="count" type="xs:integer"/>
  <xs:element name="root"><xs:complexType><xs:sequence>
    <xs:any processContents="skip"/><xs:element ref="count"/>
  </xs:sequence></xs:complexType></xs:element>
</xs:schema>`
	s := schema(t, declaration, xsd.CompileOptions{})
	doc := xml(t, `<root xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <count xsi:type="xs:integer">1</count><count xsi:type="xs:integer">2</count>
</root>`)
	result, err := s.Validate(t.Context(), doc)
	if err != nil {
		t.Fatal(err)
	}
	children := result.AugmentedDocument().Root().Children()
	if value, assessed := result.Annotation(children[0].Node()); assessed {
		t.Errorf("wildcard position acquired annotation %+v", value)
	}
	integer := document.Name{Space: xsd.Namespace, Local: "integer"}
	if value, assessed := result.Annotation(children[1].Node()); !assessed || value.Type != integer {
		t.Errorf("explicit position = %+v, %t; want %v", value, assessed, integer)
	}
}

func TestVariableWildcardAssessment(t *testing.T) {
	t.Parallel()
	const start = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:element name="count" type="xs:integer"/>
  <xs:element name="root" type="model"/>
  <xs:complexType name="model">`
	const end = `</xs:complexType></xs:schema>`
	const root = `<root xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">`
	const unknown = `<unknown xsi:type="xs:integer">12</unknown>`
	const known = `<count xsi:type="xs:integer">24</count>`
	const skipped = `<count xsi:type="xs:integer">unassessed</count>`
	const cut = `<cut/>`
	integer := document.Name{Space: xsd.Namespace, Local: "integer"}
	for _, test := range []struct {
		name, model, content string
		version              xsd.Version
		typed                []int
	}{
		{"repeated tail", `<xs:sequence><xs:any processContents="skip"/>
      <xs:any processContents="strict" maxOccurs="unbounded"/></xs:sequence>`, skipped + unknown + known, xsd.Version10, []int{1, 2}},
		{"repeated groups", `<xs:sequence maxOccurs="unbounded">
      <xs:any processContents="skip" notQName="cut" minOccurs="0" maxOccurs="unbounded"/>
      <xs:element name="cut"/>
      <xs:any processContents="lax" notQName="cut"/>
    </xs:sequence>`, skipped + unknown + cut + known + cut + unknown, xsd.Version11, []int{3, 5}},
		{"branch precedence", `<xs:choice maxOccurs="unbounded">
      <xs:any processContents="skip"/><xs:element ref="count"/>
    </xs:choice>`, unknown + known + unknown, xsd.Version11, []int{1}},
		{"all spill", `<xs:all><xs:element ref="count" maxOccurs="2"/>
      <xs:any processContents="skip" minOccurs="0" maxOccurs="unbounded"/>
    </xs:all>`, unknown + known + known + skipped, xsd.Version11, []int{1, 2}},
		{"open suffix", `<xs:openContent mode="suffix"><xs:any processContents="lax"/></xs:openContent>
    <xs:sequence><xs:any processContents="skip"/></xs:sequence>`, skipped + unknown + known, xsd.Version11, []int{1, 2}},
		{"open interleave", `<xs:openContent mode="interleave"><xs:any processContents="skip"/></xs:openContent>
    <xs:sequence><xs:any processContents="lax" maxOccurs="2"/></xs:sequence>`, unknown + known + skipped, xsd.Version11, []int{0, 1}},
		{
			"interleave trial annotations", `<xs:openContent mode="interleave"><xs:any processContents="skip"/></xs:openContent>
    <xs:sequence><xs:any processContents="lax" minOccurs="0" maxOccurs="unbounded"/></xs:sequence>`,
			`<count>15</count><count>not an integer</count><count>25</count>`, xsd.Version11,
			[]int{0},
		},
		{
			"interleave all early failure", `<xs:openContent mode="interleave"><xs:any processContents="skip"/></xs:openContent>
    <xs:all><xs:any processContents="lax" minOccurs="0" maxOccurs="unbounded"/></xs:all>`,
			skipped + known, xsd.Version11,
			[]int{1},
		},
		{
			"suffix backtracking", `<xs:openContent mode="suffix"><xs:any processContents="skip"/></xs:openContent>
    <xs:sequence><xs:sequence minOccurs="2" maxOccurs="2"><xs:element name="a" type="xs:integer" maxOccurs="unbounded"/></xs:sequence>
      <xs:element name="b" type="xs:integer"/></xs:sequence>`,
			`<a>1</a><a>2</a><b>3</b>` + unknown, xsd.Version11,
			[]int{0, 1, 2},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			s := schema(t, start+test.model+end, xsd.CompileOptions{Version: test.version})
			doc := xml(t, root+test.content+`</root>`)
			for _, validate := range []func() (*xsd.Result, error){
				func() (*xsd.Result, error) { return s.Validate(t.Context(), doc) },
				func() (*xsd.Result, error) { return s.ValidateType(t.Context(), doc, document.Name{Local: "model"}) },
			} {
				result, err := validate()
				if err != nil {
					t.Fatal(err)
				}
				for i, child := range result.AugmentedDocument().Root().Children() {
					annotation, assessed := result.Annotation(child.Node())
					if slices.Contains(test.typed, i) {
						if !assessed || annotation.Type != integer {
							t.Errorf("child %d: expected integer annotation, got %+v, %v", i, annotation, assessed)
						}
					} else if assessed && child.Name().Local != "cut" {
						t.Errorf("child %d: unexpected annotation %+v", i, annotation)
					}
				}
			}
		})
	}
}

func TestInterleaveWildcardTypeAlternativeTrials(t *testing.T) {
	t.Parallel()
	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:complexType name="Number"><xs:simpleContent><xs:extension base="xs:integer">
    <xs:attribute name="flag" type="xs:string" default="on"/>
  </xs:extension></xs:simpleContent></xs:complexType>
  <xs:complexType name="Text"><xs:simpleContent><xs:extension base="xs:string">
    <xs:attribute name="flag" type="xs:string"/>
  </xs:extension></xs:simpleContent></xs:complexType>
  <xs:element name="value" type="xs:anyType">
    <xs:alternative test="@mode = 'number'" type="xs:integer"/>
    <xs:alternative test="not(@flag)" type="Number"/>
    <xs:alternative type="Text"/>
  </xs:element>
  <xs:element name="plain" type="xs:integer"/>
  <xs:element name="root"><xs:complexType>
    <xs:choice><xs:element ref="middle"/><xs:element ref="bounded"/><xs:element ref="explicit"/></xs:choice>
    <xs:attribute name="mode" type="xs:string" inheritable="true"/>
  </xs:complexType></xs:element>
  <xs:element name="middle"><xs:complexType>
    <xs:openContent mode="interleave"><xs:any processContents="skip"/></xs:openContent>
    <xs:sequence><xs:any processContents="lax" minOccurs="0" maxOccurs="unbounded"/></xs:sequence>
  </xs:complexType></xs:element>
  <xs:element name="bounded"><xs:complexType>
    <xs:openContent mode="interleave"><xs:any processContents="skip"/></xs:openContent>
    <xs:sequence><xs:any processContents="lax" minOccurs="0" maxOccurs="2"/></xs:sequence>
  </xs:complexType></xs:element>
  <xs:element name="explicit"><xs:complexType>
    <xs:openContent mode="interleave"><xs:any processContents="skip"/></xs:openContent>
    <xs:sequence><xs:element ref="value"/><xs:any notQName="value" processContents="lax" minOccurs="0"/></xs:sequence>
  </xs:complexType></xs:element>
</xs:schema>`
	s := schema(t, declaration, xsd.CompileOptions{Version: xsd.Version11})
	for _, test := range []struct {
		name, rootAttrs, content string
		assessedCount            int
	}{
		{"failed default never escapes", "", `<middle><value>text</value></middle>`, 0},
		{"default changes next trial", "", `<middle><value>text</value><value>99</value></middle>`, 1},
		{"inherited attribute controls typing", ` mode="number"`, `<middle><value>text</value></middle>`, 0},
		{"structural spill preserves trial changes", "", `<bounded><value>text</value><value>99</value><value>7</value></bounded>`, 2},
		{"explicit declaration influences spill", "", `<explicit><value>text</value><plain>42</plain></explicit>`, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			doc := xml(t, `<root`+test.rootAttrs+`>`+test.content+`</root>`)
			result, err := s.Validate(t.Context(), doc)
			if err != nil {
				t.Fatal(err)
			}
			for i, child := range result.AugmentedDocument().Root().Children()[0].Children() {
				annotation, assessed := result.Annotation(child.Node())
				want := i < test.assessedCount
				if assessed != want || (want && annotation.Type != (document.Name{Local: "Text"})) {
					t.Errorf("child %d: assessed=%v, got %+v; wanted assessed=%v", i, assessed, annotation, want)
				}
				if _, present := child.Attribute(document.Name{Local: "flag"}); present != want {
					t.Errorf("child %d: flag present=%v; want %v", i, present, want)
				}
			}
		})
	}
}

func TestSchemaLocationHintsVisibleWithoutResolution(t *testing.T) {
	t.Parallel()

	const source = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
 <xs:element name="root"><xs:complexType>
  <xs:assert test="exists(@xsi:schemaLocation) and exists(@xsi:noNamespaceSchemaLocation)"/>
 </xs:complexType></xs:element>
</xs:schema>`
	s := schema(t, source, xsd.CompileOptions{
		Version: xsd.Version11, BaseURI: "https://schemas.test/main.xsd",
		Resolver: resource.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
			t.Fatalf("instance hints reopened the schema resolver: %q", uri)
			return nil, resource.ErrPolicy
		}),
	})
	d := xml(t, `<root xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
		xsi:schemaLocation="urn:other https://schemas.test/ambient.xsd"
		xsi:noNamespaceSchemaLocation="different.xsd"/>`)
	if r, err := s.Validate(t.Context(), d); err != nil || r == nil {
		t.Fatalf("assertion cannot see schema-location attributes = %v, %v", r, err)
	}

	if r, err := s.Validate(t.Context(), xml(t, `<root/>`)); r != nil || !errors.Is(err, xsd.ErrValidation) {
		t.Fatalf("assertion missing schema-location attributes = %v, %v", r, err)
	}
}

func TestStreamEnvelopeFixedAttributeDoesNotAliasSchema(t *testing.T) {
	t.Parallel()

	const source = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:element name="item" type="xs:string"/>
		<xs:element name="root"><xs:complexType>
			<xs:sequence><xs:element ref="item" maxOccurs="unbounded"/></xs:sequence>
			<xs:attribute name="version" type="xs:string" fixed="original"/>
		</xs:complexType></xs:element>
	</xs:schema>`
	compiled := schema(t, source, xsd.CompileOptions{})
	root := document.Name{Local: "root"}
	plan, ok := compiled.PlanStreamEnvelope(root, document.Name{})
	if !ok || len(plan.Attributes) != 1 || plan.Attributes[0].Fixed == nil {
		t.Fatalf("expected stream envelope with a fixed attribute, got %#v", plan)
	}

	*plan.Attributes[0].Fixed = "changed"
	repeat, ok := compiled.PlanStreamEnvelope(root, document.Name{})
	if !ok || len(repeat.Attributes) != 1 || repeat.Attributes[0].Fixed == nil || *repeat.Attributes[0].Fixed != "original" {
		t.Fatalf("expected a fresh copy of the fixed attribute, got %#v", repeat)
	}
	if _, err := compiled.Validate(t.Context(), xml(t, `<root version="original"><item>x</item></root>`)); err != nil {
		t.Fatal(err)
	}
}

func TestValidateElementOmitsOnlyDocumentIntegrity(t *testing.T) {
	t.Parallel()

	const source = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
 <xs:element name="element"><xs:complexType>
  <xs:sequence><xs:element name="child" type="xs:IDREF"/></xs:sequence>
  <xs:attribute name="ref" type="xs:IDREF" use="required"/>
 </xs:complexType></xs:element>
</xs:schema>`
	s := schema(t, source, xsd.CompileOptions{Version: xsd.Version11})
	d := xml(t, `<element ref="missing"><child>alsoMissing</child></element>`)
	if r, err := s.Validate(t.Context(), d); r != nil || !errors.Is(err, xsd.ErrValidation) {
		t.Fatalf("document with unresolved IDREF = %v, %v", r, err)
	}

	r, err := s.ValidateElement(t.Context(), d)
	if err != nil || len(attributeAnnotation(t, r, d.Root(), "ref").Values) != 1 {
		t.Fatalf("detached element with unresolved document IDREF = %v, %v", r, err)
	}

	malformed := xml(t, `<element ref="missing"><child>bad name</child></element>`)
	if r, err := s.ValidateElement(t.Context(), malformed); r != nil || !errors.Is(err, xsd.ErrValidation) {
		t.Fatalf("detached element accepted malformed IDREF = %v, %v", r, err)
	}
}
