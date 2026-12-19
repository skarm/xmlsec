package transform_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/transform"
)

func TestImportNodePreservesKindValueAndOwner(t *testing.T) {
	t.Parallel()

	const ns = "urn:items"
	e := engine(t, transform.Config{})
	doc, err := document.Parse(t.Context(), []byte(`<p:r xmlns:p="urn:items" p:label="x">text<!--note--><?step next?></p:r>`), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	root := doc.Root()
	children := root.Node().Children()
	if len(children) != 3 || len(root.AttributeNodes()) != 1 {
		t.Fatalf("fixture has %d children and %d attributes", len(children), len(root.AttributeNodes()))
	}
	var binding document.Node
	for _, ns := range root.NamespaceNodes() {
		if ns.Name().Local == "p" {
			binding = ns
			break
		}
	}
	if !binding.Valid() {
		t.Fatal("fixture lacks namespace node p")
	}
	for _, tc := range []struct {
		original document.Node
		kind     string
		name     transform.Name
		value    string
	}{
		{doc.Node(), "document", transform.Name{}, "text"},
		{root.Node(), "element", transform.Name{Space: ns, Local: "r"}, "text"},
		{root.AttributeNodes()[0], "attribute", transform.Name{Space: ns, Local: "label"}, "x"},
		{children[0], "text", transform.Name{}, "text"},
		{children[1], "comment", transform.Name{}, "note"},
		{children[2], "processing-instruction", transform.Name{Local: "step"}, "next"},
		{binding, "namespace", transform.Name{Local: "p"}, ns},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			t.Parallel()

			value, err := e.ImportNode(t.Context(), tc.original)
			if err != nil {
				t.Fatal(err)
			}
			node, ok := value.Node()
			if !ok || value.Kind() != transform.NodeValue || node.Kind() != tc.kind ||
				node.Name() != tc.name || node.StringValue() != tc.value || !node.Reference().Same(tc.original) {
				t.Errorf("imported %s has kind=%q name=%v value=%q same reference=%t", tc.kind, node.Kind(), node.Name(), node.StringValue(), node.Reference().Same(tc.original))
			}
			if got, err := e.Export(t.Context(), node.Document()); got != doc || err != nil {
				t.Errorf("owner export = (%p, %v), want original document %p", got, err, doc)
			}
		})
	}
}

func TestDocumentOperationsRejectInvalidInputsAndPreserveReadErrors(t *testing.T) {
	t.Parallel()

	e := engine(t, transform.Config{})
	var nilReader *bytes.Reader
	var missing *transform.Document
	value := missing.Root()
	node, ok := value.Node()
	if value.Kind() != transform.InvalidValue || ok || node.Kind() != "" || node.StringValue() != "" || node.Reference().Valid() || node.Document() != nil {
		t.Error("zero document root exposed a valid node or owner")
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	readErr := errors.New("input read failed")
	for _, tc := range []struct {
		name, operation string
		call            func(*testing.T) error
		wantErr         error
	}{
		{"nil_reader", "parse", func(t *testing.T) error { _, err := e.ParseReader(t.Context(), nilReader); return err }, transform.ErrInput},
		{"read_error", "parse", func(t *testing.T) error {
			_, err := e.ParseReader(t.Context(), iotest.ErrReader(readErr))
			return err
		}, readErr},
		{"cancelled_parse", "parse", func(*testing.T) error { _, err := e.Parse(ctx, []byte("<r/>")); return err }, context.Canceled},
		{"missing_import", "import", func(t *testing.T) error { _, err := e.Import(t.Context(), nil); return err }, transform.ErrInput},
		{"missing_export", "export", func(t *testing.T) error { _, err := e.Export(t.Context(), missing); return err }, transform.ErrInput},
		{"invalid_import_node", "import node", func(t *testing.T) error {
			_, err := e.ImportNode(t.Context(), document.Node{})
			return err
		}, transform.ErrInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := tc.call(t)
			detail, ok := errors.AsType[*transform.Error](err)
			if !errors.Is(err, tc.wantErr) || !ok || detail.Operation != tc.operation {
				t.Errorf("operation error = %v, want %s with cause %v", err, tc.operation, tc.wantErr)
			}
		})
	}
}

const xmlIDInvalidValueExpression = `let $d := parse-xml('<r xml:id=" one &#x9; two "/>') return string($d/r/@xml:id) eq 'one two' and empty(id('one', $d))`

func relativeNamespaceExpressions() map[string]string {
	return map[string]string{
		`namespace-uri(parse-xml('<p:r xmlns:p="relative" xml:base="https://example.test/"/>')/*)`:                "relative",
		`namespace-uri(parse-xml('<r xmlns="../relative#name"/>')/*)`:                                             "../relative#name",
		`namespace-uri(parse-xml-fragment('<p:r xmlns:p="relative"/><r/>')/*[1])`:                                 "relative",
		`let $d := parse-xml('<r xmlns:a="%7e" xmlns:b="%7E" a:x="1" b:x="2"/>') return count($d/r/@*)`:           "2",
		`let $d := parse-xml('<r xmlns:a="relative" xmlns:b="relative" a:x="1" b:x="2"/>') return count($d/r/@*)`: errCodeFODC0006,
	}
}

func TestRelativeNamespaceLanguageInput(t *testing.T) {
	e := engine(t, transform.Config{})
	const source = `<p:r xmlns:p="relative" xml:base="https://example.test/"><p:child p:a="v"/></p:r>`
	for _, read := range []func() (*transform.Document, error){
		func() (*transform.Document, error) { return e.Parse(t.Context(), []byte(source)) },
		func() (*transform.Document, error) { return e.ParseReader(t.Context(), strings.NewReader(source)) },
	} {
		doc, err := read()
		if err != nil {
			t.Fatal(err)
		}
		got, err := query(t, e, `namespace-uri(/*/*)`, transform.XPath31).Evaluate(t.Context(), doc, transform.XPathContext{})
		if err != nil || text(t, got) != "relative" {
			t.Fatal(got, err)
		}
		exported, err := e.Export(t.Context(), doc)
		if err != nil {
			t.Fatal(err)
		}
		if exported.Root().Name().Space != "relative" || exported.Root().Children()[0].Name().Space != "relative" {
			t.Fatal("namespace URI was resolved against xml:base")
		}
		if _, err := document.Parse(t.Context(), []byte(source), document.DefaultLimits()); !errors.Is(err, document.ErrUnsupported) {
			t.Fatal("security parser accepted a relative namespace", err)
		}
	}
	compiled := stylesheet(t, e, sheet(version30, `<xsl:template match="/"><xsl:value-of select="namespace-uri(/*)"/></xsl:template>`))
	var out bytes.Buffer
	_, err := compiled.WriteRecords(t.Context(), &out, strings.NewReader(source), transform.StreamOptions{Records: document.RecordOptions{Path: []document.Name{{Space: "relative", Local: "r"}, {Space: "relative", Local: "child"}}}})
	if err != nil || out.String() != "relative" {
		t.Fatal("record input has a different namespace policy", out.String(), err)
	}
	for expression, want := range relativeNamespaceExpressions() {
		value, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if comparisonErrorCode(want) {
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != want {
				t.Fatal(expression, err, want)
			}
		} else if got := text(t, value); err != nil || got != want {
			t.Fatal(expression, got, err, want)
		}
	}
	for _, source := range []string{`<r xmlns:xml="relative"/>`, `<r xmlns:p="http://www.w3.org/XML/1998/namespace"/>`, `<r xmlns:xmlns="relative"/>`, `<r xmlns:p=""/>`, `<r xmlns="http://www.w3.org/2000/xmlns/"/>`} {
		if _, err := e.Parse(t.Context(), []byte(source)); err == nil {
			t.Fatal("reserved namespace accepted", source)
		}
	}
}

func TestParseXMLCharacterInput(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		// XML 1.0 Fifth Edition [26] accepts 1.x declarations when the
		// document uses only XML 1.0 syntax; encoding does not decode a string.
		for _, declaration := range []string{"1.1", "1.7"} {
			source := `<?xml version="` + declaration + `" encoding="UTF-16"?><r>text</r>`
			value, err := query(t, e, `string(parse-xml($source)/r)`, version).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: sourceName}: transform.Values(transform.String(source))}})
			if err != nil || text(t, value) != "text" {
				t.Fatal("XML 1.x declaration compatibility", declaration, value, err)
			}
		}
		for _, encoding := range []string{xmlLatinEncoding, "UTF-16", xmlASCIIEncoding, "x-unregistered-encoding"} {
			source := `<?xml version="1.0" encoding="` + encoding + `" standalone="yes"?><r>café 中</r>`

			value, err := query(t, e, `string(parse-xml($source)/r)`, version).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: sourceName}: transform.Values(transform.String(source))}})
			if err != nil || text(t, value) != xmlCharacters {
				t.Fatal("XML string was treated as encoded bytes", encoding, value, err)
			}
		}

		for _, source := range []string{
			`<?xml version="1.0" encoding="1bad"?><r/>`,
			`<?xml version="1.0" encoding="bad encoding"?><r/>`,
			`<?xml version="1.0" encoding="ISO-8859-1" encoding="UTF-8"?><r/>`,
			`<?xml version="2.0" encoding="UTF-16"?><r/>`,
			`<?xml version="1.1"?><r>&#x1;</r>`,
			`<?xml version="1.0" standalone="perhaps"?><r/>`,
		} {
			_, err := query(t, e, `parse-xml($source)`, version).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: sourceName}: transform.Values(transform.String(source))}})

			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != errCodeFODC0006 {
				t.Fatal("invalid XML declaration accepted", source, err)
			}
		}
	}
}

func TestParseXMLFragmentTextDeclaration(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		for source, want := range map[string]string{
			`<?xml encoding="UTF-16"?>café 中<a/>`:                          xmlCharacters,
			`<?xml version='1.0' encoding='x-unregistered-encoding'?>text`: serializationText,
			`<?xml-stylesheet href="style.xsl"?>text`:                      serializationText,
			`<?xml encoding = 'ISO-8859-1' ?> café 中`:                      " " + xmlCharacters,
		} {
			value, err := query(t, e, `string(parse-xml-fragment($source))`, version).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: sourceName}: transform.Values(transform.String(source))}})
			if err != nil || text(t, value) != want {
				t.Errorf("XPath %d %s: %v, %v", version, source, value, err)
			}
		}

		for _, source := range []string{
			`<?xml encoding="1bad"?><a/>`, `<?xml encoding="UTF-8"encoding="UTF-8"?><a/>`,
			`<?xml version="1.0"encoding="UTF-8"?><a/>`, `<?xml version="1.1" encoding="UTF-8"?><a/>`,
			`<?xml version="1.0"?><a/>`, `<?xml encoding="UTF-8" standalone="yes"?><a/>`,
			`<?xml encoding="UTF&#45;8"?><a/>`, `<?xml encoding="UTF-8?><a/>`,
		} {
			_, err := query(t, e, `parse-xml-fragment($source)`, version).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: sourceName}: transform.Values(transform.String(source))}})

			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != errCodeFODC0006 {
				t.Errorf("XPath %d accepted malformed text declaration %s: %v", version, source, err)
			}
		}
	}

	capped := engine(t, transform.Config{Limits: transform.Limits{MaxInputBytes: 80}})
	source := `<?xml` + strings.Repeat(" ", 80) + `encoding="UTF-8"?><a/>`

	_, err := query(t, capped, `parse-xml-fragment($source)`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: sourceName}: transform.Values(transform.String(source))}})
	if !errors.Is(err, transform.ErrLimit) {
		t.Fatal("text declaration bypassed the XML input budget", err)
	}
}

func TestProjectDOMNavigationAndSerialization(t *testing.T) {
	e := engine(t, transform.Config{})

	d, err := e.Parse(t.Context(), []byte(`<r xmlns:p="urn:p" xml:id="root"><p:item a="&amp;">ab</p:item><p:item>c</p:item></r>`))
	if err != nil {
		t.Fatal(err)
	}

	for source, want := range map[string]string{
		`string(id('root')/@xml:id)`:                            "root",
		`count(/r/*[1]/namespace::*)`:                           "2",
		`namespace-uri-for-prefix('xml',/r)`:                    document.XMLNamespace,
		`namespace-uri-for-prefix('p',/r/*[1])`:                 namespaceP,
		`count(/r/*[2]/preceding-sibling::*)`:                   "1",
		`string(/r/*[1]/following-sibling::*[1])`:               "c",
		`count(parse-xml-fragment('a<b/>c')/text())`:            "2",
		`serialize(/r/*[1],map{'omit-xml-declaration':true()})`: `<p:item xmlns:p="urn:p" a="&amp;">ab</p:item>`,
	} {
		q := query(t, e, source, transform.XPath31)

		v, err := q.Evaluate(t.Context(), d, transform.XPathContext{})
		if err != nil {
			t.Errorf("%s: %v", source, err)
			continue
		}

		if got := text(t, v); got != want {
			t.Errorf("%s = %q, want %q", source, got, want)
		}
	}
}

func xmlIDExpressions() map[string]string {
	return map[string]string{
		`let $d := parse-xml('<r xml:id=" &#x9;root&#xD; "><n xml:id=" child &#xA;"/></r>') return id(' root ', $d) is $d/r and element-with-id('child', $d) is $d/r/n`: nameTrue,
		`let $d := parse-xml('<r xml:id=" &#x9;root&#xD; "/>') return string($d/r/@xml:id) eq 'root' and data($d/r/@xml:id) instance of xs:untypedAtomic`:               nameTrue,
		`string(parse-xml-fragment('<r xml:id=" a &#x9; "/><s xml:id=" b &#xA; "/>')/s/@xml:id)`:                                                                        "b",
		`let $d := parse-xml('<r><n xml:id=" a "/><n xml:id=" b "/></r>') return string-join(id((' b ', 'a', 'a'),$d)/@xml:id, ':')`:                                    "a:b",
		xmlIDInvalidValueExpression: nameTrue,
		`let $d := parse-xml('<r xml:id=" &#xA0;root&#xA0; "/>') return string($d/r/@xml:id) eq codepoints-to-string((160,114,111,111,116,160)) and empty(id('root', $d))`:                                    nameTrue,
		`serialize(parse-xml('<r xml:id=" &#x9;root&#xD; " a=" &#x9;value&#xD; "/>')/*,map{'omit-xml-declaration':true()})`:                                                                                   `<r xml:id="root" a=" &#x9;value&#xD; "/>`,
		`let $n := parse-xml('<r xml:id=" root "/>')/* return every $m in ('xml','html','xhtml','adaptive') satisfies contains(serialize($n,map{'method':$m,'omit-xml-declaration':true()}),'xml:id="root"')`: nameTrue,
		`parse-json(serialize(parse-xml('<r xml:id=" root "/>')/*,map{'method':'json'}))`:                                                                                                                     `<r xml:id="root"/>`,
	}
}

func TestXMLIDValues(t *testing.T) {
	e := engine(t, transform.Config{})
	for expression, want := range xmlIDExpressions() {
		t.Run(expression, func(t *testing.T) {
			value, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			if err != nil || text(t, value) != want {
				t.Fatal(value, err, "want", want)
			}
		})
	}
}

func TestXMLIDImportPreservesSnapshot(t *testing.T) {
	ctx := t.Context()
	e := engine(t, transform.Config{})
	xml := []byte(`<r xml:id=" &#x9;root&#xD; "><n xml:id=" child "/></r>`)
	original, err := document.Parse(ctx, xml, document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	before, err := original.XML(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, imported := range []bool{false, true} {
		var d *transform.Document
		if imported {
			d, err = e.Import(ctx, original)
		} else {
			d, err = e.ParseReader(ctx, bytes.NewReader(xml))
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, version := range []transform.XPathVersion{transform.XPath10, transform.XPath20, transform.XPath30, transform.XPath31} {
			q := query(t, e, `string(id('root')/@xml:id) = 'root' and count(id(' child ')) = 1`, version)
			value, err := q.Evaluate(ctx, d, transform.XPathContext{})
			if err != nil || text(t, value) != nameTrue {
				t.Fatal("parse/import xml:id mismatch", imported, version, value, err)
			}
		}
		if imported {
			exported, err := e.Export(ctx, d)
			if err != nil || exported != original {
				t.Fatal("normalization replaced the original snapshot", err)
			}
		}
	}
	attribute := original.Root().AttributeNodes()[0]
	value, err := e.ImportNode(ctx, attribute)
	if err != nil {
		t.Fatal(err)
	}
	node, ok := value.Node()
	if !ok || node.StringValue() != "root" || node.Reference() != attribute {
		t.Fatal("xml:id view lost normalized value or original identity", value)
	}
	after, err := original.XML(ctx)
	if err != nil || !bytes.Equal(before, after) || attribute.Value() != " \troot\r " {
		t.Fatal("XDM normalization modified the XML snapshot", string(after), err)
	}
}

func TestXSLTBuildsOnProjectDOMWithoutMutatingSource(t *testing.T) {
	e := engine(t, transform.Config{})

	source, err := document.Parse(t.Context(), []byte(`<r xmlns:p="urn:p"> <p:item a="&amp;">x</p:item> <p:item xml:space="preserve"> </p:item> </r>`), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}

	before, err := source.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	d, err := e.Import(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}

	s := stylesheet(t, e, `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0"><xsl:strip-space elements="*"/><xsl:output omit-xml-declaration="yes"/><xsl:template match="/"><xsl:copy-of select="*"/></xsl:template></xsl:stylesheet>`)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			out, err := s.Transform(t.Context(), d, transform.XSLTContext{})
			if err != nil {
				t.Error(err)
				return
			}

			parsed, err := document.Parse(t.Context(), out.Primary, document.DefaultLimits())
			if err != nil {
				t.Error(err)
				return
			}

			if len(parsed.Root().Children()) != 2 || parsed.Root().Children()[1].Text() != " " {
				t.Errorf("strip/space semantics lost: %s", out.Primary)
			}

			if got, _ := parsed.Root().Children()[0].Attribute(document.Name{Local: "a"}); got != "&" {
				t.Errorf("attribute was reinterpreted: %s", out.Primary)
			}
		})
	}

	wg.Wait()

	after, err := source.XML(t.Context())
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("source snapshot changed", string(after), err)
	}
	// Adjacent text instructions form one XDM text node.
	s = stylesheet(t, e, sheet(version30, `<xsl:template name="start"><xsl:variable name="v"><xsl:text>a</xsl:text><xsl:text>b</xsl:text></xsl:variable><xsl:value-of select="concat(count($v/text()),':',string($v))"/></xsl:template>`))

	out, err := s.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
	if err != nil || string(out.Primary) != "1:ab" {
		t.Fatal("adjacent text nodes were not merged", out, err)
	}
}

func TestXSLTProjectDOMSequenceSplices(t *testing.T) {
	e := engine(t, transform.Config{})
	for body, want := range map[string]string{
		`<xsl:variable name="v"><xsl:text>left</xsl:text><xsl:sequence select="('one','two')"/><xsl:text>right</xsl:text></xsl:variable><xsl:value-of select="concat(count($v/text()),':',string($v))"/>`:                         "1:leftone tworight",
		`<xsl:variable name="v"><a/><xsl:on-non-empty><xsl:text>one</xsl:text><xsl:text>two</xsl:text></xsl:on-non-empty><b/></xsl:variable><xsl:value-of select="concat(name($v/*[1]),':',string($v),':',name($v/*[last()]))"/>`: "a:onetwo:b",
	} {
		s := stylesheet(t, e, sheet(version30, `<xsl:template name="start">`+body+`</xsl:template>`))

		out, err := s.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
		if err != nil {
			t.Fatal(err)
		}

		if string(out.Primary) != want {
			t.Errorf("%s: got %s, want %s: %v", body, out.Primary, want, err)
		}
	}
}

type conditionalContentCase struct {
	name string
	body string
	want string
}

func conditionalContentCases() []conditionalContentCase {
	check := func(name, body, expression string) conditionalContentCase {
		return conditionalContentCase{name, `<xsl:variable name="v" as="item()*">` + body + `</xsl:variable><xsl:sequence select="` + expression + `"/>`, nameTrue}
	}
	return []conditionalContentCase{
		check("mixed atomic values", `<xsl:where-populated><xsl:sequence select="('', 'a', '', 2, xs:anyURI(''), xs:hexBinary(''), xs:base64Binary(''))"/></xsl:where-populated>`, `deep-equal($v,('a',2))`),
		check("mixed maps", `<xsl:where-populated><xsl:sequence select="(map{},map{'n':()},map{})"/></xsl:where-populated>`, `count($v) eq 1 and map:contains($v,'n')`),
		check("mixed arrays", `<xsl:where-populated><xsl:sequence select="([], [()], [''], [[],['',[]]], [(),['',0]])"/></xsl:where-populated>`, `count($v) eq 1 and $v instance of array(*) and deep-equal($v,[(),['',0]])`),
		check("array flattening preserves nonempty map", `<xsl:where-populated><xsl:sequence select="([map{}],[[map{'n':()}]])"/></xsl:where-populated>`, `count($v) eq 1 and map:contains($v?1?1,'n')`),
		check("element with empty child", `<xsl:where-populated><empty/><outer><inner/></outer><xsl:element name="computed"><inner/></xsl:element></xsl:where-populated>`, `count($v) eq 2 and name($v[1]) eq 'outer' and name($v[2]) eq 'computed'`),
		check("child nodes determine emptiness", `<xsl:where-populated><a><xsl:comment/></a><b><xsl:processing-instruction name="p"/></b><c><xsl:text> </xsl:text></c><d a="value"/></xsl:where-populated>`, `count($v) eq 3 and deep-equal($v/name(),('a','b','c'))`),
		check("document with empty element", `<xsl:where-populated><xsl:document/><xsl:document><a/></xsl:document></xsl:where-populated>`, `count($v) eq 1 and $v instance of document-node() and exists($v/a)`),
		check("comments and instructions individually", `<xsl:where-populated><xsl:comment/><xsl:comment>kept</xsl:comment><xsl:processing-instruction name="p"/><xsl:processing-instruction name="p">kept</xsl:processing-instruction><xsl:text/><xsl:text> </xsl:text></xsl:where-populated>`, `count($v) eq 3 and $v[1] instance of comment() and $v[2] instance of processing-instruction(p) and string($v[3]) eq ' '`),
		check("attribute items individually", `<xsl:where-populated><xsl:attribute name="empty"/><xsl:attribute name="full">value</xsl:attribute></xsl:where-populated>`, `count($v) eq 1 and $v instance of attribute(full) and string($v) eq 'value'`),
		check("empty attribute preserves old value", `<r a="keep"><xsl:where-populated><xsl:attribute name="a"/></xsl:where-populated></r>`, `$v/@a eq 'keep'`),
		check("empty late attribute is removed", `<r a="keep"><a/><xsl:where-populated><xsl:attribute name="a"/></xsl:where-populated></r>`, `$v/@a eq 'keep' and exists($v/a)`),
		check("nested document empty fallback", `<r><xsl:where-populated><xsl:element name="name"><xsl:where-populated><xsl:document/></xsl:where-populated></xsl:element></xsl:where-populated><xsl:on-empty><fallback/></xsl:on-empty></r>`, `exists($v/fallback) and empty($v/name)`),
		check("nested document kept", `<r><xsl:where-populated><xsl:element name="name"><xsl:where-populated><xsl:document><e/></xsl:document></xsl:where-populated></xsl:element></xsl:where-populated><xsl:on-empty><fallback/></xsl:on-empty></r>`, `exists($v/name/e) and empty($v/fallback)`),
		check("conditional output before filtering", `<xsl:where-populated><xsl:sequence select="''"/><xsl:on-empty>fallback</xsl:on-empty></xsl:where-populated>`, `count($v) eq 1 and string($v) eq 'fallback'`),
		check("node identity survives sequence filtering", `<xsl:variable name="n" as="element()"><r><a/></r></xsl:variable><xsl:where-populated><xsl:sequence select="$n"/></xsl:where-populated><xsl:sequence select="$n"/>`, `count($v) eq 2 and $v[1] is $v[2]`),
		check("namespace in constructed element", `<r><xsl:where-populated><xsl:namespace name="p" select="'urn:kept'"/></xsl:where-populated></r>`, `namespace-uri-for-prefix('p',$v) eq 'urn:kept'`),
		check("namespace sequence copy", `<xsl:variable name="n" as="element()"><r xmlns:p="urn:kept"/></xsl:variable><r><xsl:sequence select="$n/namespace::p"/></r>`, `namespace-uri-for-prefix('p',$v) eq 'urn:kept'`),
		check("vacuous values survive unused nonempty action", `<xsl:sequence select="''"/><xsl:on-non-empty select="error()"/>`, `count($v) eq 1 and $v instance of xs:string and $v eq ''`),
		check("empty array triggers replacement", `<xsl:sequence select="[[(),['']]]"/><xsl:on-empty select="'fallback'"/>`, `deep-equal($v,'fallback')`),
		check("empty map is not vacuous", `<xsl:sequence select="map{}"/><xsl:on-empty select="error()"/>`, `count($v) eq 1 and $v instance of map(*) and map:size($v) eq 0`),
		check("empty element is not vacuous", `<empty/><xsl:on-empty select="error()"/>`, `count($v) eq 1 and $v instance of element(empty)`),
		check("nonempty action keeps item order", `<xsl:on-non-empty select="'before'"/><xsl:sequence select="'middle'"/><xsl:on-non-empty select="'after'"/><xsl:on-empty select="error()"/>`, `deep-equal($v,('before','middle','after'))`),
		check("unchosen body has no effects", `<r><xsl:on-non-empty><xsl:message terminate="yes">unused</xsl:message></xsl:on-non-empty></r>`, `count($v) eq 1 and empty($v/node())`),
		{"selected action error", `<xsl:sequence select="''"/><xsl:on-empty select="error()"/>`, "FOER0000"},
		check("xml namespace item", `<xsl:where-populated><xsl:namespace name="xml" select="'http://www.w3.org/XML/1998/namespace'"/></xsl:where-populated>`, `count($v) eq 1 and name($v) eq 'xml' and string($v) eq 'http://www.w3.org/XML/1998/namespace'`),
		{"empty default namespace value", `<r><xsl:where-populated><xsl:namespace name="" select="''"/></xsl:where-populated></r>`, "XTDE0930"},
		check("shallow copy keeps nested filtered content", `<xsl:for-each select="parse-xml('&lt;a>&lt;b/>&lt;/a>')/*"><xsl:where-populated><xsl:copy><xsl:for-each select="*"><xsl:where-populated><xsl:copy><xsl:text>data</xsl:text></xsl:copy></xsl:where-populated></xsl:for-each></xsl:copy></xsl:where-populated></xsl:for-each>`, `count($v) eq 1 and $v/self::a/b eq 'data'`),
		check("shallow document copy keeps complex content", `<xsl:for-each select="parse-xml('&lt;a/>')"><xsl:where-populated><xsl:copy><xsl:sequence select="1,2"/><a/></xsl:copy></xsl:where-populated></xsl:for-each>`, `count($v) eq 1 and $v instance of document-node() and string($v) eq '1 2' and exists($v/a)`),
		{"atomic adjacency after filtering", `<r><xsl:where-populated><xsl:sequence select="1"/><xsl:text/><xsl:sequence select="2"/></xsl:where-populated></r>`, "1 2"},
		{"late attribute", `<r><a/><xsl:where-populated><xsl:attribute name="a">value</xsl:attribute></xsl:where-populated></r>`, "XTDE0410"},
		{"document attribute", `<xsl:document><xsl:where-populated><xsl:attribute name="a">value</xsl:attribute></xsl:where-populated></xsl:document>`, "XTDE0420"},
		{"late namespace", `<r><a/><xsl:where-populated><xsl:namespace name="p" select="'urn:p'"/></xsl:where-populated></r>`, "XTDE0410"},
		{"document namespace", `<xsl:document><xsl:where-populated><xsl:namespace name="p" select="'urn:p'"/></xsl:where-populated></xsl:document>`, "XTDE0420"},
		{"conflicting namespace", `<r xmlns:p="urn:old"><xsl:where-populated><xsl:namespace name="p" select="'urn:new'"/></xsl:where-populated></r>`, "XTDE0430"},
		{"default namespace on no namespace element", `<r><xsl:where-populated><xsl:namespace name="" select="'urn:new'"/></xsl:where-populated></r>`, "XTDE0440"},
	}
}

func conditionalContentSheet(test conditionalContentCase) string {
	return sheet(version30, `<xsl:template xmlns:map="http://www.w3.org/2005/xpath-functions/map" name="start">`+test.body+`</xsl:template>`)
}

func TestXSLTConditionalContent(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range conditionalContentCases() {
		t.Run(test.name, func(t *testing.T) {
			source := conditionalContentSheet(test)
			for _, mode := range []transform.ResultMode{transform.ResultDefault, transform.ResultRaw, transform.ResultDocument} {
				compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{})
				if err != nil {
					t.Fatal(err)
				}
				for range 2 {
					result, err := compiled.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: mode})
					if comparisonErrorCode(test.want) {
						var detail *transform.Error
						if !errors.As(err, &detail) || detail.Code != test.want {
							t.Fatal(mode, result, err, test.want)
						}
					} else {
						if err != nil {
							t.Fatal(mode, err)
						}
						output, err := result.Serialize(t.Context())
						if err != nil || string(output.Primary) != test.want {
							t.Fatal(mode, output, err, test.want)
						}
					}
				}
			}
			got, err := resourceStylesheetResult(t, e, source, true)
			if comparisonErrorCode(test.want) {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != test.want {
					t.Fatal(got, err, test.want)
				}
			} else if err != nil || got != test.want {
				t.Fatal(got, err, test.want)
			}
		})
	}
}

func templateNodeResultCases() []dynamicXPathCase {
	namespace := `<xsl:template name="nodes" as="node()*"><xsl:namespace name="xml" select="'http://www.w3.org/XML/1998/namespace'"/><xsl:namespace name="p" select="'urn:result'"/></xsl:template>`
	attribute := `<xsl:template name="nodes" as="node()*"><xsl:attribute name="a">value</xsl:attribute></xsl:template>`
	return []dynamicXPathCase{
		{"typed namespace nodes", namespace, `<xsl:variable name="v" as="element()"><r><xsl:call-template name="nodes"/></r></xsl:variable><xsl:sequence select="namespace-uri-for-prefix('p',$v) eq 'urn:result'"/>`, nameTrue},
		{"typed late namespace", namespace, `<r><a/><xsl:call-template name="nodes"/></r>`, "XTDE0410"},
		{"typed document namespace", namespace, `<xsl:document><xsl:call-template name="nodes"/></xsl:document>`, "XTDE0420"},
		{"typed late attribute", attribute, `<r><a/><xsl:call-template name="nodes"/></r>`, "XTDE0410"},
		{"typed document attribute", attribute, `<xsl:document><xsl:call-template name="nodes"/></xsl:document>`, "XTDE0420"},
	}
}

func TestXSLTTemplateNodeResults(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range templateNodeResultCases() {
		t.Run(test.name, func(t *testing.T) {
			for _, nested := range []bool{false, true} {
				got, err := resourceStylesheetResult(t, e, dynamicXPathSheet(test), nested)
				if comparisonErrorCode(test.want) {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != test.want {
						t.Fatal(nested, got, err, test.want)
					}
				} else if err != nil || got != test.want {
					t.Fatal(nested, got, err, test.want)
				}
			}
		})
	}
}

func catchObjectCases() []dynamicXPathCase {
	return []dynamicXPathCase{
		{"atomic object", "", `error(QName('urn:error','e:FAIL'),'details',(1,'two',3))`, `deep-equal($err:value,(1,'two',3))`},
		{"empty object", "", `error((),'details',())`, `empty($err:value)`},
		{"node identity", `<xsl:variable name="n" as="element()"><n/></xsl:variable>`, `error((),'details',$n)`, `count($err:value) eq 1 and $err:value is $n`},
		{"map object", "", `error((),'details',map{'items':[1,2]})`, `$err:value instance of map(*) and $err:value?items?2 eq 2`},
		{"function object", "", `error((),'details',upper-case#1)`, `$err:value instance of function(*) and $err:value('mixed') eq 'MIXED'`},
		{"explicit empty description", "", `error((),'')`, `count($err:description) eq 1 and $err:description eq ''`},
		{"qualified code", "", `error(QName('urn:error','e:FAIL'),'details',42)`, `namespace-uri-from-QName($err:code) eq 'urn:error' and local-name-from-QName($err:code) eq 'FAIL' and $err:description eq 'details' and $err:value eq 42`},
		{"optional coordinates", "", `error()`, `(empty($err:line-number) or $err:line-number gt 0) and (empty($err:column-number) or $err:column-number gt 0) and (empty($err:module) or string-length($err:module) gt 0)`},
	}
}

func catchObjectSheet(test dynamicXPathCase, rollback, form string) string {
	body := `<xsl:sequence select="` + test.body + `"/>`
	selectAttr := ""
	if form == "select" {
		body = ""
		selectAttr = ` select="` + test.body + `"`
	}
	return sheet(version30, test.global+`<xsl:template xmlns:err="http://www.w3.org/2005/xqt-errors" name="start"><xsl:try rollback-output="`+rollback+`"`+selectAttr+`>`+body+`<xsl:catch errors="*" select="`+test.want+`"/></xsl:try></xsl:template>`)
}

func TestXSLTCatchObjects(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range catchObjectCases() {
		t.Run(test.name, func(t *testing.T) {
			for _, rollback := range []string{"yes", "no"} {
				for _, form := range []string{"body", "select"} {
					source := catchObjectSheet(test, rollback, form)
					for _, nested := range []bool{false, true} {
						got, err := resourceStylesheetResult(t, e, source, nested)
						if err != nil || got != nameTrue {
							t.Fatal(rollback, form, nested, got, err)
						}
					}
				}
			}
		})
	}
}

func namespaceInheritanceCases() []dynamicXPathCase {
	cases := make([]dynamicXPathCase, 0, 50)
	for _, sourceNS := range []string{"", "urn:source"} {
		source := `&lt;b:request xmlns:b=&quot;urn:b&quot; xmlns=&quot;` + sourceNS + `&quot;>&lt;header>&lt;x/>&lt;/header>&lt;/b:request>`
		global := `<xsl:variable name="n" select="parse-xml('` + source + `')/*"/><xsl:template name="nodes" as="element()"><xsl:sequence select="$n"/></xsl:template>`
		for _, inherit := range []string{"yes", "no"} {
			for _, constructor := range []string{"literal", "computed", "copy"} {
				opening, closing := `<parent xmlns="urn:destination" xsl:inherit-namespaces="`+inherit+`">`, `</parent>`
				switch constructor {
				case "computed":
					opening, closing = `<xsl:element name="parent" namespace="urn:destination" inherit-namespaces="`+inherit+`">`, `</xsl:element>`
				case "copy":
					opening, closing = `<xsl:for-each select="parse-xml('&lt;parent xmlns=&quot;urn:destination&quot;/>')/*"><xsl:copy inherit-namespaces="`+inherit+`">`, `</xsl:copy></xsl:for-each>`
				}
				for _, delivery := range []string{"sequence", "copy-of", "typed template"} {
					content := `<xsl:sequence select="$n"/>`
					if delivery == "copy-of" {
						content = `<xsl:copy-of select="$n"/>`
					}
					if delivery == "typed template" {
						content = `<xsl:call-template name="nodes"/>`
					}
					want := sourceNS
					if inherit == "yes" && sourceNS == "" {
						want = "urn:destination"
					}
					body := `<xsl:variable name="v" as="element()">` + opening + content + closing + `</xsl:variable><xsl:variable name="roundtrip" select="parse-xml(serialize($v,map{'method':'xml','omit-xml-declaration':true()}))/*"/><xsl:sequence select="string(namespace-uri-for-prefix('', $v/*)) eq '` + want + `' and namespace-uri($v/*/*) eq '` + sourceNS + `' and string(namespace-uri-for-prefix('',$n)) eq '` + sourceNS + `' and string(namespace-uri-for-prefix('', $roundtrip/*)) eq '` + want + `' and namespace-uri($roundtrip/*/*) eq '` + sourceNS + `'"/>`
					cases = append(cases, dynamicXPathCase{constructor + " " + inherit + " " + delivery + " " + sourceNS, global, body, nameTrue})
				}
			}
		}
	}
	source := `<xsl:variable name="n" select="parse-xml('&lt;b:request xmlns:b=&quot;urn:b&quot;>&lt;header/>&lt;/b:request>')/*"/>`
	cases = append(cases,
		dynamicXPathCase{"outer inheritance crosses inner no", source, `<xsl:variable name="v" as="element()"><outer xmlns="urn:destination"><inner xsl:inherit-namespaces="no"><xsl:sequence select="$n"/></inner></outer></xsl:variable><xsl:sequence select="namespace-uri-for-prefix('', $v/*/*) eq 'urn:destination' and namespace-uri($v/*/*/*) eq ''"/>`, nameTrue},
		dynamicXPathCase{"no namespace intermediate blocks inheritance", source, `<xsl:variable name="v" as="element()"><outer xmlns="urn:destination"><inner xmlns=""><xsl:sequence select="$n"/></inner></outer></xsl:variable><xsl:sequence select="string(namespace-uri-for-prefix('', $v/*/*)) eq '' and namespace-uri($v/*/*/*) eq ''"/>`, nameTrue},
		dynamicXPathCase{"copy without namespaces inherits destination", source, `<xsl:variable name="v" as="element()"><parent xmlns="urn:destination"><xsl:copy-of select="$n" copy-namespaces="no"/></parent></xsl:variable><xsl:sequence select="namespace-uri-for-prefix('', $v/*) eq 'urn:destination' and namespace-uri($v/*/*) eq ''"/>`, nameTrue})
	cases = append(cases,
		dynamicXPathCase{"ancestor named namespace crosses inner no", "", `<xsl:variable name="v" as="element()"><outer xmlns:p="urn:ancestor"><inner xsl:inherit-namespaces="no"><leaf/></inner></outer></xsl:variable><xsl:sequence select="namespace-uri-for-prefix('p',$v/*/*) eq 'urn:ancestor'"/>`, nameTrue},
		dynamicXPathCase{"no namespace element retains named inheritance", "", `<xsl:variable name="v" as="element()"><outer xmlns="urn:default" xmlns:p="urn:ancestor"><inner xmlns="" xsl:inherit-namespaces="no"><leaf/></inner></outer></xsl:variable><xsl:sequence select="namespace-uri-for-prefix('p',$v/*/*) eq 'urn:ancestor' and string(namespace-uri-for-prefix('',$v/*/*)) eq ''"/>`, nameTrue},
		dynamicXPathCase{"local named binding blocks ancestor", "", `<xsl:variable name="v" as="element()"><outer xmlns:p="urn:ancestor"><inner xmlns:p="urn:local"><leaf/></inner></outer></xsl:variable><xsl:sequence select="namespace-uri-for-prefix('p',$v/*/*) eq 'urn:local'"/>`, nameTrue})

	cases = append(cases,
		dynamicXPathCase{"conflicting local binding stops ancestor inheritance", "", `<xsl:variable name="v" as="element()"><outer xmlns:p="urn:ancestor"><inner xmlns:p="urn:local" xsl:inherit-namespaces="no"><xsl:element name="leaf"/></inner></outer></xsl:variable><xsl:sequence select="empty(namespace-uri-for-prefix('p',$v/*/*))"/>`, nameTrue},
		dynamicXPathCase{"identical local binding stops ancestor inheritance", "", `<xsl:variable name="v" as="element()"><outer xmlns:p="urn:ancestor"><inner xsl:inherit-namespaces="no"><xsl:element name="leaf"/></inner></outer></xsl:variable><xsl:sequence select="empty(namespace-uri-for-prefix('p',$v/*/*))"/>`, nameTrue},
		dynamicXPathCase{"computed local binding stops ancestor inheritance", "", `<xsl:variable name="v" as="element()"><outer xmlns:p="urn:ancestor"><xsl:element name="p:inner" inherit-namespaces="no"><xsl:element name="leaf"/></xsl:element></outer></xsl:variable><xsl:sequence select="empty(namespace-uri-for-prefix('p',$v/*/*))"/>`, nameTrue},
		dynamicXPathCase{"unrelated local binding is not inherited by ancestor", "", `<xsl:variable name="v" as="element()"><outer><inner xmlns:p="urn:local" xsl:inherit-namespaces="no"><xsl:element name="leaf"/></inner></outer></xsl:variable><xsl:sequence select="empty(namespace-uri-for-prefix('p',$v/*/*))"/>`, nameTrue})

	cases = append(cases,
		dynamicXPathCase{"undeclared prefix is absent from QName functions", "", `<xsl:variable name="v" as="element()"><parent xmlns:p="urn:p" xsl:inherit-namespaces="no"><xsl:element name="child"/></parent></xsl:variable><xsl:sequence select="empty(namespace-uri-for-prefix('p',$v/*)) and not(in-scope-prefixes($v/*)='p')"/>`, nameTrue},
		dynamicXPathCase{"undeclared prefix cannot resolve QName", "", `<xsl:variable name="v" as="element()"><parent xmlns:p="urn:p" xsl:inherit-namespaces="no"><xsl:element name="child"/></parent></xsl:variable><xsl:try select="resolve-QName('p:x',$v/*)"><xsl:catch errors="Q{http://www.w3.org/2005/xqt-errors}FONS0004" select="true()"/></xsl:try>`, nameTrue},
		dynamicXPathCase{"absent default namespace has empty cardinality", "", `<xsl:sequence select="empty(namespace-uri-for-prefix('',parse-xml('&lt;r xmlns=&quot;&quot;/>')/*))"/>`, nameTrue})

	cases = append(cases, dynamicXPathCase{"literal child retains own namespace despite no inheritance", "", `<xsl:variable name="v" as="element()"><parent xmlns:p="urn:p" xsl:inherit-namespaces="no"><child/></parent></xsl:variable><xsl:sequence select="namespace-uri-for-prefix('p',$v/*) eq 'urn:p' and in-scope-prefixes($v/*)='p'"/>`, nameTrue})

	return cases
}

func TestXSLTDefaultNamespaceInheritance(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range namespaceInheritanceCases() {
		t.Run(test.name, func(t *testing.T) {
			source := dynamicXPathSheet(test)
			for _, mode := range []transform.ResultMode{transform.ResultDefault, transform.ResultRaw, transform.ResultDocument} {
				compiled := stylesheet(t, e, source)
				for range 2 {
					result, err := compiled.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: mode})
					if err != nil {
						t.Fatal(mode, err)
					}
					output, err := result.Serialize(t.Context())
					if err != nil || string(output.Primary) != nameTrue {
						t.Fatal(mode, output, err)
					}
				}
			}
			got, err := resourceStylesheetResult(t, e, source, true)
			if err != nil || got != nameTrue {
				t.Fatal(got, err)
			}
		})
	}
}

func TestImportedDocumentBaseURI(t *testing.T) {
	const base = "https://example.test/input/document.xml"
	const source = `<?before data?><r xml:base="assets/"><item/></r><?after data?>`
	e := engine(t, transform.Config{})
	program := query(t, e, `string-join((base-uri(/), empty(document-uri(/)), /processing-instruction() ! base-uri(.), base-uri(/r/item)), '|')`, transform.XPath31)
	for _, profile := range []document.ParseProfile{document.SecurityProfile, document.DTDProfile} {
		options := document.ParseOptions{Profile: profile, BaseURI: base}
		for _, parse := range []func() (*document.Document, error){
			func() (*document.Document, error) { return options.Parse(t.Context(), []byte(source)) },
			func() (*document.Document, error) { return options.ParseText(t.Context(), source) },
		} {
			snapshot, err := parse()
			if err != nil {
				t.Fatal(err)
			}
			doc, err := e.Import(t.Context(), snapshot)
			if err != nil {
				t.Fatal(err)
			}
			got, err := program.Evaluate(t.Context(), doc, transform.XPathContext{})
			want := base + "|true|" + strings.Repeat(base+"|", 2) + "https://example.test/input/assets/"
			if err != nil || text(t, got) != want {
				t.Fatalf("profile %d: got %v, error %v, want %q", profile, got, err, want)
			}
		}
	}
}

func TestXSLTResultElementDocumentBaseURI(t *testing.T) {
	const base = "https://example.test/input/document.xml"
	const source = `<r xml:base="assets/"><item xml:base="images/"/></r>`
	e := engine(t, transform.Config{})
	snapshot, err := (document.ParseOptions{BaseURI: base}).ParseText(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	input, err := e.Import(t.Context(), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	compiled := stylesheet(t, e, sheet(version30, `<xsl:template match="/"><xsl:sequence select="/r/item"/></xsl:template>`))
	program := query(t, e, `string(base-uri(/*))`, transform.XPath31)
	for _, test := range []struct {
		mode transform.ResultMode
		want string
	}{
		{transform.ResultRaw, "https://example.test/input/assets/images/"},
		{transform.ResultDocument, "https://example.test/output/images/"},
	} {
		result, err := compiled.Execute(t.Context(), input, transform.XSLTContext{ResultMode: test.mode, BaseOutputURI: "https://example.test/output/result.xml"})
		if err != nil {
			t.Fatal(err)
		}
		doc, err := result.Document(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		got, err := program.Evaluate(t.Context(), doc, transform.XPathContext{})
		if err != nil || text(t, got) != test.want {
			t.Fatalf("mode %d: got %v, error %v, want %q", test.mode, got, err, test.want)
		}
	}
}

func TestXMLBaseURIReferences(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, base := range []string{"https://example.test/modules/main.xml", "file:///modules/main.xml", "file:///C:/modules/main.xml"} {
		for _, reference := range []string{"?query", "#fragment", "", "dir/"} {
			want := base + reference
			if reference == "dir/" {
				want = base[:strings.LastIndexByte(base, '/')+1] + reference
			}
			program, err := e.CompileXPath(t.Context(), `string(base-uri(parse-xml($xml)/*))`, transform.XPathOptions{Version: transform.XPath31, BaseURI: base})
			if err != nil {
				t.Fatal(err)
			}
			value, err := program.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "xml"}: transform.Values(transform.String(`<r xml:base="` + reference + `"/>`))}})
			if err != nil || text(t, value) != want {
				t.Fatal(base, reference, value, err, want)
			}
		}
	}
}

func TestXPathBaseURIWithLocalRoot(t *testing.T) {
	e := engine(t, transform.Config{})
	program := query(t, e, `string(base-uri(/r/item))`, transform.XPath31)
	for _, tc := range []struct{ base, ref, want string }{
		{"/", "./", "/assets/"},
		{`\in.xml`, "./", "/assets/"},
		{`C:\in.xml`, "./", "C:/assets/"},
		{`\\server\share\in.xml`, "./", "//server/share/assets/"},
		{"/styles/in.xml", ".", "/styles/assets/"},
		{"/styles/in%2Fvoice.xml?draft#old", ".", "/styles/assets/"},
		{"/styles/a%3Fb/in.xml", ".", "/styles/a%3Fb/assets/"},
		{"/styles/a%25b/in.xml", ".", "/styles/a%25b/assets/"},
		{"C:/styles/theme/in.xml", "..", "C:/styles/assets/"},
		{"C:/styles/in.xml?draft=/other/location#old", ".", "C:/styles/assets/"},
		{"//server/share/styles/in.xml", "draft/..", "//server/share/styles/assets/"},
	} {
		snapshot, err := (document.ParseOptions{BaseURI: tc.base}).ParseText(t.Context(), `<r xml:base="`+tc.ref+`"><item xml:base="assets/"/></r>`)
		if err != nil {
			t.Fatal(err)
		}

		doc, err := e.Import(t.Context(), snapshot)
		if err != nil {
			t.Fatal(err)
		}

		got, err := program.Evaluate(t.Context(), doc, transform.XPathContext{})
		if err != nil || text(t, got) != tc.want {
			t.Errorf("base %q, ref %q: got %v, error %v, want %q", tc.base, tc.ref, got, err, tc.want)
		}
	}
}

func TestXPathSameDocumentXMLBaseKeepsLocalDocumentBase(t *testing.T) {
	e := engine(t, transform.Config{})
	program := query(t, e, "string(base-uri(/r/item))", transform.XPath31)
	for _, base := range []string{"/dir/in.xml", "dir/in.xml", "C:/dir/in.xml", "//server/share/in.xml", "C:\\dir\\in.xml"} {
		for _, ref := range []string{"", "?query", "#fragment"} {
			snapshot, err := (document.ParseOptions{BaseURI: base}).ParseText(t.Context(), "<r><item xml:base=\""+ref+"\"/></r>")
			if err != nil {
				t.Fatal(err)
			}

			doc, err := e.Import(t.Context(), snapshot)
			if err != nil {
				t.Fatal(err)
			}

			got, err := program.Evaluate(t.Context(), doc, transform.XPathContext{})
			if want := base + ref; err != nil || text(t, got) != want {
				t.Errorf("base %q, ref %q: got %v, error %v, want %q", base, ref, got, err, want)
			}
		}
	}
}

type languageDTDCase struct {
	name       string
	expression string
	want       string
}

func languageDTDCases() []languageDTDCase {
	return []languageDTDCase{
		{"empty DTD", `string(parse-xml('<!DOCTYPE r><r>ok</r>'))`, "ok"},
		{"character declaration", `string(parse-xml('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE r><r>é</r>'))`, "é"},
		{"text entity", `string(parse-xml('<!DOCTYPE r [<!ENTITY e "ok">]><r>&e;</r>'))`, "ok"},
		{"markup entity", `name(parse-xml('<!DOCTYPE r [<!ENTITY e "<n/>">]><r>&e;</r>')/r/*)`, "n"},
		{"nested entities", `string(parse-xml('<!DOCTYPE r [<!ENTITY a "ok"><!ENTITY b "&a;&a;">]><r>&b;</r>'))`, "okok"},
		{"default attribute", `string(parse-xml('<!DOCTYPE r [<!ATTLIST r a CDATA "a&amp;b">]><r/>')/r/@a)`, "a&b"},
		{"explicit attribute", `string(parse-xml('<!DOCTYPE r [<!ATTLIST r a CDATA "default">]><r a="explicit"/>')/r/@a)`, "explicit"},
		{"token normalization", `string(parse-xml('<!DOCTYPE r [<!ATTLIST r a NMTOKENS #IMPLIED>]><r a=" a&#9; b "/>')/r/@a)`, "a\t b"},
		{"default namespace", `namespace-uri(parse-xml('<!DOCTYPE r [<!ATTLIST r xmlns CDATA "urn:r">]><r/>')/*)`, "urn:r"},
		{"default prefixed attribute", `string(parse-xml('<!DOCTYPE r [<!ATTLIST r xmlns:p CDATA "urn:p" p:a CDATA "v">]><r/>')/r/@Q{urn:p}a)`, "v"},
		{"ID flags", `let $d:=parse-xml('<!DOCTYPE r [<!ATTLIST n identity ID #REQUIRED>]><r><n identity="n1"/></r>') return count(id('n1',$d))`, "1"},
		{"DTD element-content whitespace", `let $d := parse-xml('<!DOCTYPE r [<!ELEMENT r (n,m)><!ELEMENT n (a*)><!ELEMENT m (#PCDATA|a)*><!ELEMENT a ANY>]><r xml:space="preserve"> <n> <a> </a> </n> <m> </m> </r>') return string-join((count($d/r/text()), count($d/r/n/text()), count($d/r/n/a/text()), count($d/r/m/text())) ! string(.), ',')`, "0,0,1,1"},
		{"DTD retained nonwhitespace", `string(parse-xml('<!DOCTYPE r [<!ELEMENT r (a*)><!ELEMENT a EMPTY>]><r>text<a/> text </r>')/r)`, "text text "},
		{"DTD ambiguous element declarations", `let $d := parse-xml('<!DOCTYPE r [<!ELEMENT r (a*)><!ELEMENT r ANY><!ELEMENT a EMPTY>]><r> <a/> </r>') return count($d/r/text())`, "2"},
		{"DTD reversed ambiguous declarations", `let $d := parse-xml('<!DOCTYPE r [<!ELEMENT r ANY><!ELEMENT r (a*)><!ELEMENT a EMPTY>]><r> <a/> </r>') return count($d/r/text())`, "2"},
		{"IDREF flags", `let $d:=parse-xml('<!DOCTYPE r [<!ATTLIST n refs IDREFS #IMPLIED>]><r><n refs="a b"/></r>') return count(idref('b',$d))`, "1"},
		{"untyped attributes", `let $d:=parse-xml('<!DOCTYPE r [<!ATTLIST r a NMTOKEN "v">]><r/>') return data($d/r/@a) instance of xs:untypedAtomic`, "true"},
		{"parameter declaration", `string(parse-xml('<!DOCTYPE r [<!ENTITY % d ''<!ENTITY e "ok">''>%d;]><r>&e;</r>'))`, "ok"},
		{"declaration first wins", `string(parse-xml('<!DOCTYPE r [<!ENTITY e "first"><!ENTITY e "second">]><r>&e;</r>'))`, "first"},
		{"content CR", `string-join(string-to-codepoints(string(parse-xml('<!DOCTYPE r [<!ENTITY e "&#13;&#9;">]><r>&e;</r>')))!string(.),',')`, "13,9"},
		{"attribute CR", `string-join(string-to-codepoints(string(parse-xml('<!DOCTYPE r [<!ENTITY e "&#13;&#9;">]><r a="&e;"/>')/r/@a))!string(.),',')`, "32,32"},
		{"comment CR", `string-join(string-to-codepoints(string(parse-xml('<!DOCTYPE r [<!ENTITY e "<!--&#13;-->">]><r>&e;</r>')/r/comment()))!string(.),',')`, "13"},
		{"PI CR", `string-join(string-to-codepoints(string(parse-xml('<!DOCTYPE r [<!ENTITY e "<?p x&#13;?>">]><r>&e;</r>')/r/processing-instruction()))!string(.),',')`, "120,13"},
		{"CDATA CR", `string-join(string-to-codepoints(string(parse-xml('<!DOCTYPE r [<!ENTITY e "<![CDATA[&#13;]]>">]><r>&e;</r>')))!string(.),',')`, "13"},
		{"double escaped amp", `string(parse-xml('<!DOCTYPE r [<!ENTITY e "&#38;#38;">]><r>&e;</r>'))`, "&"},
		{"predefined declarations", `string(parse-xml('<!DOCTYPE r [<!ENTITY amp "&#38;#38;"><!ENTITY lt "&#38;#60;"><!ENTITY gt "&#62;">]><r>&amp;&lt;&gt;</r>'))`, "&<>"},
		{"quoted delimiters", `string(parse-xml('<!DOCTYPE r [<!-- ] > --><!ENTITY e "]>">]><r>&e;</r>'))`, "]>"},
		{"document URI absent", `exists(document-uri(parse-xml('<!DOCTYPE r><r/>')))`, "false"},
		{"malformed declaration", `parse-xml('<!DOCTYPE r [<!ELEMENT r (a|)>]><r/>')`, errCodeFODC0006},
		{"recursive entity", `parse-xml('<!DOCTYPE r [<!ENTITY e "&e;">]><r>&e;</r>')`, errCodeFODC0006},
		{"unbalanced entity", `parse-xml('<!DOCTYPE r [<!ENTITY e "<n>">]><r>&e;</n></r>')`, errCodeFODC0006},
		{"external attribute entity", `parse-xml('<!DOCTYPE r [<!ENTITY e SYSTEM "urn:e">]><r a="&e;"/>')`, errCodeFODC0006},
		{"invalid predefined entity", `parse-xml('<!DOCTYPE r [<!ENTITY amp "wrong">]><r/>')`, errCodeFODC0006},
		{"late XML declaration", `parse-xml('<!DOCTYPE r><?xml version="1.0"?><r/>')`, errCodeFODC0006},
		{"entity NCName", `parse-xml('<!DOCTYPE r [<!ENTITY p:e "v">]><r/>')`, errCodeFODC0006},
		{"notation NCName", `parse-xml('<!DOCTYPE r [<!NOTATION p:n SYSTEM "urn:n">]><r/>')`, errCodeFODC0006},
		{"DTD PI NCName", `parse-xml('<!DOCTYPE r [<?p:n v?>]><r/>')`, errCodeFODC0006},
		{"notation enumeration NCName", `parse-xml('<!DOCTYPE r [<!ATTLIST r a NOTATION (p:n) #IMPLIED>]><r/>')`, errCodeFODC0006},
		{"notation enumeration", `string(parse-xml('<!DOCTYPE r [<!ATTLIST r a NOTATION (n|m) "n">]><r/>')/r/@a)`, "n"},
		{"NMTOKEN enumeration", `string(parse-xml('<!DOCTYPE r [<!ATTLIST r a (1|p:n) "p:n">]><r/>')/r/@a)`, "p:n"},
		{"fragment rejects DTD", `parse-xml-fragment('<!DOCTYPE r><r/>')`, errCodeFODC0006},
	}
}

func TestLanguageDTDContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range languageDTDCases() {
		t.Run(test.name, func(t *testing.T) {
			value, err := query(t, e, test.expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			if test.want == errCodeFODC0006 {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != test.want {
					t.Fatal(value, err, test.want)
				}
			} else if err != nil || text(t, value) != test.want {
				t.Fatal(value, err, test.want)
			}
		})
	}
}

func FuzzLanguageXML(f *testing.F) {
	for _, source := range []string{`<r/>`, `<!DOCTYPE r><r/>`, `<!DOCTYPE r [<!ENTITY e "&#13;">]><r>&e;</r>`, `<!DOCTYPE r [<!ENTITY % p '<!ENTITY e "v">'>%p;]><r>&e;</r>`, `<!DOCTYPE r [<!ATTLIST r a ID "n">]><r/>`, `<!DOCTYPE r [<!ENTITY e "&e;">]><r>&e;</r>`} {
		f.Add(source)
	}
	e, err := transform.NewEngine(transform.Config{Limits: transform.Limits{MaxInputBytes: 16384, MaxNodes: 256, MaxDepth: 32, MaxOutputBytes: 32768}})
	if err != nil {
		f.Fatal(err)
	}
	q, err := e.CompileXPath(f.Context(), `parse-xml($source)`, transform.XPathOptions{Version: transform.XPath31})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 16384 {
			return
		}
		value, err := q.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: sourceName}: transform.Values(transform.String(source))}})
		if err != nil && value.Len() != 0 {
			t.Fatal("partial XML result on failure", value, err)
		}
	})
}

func languageDTDCopyCases() []languageDTDCase {
	const selectSource = `parse-xml('&lt;!DOCTYPE r [&lt;!ATTLIST n identity ID #IMPLIED refs IDREFS #IMPLIED>]>&lt;r>&lt;n identity="a" refs="a"/>&lt;/r>')`
	var cases []languageDTDCase
	for _, validation := range []string{"strip", "preserve"} {
		for _, construction := range []string{
			`<xsl:copy-of select="$d" validation="` + validation + `"/>`,
			`<xsl:document validation="` + validation + `"><xsl:copy-of select="$d/r"/></xsl:document>`,
			`<xsl:document><r><n><xsl:copy-of select="$d/r/n/@*" validation="` + validation + `"/></n></r></xsl:document>`,
			`<xsl:document><r><n><xsl:for-each select="$d/r/n/@*"><xsl:copy validation="` + validation + `"/></xsl:for-each></n></r></xsl:document>`,
			`<xsl:document><xsl:copy-of select="$d/r" copy-namespaces="no" validation="` + validation + `"/></xsl:document>`,
		} {
			body := `<xsl:output method="text"/><xsl:template name="start"><xsl:variable name="d" select="` + strings.ReplaceAll(selectSource, `"`, `&quot;`) + `"/><xsl:variable name="c" as="document-node()">` + construction + `</xsl:variable><xsl:value-of select="concat(count(id('a',$c)),'|',count(idref('a',$c)))"/></xsl:template>`
			cases = append(cases, languageDTDCase{validation + " " + construction, body, "1|1"})
		}
	}
	const entities = `parse-xml('&lt;!DOCTYPE r [&lt;!NOTATION n SYSTEM "urn:n">&lt;!ENTITY image PUBLIC "identifier" "urn:image" NDATA n>]>&lt;r/>')`
	for construction, want := range map[string]string{
		`<xsl:copy-of select="$d"/>`:                              "urn:image|identifier",
		`<xsl:for-each select="$d"><xsl:copy/></xsl:for-each>`:    "urn:image|identifier",
		`<xsl:document><xsl:copy-of select="$d"/></xsl:document>`: "|",
	} {
		body := `<xsl:output method="text"/><xsl:template name="start"><xsl:variable name="d" select="` + strings.ReplaceAll(entities, `"`, `&quot;`) + `"/><xsl:variable name="c" as="document-node()">` + construction + `</xsl:variable><xsl:value-of select="concat(unparsed-entity-uri('image',$c),'|',unparsed-entity-public-id('image',$c))"/></xsl:template>`
		cases = append(cases, languageDTDCase{"unparsed entities " + construction, body, want})
	}

	return cases
}

func TestLanguageDTDCopies(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range languageDTDCopyCases() {
		t.Run(test.name, func(t *testing.T) {
			compiled, err := e.CompileXSLT(t.Context(), []byte(sheet(version30, test.expression)), transform.XSLTOptions{})
			if err != nil {
				t.Fatal(err)
			}
			got, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
			if err != nil || string(got.Primary) != test.want {
				t.Fatal(got, err, test.want)
			}
		})
	}
}
