package uriref_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/uriref"
)

// The expected octets come from Saxon-HE 12.10 iri-to-uri(xs:anyURI(...)).
func TestAnyURISaxon(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{"    résumé   你🙂%2f?x=1#c  ", "r%C3%A9sum%C3%A9%20%E4%BD%A0%F0%9F%99%82%2f?x=1#c"},
		{"https://例.test/é", "https://%E4%BE%8B.test/%C3%A9"},
		{"#объект", "#%D0%BE%D0%B1%D1%8A%D0%B5%D0%BA%D1%82"},
		{"a <>\"{}|\\^`", "a%20%3C%3E%22%7B%7D%7C%5C%5E%60"},
		{"a\t  b", "a%20b"},
		{"%20%2F", "%20%2F"},
		{"a\u00a0b", "a%C2%A0b"},
		{"e\u0301", "e%CC%81"},
		{"../p?q=€#é", "../p?q=%E2%82%AC#%C3%A9"},
	} {
		got, err := uriref.AnyURI(tc.value)
		if err != nil || got != tc.want {
			t.Errorf("%q => %q, %v, want %q", tc.value, got, err, tc.want)
		}
	}
}

func xmlBaseElement(parent *tree.Node, value string) *tree.Node {
	return &tree.Node{Parent: parent, Attrs: []tree.Attribute{{Name: tree.Name{Space: tree.XMLNamespace, Local: "base"}, Value: value}}}
}

func TestXMLContextSaxon(t *testing.T) {
	// Saxon 12.10 base-uri() of text(), processing-instruction() and
	// document-level processing-instruction() with the query retrieval URI.
	const retrieval = "https://retrieved.test/doc"
	c := uriref.Context{Retrieval: retrieval, Application: "https://fallback.test/data"}
	root := xmlBaseElement(nil, "https://host.test/root/")
	child := xmlBaseElement(root, "dir/")
	for _, tc := range []struct {
		node *tree.Node
		want string
	}{
		{&tree.Node{Kind: tree.TextNode, Parent: child}, "https://host.test/root/dir/"},
		{&tree.Node{Kind: tree.PINode, Parent: child}, "https://host.test/root/dir/"},
		{&tree.Node{Kind: tree.PINode, Parent: &tree.Node{Kind: tree.DocumentNode}}, retrieval},
		{&tree.Node{Kind: tree.AttributeNode, Name: child.Attrs[0].Name, Parent: child}, "https://host.test/root/"},
		{&tree.Node{Kind: tree.AttributeNode, Name: tree.Name{Local: "href"}, Parent: child}, "https://host.test/root/dir/"},
	} {
		got, err := c.XMLBase(tc.node)
		if err != nil || got != tc.want {
			t.Errorf("%v base %q, %v, want %q", tc.node.Kind, got, err, tc.want)
		}
	}
}

func TestXMLBaseLEIRI(t *testing.T) {
	c := uriref.Context{Application: "https://fallback.test/doc", Retrieval: "https://retrieved.test/doc", Encapsulating: "https://outer.test/doc"}
	child := xmlBaseElement(xmlBaseElement(nil, "é  😀/"), "x\t\u00a0%2f/#frag")
	got, err := c.XMLBase(child)
	if err != nil || got != "https://outer.test/é  😀/x\t\u00a0%2f/#frag" {
		t.Fatal(got, err)
	}
	mapped, err := c.Resolve("file", child)
	if err != nil || mapped != "https://outer.test/%C3%A9%20%20%F0%9F%98%80/x%09%C2%A0%2f/file" {
		t.Fatal(mapped, err)
	}
	// uriparser 0.9.9 uriAddBaseUriA normalizes absolute paths as well.
	absolute, err := c.Resolve("https://x.test/a/../b", child)
	if err != nil || absolute != "https://x.test/b" {
		t.Fatal(absolute, err)
	}
}

func TestInvalidAnyURI(t *testing.T) {
	for _, s := range []string{"%", "a%2g", "\xff", "a#f#g", "//[abc]", "//a:port", "3:bad", "x:y#%a"} {
		if _, err := uriref.AnyURI(s); !errors.Is(err, uriref.Err) {
			t.Errorf("accepted anyURI %q", s)
		}
		c := uriref.Context{Application: "https://a.test/"}
		if _, err := c.Resolve("g", xmlBaseElement(nil, s)); !errors.Is(err, uriref.Err) {
			t.Errorf("accepted xml:base %q", s)
		}
	}
	for _, c := range []uriref.Context{{}, {Retrieval: "relative"}, {Encapsulating: "bad%"}, {Application: "mem:/doc"}} {
		if _, err := c.Resolve("/.//authority", nil); !errors.Is(err, uriref.Err) {
			t.Fatal(c, err)
		}
	}
}

// TestXMLBaseEntitiesSaxon uses Saxon-HE 12.10 base-uri() over a local
// document and external parsed entity. The file directory is parameterized.
func TestXMLBaseEntitiesSaxon(t *testing.T) {
	const base = "file:/suite/"
	const input = `<!DOCTYPE rows [<!ENTITY row SYSTEM 'ext/row.xml'><!ENTITY inner '<inner/>'>]><rows xml:base='local/'>&inner;&row;<post/></rows>`
	const external = `<?entry ready?><row xml:base='sub/'><cell/>&inner;</row>&inner;`
	options := tree.ParseOptions{
		Limits: tree.DefaultLimits(), AllowDTD: true, BaseURI: base + "doc.xml",
		DTDResolver: func(_ context.Context, systemID, retrieval string) (io.ReadCloser, string, error) {
			if systemID != "ext/row.xml" || retrieval != base+"doc.xml" {
				t.Fatal(systemID, retrieval)
			}
			return io.NopCloser(strings.NewReader(external)), base + systemID, nil
		},
	}
	doc, err := options.ParseText(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	c := uriref.Context{Document: doc, Retrieval: options.BaseURI}
	root := tree.Root(doc)
	if len(root.Children) != 5 || len(root.Children[2].Children) != 2 {
		t.Fatal("unexpected entity expansion")
	}
	row := root.Children[2]
	nodes := []*tree.Node{root, root.Children[0], root.Children[1], row, row.Children[0], row.Children[1], root.Children[3], root.Children[4]}
	want := []string{"local/", "local/", "ext/row.xml", "ext/sub/", "ext/sub/", "ext/sub/", "ext/row.xml", "local/"}
	for i, n := range nodes {
		got, err := c.XMLBase(n)
		if err != nil || got != base+want[i] {
			t.Errorf("node %d %q: got %q, %v want %q", i, n.Name.Local, got, err, base+want[i])
		}
	}
	attribute := &tree.Node{Kind: tree.AttributeNode, Name: row.Attrs[0].Name, Parent: row}
	if got, err := c.XMLBase(attribute); err != nil || got != base+"ext/row.xml" {
		t.Fatal(got, err)
	}
}
