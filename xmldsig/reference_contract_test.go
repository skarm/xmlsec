package xmldsig_test

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xmldsig"
)

const (
	applicationResource = "urn:application"
	encodedResource     = "PGUgeG1sbnM6cD0idXJuOnAiIHhtbG5zOnE9InVybjpxIi8+"
)

func referencePeerOptions(t *testing.T) xmldsig.SignatureOptions {
	t.Helper()
	return xmldsig.SignatureOptions{AllowUnspecifiedCoverage: true, Policy: xmldsig.HMACPolicy(), OmittedURI: applicationResource, External: &xmldsig.ExternalReferences{
		AllowedURIs: []string{"urn:raw%2Fdata", "urn:encoded", applicationResource},
		Resolver: xmldsig.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
			data, ok := map[string]string{"urn:raw%2Fdata": "not XML", "urn:encoded": encodedResource, applicationResource: "application"}[uri]
			if !ok {
				t.Fatalf("unexpected resource %q", uri)
			}
			return io.NopCloser(strings.NewReader(data)), nil
		}),
	}}
}

// OpenJDK 27.0.1.1 dropped the inclusive prefix on this octet input.
// The expected bytes were checked independently with libxml2
// xmlC14NDocDumpMemory(XML_C14N_EXCLUSIVE_1_0, {"p", NULL}, 0).
func TestReferenceDecodedInclusivePrefix(t *testing.T) {
	chain := []reference.Transform{
		{Algorithm: reference.Base64},
		{Algorithm: c14n.Exclusive, InclusivePrefixes: []string{"p"}},
	}
	result, err := reference.Process(t.Context(), reference.Octets([]byte(encodedResource)), chain, reference.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(result.Bytes()); got != `<e xmlns:p="urn:p"></e>` {
		t.Fatalf("exclusive canonicalization after Base64: %q", got)
	}
}

func referencePeerXML(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/references.xml")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func referencePeerKey() []byte { return []byte("0123456789abcdef0123456789abcdef") }

// TestReferencePeer authenticates all digest values using an independent
// OpenJDK JSR 105 signature (see testdata/ReferencePeer.java).
func TestReferencePeer(t *testing.T) {
	doc := coreParse(t, referencePeerXML(t))
	r, err := xmldsig.VerifyHMACSignature(t.Context(), doc, xmldsig.Signatures(doc)[0], referencePeerKey(), referencePeerOptions(t))
	if err != nil {
		t.Fatal(err)
	}
	const plain = `<item xmlns:p="urn:p" xmlns:q="urn:q" ID="data">value</item>`
	const comments = `<item xmlns:p="urn:p" xmlns:q="urn:q" ID="data">value<!--note--></item>`
	want := []string{"<root>" + plain + "</root>", "<!--before-->\n<root>" + comments + "</root>", plain, comments, plain, "not XML", `<e xmlns:p="urn:p" xmlns:q="urn:q"></e>`, "application", `<item xmlns:p="urn:p" ID="data">value</item>`}
	refs := r.References()
	if len(refs) != len(want) {
		t.Fatalf("got %d references", len(refs))
	}
	for i, ref := range refs {
		if data := string(digestInput(t, ref)); data != want[i] {
			t.Errorf("reference %d got %q want %q", i, data, want[i])
		}
	}
	if refs[6].Type() != "urn:result" || refs[7].URI() != "" || refs[7].ResourceURI() != applicationResource || refs[0].ResourceURI() != "" {
		t.Fatal("reference metadata changed")
	}
}

func TestReferencePeerRejections(t *testing.T) {
	raw := referencePeerXML(t)
	for _, tc := range []struct{ name, from, to string }{
		{"document comment", "before", "after"},
		{"subtree comment", "note", "changed"},
		{"item", "value", "changed"},
		{"type", "urn:result", "urn:changed"},
		{"parameter", `PrefixList="p"`, `PrefixList="q"`},
		{"explicit empty", `URI=""`, `URI="#data"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := coreParse(t, strings.Replace(raw, tc.from, tc.to, 1))
			if r, err := xmldsig.VerifyHMACSignature(t.Context(), doc, xmldsig.Signatures(doc)[0], referencePeerKey(), referencePeerOptions(t)); err == nil || r != nil {
				t.Fatal("accepted modified reference")
			}
		})
	}
}

func TestReferenceOmission(t *testing.T) {
	key := coreEC(t)
	omitted := strings.Replace(coreRef(""), ` URI=""`, "", 1)
	top := coreRef("#top")
	opt := referencePeerOptions(t)
	opt.Policy = xmldsig.ModernPolicy()
	opt.Manifests.Mode = xmldsig.ManifestRecursive
	build := func(direct, inner string) string {
		return coreTemplate("s", xmldsig.ECDSASHA256, c14n.Exclusive, direct+top, `<ds:Object><ds:Manifest Id="top">`+inner+`</ds:Manifest></ds:Object>`)
	}
	signed := coreSign(t, coreParse(t, build(omitted, omitted)), key, opt)
	if _, err := xmldsig.VerifySignature(t.Context(), signed, signed.Root(), key.Public(), opt); err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{build(omitted+omitted, omitted), build(omitted, omitted+omitted)} {
		d := coreParse(t, data)
		if _, err := xmldsig.SignTemplate(t.Context(), d, d.Root(), key, xmldsig.TemplateSignOptions{Validation: opt}); !errors.Is(err, xmldsig.ErrStructure) {
			t.Fatalf("duplicate missing URI: %v", err)
		}
	}
	for _, change := range []func(*xmldsig.SignatureOptions){
		func(o *xmldsig.SignatureOptions) { o.OmittedURI = "" },
		func(o *xmldsig.SignatureOptions) { o.ExpectedURIs = []string{"", "#top"} },
		func(o *xmldsig.SignatureOptions) { o.ExpectedURIs = []string{applicationResource, "#top"} },
		func(o *xmldsig.SignatureOptions) { o.OmittedURI = "#top" },
		func(o *xmldsig.SignatureOptions) { o.External = nil },
		func(o *xmldsig.SignatureOptions) { o.External.AllowedURIs = []string{"urn:raw%2Fdata"} },
		func(o *xmldsig.SignatureOptions) { o.External.Limits.MaxResourceBytes = 3 },
	} {
		bad := opt
		external := *opt.External
		bad.External = &external
		change(&bad)
		if r, err := xmldsig.VerifySignature(t.Context(), signed, signed.Root(), key.Public(), bad); err == nil || r != nil {
			t.Fatal("accepted invalid resource binding or policy")
		}
	}
}

func TestReferenceAnyURI(t *testing.T) {
	const raw = "    résumé   你🙂%2f?x=1#c  "
	const escaped = "r%C3%A9sum%C3%A9%20%E4%BD%A0%F0%9F%99%82%2f?x=1#c"
	const application = "https://app.test/doc"
	const retrieval = "https://retrieved.test/path/doc"
	const outer = "https://outer.test/dir/doc"
	key := coreEC(t)
	for _, tc := range []struct{ name, base, retrieved, enclosing, uri, want string }{
		{"application", "", "", "", raw, "https://app.test/" + escaped},
		{"retrieved", "", retrieval, "", raw, "https://retrieved.test/path/" + escaped},
		{"encapsulating", "", retrieval, outer, raw, "https://outer.test/dir/" + escaped},
		{"relative embedded", ` xml:base="../déjà  vu/"`, retrieval, outer, raw, "https://outer.test/d%C3%A9j%C3%A0%20%20vu/" + escaped},
		{"absolute embedded", ` xml:base="https://例.test/é/"`, retrieval, outer, raw, "https://%E4%BE%8B.test/%C3%A9/" + escaped},
		{"absolute", "", retrieval, outer, "https://x.test/a/../b", "https://x.test/b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := coreParse(t, "<r"+tc.base+">"+coreTemplate("s", xmldsig.ECDSASHA256, c14n.Exclusive, coreRef(tc.uri), "")+"</r>")
			calls := 0
			ext := &xmldsig.ExternalReferences{
				BaseURI: application, RetrievalURI: tc.retrieved, EncapsulatingURI: tc.enclosing, AllowedURIs: []string{tc.want},
				Resolver: xmldsig.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
					calls++
					if uri != tc.want {
						t.Fatalf("resolver got %q", uri)
					}
					return io.NopCloser(strings.NewReader("example")), nil
				}),
			}
			opt := xmldsig.SignatureOptions{MapAnyURI: true, External: ext, ExpectedURIs: []string{tc.uri}}
			signed := coreSign(t, doc, key, opt)
			selected := xmldsig.Signatures(signed)[0]
			r, report, err := xmldsig.VerifySignatureDetailed(t.Context(), signed, selected, key.Public(), opt)
			if err != nil {
				t.Fatal(err)
			}
			ref := r.References()[0]
			if ref.URI() != tc.uri || ref.ResourceURI() != tc.want || report.References[0].URI != tc.uri || report.References[0].ResourceURI != tc.want {
				t.Fatal("signed and resolved spelling confused")
			}
			calls = 0
			opt.ExpectedURIs = []string{tc.want}
			if result, err := xmldsig.VerifySignature(t.Context(), signed, selected, key.Public(), opt); result != nil || !errors.Is(err, xmldsig.ErrPolicy) || calls != 0 {
				t.Fatal("normalized spelling satisfied ExpectedURIs", err)
			}
			opt.ExpectedURIs = []string{tc.uri}
			ext.AllowedURIs = []string{"https://unrelated.test/"}
			if result, err := xmldsig.VerifySignature(t.Context(), signed, selected, key.Public(), opt); result != nil || !errors.Is(err, xmldsig.ErrPolicy) || calls != 0 {
				t.Fatal("unapproved URI reached resolver", err)
			}
			opt.MapAnyURI = false
			ext.AllowedURIs = []string{tc.want}
			if result, err := xmldsig.VerifySignature(t.Context(), signed, selected, key.Public(), opt); result != nil || err == nil || calls != 0 {
				t.Fatal("default policy allowed mapping", err)
			}
		})
	}
}

func TestReferenceAnyURISameDocument(t *testing.T) {
	key := coreEC(t)
	const signedURI = "  #объект  "
	opt := xmldsig.SignatureOptions{MapAnyURI: true, ExpectedURIs: []string{signedURI}}
	template := coreTemplate("s", xmldsig.ECDSASHA256, c14n.Exclusive, coreRef(signedURI), `<ds:Object Id="объект">data</ds:Object>`)
	signed := coreSign(t, coreParse(t, template), key, opt)
	result, err := xmldsig.VerifySignature(t.Context(), signed, signed.Root(), key.Public(), opt)
	if err != nil {
		t.Fatal(err)
	}
	ref := result.References()[0]
	if ref.URI() != signedURI || ref.ResourceURI() != "" || !ref.CoversElement(coreFind(signed, nameObject, "объект")) {
		t.Fatal("same-document identity lost")
	}
}

// A signature retrieved as a parsed entity retains that entity's URI
// despite an unrelated xml:base on the enclosing document.
func TestReferenceEntityBase(t *testing.T) {
	const entity = "https://entity.test/content/signature.xml"
	const payload = "https://entity.test/content/payload"
	key := coreEC(t)
	opt := xmldsig.SignatureOptions{
		MapAnyURI: true, ExpectedURIs: []string{"payload"},
		External: &xmldsig.ExternalReferences{
			RetrievalURI: entity, AllowedURIs: []string{payload},
			Resolver: xmldsig.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
				if uri != payload {
					t.Fatal(uri)
				}
				return io.NopCloser(strings.NewReader("data")), nil
			}),
		},
	}
	doc := coreParse(t, coreTemplate("s", xmldsig.ECDSASHA256, c14n.Exclusive, coreRef("payload"), ""))
	signature := coreXML(t, coreSign(t, doc, key, opt))
	parser := tree.ParseOptions{
		Limits: tree.DefaultLimits(), AllowDTD: true, BaseURI: "https://application.test/doc",
		DTDResolver: func(_ context.Context, systemID, retrieval string) (io.ReadCloser, string, error) {
			if systemID != "sig.xml" || retrieval != "https://application.test/doc" {
				t.Fatal(systemID, retrieval)
			}
			return io.NopCloser(strings.NewReader(signature)), entity, nil
		},
	}
	const wrapped = `<!DOCTYPE r [<!ENTITY signature SYSTEM "sig.xml">]><r xml:base="https://outer.test/">&signature;</r>`
	snapshot, err := parser.ParseText(t.Context(), wrapped)
	if err != nil {
		t.Fatal(err)
	}
	opt.External.RetrievalURI = parser.BaseURI
	r, err := xmldsig.VerifySignature(t.Context(), snapshot, xmldsig.Signatures(snapshot)[0], key.Public(), opt)
	if err != nil || r.References()[0].ResourceURI() != payload {
		t.Fatal(err)
	}
}
