package reference_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
)

const namespaceXEnc = "http://www.w3.org/2001/04/xmlenc#"

func decryptionOptions(processor reference.DecryptionProcessor) reference.Options {
	opt := reference.DefaultOptions()
	opt.AllowedTransforms = append(opt.AllowedTransforms, reference.DecryptXML, reference.DecryptBinary)
	opt.Decryption = processor

	return opt
}

func decryptionID(element document.Element) string {
	id, _ := element.Attribute(document.Name{Local: "Id"})

	return id
}

func TestDecryptionXMLModeW3CExample(t *testing.T) {
	t.Parallel()
	// W3C XML Decryption Transform §3.3: assume two newly encrypted parts,
	// an already encrypted nested element and two path-identified exclusions.
	const enclosing = `<Document xmlns:xenc="` + namespaceXEnc + `"><ToBeSigned Id="tbs">`
	const secrets = `<Secrets><xenc:EncryptedData Id="a"></xenc:EncryptedData><xenc:EncryptedData Id="b"></xenc:EncryptedData></Secrets>`

	doc := parse(t, enclosing+
		`<xenc:EncryptedData Id="part1" Type="`+namespaceXEnc+`Element"/>`+
		`<xenc:EncryptedData Id="part2" Type="`+namespaceXEnc+`Element"/>`+secrets+`</ToBeSigned></Document>`)

	plaintext := map[string]string{
		"part1":  `<Part number="1"><Data>One</Data><xenc:EncryptedData Id="secret-1"/></Part>`,
		"part2":  `<Part number="2"><xenc:EncryptedData Id="data-2" Type="` + namespaceXEnc + `Element"/></Part>`,
		"data-2": `<Data>Two</Data>`,
	}
	var calls []string
	opt := decryptionOptions(reference.DecryptionProcessorFunc(func(_ context.Context, selected document.Element, limit int) ([]byte, error) {
		id := decryptionID(selected)
		calls = append(calls, id)
		if plain, ok := plaintext[id]; ok && len(plain) <= limit {
			return []byte(plain), nil
		}

		return nil, errors.New("unexpected decryption")
	}))
	opt.IDRules = []reference.IDAttributeRule{{Attribute: document.Name{Local: "Id"}, Elements: []document.Name{{Local: "ToBeSigned"}}}}

	all, err := doc.AllNodes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := reference.Nodes(all)
	if err != nil {
		t.Fatal(err)
	}
	exceptions := []string{"#secret-1", "#absent", "#element(/1/4) xpointer(id('tbs')/Secrets/*)"}
	chain := []reference.Transform{{Algorithm: reference.DecryptXML, ExceptURIs: exceptions}}
	result, err := reference.Process(t.Context(), nodes, chain, opt)
	if err != nil {
		t.Fatal(err)
	}
	const want = enclosing + `<Part number="1"><Data>One</Data><xenc:EncryptedData Id="secret-1"></xenc:EncryptedData></Part>` +
		`<Part number="2"><Data>Two</Data></Part>` + secrets + `</ToBeSigned></Document>`
	if string(result.Bytes()) != want || strings.Join(calls, ",") != "part1,part2,data-2" {
		t.Fatalf("digest input = %s; selected = %v", result.Bytes(), calls)
	}
	steps := result.Steps()
	if len(steps) != 2 || steps[0].OutputKind != reference.NodeSet || steps[1].Algorithm != c14n.Canonical10 || !steps[1].Implicit {
		t.Fatalf("steps = %+v", steps)
	}
	if len(doc.Root().Children()[0].Children()) != 3 {
		t.Fatal("original snapshot was altered")
	}
}

func TestDecryptionXMLContextFromSparseSelection(t *testing.T) {
	t.Parallel()
	doc := parse(t, `<r xmlns="urn:parent" xmlns:p="urn:prefix" xml:lang="ga" xml:base="/base" xml:space="preserve">`+
		`<x:EncryptedData xmlns:x="`+namespaceXEnc+`" Type="`+namespaceXEnc+`Element"><cipher/></x:EncryptedData></r>`)
	selected := doc.Root().Children()[0]
	set, err := document.NewNodeSet(doc, selected.Node())
	if err != nil {
		t.Fatal(err)
	}
	data, err := reference.Nodes(set)
	if err != nil {
		t.Fatal(err)
	}
	processor := reference.DecryptionProcessorFunc(func(_ context.Context, got document.Element, _ int) ([]byte, error) {
		if got != selected || len(got.Children()) != 1 {
			return nil, errors.New("wrong encrypted element or snapshot")
		}

		return []byte(`<inner xmlns="" xml:lang="en"><p:child/></inner>`), nil
	})

	chain := []reference.Transform{{Algorithm: reference.DecryptXML}}
	result, err := reference.Process(t.Context(), data, chain, decryptionOptions(processor))
	if err != nil {
		t.Fatal(err)
	}
	const want = `<inner xmlns:p="urn:prefix" xml:base="/base" xml:lang="en" xml:space="preserve"><p:child></p:child></inner>`
	if got := string(result.Bytes()); got != want {
		t.Fatalf("digest input = %s, want %s", got, want)
	}
}

func TestDecryptionXMLContentAndNamespaceReset(t *testing.T) {
	t.Parallel()
	const encrypted = `<EncryptedData xmlns="` + namespaceXEnc + `" Type="` + namespaceXEnc + `Content"/>`
	const input = `<r xmlns="urn:outer" xml:lang="ga"><a>` + encrypted + `</a></r>`
	processor := reference.DecryptionProcessorFunc(func(context.Context, document.Element, int) ([]byte, error) {
		return []byte(`text<one/> and <two xmlns=""/>tail`), nil
	})
	chain := []reference.Transform{{Algorithm: reference.DecryptXML}}
	var out bytes.Buffer
	_, err := reference.WriteReader(t.Context(), &out, iotest.OneByteReader(strings.NewReader(input)), chain, decryptionOptions(processor))
	if err != nil {
		t.Fatal(err)
	}
	const want = `<r xmlns="urn:outer" xml:lang="ga"><a>text<one></one> and <two xmlns=""></two>tail</a></r>`
	if out.String() != want {
		t.Fatalf("digest input = %s, want %s", &out, want)
	}
}

func TestDecryptionXMLCommentSelection(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	doc := parse(t, `<r ID="payload" xmlns:xenc="`+namespaceXEnc+`"><!--selected-->`+
		`<xenc:EncryptedData Type="`+namespaceXEnc+`Element"/></r>`)
	resolver, err := reference.NewSameDocumentResolver(ctx, doc, document.Name{Local: "ID"})
	if err != nil {
		t.Fatal(err)
	}

	options := decryptionOptions(reference.DecryptionProcessorFunc(func(context.Context, document.Element, int) ([]byte, error) {
		return []byte(`<plain><!--restored--></plain>`), nil
	}))
	for _, variant := range []struct {
		name                             string
		uri, final                       string
		selectedComment, restoredComment bool
	}{
		{"full pointer", "#xpointer(/)", c14n.Canonical10WithComments, true, true},
		{"short name", "#payload", c14n.Canonical10WithComments, false, true},
		{"discard at final", "#xpointer(/)", c14n.Canonical10, false, false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			t.Parallel()

			resolved, err := resolver.Resolve(ctx, variant.uri)
			if err != nil {
				t.Fatal(err)
			}
			chain := []reference.Transform{{Algorithm: reference.DecryptXML}, {Algorithm: variant.final}}
			result, err := reference.Process(ctx, resolved.Data(), chain, options)
			if err != nil {
				t.Fatal(err)
			}
			output := string(result.Bytes())
			if strings.Contains(output, "<!--selected-->") != variant.selectedComment || strings.Contains(output, "<!--restored-->") != variant.restoredComment {
				t.Fatalf("digest input = %s", output)
			}
		})
	}
}

func TestDecryptionXMLRejectsFailureInSelectedDescendant(t *testing.T) {
	t.Parallel()
	const opening = `<e:EncryptedData Type="` + namespaceXEnc + `Element" Id="`
	xml := `<r xmlns:e="` + namespaceXEnc + `">` + opening + `outer"><e:EncryptionProperties>` + opening +
		`inner"/></e:EncryptionProperties></e:EncryptedData></r>`
	wantErr := errors.New("cannot decrypt selected inner data")
	var calls []string
	processor := reference.DecryptionProcessorFunc(func(_ context.Context, selected document.Element, _ int) ([]byte, error) {
		id := decryptionID(selected)
		calls = append(calls, id)
		if id == "outer" {
			return []byte(`<part/>`), nil
		}

		return nil, wantErr
	})
	input := reference.Octets([]byte(xml))
	chain := []reference.Transform{{Algorithm: reference.DecryptXML}}
	var out bytes.Buffer
	if result, err := reference.Write(t.Context(), &out, input, chain, decryptionOptions(processor)); result != nil || !errors.Is(err, wantErr) || out.Len() != 0 {
		t.Fatalf("failed descendant result = %v, %v, output = %q", result, err, &out)
	}
	if strings.Join(calls, ",") != "outer,inner" {
		t.Fatalf("selected = %v", calls)
	}

	chain[0].ExceptURIs = []string{"#inner"}
	if _, err := reference.Write(t.Context(), &out, input, chain, decryptionOptions(processor)); err != nil {
		t.Fatal(err)
	}
	const restored = `<r xmlns:e="` + namespaceXEnc + `"><part></part></r>`
	if got := out.String(); got != restored || strings.Join(calls, ",") != "outer,inner,outer" {
		t.Fatalf("digest input = %s, selected = %v", got, calls)
	}
}

func TestDecryptionBinaryDocumentOrderAndChaining(t *testing.T) {
	t.Parallel()
	const xml = `<root xmlns:e="` + namespaceXEnc + `"><e:EncryptedData Id="a" Type="urn:opaque"/>` +
		`<holder><e:EncryptedData Id="b"/></holder><e:EncryptedData Id="skip"/></root>`
	var calls []string
	processor := reference.DecryptionProcessorFunc(func(_ context.Context, selected document.Element, _ int) ([]byte, error) {
		id := decryptionID(selected)
		calls = append(calls, id)
		switch id {
		case "a":
			return []byte("aGVs"), nil
		case "b":
			return []byte("bG8="), nil
		default:
			return nil, errors.New("unexpected selected ciphertext")
		}
	})
	opt := decryptionOptions(processor)
	opt.AllowedTransforms = []string{reference.DecryptBinary, reference.Base64}
	chain := []reference.Transform{{Algorithm: reference.DecryptBinary, ExceptURIs: []string{`#xpointer(id("skip"))`}}, {Algorithm: reference.Base64}}
	out, err := reference.Process(t.Context(), reference.Octets([]byte(xml)), chain, opt)
	if err != nil || string(out.Bytes()) != "hello" || strings.Join(calls, ",") != "a,b" {
		t.Fatalf("output = %v, error = %v, calls = %v", out, err, calls)
	}
	if steps := out.Steps(); out.Canonicalization() != "" || len(steps) != 3 || steps[1].OutputKind != reference.OctetStream || steps[1].OutputSize != 8 {
		t.Fatalf("steps = %+v", out.Steps())
	}

	out, err = reference.Process(t.Context(), reference.Octets([]byte(`<root/>`)), chain[:1], opt)
	if err != nil || out.Size() != 0 {
		t.Fatalf("empty output = %v, %v", out, err)
	}
}

func TestDecryptionNeedsOptInAndValidXML(t *testing.T) {
	t.Parallel()
	const envelope = `<EncryptedData xmlns="` + namespaceXEnc + `" Type="` + namespaceXEnc + `Element"/>`
	input := reference.Octets([]byte(envelope))
	chain := []reference.Transform{{Algorithm: reference.DecryptXML}}
	calls := 0
	processor := reference.DecryptionProcessorFunc(func(context.Context, document.Element, int) ([]byte, error) {
		calls++
		return []byte(`<a/><b/>`), nil
	})

	for _, opt := range []reference.Options{
		{Decryption: processor},
		{AllowedTransforms: []string{reference.DecryptXML, c14n.Canonical10}},
		{AllowedTransforms: []string{reference.DecryptXML}, Decryption: processor},
	} {
		result, err := reference.Process(t.Context(), input, chain, opt)
		if result != nil || !errors.Is(err, reference.ErrPolicy) || calls != 0 {
			t.Fatalf("unauthorized result = %v, %v, calls = %d", result, err, calls)
		}
	}

	for _, except := range []string{"", "#", "https://example.test/a#b", "#%ba", "#xpointer(//a)", "#xpointer(here())"} {
		bad := []reference.Transform{{Algorithm: reference.DecryptXML, ExceptURIs: []string{except}}}
		if result, err := reference.Process(t.Context(), input, bad, decryptionOptions(processor)); result != nil || err == nil || calls != 0 {
			t.Fatalf("invalid exception %q result = %v, %v", except, result, err)
		}
	}

	for _, bad := range []string{
		`<EncryptedData xmlns="` + namespaceXEnc + `" Type="urn:unknown"/>`,
		`<EncryptedData xmlns="` + namespaceXEnc + `"/>`,
	} {
		if result, err := reference.Process(t.Context(), reference.Octets([]byte(bad)), chain, decryptionOptions(processor)); result != nil || !errors.Is(err, reference.ErrInput) || calls != 0 {
			t.Fatalf("invalid type result = %v, %v", result, err)
		}
	}

	var out bytes.Buffer
	if result, err := reference.Write(t.Context(), &out, input, chain, decryptionOptions(processor)); result != nil || !errors.Is(err, reference.ErrInput) || calls != 1 || out.Len() != 0 {
		t.Fatalf("invalid element result = %v, %v, output=%q", result, err, &out)
	}
}

func TestDecryptionBudgetsAndCancellation(t *testing.T) {
	t.Parallel()
	const envelope = `<EncryptedData xmlns="` + namespaceXEnc + `" Type="` + namespaceXEnc + `Element"/>`
	input := reference.Octets([]byte(envelope))
	chain := []reference.Transform{{Algorithm: reference.DecryptXML}}
	processor := reference.DecryptionProcessorFunc(func(context.Context, document.Element, int) ([]byte, error) {
		return []byte(envelope), nil
	})
	if result, err := reference.Process(t.Context(), input, chain, decryptionOptions(processor)); result != nil || !errors.Is(err, reference.ErrLimit) {
		t.Fatalf("recursive XML = %v, %v", result, err)
	}

	opt := decryptionOptions(processor)
	opt.MaxOutputBytes = 2
	if result, err := reference.Process(t.Context(), input, chain, opt); result != nil || !errors.Is(err, reference.ErrLimit) {
		t.Fatalf("oversized plaintext = %v, %v", result, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	opt = decryptionOptions(reference.DecryptionProcessorFunc(func(context.Context, document.Element, int) ([]byte, error) {
		cancel()
		return []byte("<a/>"), nil
	}))
	if result, err := reference.Process(ctx, input, chain, opt); result != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled decryption = %v, %v", result, err)
	}
}

func TestDecryptionPlaintextByteLimitExcludesWrapper(t *testing.T) {
	t.Parallel()

	doc := parse(t, `<root><e:EncryptedData xmlns:e="`+namespaceXEnc+`" Type="`+namespaceXEnc+`Element"/></root>`)
	selected := doc.Root().Children()[0]
	set, err := selected.Subtree(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	input, err := reference.Nodes(set)
	if err != nil {
		t.Fatal(err)
	}

	const plaintext = `<plain>yes</plain>`

	options := decryptionOptions(reference.DecryptionProcessorFunc(func(context.Context, document.Element, int) ([]byte, error) {
		return []byte(plaintext), nil
	}))
	// Canonical-with-replacement explicitly undeclares the default namespace.
	options.XMLLimits.MaxBytes = len(plaintext) + len(` xmlns=""`)
	chain := []reference.Transform{{Algorithm: reference.DecryptXML}}
	result, err := reference.Process(t.Context(), input, chain, options)
	if err != nil || string(result.Bytes()) != plaintext {
		t.Fatalf("digest input = %v, %v; want %q", result, err, plaintext)
	}

	options.XMLLimits.MaxBytes = len(plaintext) - 1
	if result, err := reference.Process(t.Context(), input, chain, options); result != nil || !errors.Is(err, reference.ErrLimit) {
		t.Fatalf("oversized raw plaintext = %v, %v", result, err)
	}
}

func TestDecryptionReparseValidationAndSparseVisitLimit(t *testing.T) {
	t.Parallel()
	const envelope = `<EncryptedData xmlns="` + namespaceXEnc + `" Type="` + namespaceXEnc + `Content"/>`
	chain := []reference.Transform{{Algorithm: reference.DecryptXML}}
	for _, invalid := range []string{`<!DOCTYPE a [<!ENTITY x "a">]><a>&x;</a>`, `<a>e` + "\u0301" + `</a>`, "<a>\xff</a>", "<a/><b/>"} {
		processor := reference.DecryptionProcessorFunc(func(context.Context, document.Element, int) ([]byte, error) {
			return []byte(invalid), nil
		})
		if result, err := reference.Process(t.Context(), reference.Octets([]byte(envelope)), chain, decryptionOptions(processor)); result != nil || !errors.Is(err, reference.ErrInput) {
			t.Fatalf("decrypted invalid XML = %v, %v", result, err)
		}
	}

	doc := parse(t, `<root>`+envelope+strings.Repeat(`<outside/>`, 25)+`</root>`)
	set, err := document.NewNodeSet(doc, doc.Root().Children()[0].Node())
	if err != nil {
		t.Fatal(err)
	}
	data, err := reference.Nodes(set)
	if err != nil {
		t.Fatal(err)
	}
	opt := decryptionOptions(reference.DecryptionProcessorFunc(func(context.Context, document.Element, int) ([]byte, error) {
		t.Fatal("decryption ran despite the node budget")
		return nil, nil
	}))
	opt.MaxNodeVisits = 8
	if result, err := reference.Process(t.Context(), data, chain, opt); result != nil || !errors.Is(err, reference.ErrLimit) {
		t.Fatalf("sparse physical traversal = %v, %v", result, err)
	}
}
