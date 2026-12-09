package xmldsig_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestCoreXPointerSchemeReference(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	key := graphKey(t)
	input := coreParse(t, `<r xmlns:a="urn:items"><a:decoy/><a:payload><!--signed comment--><leaf/></a:payload></r>`)
	const uri = "#element(missing)xmlns(i=urn:items)%20xpointer(/r/i:payload[1])"
	draft, sig, err := xmldsig.BuildTemplate(ctx, input, input.Root(), xmldsig.SignatureTemplate{
		SignatureMethod: xmldsig.ECDSASHA256,
		References: []xmldsig.ReferenceTemplate{
			{URI: uri, Transforms: []reference.Transform{{Algorithm: c14n.ExclusiveWithComments}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	options := xmldsig.SignatureOptions{
		AllowXPointerSchemes: true, ExpectedURIs: []string{uri},
		RequiredElements: []document.Element{draft.Root().Children()[1]},
	}
	signed, err := xmldsig.SignTemplate(ctx, draft, sig, key, xmldsig.TemplateSignOptions{Validation: options})
	if err != nil {
		t.Fatal(err)
	}

	children := signed.Root().Children()
	options.RequiredElements = []document.Element{children[1]}

	verified, err := xmldsig.VerifySignature(ctx, signed, xmldsig.Signatures(signed)[0], key.Public(), options)
	if err != nil || len(verified.References()) != 1 || !verified.References()[0].Target().Same(children[1]) {
		t.Fatalf("XPointer signature = %v, %v", verified, err)
	}

	if verified.CoversElement(children[0]) || !verified.CoversElement(children[1].Children()[0]) {
		t.Fatal("XPointer coverage did not stay confined to the selected element subtree")
	}

	strict := options
	strict.AllowXPointerSchemes = false
	if _, err := xmldsig.VerifySignature(ctx, signed, xmldsig.Signatures(signed)[0], key.Public(), strict); !errors.Is(err, reference.ErrUnsupported) {
		t.Fatalf("missing opt-in accepted: %v", err)
	}

	tampered := coreParse(t, strings.Replace(coreXML(t, signed), "signed comment", "modified comment", 1))
	options.RequiredElements = []document.Element{tampered.Root().Children()[1]}
	if _, err := xmldsig.VerifySignature(ctx, tampered, xmldsig.Signatures(tampered)[0], key.Public(), options); !errors.Is(err, xmldsig.ErrDigest) {
		t.Fatalf("changed XPointer-selected comment accepted: %v", err)
	}
}

func TestExternalManifestXPointerScope(t *testing.T) {
	t.Parallel()

	const start = `<ds:Manifest xmlns:ds="` + xmldsig.Namespace + `">`
	const end = `</ds:Manifest>`

	ctx := t.Context()
	localURI := "#" + strings.Repeat("element(/1/5)", 31) + "element(/1/1)"
	payload := []byte("external Manifest payload")
	first := externalManifestReference(uriUrnAttachment, "", payload)
	manifest := graphDoc(t, start+first+end)

	var canonical bytes.Buffer
	if err := c14n.WriteElement(ctx, &canonical, manifest.Root().Children()[0], c14n.Options{Algorithm: c14n.ExclusiveWithComments}); err != nil {
		t.Fatal(err)
	}

	second := externalManifestReference(localURI, "", canonical.Bytes(), c14n.ExclusiveWithComments)
	options, _, _ := externalManifestOptions(map[string][]byte{
		uriExternalManifest: []byte(start + first + second + end),
		uriUrnAttachment:    payload,
	})
	options.AllowXPointerSchemes = true

	key := graphKey(t)
	signed := signExternalManifest(t, key, options, false)
	result, err := xmldsig.VerifySignature(ctx, signed, signed.Root(), key.Public(), options)
	if err != nil {
		t.Fatal(err)
	}

	manifests := result.Manifests()
	if len(manifests) != 1 {
		t.Fatalf("checked Manifest count = %d, want 1", len(manifests))
	}

	references := manifests[0].References()
	if len(references) != 2 || references[1].URI() != localURI || !references[1].Target().Same(manifests[0].Target().Children()[0]) {
		t.Fatal("local positional pointer was not evaluated in the external Manifest's snapshot")
	}

	var replay bytes.Buffer
	if _, err := references[1].WriteDigestInput(ctx, &replay); err != nil || !bytes.Equal(replay.Bytes(), canonical.Bytes()) {
		t.Fatalf("external Manifest selection replay = %q, %v", replay.Bytes(), err)
	}

	options.Processing.MaxNodeVisits = 145
	result, err = xmldsig.VerifySignature(ctx, signed, signed.Root(), key.Public(), options)
	failed, ok := errors.AsType[*xmldsig.ManifestReferenceError](err)
	if result != nil || !ok || failed.Reference.Index != 1 || failed.Reference.Stage != "resolve" || !errors.Is(err, reference.ErrLimit) {
		t.Fatalf("live budget returned %v, %v, want the external Manifest child resolution to exhaust it", result, err)
	}
}

func TestCoreXPointerAggregateBudget(t *testing.T) {
	t.Parallel()

	t.Run("direct", func(t *testing.T) {
		t.Parallel()

		testCoreXPointerAggregateBudget(t, false)
	})
	t.Run("local Manifest", func(t *testing.T) {
		t.Parallel()

		testCoreXPointerAggregateBudget(t, true)
	})
}

func testCoreXPointerAggregateBudget(t *testing.T, localManifest bool) {
	t.Helper()

	const first = "#xpointer(/r/padding/missing)element(/1/1)"
	const second = "#another()xpointer(/r/padding/absent)element(/1/1)"

	ctx := t.Context()
	key := graphKey(t)
	input := coreParse(t, `<r><payload><!--signed--></payload><padding>`+strings.Repeat("<item/>", 600)+`</padding></r>`)
	method := reference.Transform{Algorithm: c14n.ExclusiveWithComments}
	spec := xmldsig.SignatureTemplate{
		SignatureMethod: xmldsig.ECDSASHA256,
		References: []xmldsig.ReferenceTemplate{
			{URI: first, Transforms: []reference.Transform{method}},
			{URI: second, Transforms: []reference.Transform{method}},
		},
	}

	options := xmldsig.SignatureOptions{AllowXPointerSchemes: true, ExpectedURIs: []string{first, second}}
	if localManifest {
		spec.Objects = []xmldsig.ObjectTemplate{{Manifest: &xmldsig.ManifestTemplate{ID: "local", References: spec.References[1:]}}}
		spec.References = []xmldsig.ReferenceTemplate{spec.References[0], {URI: "#local", Type: xmldsig.ManifestType, Transforms: graphC14N()}}
		options.ExpectedURIs[1] = "#local"
		options.Manifests.Mode = xmldsig.ManifestRecursive
	}

	draft, sig, err := xmldsig.BuildTemplate(ctx, input, input.Root(), spec)
	if err != nil {
		t.Fatal(err)
	}

	signed, err := xmldsig.SignTemplate(ctx, draft, sig, key, xmldsig.TemplateSignOptions{Validation: options})
	if err != nil {
		t.Fatal(err)
	}

	signature := xmldsig.Signatures(signed)[0]
	options.Processing.MaxNodeVisits = 900
	verified, err := xmldsig.VerifySignature(ctx, signed, signature, key.Public(), options)
	if verified != nil || !errors.Is(err, xmldsig.ErrPolicy) || !errors.Is(err, reference.ErrLimit) {
		t.Fatalf("aggregate pointer budget returned %v, %v", verified, err)
	}

	refErr, ok := errors.AsType[*xmldsig.ReferenceError](err)
	if !ok || refErr.URI != second || refErr.Stage != "resolve" {
		t.Fatalf("aggregate work stopped at %v, want the second resolution", err)
	}

	if _, manifestErr := errors.AsType[*xmldsig.ManifestReferenceError](err); manifestErr != localManifest {
		t.Fatalf("aggregate work did not retain the reference scope: %v", err)
	}

	if !localManifest {
		options.Processing.MaxNodeVisits = 1300
		_, report, err := xmldsig.VerifySignatureDetailed(ctx, signed, signature, key.Public(), options)
		if !errors.Is(err, reference.ErrLimit) || report.FailureStage != "signed-info" {
			t.Fatalf("SignedInfo did not use the budget remaining after selection: %v, %v", report, err)
		}
	}

	options.Processing.MaxNodeVisits = 1500
	verified, err = xmldsig.VerifySignature(ctx, signed, signature, key.Public(), options)
	if err != nil {
		t.Fatal(err)
	}

	refs := verified.References()
	if localManifest {
		refs[1] = verified.Manifests()[0].References()[0]
	}

	for _, ref := range refs {
		var replay, canonical bytes.Buffer

		if _, err := ref.WriteDigestInput(ctx, &replay); err != nil {
			t.Fatal(err)
		}

		if _, err := ref.WriteCanonicalizedInput(ctx, &canonical, method); err != nil {
			t.Fatal(err)
		}

		const want = `<payload><!--signed--></payload>`
		if replay.String() != want || canonical.String() != want {
			t.Fatalf("pinned replay produced %q / %q", replay.Bytes(), canonical.Bytes())
		}
	}
}
