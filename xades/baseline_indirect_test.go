package xades_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func indirectBaseline(t *testing.T, schemas *xades.PropertySchemas) (*document.Document, testcert.Chain, *xades.IndirectProperties) {
	t.Helper()
	chain := testcert.New(t)
	src := input(t)
	loc := xades.PropertyLocation{SignatureURI: "sig.xml", PropertiesURI: "other.xml#qp"}
	formats := []xades.DataObjectFormat{{ObjectReference: "#invoice", MIMEType: "application/xml"}}
	signed, result, err := xades.SignBaseline(t.Context(), src, src.Root(), chain.LeafKey, chain.Leaf.Raw, xades.BaselineSignOptions{
		Indirect: &loc, SignedPropertiesID: "signed",
		Template:   xmldsig.SignatureTemplate{ID: "sig", SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "invoice", URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}}},
		Properties: xades.BaselineProperties{SigningTime: testcert.Now(), DataObjects: formats},
		Validation: xades.BaselineVerifyOptions{Schemas: schemas},
	})
	if err != nil {
		t.Fatal(err)
	}
	loc.SignatureURI = "changed"
	props := result.IndirectProperties()
	if props == nil || props.SignatureURI != "sig.xml" || formats[0].ObjectReference != "#invoice" || result.DataObjects()[0].ObjectReference != "sig.xml#invoice" {
		t.Fatal("incorrect property snapshot or reference binding")
	}
	props.PropertiesURI = "changed"
	return signed, chain, result.IndirectProperties()
}

func indirectOptions(props *xades.IndirectProperties) xades.BaselineVerifyOptions {
	return xades.BaselineVerifyOptions{Indirect: props, Signature: xmldsig.SignatureOptions{ExpectedURIs: []string{"#invoice-1", "other.xml#signed"}}}
}

func TestIndirectBaseline(t *testing.T) {
	doc, chain, props := indirectBaseline(t, nil)
	wire, err := props.Document.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	props.Document = baselineDocument(t, string(wire))
	sig := xmldsig.Signatures(doc)[0]
	verify := func(opts xades.BaselineVerifyOptions) error {
		got, err := xades.VerifyBaseline(t.Context(), doc, sig, chain.Leaf.Raw, opts)
		if err == nil && !got.Basic().SignedProperties().Same(props.Document.Root().Children()[0]) {
			t.Fatal("different signed properties")
		}
		return err
	}
	opts := indirectOptions(props)
	if err := verify(opts); err != nil {
		t.Fatal(err)
	}
	if err := verify(xades.BaselineVerifyOptions{}); err == nil {
		t.Fatal("unconfigured external properties")
	}
	if _, err := xades.VerifyLegacyBaseline(t.Context(), doc, sig, chain.Leaf.Raw, opts); err == nil {
		t.Fatal("unexpected legacy acceptance")
	}
	for _, change := range [][2]string{{"sig.xml#sig", "elsewhere.xml#sig"}, {`Id="signed"`, `Id="qp"`}, {"application/xml", "text/plain"}, {"sig.xml#invoice", "#invoice"}, {`Id="qp"`, `Id="other"`}} {
		changed := *props
		changed.Document = baselineDocument(t, strings.Replace(string(wire), change[0], change[1], 1))
		if err := verify(indirectOptions(&changed)); err == nil {
			t.Fatal("accepted", change)
		}
	}
	var buf bytes.Buffer
	if _, err := mustIndirectRef(t, doc, chain.Leaf.Raw, opts).WriteDigestInput(t.Context(), &buf); err != nil {
		t.Fatal(err)
	}
	changed := *props
	changed.Document = baselineDocument(t, strings.Replace(string(wire), "application/xml", "text/plain", 1))
	opts.Indirect = &changed
	opts.Signature.External = &xmldsig.ExternalReferences{AllowedURIs: []string{"other.xml#signed"}, Resolver: xmldsig.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(buf.Bytes())), ctx.Err()
	})}
	if err := verify(opts); !errors.Is(err, xades.ErrProfile) {
		t.Fatalf("resolver snapshot mismatch: %v", err)
	}
}

func mustIndirectRef(t *testing.T, doc *document.Document, leaf []byte, opts xades.BaselineVerifyOptions) xmldsig.ReferenceResult {
	t.Helper()
	result, err := xades.VerifyBaseline(t.Context(), doc, xmldsig.Signatures(doc)[0], leaf, opts)
	if err != nil {
		t.Fatal(err)
	}
	return result.Basic().Signature().References()[1]
}

func TestIndirectBaselineHistorical(t *testing.T) {
	doc, chain, props := indirectBaseline(t, nil)
	cfg := historicalCounterOptions(t, chain)
	cfg.Baseline = indirectOptions(props)
	cfg.Claims = xades.HistoricalClaimConstraints{ObjectReference: "#invoice", MIMEType: "application/xml"}
	v := newHistoricalValidator(t, cfg)
	props.Document = nil
	at := testcert.Now()
	sig := xmldsig.Signatures(doc)[0]
	evidence := xades.ValidationEvidence{Signer: pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}}
	for _, mode := range []xades.ValidationProcess{xades.ProcessCurrent, xades.ProcessWithTime, xades.ProcessHistorical} {
		got, report, err := v.ValidateProcess(t.Context(), mode, doc, sig, chain.Leaf.Raw, at, evidence)
		if err != nil || got == nil || report.Indication() != xades.Passed || !report.ValidationTime().Equal(at) {
			t.Fatalf("%s: %v %s", mode, err, report.SubIndication())
		}
	}
	policies, err := xades.NewHistoricalPolicies(v, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if accepted, detail, err := policies.ValidateProcess(t.Context(), "local", xades.ProcessHistorical, doc, sig, nil, at, evidence); err != nil || accepted == nil || detail.Indication != xades.Passed {
		t.Fatalf("policy and KeyInfo: %v", err)
	}
	got, report, err := v.Validate(t.Context(), doc, sig, chain.Leaf.Raw, at.Add(48*time.Hour), evidence)
	if err == nil || got != nil || report.Indication() == xades.Passed {
		t.Fatal("claim incorrectly granted historical trust")
	}
}

func TestIndirectBaselineSchemas(t *testing.T) { indirectBaseline(t, propertySchemas(t)) }

func TestIndirectBaselineExternalData(t *testing.T) {
	chain := testcert.New(t)
	const dataURI = "invoice.txt"
	const propertiesURI = "other.xml#signed"
	external := &xmldsig.ExternalReferences{AllowedURIs: []string{dataURI, propertiesURI}, Resolver: xmldsig.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
		if uri != dataURI {
			t.Fatalf("delegated generated property %q", uri)
		}
		return io.NopCloser(strings.NewReader("invoice")), ctx.Err()
	})}
	options := xades.BaselineSignOptions{
		Indirect: &xades.PropertyLocation{SignatureURI: "sig.xml", PropertiesURI: "other.xml#qp"}, SignedPropertiesID: "signed",
		Template:   xmldsig.SignatureTemplate{ID: "sig", SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "invoice", URI: dataURI}}},
		Properties: xades.BaselineProperties{SigningTime: testcert.Now()},
		Validation: xades.BaselineVerifyOptions{Signature: xmldsig.SignatureOptions{External: external}},
	}
	if _, signed, err := xades.SignBaseline(t.Context(), nil, document.Element{}, chain.LeafKey, chain.Leaf.Raw, options); err != nil || signed.IndirectProperties() == nil {
		t.Fatal(err)
	}
	external.AllowedURIs = []string{dataURI}
	if _, signed, err := xades.SignBaseline(t.Context(), nil, document.Element{}, chain.LeafKey, chain.Leaf.Raw, options); signed != nil || !errors.Is(err, xades.ErrProfile) {
		t.Fatal("bypassed external allowlist", err)
	}
}

func TestIndirectBaselineLayout(t *testing.T) {
	doc, chain, props := indirectBaseline(t, nil)
	raw := string(mustXML(t, doc))
	const link = "QualifyingPropertiesReference"
	start := strings.Index(raw, link)
	if start < 0 {
		t.Fatal("missing property link")
	}
	at := strings.LastIndex(raw[:start], "<")
	opts := indirectOptions(props)
	for _, extra := range []string{
		`<x:QualifyingProperties xmlns:x="` + xades.Namespace + `"/>`,
		`<x:QualifyingPropertiesReference xmlns:x="` + xades.Namespace + `" URI="other.xml#qp"/>`,
	} {
		mixed := baselineDocument(t, raw[:at]+extra+raw[at:])
		if got, err := xades.VerifyBaseline(t.Context(), mixed, xmldsig.Signatures(mixed)[0], chain.Leaf.Raw, opts); got != nil || !errors.Is(err, xades.ErrProfile) {
			t.Fatal("ambiguous properties", err)
		}
	}
	opts.Signature.ExpectedURIs = nil
	if got, err := xades.VerifyBaseline(t.Context(), doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, opts); got != nil || !errors.Is(err, xmldsig.ErrPolicy) {
		t.Fatal("missing application coverage", err)
	}
}

func TestDistributedBaselineSchemas(t *testing.T) {
	schemas := propertySchemas(t)
	for _, mixed := range []bool{false, true} {
		chain := testcert.New(t)
		location := &xades.PropertyLocation{SignatureURI: "sig.xml", PropertiesURI: "other.xml#qp"}
		expected := "other.xml#signed"
		if mixed {
			location = nil
			expected = "#signed"
		}
		const data = "invoice.txt"
		allowed := []string{data}
		if !mixed {
			allowed = append(allowed, expected)
		}
		external := &xmldsig.ExternalReferences{AllowedURIs: allowed, Resolver: xmldsig.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
			if uri != data {
				t.Fatalf("unintended resource %q", uri)
			}
			return io.NopCloser(strings.NewReader("invoice")), ctx.Err()
		})}
		opts := xades.BaselineVerifyOptions{Schemas: schemas, Signature: xmldsig.SignatureOptions{ExpectedURIs: []string{data, expected}, External: external}}
		doc, base, err := xades.SignBaseline(t.Context(), nil, document.Element{}, chain.LeafKey, chain.Leaf.Raw, xades.BaselineSignOptions{
			Indirect: location, SignedPropertiesID: "signed", Validation: opts,
			EvidenceLocations: []xades.PropertyLocation{{SignatureURI: "sig.xml", PropertiesURI: "one.xml#first"}, {SignatureURI: "sig.xml", PropertiesURI: "two.xml#second"}},
			Template:          xmldsig.SignatureTemplate{ID: "sig", SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "invoice", URI: data}}},
			Properties:        xades.BaselineProperties{SigningTime: testcert.Now(), DataObjects: []xades.DataObjectFormat{{ObjectReference: "#invoice", MIMEType: "text/plain"}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		opts.Indirect = base.IndirectProperties()
		if !mixed {
			signed := opts.Indirect.Document.Root().Children()[0]
			var buf bytes.Buffer
			if _, err := base.Basic().Signature().References()[1].WriteDigestInput(t.Context(), &buf); err != nil || !signed.Valid() {
				t.Fatal(err)
			}
			fallback := external.Resolver
			external.Resolver = xmldsig.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
				if uri == expected {
					return io.NopCloser(bytes.NewReader(buf.Bytes())), nil
				}
				return fallback.Resolve(ctx, uri)
			})
		}
		cfg := historicalCounterOptions(t, chain)
		cfg.Baseline = opts
		cfg.Claims = xades.HistoricalClaimConstraints{ObjectReference: "#invoice", MIMEType: "text/plain"}
		sig := xmldsig.Signatures(doc)[0]
		evidence := xades.ValidationEvidence{Signer: pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}}
		for _, mode := range []xades.ValidationProcess{xades.ProcessCurrent, xades.ProcessWithTime, xades.ProcessHistorical} {
			if got, _, err := newHistoricalValidator(t, cfg).ValidateProcess(t.Context(), mode, doc, sig, chain.Leaf.Raw, testcert.Now(), evidence); err != nil || got == nil {
				t.Fatal(mode, err)
			}
		}
		cfg.Claims.MIMEType = "application/xml"
		if got, _, err := newHistoricalValidator(t, cfg).Validate(t.Context(), doc, sig, chain.Leaf.Raw, testcert.Now(), evidence); err == nil || got != nil {
			t.Fatal("mismatched claim")
		}
	}
}
