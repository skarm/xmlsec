package xades_test

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestHistoricalCounterSignatureGraph(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	doc := historicalCounterFixture(t, chain, true, true, false)
	signatures := xmldsig.Signatures(doc)
	if len(signatures) != 3 {
		t.Fatalf("fixture signatures = %d", len(signatures))
	}

	pkiEvidence := pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}
	entries := []xades.HistoricalCounterSignatureEvidence{
		{Signature: signatures[1], CertificateDER: chain.Leaf.Raw, Signer: pkiEvidence},
		{Signature: signatures[2], CertificateDER: chain.Leaf.Raw, Signer: pkiEvidence},
	}
	baseline := historicalCounterOptions(t, chain)
	child := newHistoricalValidator(t, baseline)
	policy := &xades.HistoricalCounterSignaturePolicy{Validator: child, Require: true}
	baseline.CounterSignatures = policy
	validator := newHistoricalValidator(t, baseline)

	result, report, err := validator.Validate(t.Context(), doc, signatures[0], chain.Leaf.Raw, testcert.Now(), xades.ValidationEvidence{Signer: pkiEvidence, CounterSignatures: entries})
	if err != nil {
		t.Fatal(err, report.SubIndication())
	}
	outer := result.CounterSignatures()
	if len(outer) != 1 || outer[0].Baseline() == nil || !outer[0].XMLSignature().Signature().Same(signatures[1]) || outer[0].CurrentSignerTrust() == nil {
		t.Fatal("historical XAdES child missing")
	}
	inner := outer[0].CounterSignatures()
	if len(inner) != 1 || inner[0].Baseline() != nil || !inner[0].XMLSignature().Signature().Same(signatures[2]) || inner[0].CurrentSignerTrust() == nil {
		t.Fatal("plain XMLDSig child missing")
	}
	reports := report.CounterSignatures()
	if len(reports) != 1 || len(reports[0].Report.CounterSignatures()) != 1 || reports[0].Report.Indication() != xades.Passed {
		t.Fatal("counter validation reports missing")
	}
	outer[0] = nil
	reports[0].Report = nil
	if result.CounterSignatures()[0] == nil || report.CounterSignatures()[0].Report == nil {
		t.Fatal("returned collections mutate validated result")
	}
	if got, _, err := child.Validate(t.Context(), doc, signatures[0], chain.Leaf.Raw, testcert.Now(), xades.ValidationEvidence{Signer: pkiEvidence}); got != nil || !errors.Is(err, xades.ErrProfile) {
		t.Fatalf("disabled existing profile silently accepted the new unsigned property: %v, %v", got, err)
	}

	t.Run("missing nested evidence", func(t *testing.T) {
		t.Parallel()
		rejectHistoricalConstraint(t, validator, doc, chain, xades.ValidationEvidence{Signer: pkiEvidence, CounterSignatures: entries[:1]})
	})
	t.Run("depth limit", func(t *testing.T) {
		t.Parallel()
		options := baseline
		options.CounterSignatures = &xades.HistoricalCounterSignaturePolicy{Validator: child, MaxDepth: 1}
		rejectHistoricalConstraint(t, newHistoricalValidator(t, options), doc, chain, xades.ValidationEvidence{Signer: pkiEvidence, CounterSignatures: entries})
	})
	t.Run("evidence from another snapshot", func(t *testing.T) {
		t.Parallel()
		foreign := historicalCounterFixture(t, chain, true, false, false)
		wrong := append([]xades.HistoricalCounterSignatureEvidence(nil), entries...)
		wrong[0].Signature = xmldsig.Signatures(foreign)[1]
		rejectHistoricalConstraint(t, validator, doc, chain, xades.ValidationEvidence{Signer: pkiEvidence, CounterSignatures: wrong})
	})
	t.Run("duplicate evidence", func(t *testing.T) {
		t.Parallel()
		wrong := []xades.HistoricalCounterSignatureEvidence{entries[0], entries[0]}
		rejectHistoricalConstraint(t, validator, doc, chain, xades.ValidationEvidence{Signer: pkiEvidence, CounterSignatures: wrong})
	})
	t.Run("revoked counter", func(t *testing.T) {
		t.Parallel()
		wrong := append([]xades.HistoricalCounterSignatureEvidence(nil), entries...)
		wrong[0].Signer.CRLs = [][]byte{testcert.CRL(t, chain, chain.Leaf)}
		diagnostic := rejectHistoricalConstraint(t, validator, doc, chain, xades.ValidationEvidence{Signer: pkiEvidence, CounterSignatures: wrong})
		if len(diagnostic.CounterSignatures()) != 1 || diagnostic.CounterSignatures()[0].Report.Indication() == xades.Passed {
			t.Fatal("counter-specific failure diagnostic missing")
		}
	})
}

func TestHistoricalCounterSignatureBindingAndLimits(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	config := historicalCounterOptions(t, chain)
	child := newHistoricalValidator(t, config)
	config.CounterSignatures = &xades.HistoricalCounterSignaturePolicy{Validator: child, Require: true, MaxCount: 1}
	validator := newHistoricalValidator(t, config)
	material := pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}
	doc := historicalCounterFixture(t, chain, false, false, true)
	entry := xades.HistoricalCounterSignatureEvidence{Signature: xmldsig.Signatures(doc)[1], CertificateDER: chain.Leaf.Raw, Signer: material}
	rejectHistoricalConstraint(t, validator, doc, chain, xades.ValidationEvidence{Signer: material, CounterSignatures: []xades.HistoricalCounterSignatureEvidence{entry}})

	missing := historicalCounterBase(t, chain, xades.BaselineProperties{})
	rejectHistoricalConstraint(t, validator, missing, chain, xades.ValidationEvidence{Signer: material})

	doc = historicalCounterFixture(t, chain, false, false, false)
	entry.Signature = xmldsig.Signatures(doc)[1]
	config.CounterSignatures = &xades.HistoricalCounterSignaturePolicy{Validator: child, MaxEvidenceBytes: 1}
	validator = newHistoricalValidator(t, config)
	rejectHistoricalConstraint(t, validator, doc, chain, xades.ValidationEvidence{Signer: material, CounterSignatures: []xades.HistoricalCounterSignatureEvidence{entry}})

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result, _, err := validator.Validate(ctx, doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, testcert.Now(), xades.ValidationEvidence{}); result != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled = %v, %v", result, err)
	}
}

func newHistoricalValidator(t *testing.T, option xades.HistoricalConfig) *xades.HistoricalValidator {
	t.Helper()
	validator, err := xades.NewHistoricalValidator(option)
	if err != nil {
		t.Fatal(err)
	}
	return validator
}

func historicalCounterOptions(t *testing.T, chain testcert.Chain) xades.HistoricalConfig {
	t.Helper()
	return xades.HistoricalConfig{SignerPKI: pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireCRL}}, TSA: mustTSA(t, chain)}
}

func historicalCounterFixture(t *testing.T, chain testcert.Chain, baseline, nested, wrongTarget bool) *document.Document {
	t.Helper()
	doc := historicalCounterBase(t, chain, xades.BaselineProperties{})
	doc = appendHistoricalCounter(t, doc, chain, 0, baseline, wrongTarget)
	if nested {
		doc = appendHistoricalCounter(t, doc, chain, 1, false, false)
	}
	return doc
}

func historicalCounterBase(t *testing.T, chain testcert.Chain, properties xades.BaselineProperties) *document.Document {
	t.Helper()
	properties.SigningTime = testcert.Now().Add(-30 * time.Minute)
	source := input(t)
	doc, _, err := xades.SignBaseline(t.Context(), source, source.Root(), chain.LeafKey, chain.Leaf.Raw, xades.BaselineSignOptions{
		Template:   xmldsig.SignatureTemplate{ID: "parent", SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}}},
		Properties: properties,
	})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func appendHistoricalCounter(t *testing.T, doc *document.Document, chain testcert.Chain, parentIndex int, baseline, wrongTarget bool) *document.Document {
	t.Helper()
	draft, err := tree.Clone(t.Context(), doc)
	if err != nil {
		t.Fatal(err)
	}
	parent := xmldsig.Signatures(draft)[parentIndex]
	_, node := tree.Unwrap(parent)
	index := strconv.Itoa(parentIndex)
	valueID := "signature-value-" + index
	value := directHistoricalSignatureNode(t, node, xmldsig.Namespace, "SignatureValue")
	value.Attrs = append(value.Attrs, tree.Attribute{Name: document.Name{Local: "Id"}, Value: valueID})
	qp := baselineTestNode(node, xades.Namespace, "QualifyingProperties")
	unsigned := baselineTestAppend(qp, xades.Namespace, "UnsignedProperties", "xades")
	usp := baselineTestAppend(unsigned, xades.Namespace, "UnsignedSignatureProperties", "xades")
	container := baselineTestAppend(usp, xades.Namespace, "CounterSignature", "xades")
	containerHandle := tree.Wrap(draft, container)
	signedPropertiesRule := reference.IDAttributeRule{Attribute: document.Name{Local: "Id"}, Elements: []document.Name{{Space: xades.Namespace, Local: signedPropertiesLocal}}}
	existingSignatures := xmldsig.Signatures(draft)
	preserve := make([]xmldsig.SignatureRequirement, 0, len(existingSignatures))
	for _, existing := range existingSignatures {
		preserve = append(preserve, xmldsig.SignatureRequirement{Signature: existing, PublicKey: chain.LeafKey.Public(), Options: xmldsig.SignatureOptions{AdditionalIDRules: []reference.IDAttributeRule{signedPropertiesRule}, AllowUnspecifiedCoverage: true}})
	}
	ref := xmldsig.ReferenceTemplate{URI: "#" + valueID, Type: xades.CountersignedSignatureType}
	if wrongTarget {
		// Sign an unrelated element without altering the input document's signature.
		ref = xmldsig.ReferenceTemplate{URI: "#signed-properties"}
	}
	template := xmldsig.SignatureTemplate{ID: "counter-" + index, SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{ref}}
	if baseline {
		signed, _, err := xades.SignBaseline(t.Context(), draft, containerHandle, chain.LeafKey, chain.Leaf.Raw, xades.BaselineSignOptions{
			Template: template, SignedPropertiesID: "counter-properties-" + index, Properties: xades.BaselineProperties{SigningTime: testcert.Now()}, Preserve: preserve,
		})
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	draft, selected, err := xmldsig.BuildTemplate(t.Context(), draft, containerHandle, template)
	if err != nil {
		t.Fatal(err)
	}
	for i := range preserve {
		preserve[i].Signature = xmldsig.Signatures(draft)[i]
	}
	opt := xmldsig.SignatureOptions{AdditionalIDRules: []reference.IDAttributeRule{signedPropertiesRule}, AllowUnspecifiedCoverage: true}
	signed, err := xmldsig.SignTemplate(t.Context(), draft, selected, chain.LeafKey, xmldsig.TemplateSignOptions{Validation: opt, Preserve: preserve})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func directHistoricalSignatureNode(t *testing.T, parent *tree.Node, namespace, local string) *tree.Node {
	t.Helper()
	for _, node := range parent.Children {
		if node.Name == (document.Name{Space: namespace, Local: local}) {
			return node
		}
	}
	t.Fatalf("missing %s", local)
	return nil
}

func rejectHistoricalConstraint(t *testing.T, validator *xades.HistoricalValidator, doc *document.Document, chain testcert.Chain, material xades.ValidationEvidence) *xades.HistoricalReport {
	t.Helper()
	var last *xades.HistoricalReport
	for _, mode := range baselineScopes() {
		result, report, err := validator.ValidateProcess(t.Context(), mode, doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, testcert.Now(), material)
		if result != nil || !errors.Is(err, xades.ErrHistoricalConstraint) || !errors.Is(err, xades.ErrHistorical) || report.Indication() != xades.Indeterminate || report.SubIndication() != "SIG_CONSTRAINTS_FAILURE" {
			t.Fatalf("constraint accepted or misclassified: result=%v, report=%v %s, error=%v", result, report.Indication(), report.SubIndication(), err)
		}
		last = report
	}
	return last
}
