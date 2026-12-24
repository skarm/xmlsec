package xades_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

type creationRecorder struct {
	crypto.Signer
	digest []byte
	method crypto.Hash
	calls  int
	reject error
}

func (s *creationRecorder) Sign(random io.Reader, digest []byte, options crypto.SignerOpts) ([]byte, error) {
	s.calls++
	s.method = options.HashFunc()
	s.digest = bytes.Clone(digest)
	if s.reject != nil {
		return nil, s.reject
	}
	return s.Signer.Sign(random, digest, options)
}

type creationTrace struct {
	xml, certificate, digest, info, root, status []byte
	references                                   [2][]byte
}

func recordCreation(t *testing.T, method string, hash crypto.Hash) creationTrace {
	t.Helper()
	chain := testcert.New(t)
	ctx := t.Context()
	source, err := document.Parse(ctx, []byte(`<invoice xmlns="urn:invoice" z="last" ID="invoice-1"><!--omitted--><amount>123</amount></invoice>`), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	before := mustXML(t, source)
	signer := &creationRecorder{Signer: chain.LeafKey}
	options := xades.SignOptions{SignatureMethod: method, ClaimedSigningTime: testcert.Now(), Policy: xmldsig.Policy{AllowedSignatureMethods: []string{method}, AllowedDigestMethods: []string{xmldsig.SHA256}}}
	request := creationRequest(t, chain, signer)
	request.Options = options
	var review xades.CreationReview
	authenticated := false
	request.Review = func(_ context.Context, view xades.CreationReview) (bool, error) {
		review = view
		return view.Implications == request.Implications && bytes.Equal(view.CertificateDER, chain.Leaf.Raw) && view.SignatureMethod == method && !authenticated && signer.calls == 0, nil
	}
	request.Authenticate = func(_ context.Context, der []byte) error {
		if review.Data == "" || !bytes.Equal(der, chain.Leaf.Raw) || signer.calls != 0 {
			t.Fatal("wrong authentication order")
		}
		authenticated = true
		clear(der)
		return nil
	}
	outcome, err := request.Create(ctx, source)
	if err != nil || outcome.Status != "OK" || !authenticated {
		t.Fatal(outcome.Status, err)
	}
	doc, result := outcome.Document, outcome.Result
	if signer.calls != 1 || signer.method != hash || !bytes.Equal(before, mustXML(t, source)) {
		t.Fatal("unexpected signing invocation or mutated input")
	}
	trace := creationTrace{root: chain.Root.Raw, status: request.Evidence.CRLs[0], xml: mustXML(t, doc), certificate: chain.Leaf.Raw, digest: signer.digest}
	refs := result.Signature().References()
	if len(refs) != 2 {
		t.Fatal("missing data or signed properties")
	}
	for i, ref := range refs {
		var buf bytes.Buffer
		if _, err := ref.WriteDigestInput(ctx, &buf); err != nil {
			t.Fatal(err)
		}
		trace.references[i] = buf.Bytes()
		digest := sha256.Sum256(buf.Bytes())
		if !bytes.Equal(digest[:], ref.Digest()) {
			t.Fatal("wrong reference digest", i)
		}
	}
	if string(trace.references[0]) != review.Data || string(trace.references[1]) != review.SignedProperties {
		t.Fatal("presented bytes changed")
	}
	if string(trace.references[0]) != `<invoice xmlns="urn:invoice" ID="invoice-1" z="last"><amount>123</amount></invoice>` || !bytes.Contains(trace.references[1], []byte("SigningCertificateV2")) {
		t.Fatal("wrong transformed objects")
	}
	var info bytes.Buffer
	if err := c14n.WriteElement(ctx, &info, result.Signature().Signature().Children()[0], c14n.Options{Algorithm: c14n.Exclusive}); err != nil {
		t.Fatal(err)
	}
	trace.info = info.Bytes()
	h := hash.New()
	h.Write(trace.info)
	if !bytes.Equal(h.Sum(nil), trace.digest) {
		t.Fatal("signer did not receive the signed-info digest")
	}
	return trace
}

func TestAdESCreationInputs(t *testing.T) {
	t.Parallel()
	for _, trace := range []creationTrace{recordCreation(t, xmldsig.ECDSASHA256, crypto.SHA256), recordCreation(t, xmldsig.ECDSASHA384, crypto.SHA384)} {
		for _, change := range [][2]string{{">123<", ">124<"}, {"application/xml", "application/pdf"}, {"#invoice-1", "#invoice-2"}, {"2026-10-08", "2026-10-09"}} {
			modified := bytes.Replace(trace.xml, []byte(change[0]), []byte(change[1]), 1)
			if bytes.Equal(trace.xml, modified) {
				t.Fatal("fixture did not change", change)
			}
			doc, err := document.Parse(t.Context(), modified, document.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			if result, err := xades.VerifyBasicEnveloped(t.Context(), doc, xmldsig.Signatures(doc)[0], trace.certificate, xades.VerifyOptions{}); err == nil || result != nil {
				t.Fatal("changed input accepted", change)
			}
		}
	}
}

func TestAdESCreationRefusal(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	source := input(t)
	refusal := errors.New("signer declined")
	for _, tc := range []string{"policy", "certificate", "cancel", "declined", "identifier", "canonical budget", "reference budget"} {
		t.Run(tc, func(t *testing.T) {
			t.Parallel()
			signer := &creationRecorder{Signer: chain.LeafKey}
			options := xades.SignOptions{SignatureMethod: xmldsig.ECDSASHA256, ClaimedSigningTime: testcert.Now()}
			cert := chain.Leaf.Raw
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			switch tc {
			case "policy":
				options.Policy.AllowedSignatureMethods = []string{xmldsig.ECDSASHA384}
			case "certificate":
				cert = chain.TSA.Raw
			case "cancel":
				cancel()
			case "declined":
				signer.reject = refusal
				calls = 1
			case "canonical budget":
				options.Policy.MaxCanonicalBytes = 32
			case "reference budget":
				options.Policy.MaxReferences = 1
			case "identifier":
				options.SignedPropertiesID = "invoice-1"
			}
			doc, result, err := xades.SignBasicEnveloped(ctx, source, signer, cert, options)
			if err == nil || doc != nil || result != nil || signer.calls != calls {
				t.Fatalf("calls=%d result=%v err=%v", signer.calls, result, err)
			}
		})
	}
}

func creationRequest(t *testing.T, chain testcert.Chain, signer crypto.Signer) xades.BasicCreation {
	t.Helper()
	trust, err := pki.NewVerifier(pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireCRL})
	if err != nil {
		t.Fatal(err)
	}
	return xades.BasicCreation{Signer: signer, CertificateDER: chain.Leaf.Raw, Trust: trust, Evidence: pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}, Options: xades.SignOptions{SignatureMethod: xmldsig.ECDSASHA256}, Implications: "Approve invoice 123", Now: testcert.Now}
}

func TestAdESCreationDecision(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	refusal := errors.New("device denied")
	for _, scenario := range []string{"decline", "authentication", "expired", "cancel", "status", "budget", "signed", "device"} {
		signer := &creationRecorder{Signer: chain.LeafKey}
		request := creationRequest(t, chain, signer)
		ctx, cancel := context.WithCancel(t.Context())
		source := input(t)
		reviewed, authenticated := false, false
		request.Review = func(context.Context, xades.CreationReview) (bool, error) {
			reviewed = true
			if scenario == "cancel" {
				cancel()
			}
			return scenario != "decline", nil
		}
		request.Authenticate = func(context.Context, []byte) error {
			authenticated = true
			if scenario == "authentication" {
				return refusal
			}
			return nil
		}
		switch scenario {
		case "expired":
			request.Now = func() time.Time {
				if authenticated {
					return testcert.Now().Add(48 * time.Hour)
				}
				return testcert.Now()
			}
		case "status":
			request.Evidence = pki.Evidence{}
		case "budget":
			request.Options.Policy.MaxCanonicalBytes = 8
		case "signed":
			source = basicDocument(t, chain)
		case "device":
			signer.reject = refusal
		}
		outcome, err := request.Create(ctx, source)
		cancel()
		if err == nil || outcome.Status != "FAILED" || outcome.Document != nil || outcome.Result != nil || (signer.calls > 0) != (scenario == "device") {
			t.Fatal(scenario, outcome, err)
		}
		if reviewed != (scenario != "signed" && scenario != "budget" && scenario != "status") || authenticated != (scenario == "authentication" || scenario == "expired" || scenario == "device") {
			t.Fatal("unexpected callbacks", scenario, reviewed, authenticated, err)
		}
		if scenario == "decline" && !errors.Is(err, xades.ErrConsent) || scenario == "cancel" && !errors.Is(err, context.Canceled) || (scenario == "authentication" || scenario == "device") && !errors.Is(err, refusal) {
			t.Fatal("wrong cause", scenario, err)
		}
	}
}
