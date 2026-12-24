package xades_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func prepareTimedArchive(t *testing.T, base *xades.BaselineResult, c testcert.Chain, options xades.BaselineArchiveOptions) *xades.BaselineResult {
	t.Helper()
	ctx := t.Context()
	owner, sig := tree.Unwrap(base.Basic().Signature().Signature())
	value := tree.Wrap(owner, baselineTestNode(sig, xmldsig.Namespace, "SignatureValue"))
	var buf bytes.Buffer
	if err := c14n.WriteElement(ctx, &buf, value, c14n.Options{Algorithm: c14n.Exclusive}); err != nil {
		t.Fatal(err)
	}
	q, err := timestamp.CreateRequest(ctx, buf.Bytes(), timestamp.RequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	server := &archiveTransport{key: c.TSAKey, cert: c.TSA.Raw, root: c.Root.Raw, now: testcert.Now().Add(-time.Second)}
	result, err := options.TSA.Fetch(ctx, server, q, options.At, options.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := owner.XML(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stamp := `<xades:SignatureTimeStamp><ds:CanonicalizationMethod Algorithm="` + c14n.Exclusive + `"/><xades:EncapsulatedTimeStamp>` + base64.StdEncoding.EncodeToString(result.TokenDER()) + `</xades:EncapsulatedTimeStamp></xades:SignatureTimeStamp>`
	end := "</xades:UnsignedSignatureProperties>"
	if !bytes.Contains(raw, []byte(end)) {
		end = "</xades:QualifyingProperties>"
		stamp = "<xades:UnsignedProperties><xades:UnsignedSignatureProperties>" + stamp + "</xades:UnsignedSignatureProperties></xades:UnsignedProperties>"
	}
	doc := baselineDocument(t, strings.Replace(string(raw), end, stamp+end, 1))
	timed, err := xades.VerifyBaseline(ctx, doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, options.Verification)
	if err != nil {
		t.Fatal(err)
	}
	return timed
}

func renewedArchive(t *testing.T, counter bool) ([]byte, testcert.Chain, testcert.Chain) {
	t.Helper()
	ctx := t.Context()
	c, other := testcert.New(t), testcert.New(t)
	tsa, proof := archivePolicy(t, c)
	options := xades.BaselineArchiveOptions{TSA: tsa, Evidence: proof, At: testcert.Now(), Signer: selectedPath(t, c, pki.RequireCRL, proof)}
	path := selectedPath(t, other, pki.RequireCRL, pki.Evidence{CRLs: [][]byte{testcert.CRL(t, other)}})
	var base *xades.BaselineResult
	if counter {
		base, _ = verifiedCounter(t, c, other)
	} else {
		const uri = "urn:one"
		auth := &xmldsig.ExternalReferences{AllowedURIs: []string{uri}, Resolver: xmldsig.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("first detached object")), ctx.Err()
		})}
		options.Verification = xades.BaselineVerifyOptions{Signature: xmldsig.SignatureOptions{Manifests: xmldsig.ManifestPolicy{Mode: xmldsig.ManifestRecursive}, External: auth}}
		manifest := &xmldsig.ManifestTemplate{ID: "manifest", References: []xmldsig.ReferenceTemplate{{ID: "first", URI: uri}}}
		digest := sha256.Sum256(c.Leaf.Raw)
		assertion, err := ecdsa.SignASN1(rand.Reader, other.LeafKey, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		opts := xades.BaselineSignOptions{Template: xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "manifest-ref", URI: "#manifest", Type: xmldsig.ManifestType}}, Objects: []xmldsig.ObjectTemplate{{Manifest: manifest}}}, Properties: xades.BaselineProperties{SigningTime: testcert.Now().Add(-time.Second), SignedAssertions: []xades.PropertyValue{{Text: base64.StdEncoding.EncodeToString(assertion)}}}, Validation: options.Verification}
		src := input(t)
		_, base, err = xades.SignBaseline(ctx, src, src.Root(), c.LeafKey, c.Leaf.Raw, opts)
		if err != nil {
			t.Fatal(err)
		}
	}
	base = prepareTimedArchive(t, base, c, options)
	server := &archiveTransport{key: c.TSAKey, cert: c.TSA.Raw, root: c.Root.Raw, now: testcert.Now()}
	var raw []byte
	for i, method := range []string{xmldsig.SHA384, xmldsig.SHA512} {
		options.Attribute = nil
		options.Counters = nil
		if doc, _, err := xades.RenewBaselineArchive(ctx, base, server, options); err == nil || doc != nil || server.calls != i {
			t.Fatal("missing validation paths")
		}
		if counter {
			child := base.CounterSignatures()[0]
			owner, _ := tree.Unwrap(child)
			verified, err := xades.VerifyBaseline(ctx, owner, child, other.Leaf.Raw, xades.BaselineVerifyOptions{})
			if err != nil {
				t.Fatal(err)
			}
			options.Counters = []xades.CounterPath{{Signature: verified, Path: path}}
		} else {
			options.Attribute = func(_ context.Context, element document.Element) (xades.ValidationPath, error) {
				value, err := base64.StdEncoding.DecodeString(element.Text())
				digest := sha256.Sum256(c.Leaf.Raw)
				if err != nil || !ecdsa.VerifyASN1(&other.LeafKey.PublicKey, digest[:], value) {
					return xades.ValidationPath{}, xades.ErrCertificate
				}
				return path, nil
			}
			options.Renewal = &xades.DigestRenewal{DigestMethod: method}
		}
		if !counter {
			rules := []xades.AlgorithmRule{{URI: xmldsig.ECDSASHA256, KeyBits: 256}, {URI: xmldsig.SHA256}, {URI: method, Until: options.At}}
			expired, err := xades.NewAlgorithmSchedule(rules)
			if err != nil {
				t.Fatal(err)
			}
			rejected := options
			rejected.Verification.Algorithms = &xades.AlgorithmCheck{At: options.At, Schedule: expired}
			if doc, _, err := xades.RenewBaselineArchive(ctx, base, server, rejected); err == nil || doc != nil || server.calls != i {
				t.Fatal("expired replacement algorithm")
			}
			rules[2].Until = options.At.Add(time.Second)
			live, err := xades.NewAlgorithmSchedule(rules)
			if err != nil {
				t.Fatal(err)
			}
			options.Verification.Algorithms = &xades.AlgorithmCheck{At: options.At, Schedule: live}
		}
		bad := options
		bad.Evidence = pki.Evidence{}
		if doc, _, err := xades.RenewBaselineArchive(ctx, base, server, bad); err == nil || doc != nil || server.calls != i {
			t.Fatal("missing prior TSA evidence")
		}
		doc, updated, err := xades.RenewBaselineArchive(ctx, base, server, options)
		if err != nil {
			t.Fatal("renewal", i, err)
		}
		raw, err = doc.XML(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(other.Root.Raw))) || bytes.Count(raw, []byte(":AnyValidationData>")) > 2 {
			t.Fatal("missing or repeated validation data")
		}
		base = updated
		if !counter {
			options.PreviousRenewals = append(options.PreviousRenewals, *options.Renewal)
		}
	}
	return raw, c, other
}

func TestRenewBaselineArchive(t *testing.T) {
	renewedArchive(t, false)
	renewedArchive(t, true)
}

func TestBaselineArchiveSchemas(t *testing.T) {
	schema := propertySchemas(t)
	c, doc, validated, _ := preparedLT(t)
	ctx := t.Context()
	verify := xades.BaselineVerifyOptions{Schemas: schema}
	base, err := xades.VerifyBaseline(ctx, doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, verify)
	if err != nil {
		t.Fatal(err)
	}
	tsa, _ := archivePolicy(t, c)
	proof := pki.Evidence{CRLs: validated.EmbeddedMaterial().CRLs}
	options := xades.BaselineArchiveOptions{Verification: verify, TSA: tsa, Evidence: proof, At: testcert.Now(), Signer: selectedPath(t, c, pki.RequireCRL, proof)}
	server := &archiveTransport{key: c.TSAKey, cert: c.TSA.Raw, root: c.Root.Raw, now: testcert.Now()}
	if _, _, err := xades.RenewBaselineArchive(ctx, base, server, options); err != nil {
		t.Fatal("archive with pinned schema", err)
	}
}

func TestArchiveRejectsEarlySignatureTimestamp(t *testing.T) {
	c := testcert.New(t)
	signer := *c.Leaf
	signer.NotBefore = testcert.Now()
	c.Leaf = testcert.Issue(t, &signer, c.Root, c.LeafKey.Public(), c.RootKey)
	doc := basicDocument(t, c)
	ctx := t.Context()
	base, err := xades.VerifyBaseline(ctx, doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, xades.BaselineVerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tsa, evidence := archivePolicy(t, c)
	options := xades.BaselineArchiveOptions{TSA: tsa, Evidence: evidence, At: testcert.Now(), Signer: selectedPath(t, c, pki.RequireCRL, evidence)}
	timed := prepareTimedArchive(t, base, c, options)
	server := &archiveTransport{key: c.TSAKey, cert: c.TSA.Raw, root: c.Root.Raw, now: testcert.Now()}
	if doc, _, err := xades.RenewBaselineArchive(ctx, timed, server, options); !errors.Is(err, xades.ErrTimestamp) || doc != nil || server.calls != 0 {
		t.Fatal("timestamp before signer validity", err)
	}
}
