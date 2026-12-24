package xades_test

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func parallelArchive(t *testing.T) ([]byte, testcert.Chain) {
	t.Helper()
	c, lt, before, v := preparedLT(t)
	extraKey := testcert.Key(t)
	template := &x509.Certificate{SerialNumber: big.NewInt(37), Subject: pkix.Name{CommonName: "second archive TSA"}, NotBefore: c.TSA.NotBefore, NotAfter: c.TSA.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature}
	for _, ext := range c.TSA.Extensions {
		if ext.Id.String() == "2.5.29.37" {
			template.ExtraExtensions = []pkix.Extension{ext}
		}
	}
	extra := testcert.Issue(t, template, c.Root, extraKey.Public(), c.RootKey)
	at := testcert.Now().Add(time.Second)
	servers := []*archiveTransport{{key: c.TSAKey, cert: c.TSA.Raw, root: c.Root.Raw, now: at}, {key: extraKey, cert: extra.Raw, root: c.Root.Raw, now: testcert.Now()}}
	sig := xmldsig.Signatures(lt)[0]
	tokens := make([][]byte, 0, len(servers))
	for i, server := range servers {
		options := xades.AddArchiveOptions{Request: timestamp.RequestOptions{Hash: []crypto.Hash{crypto.SHA256, crypto.SHA384}[i]}}
		_, result, err := v.AddArchiveTimestamp(t.Context(), lt, sig, c.Leaf.Raw, at, server, options)
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, result.ArchiveTimestamps()[0].TokenDER())
	}
	for _, invalid := range [][][]byte{nil, {tokens[0], tokens[0]}, {tokens[0], before.Timestamps()[0].TokenDER()}} {
		if doc, result, err := v.AttachArchiveTimestamps(t.Context(), lt, sig, c.Leaf.Raw, at, invalid, ""); err == nil || doc != nil || result != nil {
			t.Fatal("invalid parallel archive")
		}
	}
	doc, result, err := v.AttachArchiveTimestamps(t.Context(), lt, sig, c.Leaf.Raw, at, tokens, "")
	if err != nil {
		t.Fatal(err)
	}
	verified := result.ArchiveTimestamps()
	if len(verified) != 2 || !bytes.Equal(verified[0].TSACertificateDER(), c.TSA.Raw) || !bytes.Equal(verified[1].TSACertificateDER(), extra.Raw) {
		t.Fatal("parallel identities")
	}
	limited, err := xades.NewValidator(xades.ValidatorConfig{SignerPKI: pki.Config{Roots: [][]byte{c.Root.Raw}, Revocation: pki.RequireCRL}, TSA: mustTSA(t, c), MinimumLevel: xades.LevelLTA, MaxArchiveTimestamps: 1})
	if err != nil {
		t.Fatal(err)
	}
	selected := xmldsig.Signatures(doc)[0]
	if _, err := limited.ValidateEnveloped(t.Context(), doc, selected, c.Leaf.Raw, at, xades.ValidationEvidence{}); err == nil {
		t.Fatal("aggregate token budget")
	}
	if _, _, err := v.AddArchiveTimestamp(t.Context(), doc, selected, c.Leaf.Raw, at, servers[1], xades.AddArchiveOptions{}); err == nil {
		t.Fatal("renewed before latest peer")
	}
	renewed, r, err := v.AddArchiveTimestamp(t.Context(), doc, selected, c.Leaf.Raw, at, servers[0], xades.AddArchiveOptions{})
	if err != nil || len(r.ArchiveTimestamps()) != 3 {
		t.Fatal("renewal", err)
	}
	unsigned := baselineTestNode(tree.Root(renewed), xades.Namespace, "UnsignedSignatureProperties")
	for _, node := range unsigned.Children {
		if node.Name.Space == xades.Namespace141 && node.Name.Local == stampArchive {
			if err := xades.CheckTimestampImprints(t.Context(), tree.Wrap(renewed, node), xades.TimestampInputs{Includes: xades.IncludeOptions{Signature: r.Basic().Signature()}}); err != nil {
				t.Fatal("archive input replay", err)
			}
		}
	}
	raw, err := renewed.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return raw, c
}

func TestParallelArchiveTimestamps(t *testing.T) {
	parallelArchive(t)
}
