//go:build interop

package interop_test

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/skarm/xmlsec/pki"
)

func TestOCSPSignedBatchRequestOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	chain := newOCSPBatchChain(t, fixture.work)
	ref := filepath.Join(fixture.work, "openssl-request.der")
	command(t, fixture, true, nil, "openssl", "ocsp", "-issuer", chain.rootPEM, "-sha256", flagCert, chain.leafPEM[0], flagCert, chain.leafPEM[1],
		"-signer", chain.leafPEM[0], "-signkey", chain.requesterKey.private, "-no_nonce", "-reqout", ref)
	request, err := pki.ParseOCSPRequestMessage(read(t, ref))
	if err != nil {
		t.Fatal(err)
	}
	ids := request.CertIDs()
	if !request.Signed() || len(ids) != 2 || ids[0].Hash != crypto.SHA256 || ids[1].Hash != crypto.SHA256 || ids[0].SerialNumber.Cmp(chain.leaves[0].SerialNumber) != 0 || ids[1].SerialNumber.Cmp(chain.leaves[1].SerialNumber) != 0 {
		t.Fatalf("OpenSSL request identifiers: %+v", ids)
	}
	if err := request.VerifySignature(t.Context(), chain.leaves[0].Raw); err != nil {
		t.Fatal("Go rejected the OpenSSL request signature", err)
	}
	if err := request.VerifySignature(t.Context(), chain.leaves[1].Raw); !errors.Is(err, pki.ErrEvidence) {
		t.Fatalf("Go accepted a different requester: %v", err)
	}

	raw, err := pki.CreateOCSPRequestMessage(t.Context(), chain.targets(), pki.OCSPRequestOptions{
		Signer: chain.requesterKey.signer, SignerCertificateDER: chain.leaves[0].Raw,
	})
	if err != nil {
		t.Fatal(err)
	}
	ours := write(t, filepath.Join(fixture.work, "go-request.der"), raw)
	out, _ := command(t, fixture, true, nil, "openssl", "ocsp", "-reqin", ours, "-req_text")
	if bytes.Count(out, []byte("Certificate ID:")) != 2 || !bytes.Contains(out, []byte("Requestor Name:")) {
		t.Fatalf("OpenSSL did not decode both entries and the requester name:\n%s", out)
	}
	verifyOCSPRequestWithOpenSSL(t, fixture, raw, chain.requesterKey.public)
	t.Log("OpenSSL and Go decoded each other's two-entry requests and independently verified their request signatures")
}

func verifyOCSPRequestWithOpenSSL(t *testing.T, fixture *interopFixture, raw []byte, publicKey string) {
	t.Helper()

	// openssl ocsp decodes signed requests, but its CLI does not authenticate
	// them. Unwrap the original bytes with the standard ASN.1 decoder and use
	// OpenSSL's independent signature verification for those exact TBS bytes.
	var wire struct {
		TBS asn1.RawValue
		Sig struct {
			Algorithm pkix.AlgorithmIdentifier
			Value     asn1.BitString
			Certs     []asn1.RawValue `asn1:"optional,explicit,tag:0"`
		} `asn1:"explicit,tag:0"`
	}
	rest, err := asn1.Unmarshal(raw, &wire)
	if err != nil || len(rest) != 0 || len(wire.Sig.Certs) != 1 || !wire.Sig.Algorithm.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}) {
		t.Fatal("invalid ECDSA-SHA256 signed request envelope", err)
	}
	tbs := write(t, filepath.Join(fixture.work, "request-tbs.der"), wire.TBS.FullBytes)
	signature := write(t, filepath.Join(fixture.work, "request-signature.der"), wire.Sig.Value.Bytes)
	args := []string{"dgst", "-sha256", "-verify", publicKey, "-signature", signature, tbs}
	command(t, fixture, true, nil, "openssl", args...)
	corrupt := bytes.Clone(wire.Sig.Value.Bytes)
	corrupt[len(corrupt)-1] ^= 1
	write(t, signature, corrupt)
	command(t, fixture, false, nil, "openssl", args...)
}

func TestOCSPBatchResponseOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	chain := newOCSPBatchChain(t, fixture.work)
	targets := chain.targets()
	raw, err := pki.CreateOCSPRequestMessage(t.Context(), targets, pki.OCSPRequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	request, err := pki.ParseOCSPRequestMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	requestPath := write(t, filepath.Join(fixture.work, "request.der"), raw)
	ours, ref := filepath.Join(fixture.work, "go-response.der"), filepath.Join(fixture.work, "openssl-response.der")
	revokedAt := chain.at.Add(-time.Minute)
	encoded, err := pki.CreateOCSPBatchResponse(t.Context(), request, []pki.OCSPResponseEntry{
		{Target: targets[0], Status: pki.OCSPGood, ThisUpdate: revokedAt, NextUpdate: chain.at.Add(time.Hour)},
		{Target: targets[1], Status: pki.OCSPRevoked, ThisUpdate: revokedAt, NextUpdate: chain.at.Add(time.Hour), RevokedAt: revokedAt, RevocationReason: 1},
	}, chain.root.Raw, chain.rootKey.signer, pki.OCSPBatchResponseOptions{ProducedAt: chain.at})
	if err != nil {
		t.Fatal(err)
	}
	write(t, ours, encoded)
	out, stderr := command(t, fixture, true, nil, "openssl", "ocsp", "-issuer", chain.rootPEM, "-sha256", flagCert, chain.leafPEM[0], flagCert, chain.leafPEM[1],
		"-respin", ours, "-no_nonce", "-CAfile", chain.rootPEM, "-verify_other", chain.rootPEM, "-attime", strconv.FormatInt(chain.at.Unix(), 10))
	if !bytes.Contains(stderr, []byte("Response verify OK")) || !bytes.Contains(out, []byte(chain.leafPEM[0]+": good")) || !bytes.Contains(out, []byte(chain.leafPEM[1]+": revoked")) {
		t.Fatalf("OpenSSL did not authenticate and match the two Go statuses:\n%s\n%s", out, stderr)
	}

	index := write(t, filepath.Join(fixture.work, "index.txt"), ocspBatchCAIndex(chain.leaves, revokedAt))
	args := []string{
		"ocsp", "-index", index, "-CA", chain.rootPEM, "-rsigner", chain.rootPEM, "-rkey", chain.rootKey.private, "-rmd", "sha256",
		"-ndays", "1", "-reqin", requestPath, "-respout", ref,
	}
	command(t, fixture, true, nil, "openssl", args...)
	results, err := pki.VerifyOCSPBatch(t.Context(), request, read(t, ref), targets, time.Now(), pki.OCSPBatchVerifyOptions{})
	if err != nil || len(results) != 2 || results[0].Report().Status != pki.OCSPGood || results[1].Report().Status != pki.OCSPRevoked || !results[1].Report().RevokedAt.Equal(revokedAt) || results[1].Report().RevocationReason != 1 {
		t.Fatalf("Go did not authenticate and match the two OpenSSL statuses: %v (%v)", results, err)
	}

	command(t, fixture, true, nil, "openssl", slices.Concat(args, []string{"-badsig"})...)
	if results, err := pki.VerifyOCSPBatch(t.Context(), request, read(t, ref), targets, time.Now(), pki.OCSPBatchVerifyOptions{}); len(results) != 0 || !errors.Is(err, pki.ErrEvidence) {
		t.Fatalf("Go accepted invalid OpenSSL batch signature: %v (%v)", results, err)
	}
	t.Log("OpenSSL and Go authenticated and matched both statuses in each other's batches; Go rejected the corrupted OpenSSL signature")
}

type ocspBatchChain struct {
	at           time.Time
	rootKey      testKey
	requesterKey testKey
	root         *x509.Certificate
	rootPEM      string
	leaves       [2]*x509.Certificate
	leafPEM      [2]string
}

func newOCSPBatchChain(t *testing.T, dir string) ocspBatchChain {
	t.Helper()
	at := time.Now().UTC().Truncate(time.Second)
	chain := ocspBatchChain{at: at, rootKey: generateKey(t, dir, nameRSASHA256), requesterKey: generateKey(t, dir, nameECDSASHA256)}
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "OCSP batch issuer"},
		NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	chain.root, _, chain.rootPEM = certificateFiles(t, dir, "issuer", rootTemplate, rootTemplate, chain.rootKey.signer, chain.rootKey.signer)
	for i, subject := range []string{"good requester", "revoked certificate"} {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: subject},
			NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		}
		chain.leaves[i], _, chain.leafPEM[i] = certificateFiles(t, dir, fmt.Sprintf("leaf-%d", i), template, chain.root, chain.requesterKey.signer, chain.rootKey.signer)
	}

	return chain
}

func (c ocspBatchChain) targets() []pki.OCSPTarget {
	return []pki.OCSPTarget{
		{CertificateDER: c.leaves[0].Raw, IssuerDER: c.root.Raw},
		{CertificateDER: c.leaves[1].Raw, IssuerDER: c.root.Raw},
	}
}

func ocspBatchCAIndex(leaves [2]*x509.Certificate, revokedAt time.Time) []byte {
	const caTime = "060102150405Z"

	return []byte(fmt.Sprintf("V\t%s\t\t%02X\tunknown\t/CN=%s\nR\t%s\t%s,keyCompromise\t%02X\tunknown\t/CN=%s\n",
		leaves[0].NotAfter.Format(caTime), leaves[0].SerialNumber, leaves[0].Subject.CommonName,
		leaves[1].NotAfter.Format(caTime), revokedAt.Format(caTime), leaves[1].SerialNumber, leaves[1].Subject.CommonName))
}
