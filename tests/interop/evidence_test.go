//go:build interop

package interop_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/historicalproof"
	"github.com/skarm/xmlsec/internal/pkipast"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

const (
	xadesNS   = "http://uri.etsi.org/01903/v1.3.2#"
	archiveNS = "http://uri.etsi.org/01903/v1.4.1#"
)

const (
	flagData = "-data"
	nameCMS  = "cms"
)

func TestCMSBEROpenSSL(t *testing.T) {
	fixture := newInteropFixture(t)
	selected(t, "portable")

	for _, name := range []string{nameRSASHA256, nameECDSASHA256} {
		t.Run(name, func(t *testing.T) { checkCMSBEROpenSSL(t, fixture, name) })
	}
}

func checkCMSBEROpenSSL(t *testing.T, fixture *interopFixture, name string) {
	t.Helper()
	dir := t.TempDir()
	key := generateKey(t, dir, name)
	at := time.Now().UTC()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "BER fixture signer"}, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	_, certDER, certPEM := certificateFiles(t, dir, "ber-signer", tpl, tpl, key.signer, key.signer)
	content := bytes.Repeat([]byte("CMS BER payload\x00\x00\r\n"), 2048)
	input := write(t, filepath.Join(dir, "content.bin"), content)
	encoded := filepath.Join(dir, "stream.ber")
	command(t, fixture, true, nil, "openssl", "cms", "-sign", "-stream", "-binary", "-nodetach", "-nosmimecap", "-cades", "-md", "sha256", "-in", input, "-signer", certPEM, "-inkey", key.private, "-outform", "DER", "-out", encoded)

	raw := read(t, encoded)
	if !bytes.HasPrefix(raw, []byte{0x30, 0x80}) {
		t.Fatal("OpenSSL did not generate indefinite BER")
	}

	if parsed, err := cms.Parse(t.Context(), raw, cms.Limits{}); parsed != nil || !errors.Is(err, cms.ErrSyntax) {
		t.Fatal("strict parser accepted BER", err)
	}

	parsed, err := cms.ParseBER(t.Context(), raw, cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	certificate := read(t, certDER)
	options := cms.VerifyOptions{ExpectedContentType: cms.DataOID(), RequireCertificateBinding: true}

	result, err := parsed.Verify(t.Context(), [][]byte{certificate}, options)
	if err != nil || !bytes.Equal(result.Content(), content) {
		t.Fatal("OpenSSL BER content/signature binding", err)
	}

	normalized := write(t, filepath.Join(dir, "normalized.der"), parsed.DER())
	for _, path := range []string{encoded, normalized} {
		verified := filepath.Join(t.TempDir(), "verified")
		command(t, fixture, true, nil, "openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", path, "-noverify", "-out", verified)

		if !bytes.Equal(read(t, verified), content) {
			t.Fatal("OpenSSL disagrees after normalization")
		}
	}

	bad := bytes.Replace(raw, []byte("CMS BER payload"), []byte("CMS BAD payload"), 1)
	if bytes.Equal(bad, raw) {
		t.Fatal("ineffective content mutation")
	}

	mutated, err := cms.ParseBER(t.Context(), bad, cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	if result, err := mutated.Verify(t.Context(), [][]byte{certificate}, options); result != nil || !errors.Is(err, cms.ErrSignature) {
		t.Fatal("changed BER content authenticated", err)
	}

	badFile := write(t, filepath.Join(dir, "changed.ber"), bad)
	command(t, fixture, false, nil, "openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", badFile, "-noverify", "-out", filepath.Join(dir, "unverified"))
}

func TestEvidenceExchange(t *testing.T) {
	fixture := newInteropFixture(t)

	selected(t, "portable")
	dir := t.TempDir()
	at := time.Now().UTC().Truncate(time.Second).Add(time.Minute)
	epoch := strconv.FormatInt(at.Unix(), 10)
	p := binary(t, fixture, "evidenceprobe")
	probeFor := func(t *testing.T) func(string, ...string) {
		return func(mode string, args ...string) {
			t.Helper()
			command(t, fixture, true, nil, p, append([]string{"-mode", mode, "-at", at.Format(time.RFC3339)}, args...)...)
		}
	}
	goProbe := probeFor(t)
	rootKey := generateKey(t, dir, nameECDSASHA384)
	rootTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "temporary evidence root"}, NotBefore: at.Add(-24 * time.Hour), NotAfter: at.Add(24 * time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{1, 2, 3, 4}}
	rootCert, rootDER, rootPEM := certificateFiles(t, dir, nameRoot, rootTpl, rootTpl, rootKey.signer, rootKey.signer)

	crlRaw, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: at.Add(-time.Hour), NextUpdate: at.Add(time.Hour)}, rootCert, rootKey.signer)
	if err != nil {
		t.Fatal(err)
	}

	crl := write(t, filepath.Join(dir, "crl.der"), crlRaw)

	data := write(t, filepath.Join(dir, nameContent), []byte("CMS and timestamp payload\x00\r\n"))
	for _, name := range []string{nameRSASHA256, nameECDSASHA256} {
		key := generateKey(t, dir, name)
		issue := func(label string, serial int64, eku x509.ExtKeyUsage) (*x509.Certificate, string, string) {
			tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: label}, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku}}
			if eku == x509.ExtKeyUsageTimeStamping {
				policy, e := x509.ParseOID("1.2.3.4.17")
				if e != nil {
					t.Fatal(e)
				}
				tpl.Policies = []x509.OID{policy}
				tpl.ExtraExtensions = []pkix.Extension{{Id: []int{2, 5, 29, 37}, Critical: true, Value: []byte{0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08}}}
			}

			return certificateFiles(t, dir, label, tpl, rootCert, key.signer, rootKey.signer)
		}
		_, signerDER, signerPEM := issue("signer", 2, x509.ExtKeyUsageCodeSigning)

		for _, hash := range []int{256, 384, 512} {
			pssValues := []bool{false}
			if name == nameRSASHA256 {
				pssValues = append(pssValues, true)
			}

			for _, pss := range pssValues {
				for _, detached := range []bool{false, true} {
					t.Run(fmt.Sprintf("cms/%s/%d/pss=%v/detached=%v", name, hash, pss, detached), func(t *testing.T) {
						testEvidenceExchangeCase(t, fixture, probeFor(t), key, signerDER, signerPEM, data, hash, pss, detached)
					})
				}
			}
		}

		_, leafDER, leafPEM := issue("leaf", 3, x509.ExtKeyUsageCodeSigning)
		_, responderDER, _ := issue("responder", 4, x509.ExtKeyUsageOCSPSigning)
		request, response := filepath.Join(dir, "request.ocsp"), filepath.Join(dir, "response.ocsp")
		goProbe("ocsp-request", flagCert, leafDER, "-issuer", rootDER, "-nonce", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", flagOut, request)

		args := []string{"-request", request, flagCert, responderDER, "-issuer", rootDER, flagData, leafDER, flagKey, key.private, flagOut, response}
		if name == nameRSASHA256 {
			args = append(args, "-pss")
		}

		goProbe("ocsp-issue", args...)
		command(t, fixture, true, nil, "openssl", "ocsp", "-respin", response, "-issuer", rootPEM, "-sha256", flagCert, leafPEM, "-CAfile", rootPEM, "-attime", epoch, "-no_nonce")

		_, tsaDER, tsaPEM := issue("tsa", 5, x509.ExtKeyUsageTimeStamping)
		serial := filepath.Join(dir, "serial")
		config := filepath.Join(dir, "tsa.cnf")

		configTSA := func(hash int) {
			write(t, serial, []byte("01\n"))
			write(t, config, []byte(fmt.Sprintf("[tsa]\ndefault_tsa=tsa_config\n[tsa_config]\ndir=%s\nserial=%s\ncrypto_device=builtin\nsigner_cert=%s\ncerts=%s\nsigner_key=%s\nsigner_digest=sha%d\ndefault_policy=1.2.3.4.1\nother_policies=1.2.3.4.2\ndigests=sha256,sha384,sha512\naccuracy=secs:1,millisecs:2,microsecs:3\nordering=yes\ntsa_name=yes\ness_cert_id_chain=no\ness_cert_id_alg=sha256\n", dir, serial, tsaPEM, rootPEM, key.private, hash)))
		}
		for _, hash := range []int{256, 384, 512} {
			query, reply, ours := filepath.Join(dir, "query.tsq"), filepath.Join(dir, "reply.tsr"), filepath.Join(dir, "go.tsr")
			goProbe("ts-request", flagData, data, "-hash", strconv.Itoa(hash), flagOut, query)
			configTSA(hash)
			command(t, fixture, true, nil, "openssl", "ts", "-reply", "-config", config, "-queryfile", query, flagOut, reply)
			goProbe("ts-verify", flagIn, reply, "-request", query, flagCert, tsaDER, "-root", rootDER, "-crl", crl)
			if hash == 256 {
				checkTimestampChain(t, fixture, config, query, reply, key.private, read(t, rootDER), read(t, tsaDER))
			}
			goProbe("ts-issue", "-request", query, flagCert, tsaDER, "-root", rootDER, flagKey, key.private, "-hash", strconv.Itoa(hash), flagOut, ours)
			command(t, fixture, true, nil, "openssl", "ts", flagVerify, flagIn, ours, "-queryfile", query, "-CAfile", rootPEM, "-attime", epoch)
		}

		invoice := write(t, filepath.Join(dir, "invoice.xml"), []byte(`<Invoice xmlns="urn:test:invoice" ID="invoice"><Amount>123</Amount></Invoice>`))
		basic := filepath.Join(dir, "basic.xml")
		goProbe("xades-basic", flagData, invoice, flagKey, key.private, flagCert, signerDER, flagOut, basic)
		d := xmlDoc(t, read(t, basic))
		sig := one(t, tree.Root(d), ds, "Signature")
		verifySignatureValue(t, fixture, d, sig, key.public)

		if !checkReferences(t, fixture, d, sig) {
			t.Fatal("XAdES Reference mismatch")
		}

		value := externalCanonical(t, fixture, d, one(t, sig, ds, "SignatureValue"), exc)
		valuePath := write(t, filepath.Join(dir, "signature-value"), value)
		goValue := filepath.Join(dir, "go-value")
		goProbe("xades-value", flagIn, basic, flagOut, goValue)

		if !bytes.Equal(read(t, goValue), value) {
			t.Fatal("XAdES SignatureValue canonicalization")
		}

		query, reply, timed := filepath.Join(dir, "xades.tsq"), filepath.Join(dir, "xades.tsr"), filepath.Join(dir, "timed.xml")
		goProbe("ts-request", flagData, valuePath, flagOut, query)
		configTSA(256)
		command(t, fixture, true, nil, "openssl", "ts", "-reply", "-config", config, "-queryfile", query, flagOut, reply)
		goProbe("xades-attach", flagIn, basic, flagData, reply, flagCert, signerDER, "-root", rootDER, "-crl", crl, flagOut, timed)
		goProbe("xades-verify", flagIn, timed, flagCert, signerDER, "-root", rootDER, "-crl", crl)

		lt := filepath.Join(dir, "lt.xml")
		goProbe("xades-embed", flagIn, timed, flagCert, signerDER, "-root", rootDER, "-crl", crl, flagOut, lt)

		for _, algorithm := range []string{exc, c10} {
			archiveDir := t.TempDir()
			goArchive, opensslArchive := filepath.Join(archiveDir, "go.xml"), filepath.Join(archiveDir, "openssl.xml")
			goProbe("archive-add", flagIn, lt, flagCert, signerDER, "-issuer", tsaDER, flagKey, key.private, "-root", rootDER, "-crl", crl, "-alg", algorithm, flagOut, goArchive)
			d := xmlDoc(t, read(t, goArchive))
			stamp := one(t, tree.Root(d), archiveNS, "ArchiveTimeStamp")
			token := write(t, filepath.Join(dir, "archive-token.cms"), decode64(t, text(one(t, stamp, xadesNS, "EncapsulatedTimeStamp"))))
			input := write(t, filepath.Join(dir, "archive-input"), independentArchiveInput(t, fixture, d, stamp))
			command(t, fixture, true, nil, "openssl", "ts", flagVerify, "-token_in", flagIn, token, flagData, input, "-CAfile", rootPEM, "-attime", epoch)
			// OpenSSL produces the reverse timestamp from an independently recomputed
			// archive input; Go only embeds and verifies the received CMS token.
			d = xmlDoc(t, read(t, lt))
			write(t, input, archiveInput(t, fixture, d, nil, algorithm))
			goProbe("ts-request", flagData, input, flagOut, query)
			configTSA(256)
			command(t, fixture, true, nil, "openssl", "ts", "-reply", "-config", config, "-queryfile", query, flagOut, reply)
			command(t, fixture, true, nil, "openssl", "ts", "-reply", flagIn, reply, "-token_out", flagOut, token)
			goProbe("archive-attach", flagIn, lt, flagCert, signerDER, "-token", token, "-root", rootDER, "-crl", crl, "-alg", algorithm, flagOut, opensslArchive)
			goProbe("archive-verify", flagIn, opensslArchive, flagCert, signerDER, "-root", rootDER, "-crl", crl)
		}
	}

	t.Log("18 CMS, 6 RFC3161, 2 XAdES-T, 4 archive exchanges each direction; 2 Go OCSP responses verified by OpenSSL")
}

func TestEvidenceFixtures(t *testing.T) {
	fixture := newInteropFixture(t)

	selected(t, "portable")

	base := filepath.Join(fixture.root, "testdata/evidence")
	dir := t.TempDir()

	var cases []struct {
		Group    string
		Name     string
		At       string
		Status   string
		Detached bool
	}
	decode(t, read(t, filepath.Join(base, "manifest.json")), &cases)

	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) { testEvidenceFixturesCase(t, &base, &tc, &dir, &fixture) })
	}

	command(t, fixture, true, nil, "go", "test", "-count=1", "./tests/integration/evidence")
}

func testEvidenceFixturesCase(t *testing.T, base *string, tc *struct {
	Group    string
	Name     string
	At       string
	Status   string
	Detached bool
}, dir *string, fixture **interopFixture,
) {
	fixturePath := filepath.Join((*base), tc.Name)
	path := func(name string) string { return filepath.Join(fixturePath, name) }

	at, err := time.Parse(time.RFC3339, tc.At)
	if err != nil {
		t.Fatal(err)
	}

	epoch := strconv.FormatInt(at.Unix(), 10)
	asPEM := func(source, name string) string {
		return write(t, filepath.Join((*dir), name+".pem"), pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: read(t, source)}))
	}

	switch tc.Group {
	case nameCMS:
		output := filepath.Join((*dir), "cms-content")

		args := []string{nameCMS, flagVerify, flagBinary, "-inform", nameDER, flagIn, path("signature.der"), "-noverify", flagOut, output}
		if tc.Detached {
			args = append(args, "-content", path("content.bin"))
		}

		command(t, (*fixture), true, nil, "openssl", args...)

		if !bytes.Equal(read(t, output), read(t, path("content.bin"))) {
			t.Fatal("fixture CMS content")
		}
	case "ocsp":
		issuer := asPEM(path("issuer.der"), "issuer")
		leaf := asPEM(path("leaf.der"), "leaf")

		hash := "-sha256"
		if bytes.Contains([]byte(tc.Name), []byte("-sha1-")) {
			hash = "-sha1"
		}

		out, stderr := command(t, (*fixture), true, nil, "openssl", "ocsp", "-respin", path("response.der"), "-issuer", issuer, hash, flagCert, leaf, "-CAfile", issuer, "-attime", epoch, "-no_nonce")
		if !bytes.Contains(stderr, []byte("Response verify OK")) {
			t.Fatalf("OCSP signature was not verified: %s", stderr)
		}

		statusFound := bytes.Contains(out, []byte(": "+tc.Status))
		for _, line := range bytes.Split(out, []byte{'\n'}) {
			if string(bytes.TrimSpace(line)) == tc.Status {
				statusFound = true
			}
		}

		if !statusFound {
			t.Fatalf("OCSP status mismatch: %s", out)
		}
		// OpenSSL's CLI checks response freshness against the real clock,
		// even with -attime. Only its signature/status checks are compared;
		// historical freshness is asserted by tests/integration/evidence at tc.At.
	case "timestamp":
		rootPEM := asPEM(path("root.der"), nameRoot)
		command(t, (*fixture), true, nil, "openssl", "ts", flagVerify, flagIn, path("response.der"), "-queryfile", path("request.der"), "-CAfile", rootPEM, "-attime", epoch)
	case "xades", "archive":
		d := xmlDoc(t, read(t, path("signed.xml")))
		sig := one(t, tree.Root(d), ds, "Signature")

		cert, err := x509.ParseCertificate(read(t, path("signer.der")))
		if err != nil {
			t.Fatal(err)
		}

		public, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
		if err != nil {
			t.Fatal(err)
		}

		publicPath := write(t, filepath.Join((*dir), "signer-public.pem"), pem.EncodeToMemory(&pem.Block{Type: publicKeyPEMType, Bytes: public}))
		verifySignatureValue(t, (*fixture), d, sig, publicPath)

		if !checkReferences(t, (*fixture), d, sig) {
			t.Fatal("fixture XML Reference mismatch")
		}

		rootPEM := asPEM(path("root.der"), nameRoot)

		for _, stamp := range nodes(sig, xadesNS, "SignatureTimeStamp") {
			value := externalCanonical(t, (*fixture), d, one(t, sig, ds, "SignatureValue"), exc)
			token := write(t, filepath.Join((*dir), "token.cms"), decode64(t, text(one(t, stamp, xadesNS, "EncapsulatedTimeStamp"))))
			input := write(t, filepath.Join((*dir), "timestamp-input"), value)
			command(t, (*fixture), true, nil, "openssl", "ts", flagVerify, "-token_in", flagIn, token, flagData, input, "-CAfile", rootPEM, "-attime", epoch)
		}

		for _, stamp := range nodes(sig, archiveNS, "ArchiveTimeStamp") {
			token := write(t, filepath.Join((*dir), "token.cms"), decode64(t, text(one(t, stamp, xadesNS, "EncapsulatedTimeStamp"))))
			input := write(t, filepath.Join((*dir), "archive-input"), independentArchiveInput(t, (*fixture), d, stamp))
			command(t, (*fixture), true, nil, "openssl", "ts", flagVerify, "-token_in", flagIn, token, flagData, input, "-CAfile", rootPEM, "-attime", epoch)
		}
	default:
		t.Fatal("unknown evidence group", tc.Group)
	}
}

func independentArchiveInput(t *testing.T, fixture *interopFixture, d *tree.Document, stamp *tree.Node) []byte {
	t.Helper()
	return archiveInput(t, fixture, d, stamp, attr(one(t, stamp, ds, "CanonicalizationMethod"), "Algorithm"))
}

func archiveInput(t *testing.T, fixture *interopFixture, d *tree.Document, stamp *tree.Node, algorithm string) []byte {
	t.Helper()
	sig := one(t, tree.Root(d), ds, "Signature")
	si := one(t, sig, ds, "SignedInfo")

	var out []byte

	for _, ref := range si.Children {
		if ref.Name.Space == ds && ref.Name.Local == "Reference" {
			out = append(out, referenceInput(t, fixture, d, sig, ref, nil)...)
		}
	}

	// EN 319 132-1 5.5.2.3 uses the archive method for SignedInfo too.
	// Keep this input independent of the Go archive implementation.
	out = append(out, externalCanonical(t, fixture, d, si, algorithm)...)
	for _, name := range []string{"SignatureValue", "KeyInfo"} {
		out = append(out, externalCanonical(t, fixture, d, one(t, sig, ds, name), algorithm)...)
	}

	unsigned := one(t, sig, xadesNS, "UnsignedSignatureProperties")
	for _, child := range unsigned.Children {
		if child == stamp {
			break
		}

		if child.Kind == tree.ElementNode {
			out = append(out, externalCanonical(t, fixture, d, child, algorithm)...)
		}
	}

	return out
}

func TestCMSTrustBindingsOpenSSL(t *testing.T) {
	fixture := newInteropFixture(t)
	selected(t, "portable")
	dir := t.TempDir()
	at := time.Now().UTC().Truncate(time.Second)
	rootKey := generateKey(t, dir, nameECDSASHA256)
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CMS trust fixture root"}, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(24 * time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{1, 2, 3, 4}}
	root, rootDER, rootPEM := certificateFiles(t, dir, "cms-root", rootTemplate, rootTemplate, rootKey.signer, rootKey.signer)
	signerKey := generateKey(t, dir, nameECDSASHA384)
	signerTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "CMS selected signer"}, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	signer, _, signerPEM := certificateFiles(t, dir, "cms-signer", signerTemplate, root, signerKey.signer, rootKey.signer)
	content := []byte("independent CMS content, certificate and trust bindings\x00\xff")
	raw, err := cms.Sign(t.Context(), content, []cms.Signer{{Key: signerKey.signer, CertificateDER: signer.Raw}}, cms.SignOptions{ExtraCertificates: [][]byte{root.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := cms.Parse(t.Context(), raw, cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	checker, err := pki.NewVerifier(pki.Config{Roots: [][]byte{read(t, rootDER)}, Revocation: pki.RequireCRL})
	if err != nil {
		t.Fatal(err)
	}
	verifyOptions := cms.VerifyOptions{ExpectedContentType: cms.DataOID(), RequireCertificateBinding: true}
	epoch := strconv.FormatInt(at.Unix(), 10)
	for _, revoked := range []bool{false, true} {
		t.Run(strconv.FormatBool(revoked), func(t *testing.T) {
			crlTemplate := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: at.Add(-time.Minute), NextUpdate: at.Add(time.Hour)}
			if revoked {
				crlTemplate.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: signer.SerialNumber, RevocationTime: at.Add(-time.Minute)}}
			}
			crl, err := x509.CreateRevocationList(rand.Reader, crlTemplate, root, rootKey.signer)
			if err != nil {
				t.Fatal(err)
			}
			crlPEM := write(t, filepath.Join(t.TempDir(), "status.pem"), pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crl}))
			result, err := signed.VerifyWithTrust(t.Context(), [][]byte{signer.Raw}, verifyOptions, cms.TrustOptions{Verifier: checker, VerificationTime: at, Evidence: pki.Evidence{CRLs: [][]byte{crl}}})
			if revoked {
				if result != nil || !errors.Is(err, cms.ErrTrust) || !errors.Is(err, pki.ErrRevoked) {
					t.Fatal("revoked signer trusted", err)
				}
			} else if err != nil || !result.TrustChecked() || !bytes.Equal(result.Content(), content) || result.Signers()[0].Trust().RevocationStatus() != pki.Valid {
				t.Fatal("CMS full trust", err)
			}
			command(t, fixture, !revoked, nil, "openssl", "verify", "-purpose", "any", "-CAfile", rootPEM, "-CRLfile", crlPEM, "-crl_check", "-attime", epoch, signerPEM)
		})
	}
	source := write(t, filepath.Join(dir, "signed.der"), raw)
	output := filepath.Join(dir, "verified.bin")
	command(t, fixture, true, nil, "openssl", "cms", "-verify", "-cades", "-binary", "-inform", "DER", "-in", source, "-purpose", "any", "-CAfile", rootPEM, "-attime", epoch, "-out", output)
	if !bytes.Equal(read(t, output), content) {
		t.Fatal("OpenSSL authenticated different content")
	}
	changed := bytes.Replace(raw, content, append([]byte("bad"), content[3:]...), 1)
	if bytes.Equal(changed, raw) {
		t.Fatal("content mutation failed")
	}
	damaged, err := cms.Parse(t.Context(), changed, cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := damaged.VerifyWithTrust(t.Context(), [][]byte{signer.Raw}, verifyOptions, cms.TrustOptions{Verifier: checker, VerificationTime: at}); result != nil || !errors.Is(err, cms.ErrSignature) {
		t.Fatal("content mutation reached trusted success", err)
	}
	path := write(t, filepath.Join(dir, "bad-content.der"), changed)
	command(t, fixture, false, nil, "openssl", "cms", "-verify", "-cades", "-binary", "-inform", "DER", "-in", path, "-purpose", "any", "-CAfile", rootPEM, "-attime", epoch, "-out", output)
	t.Log("P6_ORACLE OpenSSL CMS content/ESS certificate binding and independent authenticated CRL status")
}

func TestOCSPAuthorizationOpenSSL(t *testing.T) {
	fixture := newInteropFixture(t)
	selected(t, "portable")
	dir := t.TempDir()
	at := time.Now().UTC().Truncate(time.Second)
	rootKey := generateKey(t, dir, nameECDSASHA256)
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "OCSP authority root"}, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{1, 2, 3, 4}}
	root, _, rootPEM := certificateFiles(t, dir, "ocsp-root", rootTemplate, rootTemplate, rootKey.signer, rootKey.signer)
	leafKey := generateKey(t, dir, nameECDSASHA384)
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "OCSP target"}, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	leaf, _, leafPEM := certificateFiles(t, dir, "ocsp-leaf", leafTemplate, root, leafKey.signer, rootKey.signer)
	request, err := pki.CreateOCSPRequest(leaf.Raw, root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, local := range []bool{false, true} {
		t.Run(strconv.FormatBool(local), func(t *testing.T) {
			responderKey := generateKey(t, t.TempDir(), nameECDSASHA256)
			responderTemplate := &x509.Certificate{AuthorityKeyId: root.SubjectKeyId, SerialNumber: big.NewInt(3), Subject: root.Subject, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}, Value: []byte{5, 0}}}}
			parent, issuerKey := root, rootKey.signer
			if local {
				parent = responderTemplate
				issuerKey = responderKey.signer
				responderTemplate.Subject = pkix.Name{CommonName: "configured local OCSP authority"}
			}
			responder, _, responderPEM := certificateFiles(t, t.TempDir(), "selected-responder", responderTemplate, parent, responderKey.signer, issuerKey)
			raw, err := pki.CreateOCSPResponse(t.Context(), request, leaf.Raw, root.Raw, responder.Raw, responderKey.signer, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: at, ThisUpdate: at.Add(-time.Minute), NextUpdate: at.Add(time.Minute)})
			if err != nil {
				t.Fatal(err)
			}
			options := pki.OCSPOptions{}
			if local {
				if result, _, err := pki.VerifyOCSP(t.Context(), raw, leaf.Raw, root.Raw, at, options); result != nil || !errors.Is(err, pki.ErrEvidence) {
					t.Fatal("embedded local responder gained implicit authority", err)
				}
				options.Authorities = []pki.OCSPAuthority{{ResponderCertificateDER: responder.Raw, IssuerCertificateDER: root.Raw}}
			}
			result, _, err := pki.VerifyOCSP(t.Context(), raw, leaf.Raw, root.Raw, at, options)
			if err != nil || result == nil || !bytes.Equal(result.ResponderDER(), responder.Raw) {
				t.Fatal("selected responder authorization", err)
			}
			path := write(t, filepath.Join(t.TempDir(), "response.der"), raw)
			args := []string{"ocsp", "-respin", path, "-issuer", rootPEM, "-sha256", flagCert, leafPEM, "-CAfile", rootPEM, "-attime", strconv.FormatInt(at.Unix(), 10), "-no_nonce"}
			if local {
				args = append(args, "-VAfile", responderPEM)
			} else {
				// Automatic same-name selection cannot authenticate this fixture.
				// Pin the explicit signer for this independent wire-binding control.
				command(t, fixture, false, nil, "openssl", args...)
				args = append(args, "-VAfile", responderPEM)
				t.Log("P6_DIAGNOSTIC OpenSSL same-name path selection fails; explicit trusted-signer control follows")
			}
			out, stderr := command(t, fixture, true, nil, "openssl", args...)
			if !bytes.Contains(out, []byte(": good")) || !bytes.Contains(stderr, []byte("Response verify OK")) {
				t.Fatalf("independent OCSP verification missing: %s %s", out, stderr)
			}
			damaged := bytes.Clone(raw)
			// The final bytes are the optional certificate, so change the signature BIT STRING explicitly.
			rootValue, err := der.Read(damaged, len(damaged))
			if err != nil {
				t.Fatal(err)
			}
			outer, err := der.Sequence(rootValue, 2, 2)
			if err != nil {
				t.Fatal(err)
			}
			wrapped, err := der.Explicit(outer[1], 0)
			if err != nil {
				t.Fatal(err)
			}
			response, err := der.Sequence(wrapped, 2, 2)
			if err != nil {
				t.Fatal(err)
			}
			basic, err := der.Read(response[1].Bytes, len(response[1].Bytes))
			if err != nil {
				t.Fatal(err)
			}
			fields, err := der.Sequence(basic, 3, 4)
			if err != nil {
				t.Fatal(err)
			}
			fields[2].Bytes[len(fields[2].Bytes)-1] ^= 1
			if result, _, err := pki.VerifyOCSP(t.Context(), damaged, leaf.Raw, root.Raw, at, options); result != nil || !errors.Is(err, pki.ErrEvidence) {
				t.Fatal("damaged signature authenticated", err)
			}
			args[2] = write(t, filepath.Join(t.TempDir(), "bad-signature.der"), damaged)
			command(t, fixture, false, nil, "openssl", args...)
			t.Log("P6_ORACLE OpenSSL authenticated selected responder and rejected changed signature")
		})
	}
}

func TestOCSPNonceBindingOpenSSL(t *testing.T) {
	fixture := newInteropFixture(t)
	selected(t, "portable")
	dir := t.TempDir()
	at := time.Now().UTC().Truncate(time.Second)
	rootKey := generateKey(t, dir, nameECDSASHA256)
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "OCSP nonce root"}, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	root, _, rootPEM := certificateFiles(t, dir, "nonce-root", rootTemplate, rootTemplate, rootKey.signer, rootKey.signer)
	leafKey := generateKey(t, dir, nameECDSASHA384)
	leaf, _, _ := certificateFiles(t, dir, "nonce-leaf", &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "OCSP nonce target"}, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}, root, leafKey.signer, rootKey.signer)
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	request, err := pki.CreateOCSPRequest(leaf.Raw, root.Raw, crypto.SHA256, nonce)
	if err != nil {
		t.Fatal(err)
	}
	response, err := pki.CreateOCSPResponse(t.Context(), request, leaf.Raw, root.Raw, root.Raw, rootKey.signer, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: at, ThisUpdate: at.Add(-time.Minute), NextUpdate: at.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	responsePath := write(t, filepath.Join(dir, "response.der"), response)
	for _, different := range []bool{false, true} {
		t.Run(strconv.FormatBool(different), func(t *testing.T) {
			expected := bytes.Clone(nonce)
			if different {
				expected[0] ^= 1
			}
			selectedRequest, err := pki.CreateOCSPRequest(leaf.Raw, root.Raw, crypto.SHA256, expected)
			if err != nil {
				t.Fatal(err)
			}
			result, _, err := pki.VerifyOCSP(t.Context(), response, leaf.Raw, root.Raw, at, pki.OCSPOptions{ExpectedNonce: expected})
			if different {
				if result != nil || !errors.Is(err, pki.ErrEvidence) {
					t.Fatal("mismatched request nonce accepted", err)
				}
			} else if result == nil || err != nil {
				t.Fatal("original request nonce rejected", err)
			}
			requestPath := write(t, filepath.Join(t.TempDir(), "request.der"), selectedRequest)
			_, stderr := command(t, fixture, !different, nil, "openssl", "ocsp", "-reqin", requestPath, "-respin", responsePath, "-CAfile", rootPEM, "-verify_other", rootPEM, "-attime", strconv.FormatInt(at.Unix(), 10))
			if different && !bytes.Contains(stderr, []byte("Nonce Verify error")) {
				t.Fatalf("independent failure was not nonce binding: %s", stderr)
			}
			if !different && !bytes.Contains(stderr, []byte("Response verify OK")) {
				t.Fatalf("independent response verification missing: %s", stderr)
			}
		})
	}
}

func TestHistoricalPKIAuthenticationOpenSSL(t *testing.T) {
	fixture := newInteropFixture(t)
	selected(t, "portable")
	dir := t.TempDir()
	issued := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	now := issued.Add(3 * time.Hour)
	rootKey := generateKey(t, dir, nameECDSASHA256)
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "historical PKI oracle root"}, NotBefore: issued.Add(-24 * time.Hour), NotAfter: issued.Add(24 * time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{9, 8, 7}}
	root, _, rootPEM := certificateFiles(t, dir, "history-root", rootTemplate, rootTemplate, rootKey.signer, rootKey.signer)
	leafKey := generateKey(t, dir, nameECDSASHA384)
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "expired historical target"}, NotBefore: issued.Add(-time.Hour), NotAfter: issued.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	leaf, _, leafPEM := certificateFiles(t, dir, "history-target", leafTemplate, root, leafKey.signer, rootKey.signer)
	command(t, fixture, true, nil, "openssl", "verify", "-purpose", "any", "-CAfile", rootPEM, "-attime", strconv.FormatInt(issued.Unix(), 10), leafPEM)
	command(t, fixture, false, nil, "openssl", "verify", "-purpose", "any", "-CAfile", rootPEM, "-attime", strconv.FormatInt(now.Unix(), 10), leafPEM)
	for _, revoked := range []bool{false, true} {
		t.Run(strconv.FormatBool(revoked), func(t *testing.T) {
			template := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: issued.Add(-time.Minute), NextUpdate: issued.Add(time.Minute)}
			expected := template.ThisUpdate
			if revoked {
				expected = issued.Add(-2 * time.Minute)
				template.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: expected, ReasonCode: 1}}
			}
			raw, err := x509.CreateRevocationList(rand.Reader, template, root, rootKey.signer)
			if err != nil {
				t.Fatal(err)
			}
			path := write(t, filepath.Join(t.TempDir(), "old-status.der"), raw)
			crlPEM := write(t, filepath.Join(t.TempDir(), "old-status.pem"), pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: raw}))
			command(t, fixture, true, nil, "openssl", "crl", "-in", path, "-inform", "DER", "-verify", "-CAfile", rootPEM, "-noout")
			command(t, fixture, !revoked, nil, "openssl", "verify", "-purpose", "any", "-CAfile", rootPEM, "-CRLfile", crlPEM, "-crl_check", "-attime", strconv.FormatInt(issued.Unix(), 10), leafPEM)
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{root.Raw}, Revocation: pki.RequireCRL}}, now, pki.Evidence{CRLs: [][]byte{raw}})
			if err != nil {
				t.Fatal(err)
			}
			if result, _, err := session.VerifyCurrent(t.Context(), leaf.Raw); result != nil || !errors.Is(err, pki.ErrCertificate) {
				t.Fatal("current validity contract changed", err)
			}
			paths, err := session.Paths(t.Context(), leaf.Raw)
			if err != nil || len(paths) != 1 {
				t.Fatal(len(paths), err)
			}
			claims, err := session.AuthenticateEvidence(t.Context(), paths[0])
			if err != nil || len(claims) != 1 || !bytes.Equal(claims[0].DER(), raw) {
				t.Fatal("source authentication mismatch", len(claims), err)
			}
			source := sha256.Sum256([]byte("independent exact source/path acceptance vector"))
			proofs, err := historicalproof.New(t.Context(), now, []historicalproof.Fact{{Digest: sha256.Sum256(leaf.Raw), Source: source, At: issued, Kind: "certificate"}, {Digest: sha256.Sum256(raw), Source: source, At: issued, Kind: "crl"}})
			if err != nil {
				t.Fatal(err)
			}
			result, _, err := pkipast.Validate(t.Context(), session, leaf.Raw, proofs)
			if err != nil || result == nil || !result.ValidationTime().Equal(expected) {
				t.Fatal("published EN319102-1 time transition", result != nil, err)
			}
			missing, err := historicalproof.New(t.Context(), now, nil)
			if err != nil {
				t.Fatal(err)
			}
			if result, _, err := pkipast.Validate(t.Context(), session, leaf.Raw, missing); result != nil || !errors.Is(err, pki.ErrUnavailable) {
				t.Fatal("authentication substituted for PoE", err)
			}
			broken := bytes.Clone(raw)
			broken[len(broken)-1] ^= 1
			bad := write(t, filepath.Join(t.TempDir(), "invalid-signature.der"), broken)
			command(t, fixture, false, nil, "openssl", "crl", "-in", bad, "-inform", "DER", "-verify", "-CAfile", rootPEM, "-noout")
			invalid, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{root.Raw}, Revocation: pki.RequireCRL}}, now, pki.Evidence{CRLs: [][]byte{broken}})
			if err != nil {
				t.Fatal(err)
			}
			candidates, err := invalid.Paths(t.Context(), leaf.Raw)
			if err != nil || len(candidates) != 1 {
				t.Fatal(len(candidates), err)
			}
			if facts, err := invalid.AuthenticateEvidence(t.Context(), candidates[0]); err != nil || len(facts) != 0 {
				t.Fatal("invalid signature produced an authenticated fact", len(facts), err)
			}
			t.Log("Independent OpenSSL signature, status and path-time agreement; sliding time uses the literal EN319102-1 branch expectation, not an OpenSSL historical oracle")
		})
	}
}

func certificateFiles(t *testing.T, dir, name string, tpl, parent *x509.Certificate, signer, issuer crypto.Signer) (*x509.Certificate, string, string) {
	t.Helper()

	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, signer.Public(), issuer)
	if err != nil {
		t.Fatal(err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return cert, write(t, filepath.Join(dir, name+".der"), der), write(t, filepath.Join(dir, name+".pem"), pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: der}))
}

func testEvidenceExchangeCase(t *testing.T, fixture *interopFixture, goProbe func(string, ...string), key testKey, signerDER, signerPEM, data string, hash int, pss, detached bool) {
	t.Helper()

	dir := t.TempDir()
	ours, theirs := filepath.Join(dir, "go.cms"), filepath.Join(dir, "ref.cms")
	opensslOutput, goOutput := filepath.Join(dir, "openssl-content"), filepath.Join(dir, "go-content")

	args := []string{flagKey, key.private, flagCert, signerDER, flagData, data, flagOut, ours, "-hash", strconv.Itoa(hash)}
	if pss {
		args = append(args, "-pss")
	}

	if detached {
		args = append(args, "-detached")
	}

	goProbe("cms-sign", args...)

	args = []string{nameCMS, flagVerify, flagBinary, "-inform", nameDER, flagIn, ours, "-noverify", flagOut, opensslOutput}
	if detached {
		args = append(args, "-content", data)
	}

	command(t, fixture, true, nil, "openssl", args...)

	if !bytes.Equal(read(t, opensslOutput), read(t, data)) {
		t.Fatal("CMS content changed")
	}

	args = []string{nameCMS, "-sign", flagBinary, flagIn, data, "-signer", signerPEM, flagInkey, key.private, "-md", fmt.Sprintf("sha%d", hash), "-nosmimecap", "-cades", "-outform", nameDER, flagOut, theirs}
	if !detached {
		args = append(args, "-nodetach")
	}

	if pss {
		args = append(args, "-keyopt", "rsa_padding_mode:pss", "-keyopt", "rsa_pss_saltlen:digest")
	}

	command(t, fixture, true, nil, "openssl", args...)

	args = []string{flagIn, theirs, flagCert, signerDER, flagData, data, flagOut, goOutput}
	if detached {
		args = append(args, "-detached")
	}

	goProbe("cms-verify", args...)

	if !bytes.Equal(read(t, goOutput), read(t, data)) {
		t.Fatal("CMS content changed")
	}
}

func checkTimestampChain(t *testing.T, fixture *interopFixture, config, query, reply, private string, root, tsa []byte) {
	t.Helper()
	q, err := timestamp.ParseRequest(read(t, query))
	if err != nil {
		t.Fatal(err)
	}
	original := read(t, config)
	for _, hash := range []string{"sha1", "sha256", "sha384"} {
		cfg := bytes.Replace(original, []byte("ess_cert_id_chain=no"), []byte("ess_cert_id_chain=yes"), 1)
		cfg = bytes.Replace(cfg, []byte("ess_cert_id_alg=sha256"), []byte("ess_cert_id_alg="+hash), 1)
		file := write(t, filepath.Join(t.TempDir(), "chain.cnf"), cfg)
		command(t, fixture, true, nil, "openssl", "ts", "-reply", "-config", file, "-queryfile", query, flagOut, reply)
		raw := read(t, reply)
		parsed, err := timestamp.ParseResponse(t.Context(), raw)
		if err != nil {
			t.Fatal(err)
		}
		h := crypto.SHA256
		switch hash {
		case "sha1":
			h = crypto.SHA1
		case "sha384":
			h = crypto.SHA384
		}
		for _, cert := range [][]byte{root, tsa} {
			digest := h.New()
			digest.Write(cert)
			if !bytes.Contains(parsed.TokenDER(), digest.Sum(nil)) {
				t.Fatal("missing full certificate identifier", hash)
			}
		}
		cfgV := timestamp.Config{PKI: pki.Config{Roots: [][]byte{root}, Revocation: pki.NoRevocation}, AllowedPolicies: []asn1.ObjectIdentifier{{1, 2, 3, 4, 1}}, Certificates: [][]byte{tsa}, AllowUncheckedRevocation: true, RequireESSPolicies: true}
		verify := func(want bool) {
			v, e := timestamp.NewVerifier(cfgV)
			if e != nil {
				t.Fatal(e)
			}
			result, e := v.VerifyResponse(t.Context(), raw, q, time.Now(), pki.Evidence{})
			if (e == nil) != want || (result != nil) != want {
				t.Fatal(hash, want, e)
			}
		}
		if hash == "sha1" {
			verify(false)
			cfgV.AllowLegacyESSCertID = true
		}
		verify(true)
		if hash == "sha256" {
			originalReply := raw
			cfgV.AllowLegacyESSCertID = true
			for _, tc := range []struct {
				policy  int
				invalid bool
			}{{17, false}, {18, false}, {17, true}} {
				raw = timestampESSFixture(t, fixture, originalReply, tsa, private, tc.policy, tc.invalid)
				cfgV.RequireESSPolicies = true
				verify(tc.policy == 17 && !tc.invalid)
				cfgV.RequireESSPolicies = false
				verify(!tc.invalid)
			}
			raw = originalReply
		}
		cfgV.AllowedPolicies = []asn1.ObjectIdentifier{{1, 2, 3, 4, 99}}
		verify(false)
	}
}

func timestampESSFixture(t *testing.T, fixture *interopFixture, response, cert []byte, private string, policy int, invalid bool) []byte {
	t.Helper()
	fields := func(v asn1.RawValue) [][]byte {
		children, e := der.Children(v)
		if e != nil {
			t.Fatal(e)
		}
		out := make([][]byte, len(children))
		for i, x := range children {
			out[i] = x.FullBytes
		}
		return out
	}
	outer := pkcs12InteropFields(t, response)
	info := pkcs12InteropFields(t, outer[1].FullBytes)
	data, e := der.Explicit(info[1], 0)
	if e != nil {
		t.Fatal(e)
	}
	sd := fields(data)
	last := len(sd) - 1
	signers, e := der.Read(sd[last], len(response))
	if e != nil {
		t.Fatal(e)
	}
	signer := pkcs12InteropFields(t, fields(signers)[0])
	attrs := fields(signer[3])
	v2 := der.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47})
	for i, attr := range attrs {
		f := pkcs12InteropFields(t, attr)
		if !bytes.Equal(f[0].FullBytes, v2) {
			continue
		}
		binding := pkcs12InteropFields(t, fields(f[1])[0])
		policies := der.Seq(der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 3, 4, policy})))
		attrs[i] = der.Seq(v2, der.Set(der.Seq(binding[0].FullBytes, policies)))
	}
	digest, _ := command(t, fixture, true, cert, "openssl", "dgst", "-sha1", "-binary")
	if invalid {
		digest[0] ^= 1
	}
	v1 := der.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12})
	attrs = append(attrs, der.Seq(v1, der.Set(der.Seq(der.Seq(der.Seq(der.Octets(digest)))))))
	set := der.Set(attrs...)
	signature, _ := command(t, fixture, true, set, "openssl", "dgst", "-sha256", "-sign", private)
	set[0] = 0xa0
	sd[last] = der.Set(der.Seq(signer[0].FullBytes, signer[1].FullBytes, signer[2].FullBytes, set, signer[4].FullBytes, der.Octets(signature)))
	return der.Seq(outer[0].FullBytes, der.Seq(info[0].FullBytes, der.Ctx(0, der.Seq(sd...))))
}
