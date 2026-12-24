package xades_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestHistoricalSignerAttributeAuthorities(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	authority, key := historicalTestAA(t, chain)
	oid := asn1.ObjectIdentifier{2, 5, 4, 72}
	material := pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}
	state := historicalCounterOptions(t, chain)
	issuerPolicy, err := pki.NewVerifier(state.SignerPKI.PKI)
	if err != nil {
		t.Fatal(err)
	}

	var roleChecks, signedChecks int
	selected := xades.HistoricalAttributeAuthority{
		CertificateDER: authority.Raw, PKI: issuerPolicy, Evidence: material,
		HolderIssuerCertificates: [][]byte{chain.Root.Raw}, AllowedAttributeOIDs: []asn1.ObjectIdentifier{oid}, MaxNoRevocationLifetime: 3 * time.Hour,
		Authorize: func(_ context.Context, input xades.HistoricalAttributeCertificateInput) error {
			roleChecks++
			if !bytes.Equal(input.SignerCertificateDER, chain.Leaf.Raw) || !bytes.Equal(input.AuthorityCertificateDER, authority.Raw) || !input.ValidationTime.Equal(testcert.Now()) {
				return xades.ErrProfile
			}
			clear(input.CertificateDER)
			return nil
		},
	}
	signedRole := historicalSignedAssertion(t, key, chain.Leaf.Raw)
	checkAssertion := xades.HistoricalAttributeVerifierFunc(func(_ context.Context, input xades.HistoricalAttributeInput) error {
		signedChecks++
		if input.Kind != xades.HistoricalSignedAssertion || input.Element.Name().Local != "SignedAssertion" || !input.ValidationTime.Equal(testcert.Now()) {
			return xades.ErrProfile
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(input.Element.Text())
		if err != nil {
			return err
		}
		digest := historicalAssertionDigest(input.SignerCertificateDER)
		clear(input.SignerCertificateDER)
		if !ecdsa.VerifyASN1(&key.PublicKey, digest[:], raw) {
			return xades.ErrProfile
		}
		return nil
	})

	state.SignerAttributes = &xades.HistoricalSignerAttributePolicy{Authorities: []xades.HistoricalAttributeAuthority{selected}, SignedAssertions: checkAssertion, RequireCertifiedRoles: true, RequireSignedAssertions: true}
	validator := newHistoricalValidator(t, state)
	// Verify the authority's OID allowlist is owned by the validator.
	state.SignerAttributes.Authorities[0].AllowedAttributeOIDs = nil
	oid = append([]int(nil), oid...)
	for _, holderDigest := range []bool{false, true} {
		ac := historicalAttributeDER(t, authority, key, chain.Leaf, oid, historicalACFixtureOptions{holderDigest: holderDigest, noRevAvail: true})
		doc := historicalCounterBase(t, chain, xades.BaselineProperties{
			ClaimedRoles: []xades.PropertyValue{{Text: "claimed only"}}, CertifiedRoles: []xades.PropertyValue{historicalRoleProperty(t, ac)}, SignedAssertions: []xades.PropertyValue{{Text: signedRole}},
		})
		for _, mode := range baselineScopes() {
			result, report, err := validator.ValidateProcess(t.Context(), mode, doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, testcert.Now(), xades.ValidationEvidence{Signer: material})
			if err != nil {
				t.Fatal(err, report.SubIndication())
			}
			roles := result.SignerAttributes()
			if len(roles) != 2 || roles[0].Kind != xades.HistoricalX509AttributeCertificate || roles[1].Kind != xades.HistoricalSignedAssertion || roles[0].AuthoritySHA256 != sha256.Sum256(authority.Raw) || !roles[0].ValidationTime.Equal(testcert.Now()) || len(result.Baseline().ClaimedRoles()) != 1 {
				t.Fatalf("verified and claimed roles: %+v", roles)
			}
			roles[0].Kind = "modified"
			if result.SignerAttributes()[0].Kind != xades.HistoricalX509AttributeCertificate {
				t.Fatal("returned role list aliases authenticated result")
			}
		}
	}
	if roleChecks != 2*len(baselineScopes()) || signedChecks != 2*len(baselineScopes()) {
		t.Fatalf("authority policy calls = %d, %d", roleChecks, signedChecks)
	}
}

func TestHistoricalSignerAttributeRejections(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	authority, key := historicalTestAA(t, chain)
	oid := asn1.ObjectIdentifier{2, 5, 4, 72}
	material := pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}
	state := historicalCounterOptions(t, chain)
	issuerPolicy, err := pki.NewVerifier(state.SignerPKI.PKI)
	if err != nil {
		t.Fatal(err)
	}
	base := xades.HistoricalAttributeAuthority{
		CertificateDER: authority.Raw, PKI: issuerPolicy, Evidence: material,
		HolderIssuerCertificates: [][]byte{chain.Root.Raw}, AllowedAttributeOIDs: []asn1.ObjectIdentifier{oid}, MaxNoRevocationLifetime: 3 * time.Hour,
	}
	for _, c := range []struct {
		name    string
		fixture historicalACFixtureOptions
		adjust  func(*xades.HistoricalAttributeAuthority)
	}{
		{name: "different holder", fixture: historicalACFixtureOptions{wrongHolder: true, noRevAvail: true}},
		{name: "mismatched signature", fixture: historicalACFixtureOptions{wrongSignature: true, noRevAvail: true}},
		{name: "expired attribute", fixture: historicalACFixtureOptions{expired: true, noRevAvail: true}},
		{name: "invalid role URI", fixture: historicalACFixtureOptions{badRoleURI: true, noRevAvail: true}},
		{name: "wrong authority key identifier", fixture: historicalACFixtureOptions{wrongAKI: true, noRevAvail: true}},
		{name: "targeting without target policy", fixture: historicalACFixtureOptions{targeted: true, noRevAvail: true}},
		{name: "offline status missing", fixture: historicalACFixtureOptions{}},
		{name: "wrong holder issuer pin", fixture: historicalACFixtureOptions{noRevAvail: true}, adjust: func(a *xades.HistoricalAttributeAuthority) { a.HolderIssuerCertificates = nil }},
		{name: "disallowed attribute", fixture: historicalACFixtureOptions{noRevAvail: true}, adjust: func(a *xades.HistoricalAttributeAuthority) {
			a.AllowedAttributeOIDs = []asn1.ObjectIdentifier{{2, 5, 4, 55}}
		}},
		{name: "unrevocable lifetime too long", fixture: historicalACFixtureOptions{noRevAvail: true}, adjust: func(a *xades.HistoricalAttributeAuthority) { a.MaxNoRevocationLifetime = time.Minute }},
		{name: "revoked authority", fixture: historicalACFixtureOptions{noRevAvail: true}, adjust: func(a *xades.HistoricalAttributeAuthority) {
			a.Evidence.CRLs = [][]byte{testcert.CRL(t, chain, authority)}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			a := base
			if c.adjust != nil {
				c.adjust(&a)
			}
			config := state
			config.SignerAttributes = &xades.HistoricalSignerAttributePolicy{Authorities: []xades.HistoricalAttributeAuthority{a}, RequireCertifiedRoles: true}
			ac := historicalAttributeDER(t, authority, key, chain.Leaf, oid, c.fixture)
			doc := historicalCounterBase(t, chain, xades.BaselineProperties{CertifiedRoles: []xades.PropertyValue{historicalRoleProperty(t, ac)}})
			rejectHistoricalConstraint(t, newHistoricalValidator(t, config), doc, chain, xades.ValidationEvidence{Signer: material})
		})
	}
}

func TestHistoricalSignerAttributeOfflineStatusAndApplicationTypes(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	authority, key := historicalTestAA(t, chain)
	oid := asn1.ObjectIdentifier{2, 5, 4, 72}
	material := pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}
	state := historicalCounterOptions(t, chain)
	issuerPolicy, err := pki.NewVerifier(state.SignerPKI.PKI)
	if err != nil {
		t.Fatal(err)
	}
	ac := historicalAttributeDER(t, authority, key, chain.Leaf, oid, historicalACFixtureOptions{holderDigest: true})
	other := parse(t, `<xades:CertifiedRole xmlns:xades="`+xades.Namespace+`"><xades:OtherAttributeCertificate>explicit-offline-value</xades:OtherAttributeCertificate></xades:CertifiedRole>`)
	doc := historicalCounterBase(t, chain, xades.BaselineProperties{CertifiedRoles: []xades.PropertyValue{historicalRoleProperty(t, ac), {XML: other.Root()}}})
	registered := xades.HistoricalAttributeVerifierFunc(func(_ context.Context, claim xades.HistoricalAttributeInput) error {
		if claim.Kind != xades.HistoricalOtherAttributeCertificate || claim.Element.Text() != "explicit-offline-value" || !bytes.Equal(claim.SignerCertificateDER, chain.Leaf.Raw) || !claim.ValidationTime.Equal(testcert.Now()) {
			return xades.ErrProfile
		}
		return nil
	})
	base := xades.HistoricalAttributeAuthority{CertificateDER: authority.Raw, PKI: issuerPolicy, Evidence: material, AllowedAttributeOIDs: []asn1.ObjectIdentifier{oid}}
	statusFailure := errors.New("test AC revoked")
	for _, fail := range []bool{false, true} {
		base.CheckRevocation = func(_ context.Context, input xades.HistoricalAttributeCertificateInput) error {
			if !bytes.Equal(input.CertificateDER, ac) || !bytes.Equal(input.AuthorityCertificateDER, authority.Raw) || !input.ValidationTime.Equal(testcert.Now()) {
				return xades.ErrProfile
			}
			clear(input.CertificateDER)
			if fail {
				return statusFailure
			}
			return nil
		}
		base.Authorize = func(_ context.Context, input xades.HistoricalAttributeCertificateInput) error {
			if !bytes.Equal(input.CertificateDER, ac) {
				return xades.ErrProfile
			}
			return nil
		}
		state.SignerAttributes = &xades.HistoricalSignerAttributePolicy{Authorities: []xades.HistoricalAttributeAuthority{base}, OtherCertificates: registered}
		validator := newHistoricalValidator(t, state)
		result, report, err := validator.Validate(t.Context(), doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, testcert.Now(), xades.ValidationEvidence{Signer: material})
		if fail {
			if result != nil || !errors.Is(err, statusFailure) || !errors.Is(err, xades.ErrHistoricalConstraint) || report.Indication() != xades.Indeterminate {
				t.Fatalf("revoked callback result = %v, %v, %v", result, report.Indication(), err)
			}
			continue
		}
		if err != nil || len(result.SignerAttributes()) != 2 {
			t.Fatalf("trusted callbacks = %v, %v", result, err)
		}
	}
}

func TestHistoricalSignerAttributeUsesProvenValidationTime(t *testing.T) {
	t.Parallel()
	chain := testcert.New(t)
	stampTime := testcert.Now()
	verificationTime := stampTime.Add(48 * time.Hour)
	leaf := *chain.Leaf
	leaf.NotAfter = stampTime.Add(30 * time.Minute)
	chain.Leaf = testcert.Issue(t, &leaf, chain.Root, chain.LeafKey.Public(), chain.RootKey)
	tsa := *chain.TSA
	tsa.NotAfter = verificationTime.Add(time.Hour)
	tsa.ExtraExtensions = append(tsa.ExtraExtensions, tsa.Extensions...)
	chain.TSA = testcert.Issue(t, &tsa, chain.Root, chain.TSAKey.Public(), chain.RootKey)
	crl := historicalLongCRL(t, chain)
	material := pki.Evidence{CRLs: [][]byte{crl}}
	authority, key := historicalTestAA(t, chain)
	oid := asn1.ObjectIdentifier{2, 5, 4, 72}
	ac := historicalAttributeDER(t, authority, key, chain.Leaf, oid, historicalACFixtureOptions{holderDigest: true, noRevAvail: true})
	doc := historicalAddSignatureTimestamp(t, historicalCounterBase(t, chain, xades.BaselineProperties{CertifiedRoles: []xades.PropertyValue{historicalRoleProperty(t, ac)}}), chain, stampTime)
	config := historicalCounterOptions(t, chain)
	zero := time.Duration(0)
	config.MissingTSAAccuracy = &zero
	config.RequireAllTimestamps = true
	status, err := pki.NewVerifier(config.SignerPKI.PKI)
	if err != nil {
		t.Fatal(err)
	}
	config.SignerAttributes = &xades.HistoricalSignerAttributePolicy{Authorities: []xades.HistoricalAttributeAuthority{{
		CertificateDER: authority.Raw, PKI: status, Evidence: material, AllowedAttributeOIDs: []asn1.ObjectIdentifier{oid}, MaxNoRevocationLifetime: 3 * time.Hour,
	}}}
	result, report, err := newHistoricalValidator(t, config).Validate(t.Context(), doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, verificationTime, xades.ValidationEvidence{Signer: material, TSA: material})
	if err != nil {
		t.Fatalf("past verification failed: %v, %s, %+v", err, report.SubIndication(), report.Steps())
	}
	if result.CurrentSignerTrust() != nil || result.PastSignerTrust() == nil || !report.BestSignatureTime().Equal(stampTime) || !result.SignerAttributes()[0].ValidationTime.Equal(stampTime) {
		t.Fatalf("expected time from verified historical process, got %v / %v / %+v", report.BestSignatureTime(), report.ValidationTime(), result.SignerAttributes())
	}
}

func TestHistoricalSignerAttributeBouncyCastle(t *testing.T) {
	t.Parallel()
	// Bouncy Castle 1.87 generated and checked the RFC 5755 attribute,
	// PKI leaf, AA and CRL. The fixture retains only public bytes.
	raw, err := os.ReadFile("testdata/bouncycastle-attribute-certificate.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		XML       string `json:"xml"`
		Root      []byte `json:"root"`
		Authority []byte `json:"authority_certificate"`
		Signer    []byte `json:"signer"`
		CRL       []byte `json:"crl"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	trust := pki.Config{Roots: [][]byte{fixture.Root}, Revocation: pki.RequireCRL}
	material := pki.Evidence{CRLs: [][]byte{fixture.CRL}}
	issuerPolicy, err := pki.NewVerifier(trust)
	if err != nil {
		t.Fatal(err)
	}
	policy := xades.HistoricalSignerAttributePolicy{RequireCertifiedRoles: true, Authorities: []xades.HistoricalAttributeAuthority{{
		CertificateDER: fixture.Authority, PKI: issuerPolicy, Evidence: material,
		HolderIssuerCertificates: [][]byte{fixture.Root}, AllowedAttributeOIDs: []asn1.ObjectIdentifier{{2, 5, 4, 72}}, MaxNoRevocationLifetime: time.Hour,
	}}}
	validator := newHistoricalValidator(t, xades.HistoricalConfig{SignerPKI: pki.HistoricalConfig{PKI: trust}, TSA: mustTSA(t, testcert.New(t)), SignerAttributes: &policy})
	doc := parse(t, fixture.XML)
	for _, mode := range baselineScopes() {
		result, report, err := validator.ValidateProcess(t.Context(), mode, doc, xmldsig.Signatures(doc)[0], fixture.Signer, testcert.Now(), xades.ValidationEvidence{Signer: material})
		if err != nil {
			t.Fatal(err, report.SubIndication())
		}
		roles := result.SignerAttributes()
		if len(roles) != 1 || roles[0].AuthoritySHA256 != sha256.Sum256(fixture.Authority) {
			t.Fatalf("Bouncy Castle role was not accepted: %+v", roles)
		}
	}
}

func historicalAddSignatureTimestamp(t *testing.T, doc *document.Document, chain testcert.Chain, generation time.Time) *document.Document {
	t.Helper()
	ctx := t.Context()
	draft, err := tree.Clone(ctx, doc)
	if err != nil {
		t.Fatal(err)
	}
	_, signature := tree.Unwrap(xmldsig.Signatures(draft)[0])
	value := directHistoricalSignatureNode(t, signature, xmldsig.Namespace, "SignatureValue")
	var canonical bytes.Buffer
	if err := c14n.WriteElement(ctx, &canonical, tree.Wrap(draft, value), c14n.Options{Algorithm: c14n.Canonical10}); err != nil {
		t.Fatal(err)
	}
	request, err := timestamp.CreateRequest(ctx, canonical.Bytes(), timestamp.RequestOptions{Policy: tsaPolicy()})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := timestamp.IssueResponse(ctx, request.DER(), chain.TSAKey, chain.TSA.Raw, timestamp.IssueOptions{Policy: tsaPolicy(), SerialNumber: big.NewInt(90), GenTime: generation})
	if err != nil {
		t.Fatal(err)
	}
	response, err := timestamp.ParseResponse(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	qp := baselineTestNode(signature, xades.Namespace, "QualifyingProperties")
	unsigned := baselineTestAppend(qp, xades.Namespace, "UnsignedProperties", "xades")
	usp := baselineTestAppend(unsigned, xades.Namespace, "UnsignedSignatureProperties", "xades")
	stamp := baselineTestAppend(usp, xades.Namespace, "SignatureTimeStamp", "xades")
	token := baselineTestAppend(stamp, xades.Namespace, "EncapsulatedTimeStamp", "xades")
	token.Children = append(token.Children, &tree.Node{Kind: tree.TextNode, Data: base64.StdEncoding.EncodeToString(response.TokenDER()), Parent: token})
	encoded, err := draft.XML(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, string(encoded))
}

func historicalTestAA(t *testing.T, chain testcert.Chain) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key := testcert.Key(t)
	certificate := testcert.Issue(t, &x509.Certificate{SerialNumber: big.NewInt(41), Subject: pkix.Name{CommonName: "XAdES attribute authority"}, NotBefore: testcert.Now().Add(-3 * time.Hour), NotAfter: testcert.Now().Add(3 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}, chain.Root, key.Public(), chain.RootKey)
	return certificate, key
}

func historicalRoleProperty(t *testing.T, raw []byte) xades.PropertyValue {
	t.Helper()
	value := fmt.Sprintf(`<xades:CertifiedRole xmlns:xades="%s"><xades:X509AttributeCertificate>%s</xades:X509AttributeCertificate></xades:CertifiedRole>`, xades.Namespace, base64.StdEncoding.EncodeToString(raw))
	return xades.PropertyValue{XML: parse(t, value).Root()}
}

func historicalSignedAssertion(t *testing.T, key *ecdsa.PrivateKey, signerDER []byte) string {
	t.Helper()
	sum := historicalAssertionDigest(signerDER)
	value, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(value)
}

func historicalAssertionDigest(signerDER []byte) [sha256.Size]byte {
	return sha256.Sum256(append([]byte("test assertion assigning director\x00"), signerDER...))
}

type historicalACFixtureOptions struct {
	holderDigest   bool
	noRevAvail     bool
	wrongHolder    bool
	wrongSignature bool
	expired        bool
	targeted       bool
	badRoleURI     bool
	wrongAKI       bool
}

func historicalAttributeDER(t *testing.T, authority *x509.Certificate, authorityKey *ecdsa.PrivateKey, signer *x509.Certificate, oid asn1.ObjectIdentifier, o historicalACFixtureOptions) []byte {
	t.Helper()
	algorithm := der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}))
	issuerName := der.Seq(der.Wrap(asn1.ClassContextSpecific, 4, true, authority.RawSubject))
	issuer := der.Wrap(asn1.ClassContextSpecific, 0, true, issuerName)
	from, to := testcert.Now().Add(-time.Hour), testcert.Now().Add(time.Hour)
	if o.expired {
		to = testcert.Now().Add(-time.Second)
	}
	before, err := asn1.MarshalWithParams(from, "generalized")
	if err != nil {
		t.Fatal(err)
	}
	after, err := asn1.MarshalWithParams(to, "generalized")
	if err != nil {
		t.Fatal(err)
	}
	// RoleSyntax.roleName contains the explicit uniformResourceIdentifier.
	uri := "urn:test:role:director"
	if o.badRoleURI {
		uri = "director"
	}
	role := der.Seq(der.Ctx(1, der.Wrap(asn1.ClassContextSpecific, 6, false, []byte(uri))))
	attribute := der.Seq(der.OID(oid), der.Set(role))
	fields := [][]byte{der.Int(1), historicalACFixtureHolder(t, signer, o), issuer, algorithm, der.Int(100), der.Seq(before, after), der.Seq(attribute)}
	var extensions [][]byte
	if o.noRevAvail {
		extensions = append(extensions, historicalACFixtureExtension(t, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 56}, Value: []byte{asn1.TagNull, 0}}))
	}
	if o.targeted {
		extensions = append(extensions, historicalACFixtureExtension(t, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 55}, Critical: true, Value: der.Seq(der.Seq(der.Ctx(0, der.Wrap(asn1.ClassContextSpecific, 6, false, []byte("urn:target")))))}))
	}
	if o.wrongAKI {
		id := der.Seq(der.Wrap(asn1.ClassContextSpecific, 0, false, []byte{1, 2, 3}))
		extensions = append(extensions, historicalACFixtureExtension(t, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 35}, Value: id}))
	}
	if len(extensions) != 0 {
		fields = append(fields, der.Seq(extensions...))
	}
	info := der.Seq(fields...)
	digest := sha256.Sum256(info)
	if o.wrongSignature {
		digest[0] ^= 0x80
	}
	value, err := ecdsa.SignASN1(rand.Reader, authorityKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return der.Seq(info, algorithm, historicalACFixtureBits(t, value))
}

func historicalACFixtureHolder(t *testing.T, signer *x509.Certificate, o historicalACFixtureOptions) []byte {
	t.Helper()
	if o.holderDigest {
		digest := sha256.Sum256(signer.Raw)
		if o.wrongHolder {
			digest[0] ^= 0x80
		}
		algorithm := der.Seq(der.OID(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}))
		kind, err := asn1.Marshal(asn1.Enumerated(1))
		if err != nil {
			t.Fatal(err)
		}
		return der.Seq(der.Wrap(asn1.ClassContextSpecific, 2, true, bytes.Join([][]byte{kind, algorithm, historicalACFixtureBits(t, digest[:])}, nil)))
	}
	serial := signer.SerialNumber.Int64()
	if o.wrongHolder {
		serial++
	}
	issuerNames := der.Seq(der.Wrap(asn1.ClassContextSpecific, 4, true, signer.RawIssuer))
	return der.Seq(der.Wrap(asn1.ClassContextSpecific, 0, true, append(issuerNames, der.Int(int(serial))...)))
}

func historicalACFixtureBits(t *testing.T, raw []byte) []byte {
	t.Helper()
	value, err := asn1.Marshal(asn1.BitString{Bytes: raw, BitLength: len(raw) * 8})
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func historicalACFixtureExtension(t *testing.T, value pkix.Extension) []byte {
	t.Helper()
	raw, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func parse(t *testing.T, raw string) *document.Document {
	t.Helper()
	doc, err := document.Parse(t.Context(), []byte(raw), document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return doc
}
