package ers_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

const (
	xmlTestAccuracy = 100 * time.Millisecond
	xmlTestObject   = "binary\x00archive\xff"
)

type xmlERSFixture struct {
	chain  testcert.Chain
	verify ers.VerifyOptions
	serial atomic.Int64
}

func newXMLERSFixture(t *testing.T) *xmlERSFixture {
	t.Helper()

	chain := testcert.New(t)
	v, err := timestamp.NewVerifier(timestamp.Config{
		PKI:             pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireCRL},
		AllowedPolicies: []asn1.ObjectIdentifier{xmlERSTestPolicy()},
	})
	if err != nil {
		t.Fatal(err)
	}

	return &xmlERSFixture{chain: chain, verify: ers.VerifyOptions{
		Verifier: v, Now: testcert.Now(), Evidence: pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}},
	}}
}

func xmlERSTestPolicy() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 100}
}

func (f *xmlERSFixture) options(at time.Time, inspect func(timestamp.Imprint)) ers.XMLIssueOptions {
	return ers.XMLIssueOptions{Verification: f.verify, Issuer: ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		if inspect != nil {
			inspect(imprint)
		}

		return f.issue(ctx, imprint, at)
	})}
}

func (f *xmlERSFixture) issue(ctx context.Context, imprint timestamp.Imprint, at time.Time) ([]byte, error) {
	return f.issueToken(ctx, imprint, at, false)
}

func (f *xmlERSFixture) issueToken(ctx context.Context, imprint timestamp.Imprint, at time.Time, omit bool) ([]byte, error) {
	policy := xmlERSTestPolicy()

	request, err := timestamp.CreateImprintRequest(imprint, timestamp.RequestOptions{Policy: policy, OmitCertificates: omit})
	if err != nil {
		return nil, err
	}

	accuracy := xmlTestAccuracy

	raw, err := timestamp.IssueResponse(ctx, request.DER(), f.chain.TSAKey, f.chain.TSA.Raw, timestamp.IssueOptions{
		GenTime: at, SerialNumber: big.NewInt(f.serial.Add(1)), Policy: policy, Accuracy: &accuracy,
	})
	if err != nil {
		return nil, err
	}

	response, err := timestamp.ParseResponse(ctx, raw)
	if err != nil {
		return nil, err
	}

	return response.TokenDER(), nil
}

func TestXMLERSIssueRenewAndVerify(t *testing.T) {
	t.Parallel()

	fixture := newXMLERSFixture(t)
	first := testcert.Now().Add(-40 * time.Second)
	doc := xmlERSParse(t, `<a xmlns="urn:test" xmlns:p="urn:item" xml:lang="en"><p:data q="selected"/></a>`)
	objects := []ers.XMLObject{{Element: doc.Root().Children()[0]}, {Data: []byte(xmlTestObject)}}

	xmlHash := sha256.Sum256([]byte(`<p:data xmlns="urn:test" xmlns:p="urn:item" q="selected" xml:lang="en"></p:data>`))
	binaryHash := sha256.Sum256([]byte(xmlTestObject))
	initial := xmlERSTestCombine(crypto.SHA256, xmlHash[:], binaryHash[:])

	options := fixture.options(first, func(imprint timestamp.Imprint) { assertXMLERSImprint(t, imprint, crypto.SHA256, initial) })
	options.TimestampEvidence = fixture.verify.Evidence
	issued, err := ers.IssueXML(t.Context(), objects, options)
	if err != nil {
		t.Fatal(err)
	}

	assertXMLERSResult(t, issued, objects, fixture.verify, first, first)
	checkRenewsXMLERS(t, fixture, issued, objects, first)
}

func checkRenewsXMLERS(t *testing.T, fixture *xmlERSFixture, issued []byte, objects []ers.XMLObject, first time.Time) {
	t.Helper()

	second := first.Add(10 * time.Second)
	previousTime := xmlERSMarkup(t, issued, xmlTimeElement)
	previousHash := sha256.Sum256([]byte(xmlERSNamespaceOn(previousTime, xmlTimeElement)))

	options := fixture.options(second, func(imprint timestamp.Imprint) { assertXMLERSImprint(t, imprint, crypto.SHA256, previousHash[:]) })
	options.TimestampEvidence = fixture.verify.Evidence
	renewed, err := ers.RenewXML(t.Context(), issued, objects, options)
	if err != nil {
		t.Fatal(err)
	}

	assertXMLERSResult(t, renewed, objects, fixture.verify, first, second)
	assertXMLERSResult(t, issued, objects, fixture.verify, first, first)

	third := second.Add(10 * time.Second)
	xmlHash := sha512.Sum384([]byte(`<p:data xmlns="urn:test" xmlns:p="urn:item" q="selected" xml:lang="en"></p:data>`))
	binaryHash := sha512.Sum384([]byte(xmlTestObject))
	sequence := xmlERSMarkup(t, renewed, xmlArchiveElement)
	sequenceHash := sha512.Sum384([]byte(xmlERSNamespaceOn(sequence, xmlArchiveElement)))
	stronger := xmlERSTestCombine(crypto.SHA384, xmlHash[:], binaryHash[:], sequenceHash[:])

	options = fixture.options(third, func(imprint timestamp.Imprint) { assertXMLERSImprint(t, imprint, crypto.SHA384, stronger) })
	options.Hash = crypto.SHA384

	strong, err := ers.RenewXML(t.Context(), renewed, objects, options)
	if err != nil {
		t.Fatal(err)
	}

	assertXMLERSResult(t, strong, slices.Clone(objects), fixture.verify, first, third)

	for _, tc := range []struct {
		name   string
		change func(string) string
	}{
		{"earlier sequence", func(s string) string {
			return strings.Replace(s, `<ArchiveTimeStampChain Order="1">`, `<ArchiveTimeStampChain Order="+1">`, 1)
		}},
		{"first timestamp", func(s string) string {
			return strings.Replace(s, `<TimeStamp>`, `<TimeStamp><!--different--><?p past?>`, 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			modified := tc.change(string(strong))
			if modified == string(strong) {
				t.Fatal("mutation did not alter the record")
			}

			if valid, err := ers.VerifyXML(t.Context(), []byte(modified), objects, fixture.verify); valid != nil || !errors.Is(err, ers.ErrBinding) {
				t.Fatalf("changed renewal = %v, %v", valid, err)
			}
		})
	}
}

const (
	xmlTimeElement    = "TimeStamp"
	xmlArchiveElement = "ArchiveTimeStampSequence"
)

func xmlERSMarkup(t *testing.T, data []byte, tag string) string {
	t.Helper()

	start, finish := []byte("<"+tag+">"), []byte("</"+tag+">")

	first, last := bytes.Index(data, start), bytes.Index(data, finish)
	if first < 0 || last < first {
		t.Fatalf("could not find %s in %s", tag, data)
	}

	return string(data[first : last+len(finish)])
}

func xmlERSNamespaceOn(raw, tag string) string {
	return strings.Replace(raw, "<"+tag+">", "<"+tag+` xmlns="`+ers.XMLNamespace+`">`, 1)
}

func xmlERSParse(t *testing.T, value string) *document.Document {
	t.Helper()

	parsed, err := document.Parse(t.Context(), []byte(value), document.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	return parsed
}

func assertXMLERSImprint(t *testing.T, imprint timestamp.Imprint, algorithm crypto.Hash, want []byte) {
	t.Helper()

	if imprint.Hash != algorithm || !bytes.Equal(imprint.Digest, want) {
		t.Fatalf("imprint = %v/%x, want %v/%x", imprint.Hash, imprint.Digest, algorithm, want)
	}
}

func assertXMLERSResult(t *testing.T, record []byte, objects []ers.XMLObject, options ers.VerifyOptions, first, latest time.Time) {
	t.Helper()

	result, err := ers.VerifyXML(t.Context(), record, objects, options)
	if err != nil {
		t.Fatal(err)
	}

	if !result.FirstTime().Equal(first) || !result.ProofTime().Equal(first.Add(xmlTestAccuracy)) || !result.LastTime().Equal(latest) {
		t.Fatalf("archive times = %v / %v / %v", result.FirstTime(), result.ProofTime(), result.LastTime())
	}
}

func xmlERSTestCombine(hash crypto.Hash, input ...[]byte) []byte {
	slices.SortFunc(input, bytes.Compare)

	raw := bytes.Join(input, nil)
	if hash == crypto.SHA384 {
		result := sha512.Sum384(raw)

		return result[:]
	}

	result := sha256.Sum256(raw)

	return result[:]
}

func TestXMLERSReducedProof(t *testing.T) {
	t.Parallel()

	fixture := newXMLERSFixture(t)
	first := testcert.Now().Add(-time.Second)
	objects := []ers.XMLObject{{Data: []byte("leaf object")}}
	leaf := sha256.Sum256(objects[0].Data)
	left := sha256.Sum256([]byte("other sibling"))
	right := sha256.Sum256([]byte("overflow sibling"))
	upper := sha256.Sum256([]byte("other branch"))
	branch := xmlERSTestCombine(crypto.SHA256, leaf[:], left[:], right[:])
	root := xmlERSTestCombine(crypto.SHA256, branch, upper[:])
	proof := [][][]byte{{leaf[:]}, {left[:], right[:]}, {upper[:]}}
	record := wireXMLERSProof(t, fixture, first, root, proof)

	assertXMLERSResult(t, []byte(record), objects, fixture.verify, first, first)
	for _, data := range [][]ers.XMLObject{{{Data: []byte("unrelated")}}, {{Data: []byte("leaf object")}, {Data: []byte("other sibling")}}} {
		if result, err := ers.VerifyXML(t.Context(), []byte(record), data, fixture.verify); result != nil || !errors.Is(err, ers.ErrBinding) {
			t.Fatalf("incorrect claimed group = %v, %v", result, err)
		}
	}

	encoded := base64.StdEncoding.EncodeToString(upper[:])
	damaged := strings.Replace(record, encoded, base64.StdEncoding.EncodeToString(leaf[:]), 1)
	if result, err := ers.VerifyXML(t.Context(), []byte(damaged), objects, fixture.verify); result != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("changed merkle root = %v, %v", result, err)
	}
}

func wireXMLERSProof(t *testing.T, fixture *xmlERSFixture, first time.Time, root []byte, proof [][][]byte) string {
	t.Helper()

	token, err := fixture.issue(t.Context(), timestamp.Imprint{Hash: crypto.SHA256, Digest: root}, first)
	if err != nil {
		t.Fatal(err)
	}

	var levels strings.Builder
	for index, level := range proof {
		fmt.Fprintf(&levels, `<e:Sequence Order="%d">`, index+1)

		slices.SortFunc(level, bytes.Compare)
		for _, digest := range level {
			fmt.Fprintf(&levels, "<e:DigestValue>%s</e:DigestValue>", base64.StdEncoding.EncodeToString(digest))
		}

		levels.WriteString(`</e:Sequence>`)
	}

	return `<e:EvidenceRecord xmlns:e="` + ers.XMLNamespace + `" Version="1.0"><e:ArchiveTimeStampSequence>` +
		`<e:ArchiveTimeStampChain Order="1"><e:DigestMethod Algorithm="` + lexicon.DigestSHA256 + `"/>` +
		`<e:CanonicalizationMethod Algorithm="` + c14n.Canonical10 + `"/><e:ArchiveTimeStamp Order="1"><e:HashTree>` +
		levels.String() + `</e:HashTree><e:TimeStamp><e:TimeStampToken Type="RFC3161">` + base64.StdEncoding.EncodeToString(token) +
		`</e:TimeStampToken></e:TimeStamp></e:ArchiveTimeStamp></e:ArchiveTimeStampChain></e:ArchiveTimeStampSequence></e:EvidenceRecord>`
}

func TestXMLERSMalformedAndPolicy(t *testing.T) {
	t.Parallel()

	fixture := newXMLERSFixture(t)
	first := testcert.Now().Add(-30 * time.Second)
	objects := []ers.XMLObject{{Data: []byte("one")}, {Data: []byte("two")}}
	issued, err := ers.IssueXML(t.Context(), objects, fixture.options(first, nil))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range xmlERSInvalidRecordCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			changed := strings.Replace(string(issued), tc.before, tc.after, 1)
			if changed == string(issued) {
				t.Fatal("no mutation")
			}

			result, err := ers.VerifyXML(t.Context(), []byte(changed), objects, fixture.verify)
			if result != nil || !errors.Is(err, tc.want) {
				t.Fatalf("result = %v, %v; want %v", result, err, tc.want)
			}
		})
	}

	calls := atomic.Int32{}
	options := fixture.options(testcert.Now().Add(-time.Second), func(timestamp.Imprint) { calls.Add(1) })
	wrong := []ers.XMLObject{{Data: []byte("wrong")}, objects[1]}
	if renewed, err := ers.RenewXML(t.Context(), issued, wrong, options); renewed != nil || !errors.Is(err, ers.ErrBinding) || calls.Load() != 0 {
		t.Fatalf("renew on wrong objects = %v, %v, issuer calls %d", renewed, err, calls.Load())
	}

	options.Canonicalization = c14n.Exclusive
	if renewed, err := ers.RenewXML(t.Context(), issued, objects, options); renewed != nil || !errors.Is(err, ers.ErrPolicy) || calls.Load() != 0 {
		t.Fatalf("canonicalization-only renewal = %v, %v, issuer calls %d", renewed, err, calls.Load())
	}

	options = fixture.options(first.Add(-time.Second), nil)
	if renewed, err := ers.RenewXML(t.Context(), issued, objects, options); renewed != nil || !errors.Is(err, ers.ErrTrust) {
		t.Fatalf("backdated renewal = %v, %v", renewed, err)
	}
}

func xmlERSInvalidRecordCases() []struct {
	name, before, after string
	want                error
} {
	return []struct {
		name, before, after string
		want                error
	}{
		{"wrong namespace", ers.XMLNamespace, "urn:other", ers.ErrFormat},
		{"foreign digest", "<DigestValue>", `<DigestValue xmlns="urn:other">`, ers.ErrFormat},
		{"unsupported version", `Version="1.0"`, `Version="2.0"`, ers.ErrFormat},
		{"out of order", `<ArchiveTimeStampChain Order="1">`, `<ArchiveTimeStampChain Order="2">`, ers.ErrFormat},
		{"timestamp wrongly numbered", `<ArchiveTimeStamp Order="1">`, `<ArchiveTimeStamp Order="0">`, ers.ErrFormat},
		{"duplicate node", `</ArchiveTimeStampChain>`, `<ArchiveTimeStamp Order="1"/></ArchiveTimeStampChain>`, ers.ErrFormat},
		{"empty tree", "<HashTree><Sequence Order=\"1\">", "<HashTree><Sequence Order=\"1\"></Sequence><Sequence Order=\"2\">", ers.ErrFormat},
		{"unknown digest", lexicon.DigestSHA256, "urn:other", ers.ErrPolicy},
		{"non RFC3161", `Type="RFC3161"`, `Type="XMLENTRUST"`, ers.ErrPolicy},
		{"nonstandard base64", `<TimeStampToken Type="RFC3161">`, `<TimeStampToken Type="RFC3161">-`, ers.ErrFormat},
		{"undeclared encryption", `<ArchiveTimeStampSequence>`, `<EncryptionInformation/><ArchiveTimeStampSequence>`, ers.ErrPolicy},
		{"algorithm parameter", `</DigestMethod>`, `<other/></DigestMethod>`, ers.ErrFormat},
	}
}

func TestXMLERSEmbeddedAndEvidence(t *testing.T) {
	t.Parallel()

	fixture := newXMLERSFixture(t)
	first := testcert.Now().Add(-40 * time.Second)
	objects := []ers.XMLObject{{Data: []byte{}}}
	options := fixture.options(first, nil)
	options.Canonicalization = c14n.Exclusive
	options.TimestampEvidence = pki.Evidence{Intermediates: [][]byte{fixture.chain.Root.Raw}}

	issued, err := ers.IssueXML(t.Context(), objects, options)
	if err != nil {
		t.Fatal(err)
	}

	newFixture := ers.VerifyOptions{Verifier: fixture.verify.Verifier, Now: fixture.verify.Now}
	if result, err := ers.VerifyXML(t.Context(), issued, objects, newFixture); result != nil || !errors.Is(err, ers.ErrTrust) {
		t.Fatalf("embedded root without revocation = %v, %v", result, err)
	}

	second := first.Add(10 * time.Second)
	options = fixture.options(second, nil)
	options.PreviousEvidence.CRLs = fixture.verify.Evidence.CRLs
	options.Verification = newFixture

	renewed, err := ers.RenewXML(t.Context(), issued, objects, options)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(renewed, []byte(`Type="CRL"`)) || bytes.Contains(issued, []byte(`Type="CRL"`)) {
		t.Fatal("renewal did not independently extend prior validation data")
	}

	assertXMLERSResult(t, renewed, objects, newFixture, first, second)

	embedded := xmlERSParse(t, `<wrapper xmlns="urn:container" xmlns:q="urn:other" xml:lang="en">`+string(renewed)+`</wrapper>`)
	selected := embedded.Root().Children()[0]
	result, err := ers.VerifyXMLElement(t.Context(), selected, objects, newFixture)
	if err != nil || !result.ProofTime().Equal(first.Add(xmlTestAccuracy)) {
		t.Fatalf("embedded XMLERS = %v, %v", result, err)
	}

	if result, err := ers.VerifyXMLElement(t.Context(), embedded.Root(), objects, newFixture); result != nil || !errors.Is(err, ers.ErrFormat) {
		t.Fatalf("unselected embedded XMLERS = %v, %v", result, err)
	}
}

func TestXMLERSLimitsAndIssuerValidation(t *testing.T) {
	t.Parallel()

	fixture := newXMLERSFixture(t)
	first := testcert.Now().Add(-10 * time.Second)
	options := fixture.options(first, func(timestamp.Imprint) { t.Error("issuer called despite invalid input") })

	if raw, err := ers.IssueXML(t.Context(), make([]ers.XMLObject, 33), options); raw != nil || !errors.Is(err, ers.ErrLimit) {
		t.Fatalf("object limit = %v, %v", raw, err)
	}

	canceled, cancel := context.WithCancel(t.Context())
	cancel()

	objects := []ers.XMLObject{{Data: []byte("expected")}}
	if raw, err := ers.IssueXML(canceled, objects, options); raw != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled issue = %v, %v", raw, err)
	}

	options.Issuer = ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		imprint.Digest[0] ^= 0x80

		return fixture.issue(ctx, imprint, first)
	})
	if raw, err := ers.IssueXML(t.Context(), objects, options); raw != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("mismatched issuer token = %v, %v", raw, err)
	}

	options.Issuer = ers.TokenIssuerFunc(nil)
	if raw, err := ers.IssueXML(t.Context(), objects, options); raw != nil || !errors.Is(err, ers.ErrPolicy) {
		t.Fatalf("typed nil issuer = %v, %v", raw, err)
	}
}

func TestXMLERSSupportingInformationForCurrentTrust(t *testing.T) {
	t.Parallel()

	fixture := newXMLERSFixture(t)
	first := testcert.Now().Add(-30 * time.Second)
	objects := []ers.XMLObject{{Data: []byte("archived invoice")}}
	issued, err := ers.IssueXML(t.Context(), objects, fixture.options(first, nil))
	if err != nil {
		t.Fatal(err)
	}

	verify := fixture.verify
	verify.Evidence = pki.Evidence{}
	if result, err := ers.VerifyXML(t.Context(), issued, objects, verify); result != nil || !errors.Is(err, ers.ErrTrust) {
		t.Fatalf("no revocation proof = %v, %v", result, err)
	}

	withSupport := xmlERSWithSupportingCRLs(issued, fixture.verify.Evidence.CRLs...)
	assertXMLERSResult(t, withSupport, objects, verify, first, first)
}

func TestXMLERSSupportingInformationDoesNotBackdateRevocation(t *testing.T) {
	t.Parallel()

	ctx, now := t.Context(), testcert.Now()
	fixture := newXMLERSFixture(t)
	expired := fixture.chain
	expired.TSAKey = testcert.Key(t)
	template := *expired.TSA
	template.NotAfter = now.Add(-30 * time.Minute)
	template.ExtraExtensions = expired.TSA.Extensions
	template.SerialNumber = big.NewInt(20)
	expired.TSA = testcert.Issue(t, &template, expired.Root, expired.TSAKey.Public(), expired.RootKey)

	oldCRL := xmlERSCRL(t, expired, 20, now.Add(-2*time.Hour), now.Add(-20*time.Minute))
	currentCRL := xmlERSCRL(t, fixture.chain, 21, now.Add(-10*time.Minute), now.Add(time.Hour))
	const hash = crypto.SHA384

	objects := []ers.XMLObject{{Data: []byte("historical invoice")}}
	first, next := now.Add(-time.Hour), now.Add(-50*time.Minute)
	verify := fixture.verify
	verify.Now = now.Add(-40 * time.Minute)
	verify.Evidence.CRLs = [][]byte{oldCRL}
	expiredFixture := &xmlERSFixture{chain: expired, verify: verify}
	issue := expiredFixture.options(first, nil)
	issue.Hash = hash
	issue.TimestampEvidence.Intermediates = [][]byte{expired.Root.Raw}

	older, err := ers.IssueXML(ctx, objects, issue)
	if err != nil {
		t.Fatal(err)
	}

	renew := fixture.options(next, nil)
	renew.Hash = crypto.SHA512
	renew.Verification = verify

	if returned, err := ers.RenewXML(ctx, xmlERSWithSupportingCRLs(older, oldCRL), objects, renew); returned != nil || !errors.Is(err, ers.ErrTrust) {
		t.Fatalf("unprotected supporting CRL granted old trust: %v, %v", returned, err)
	}

	renew.PreviousEvidence.CRLs = [][]byte{oldCRL}
	protected, err := ers.RenewXML(ctx, older, objects, renew)
	if err != nil {
		t.Fatal(err)
	}

	verify.Now = now
	verify.Evidence = pki.Evidence{}
	assertXMLERSResult(t, xmlERSWithSupportingCRLs(protected, currentCRL), objects, verify, first, next)
}

func xmlERSCRL(t *testing.T, chain testcert.Chain, serial int64, issued, next time.Time) []byte {
	t.Helper()

	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(serial), ThisUpdate: issued, NextUpdate: next,
	}, chain.Root, chain.RootKey)
	if err != nil {
		t.Fatal(err)
	}

	return der
}

func xmlERSWithSupportingCRLs(raw []byte, crls ...[]byte) []byte {
	var content strings.Builder
	content.WriteString(`<SupportingInformationList>`)
	for _, crl := range crls {
		fmt.Fprintf(&content, `<SupportingInformation Type="CRL">%s</SupportingInformation>`, base64.StdEncoding.EncodeToString(crl))
	}
	content.WriteString(`</SupportingInformationList>`)

	return bytes.Replace(raw, []byte(`<ArchiveTimeStampSequence>`), []byte(content.String()+`<ArchiveTimeStampSequence>`), 1)
}

func TestXMLERSCertReqFalseUsesAttachedSignerCertificate(t *testing.T) {
	t.Parallel()

	fixture := newXMLERSFixture(t)
	first := testcert.Now().Add(-30 * time.Second)
	objects := []ers.XMLObject{{Data: []byte("timestamp without embedded signer")}}
	options := fixture.options(first, nil)
	options.TimestampEvidence = pki.Evidence{Intermediates: [][]byte{fixture.chain.TSA.Raw}}
	options.Issuer = ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		return fixture.issueToken(ctx, imprint, first, true)
	})

	record, err := ers.IssueXML(t.Context(), objects, options)
	if err != nil {
		t.Fatal(err)
	}

	assertXMLERSResult(t, record, objects, fixture.verify, first, first)

	raw := string(record)
	support := `<SupportingInformationList><SupportingInformation Type="CERT">` + base64.StdEncoding.EncodeToString(fixture.chain.TSA.Raw) + `</SupportingInformation></SupportingInformationList>`
	attached := xmlERSMarkup(t, record, "CryptographicInformationList")
	without := strings.Replace(raw, attached, "", 1)
	if result, err := ers.VerifyXML(t.Context(), []byte(without), objects, fixture.verify); result != nil || !errors.Is(err, ers.ErrTrust) {
		t.Fatalf("no TSA signer candidate = %v, %v", result, err)
	}

	asSupporting := strings.Replace(without, `<ArchiveTimeStampSequence>`, support+`<ArchiveTimeStampSequence>`, 1)
	assertXMLERSResult(t, []byte(asSupporting), objects, fixture.verify, first, first)
}
