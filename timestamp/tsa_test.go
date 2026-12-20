package timestamp_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/internal/x509name"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

func testTSAConfig(chain testcert.Chain) timestamp.TSAConfig {
	var serial atomic.Int64
	return timestamp.TSAConfig{
		Signer: chain.TSAKey, CertificateDER: bytes.Clone(chain.TSA.Raw), DedicatedSigningKey: true,
		DefaultPolicy: policy(),
		Clock: func(context.Context) (time.Time, error) {
			return testcert.Now(), nil
		},
		NextSerial: func(context.Context) (*big.Int, error) {
			return big.NewInt(serial.Add(1)), nil
		},
	}
}

func TestNewTSARejectsInvalidConfig(t *testing.T) {
	chain := testcert.New(t)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Copy the extension and issuer shape of the valid TSA certificate.
	template := *chain.TSA
	template.ExtraExtensions = chain.TSA.Extensions
	unsupportedKeyCert := testcert.Issue(t, &template, chain.Root, pub, chain.RootKey)
	var nilSigner *ecdsa.PrivateKey
	for _, tc := range []struct {
		name   string
		change func(*timestamp.TSAConfig)
		want   error
	}{
		{"missing clock", func(c *timestamp.TSAConfig) { c.Clock = nil }, timestamp.ErrPolicy},
		{"missing serial source", func(c *timestamp.TSAConfig) { c.NextSerial = nil }, timestamp.ErrPolicy},
		{"unconfirmed exclusive key", func(c *timestamp.TSAConfig) { c.DedicatedSigningKey = false }, timestamp.ErrPolicy},
		{"typed nil key", func(c *timestamp.TSAConfig) { c.Signer = nilSigner }, timestamp.ErrPolicy},
		{"mismatched key", func(c *timestamp.TSAConfig) { c.Signer = chain.LeafKey }, timestamp.ErrTrust},
		{"other key usage", func(c *timestamp.TSAConfig) { c.Signer, c.CertificateDER = chain.LeafKey, chain.Leaf.Raw }, timestamp.ErrTrust},
		{"invalid extra certificate", func(c *timestamp.TSAConfig) { c.ExtraCertificates = [][]byte{{1}} }, timestamp.ErrTrust},
		{"missing default policy", func(c *timestamp.TSAConfig) { c.DefaultPolicy = nil }, timestamp.ErrPolicy},
		{"aliased policy OID", func(c *timestamp.TSAConfig) { c.DefaultPolicy = asn1.ObjectIdentifier{1, 41} }, timestamp.ErrPolicy},
		{"duplicated policy", func(c *timestamp.TSAConfig) { c.AdditionalPolicies = []asn1.ObjectIdentifier{policy()} }, timestamp.ErrPolicy},
		{"unsupported signing hash", func(c *timestamp.TSAConfig) { c.Hash = crypto.SHA1 }, timestamp.ErrPolicy},
		{"unsupported signing key", func(c *timestamp.TSAConfig) { c.Signer, c.CertificateDER = key, unsupportedKeyCert.Raw }, timestamp.ErrPolicy},
		{"unsupported imprint hash", func(c *timestamp.TSAConfig) { c.AllowedImprintHashes = []crypto.Hash{crypto.SHA1} }, timestamp.ErrPolicy},
		{"duplicated imprint hash", func(c *timestamp.TSAConfig) { c.AllowedImprintHashes = []crypto.Hash{crypto.SHA384, crypto.SHA384} }, timestamp.ErrPolicy},
		{"RSA-PSS with ECDSA signer", func(c *timestamp.TSAConfig) { c.RSAPSS = true }, timestamp.ErrPolicy},
		{"submicrosecond accuracy", func(c *timestamp.TSAConfig) { d := time.Nanosecond; c.Accuracy = &d }, timestamp.ErrPolicy},
		{"request limit", func(c *timestamp.TSAConfig) { c.MaxRequestBytes = (1 << 16) + 1 }, timestamp.ErrPolicy},
		{"response limit", func(c *timestamp.TSAConfig) { c.MaxResponseBytes = 1 }, timestamp.ErrPolicy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testTSAConfig(chain)
			c.Clock = func(context.Context) (time.Time, error) {
				t.Fatal("NewTSA read its clock")
				return time.Time{}, nil
			}
			c.NextSerial = func(context.Context) (*big.Int, error) {
				t.Fatal("NewTSA allocated a serial")
				return nil, nil
			}
			tc.change(&c)
			if service, err := timestamp.NewTSA(c); service != nil || !errors.Is(err, tc.want) {
				t.Fatalf("NewTSA = (%v, %v), want no service and %v", service, err, tc.want)
			}
		})
	}
}

func TestNewTSASigningPurpose(t *testing.T) {
	chain := testcert.New(t)
	purpose := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}
	for _, tc := range []struct {
		name            string
		critical, valid bool
		usages          []asn1.ObjectIdentifier
	}{
		{"noncritical", false, false, []asn1.ObjectIdentifier{purpose}},
		{"code signing only", true, false, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 3}}},
		{"additional known purpose", true, false, []asn1.ObjectIdentifier{purpose, {1, 3, 6, 1, 5, 5, 7, 3, 3}}},
		{"additional unknown purpose", true, false, []asn1.ObjectIdentifier{purpose, {1, 2, 3, 4, 5}}},
		{"duplicate purpose", true, false, []asn1.ObjectIdentifier{purpose, purpose}},
		{"critical timestamp only", true, true, []asn1.ObjectIdentifier{purpose}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value, err := asn1.Marshal(tc.usages)
			if err != nil {
				t.Fatal(err)
			}
			template := *chain.TSA
			template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: tc.critical, Value: value}}
			config := testTSAConfig(chain)
			config.CertificateDER = testcert.Issue(t, &template, chain.Root, chain.TSAKey.Public(), chain.RootKey).Raw
			service, err := timestamp.NewTSA(config)
			if tc.valid {
				if err != nil || service == nil {
					t.Fatal("exclusive timestamp EKU rejected", err)
				}
			} else if service != nil || !errors.Is(err, timestamp.ErrTrust) {
				t.Fatal("unexpected TSA signing purpose decision", err)
			}
		})
	}
}

func TestNewTSARejectsIssuerOutsideCMSNameProfile(t *testing.T) {
	chain := testcert.New(t)
	rootTemplate := *chain.Root
	rootTemplate.Subject = pkix.Name{CommonName: strings.Repeat("x", 66000)}
	rootTemplate.RawSubject = nil
	chain.Root = testcert.Issue(t, &rootTemplate, &rootTemplate, chain.RootKey.Public(), chain.RootKey)
	tsaTemplate := *chain.TSA
	tsaTemplate.ExtraExtensions = chain.TSA.Extensions
	chain.TSA = testcert.Issue(t, &tsaTemplate, chain.Root, chain.TSAKey.Public(), chain.RootKey)

	config := testTSAConfig(chain)
	config.NextSerial = func(context.Context) (*big.Int, error) {
		t.Fatal("allocated serial for an unusable certificate")
		return nil, nil
	}
	service, err := timestamp.NewTSA(config)
	if service != nil || !errors.Is(err, timestamp.ErrTrust) || !errors.Is(err, x509name.ErrLimit) {
		t.Fatalf("NewTSA = (%v, %v), want an issuer-name limit error before serving", service != nil, err)
	}
}

func TestTSARespondBindsPolicyAndRequest(t *testing.T) {
	chain := testcert.New(t)
	defaultPolicy := policy()
	otherPolicy := asn1.ObjectIdentifier{1, 2, 3, 5, 2}
	accuracy := 123*time.Millisecond + 4*time.Microsecond
	at := testcert.Now().Add(-400*time.Millisecond + 123*time.Nanosecond).In(time.FixedZone("source", 5*3600+1800))
	config := testTSAConfig(chain)
	config.AdditionalPolicies = []asn1.ObjectIdentifier{slices.Clone(otherPolicy)}
	config.AllowedImprintHashes = []crypto.Hash{crypto.SHA384}
	config.Accuracy = &accuracy
	config.Hash = crypto.SHA512
	config.Clock = func(context.Context) (time.Time, error) { return at, nil }
	config.ExtraCertificates = [][]byte{bytes.Clone(chain.Root.Raw)}

	service, err := timestamp.NewTSA(config)
	if err != nil {
		t.Fatal(err)
	}
	clear(config.CertificateDER)
	clear(config.ExtraCertificates[0])
	clear(config.DefaultPolicy)
	clear(config.AdditionalPolicies[0])
	clear(config.AllowedImprintHashes)
	accuracy = 0

	checker, err := timestamp.NewVerifier(timestamp.Config{
		PKI:             pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireCRL},
		AllowedPolicies: []asn1.ObjectIdentifier{defaultPolicy, otherPolicy},
		Certificates:    [][]byte{chain.TSA.Raw},
	})
	if err != nil {
		t.Fatal(err)
	}
	evidence := pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}

	for i, requested := range []asn1.ObjectIdentifier{nil, otherPolicy} {
		request, err := timestamp.CreateRequest(t.Context(), []byte("timestamp service"), timestamp.RequestOptions{
			Policy: requested, Hash: crypto.SHA384, OmitCertificates: i == 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		response, err := service.Respond(t.Context(), request.DER())
		if err != nil {
			t.Fatal(err)
		}
		result, err := checker.VerifyResponse(t.Context(), response, request, testcert.Now(), evidence)
		if err != nil {
			t.Fatal(err)
		}

		expectedPolicy := defaultPolicy
		if len(requested) != 0 {
			expectedPolicy = requested
		}
		info := result.Info()
		gotAccuracy, present := info.Accuracy()
		if info.SerialNumber().Int64() != int64(i+1) || !info.GenTime().Equal(at) || info.GenTime().Location() != time.UTC || !info.Policy().Equal(expectedPolicy) ||
			info.Nonce().Cmp(request.Nonce()) != 0 || !present || gotAccuracy != 123*time.Millisecond+4*time.Microsecond ||
			info.Ordering() {
			t.Fatal("unexpected authenticated request binding, policy, serial, time, or accuracy")
		}
		authenticated, err := checker.Authenticate(t.Context(), result.Token(), timestamp.Expectation{Imprint: request.Imprint(), Nonce: request.Nonce(), Policy: expectedPolicy}, testcert.Now())
		if err != nil || authenticated.SignatureHash() != crypto.SHA512 {
			t.Fatal("unexpected signing algorithm", err)
		}
		count := len(result.Token().Certificates())
		if i == 0 && count != 2 || i == 1 && count != 0 {
			t.Fatalf("token certificate count = %d for certReq = %t", count, request.CertificatesRequested())
		}
	}
}

func TestTSARespondPreservesImprintEncoding(t *testing.T) {
	service, err := timestamp.NewTSA(testTSAConfig(testcert.New(t)))
	if err != nil {
		t.Fatal(err)
	}
	// A SHA-2 AlgorithmIdentifier may omit its parameters. RFC 3161 requires
	// echoing the original MessageImprint, including this representation.
	messageImprint := der.Seq(der.Seq(der.OID(signature.SHA256())), der.Octets(bytes.Repeat([]byte{0xac}, 32)))
	raw, err := service.Respond(t.Context(), der.Seq(der.Int(1), messageImprint))
	if err != nil {
		t.Fatal(err)
	}
	response, err := timestamp.ParseResponse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	token, err := cms.Parse(t.Context(), response.TokenDER(), cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	info := token.UnverifiedContent()
	value, err := der.Read(info, len(info))
	if err != nil {
		t.Fatal(err)
	}
	fields, err := der.Sequence(value, 5, 10)
	if err != nil || !bytes.Equal(fields[2].FullBytes, messageImprint) {
		t.Fatal("token changed the request's imprint encoding", err)
	}
}

func TestTSARespondSelectsRSAPSS(t *testing.T) {
	chain := testcert.New(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := *chain.TSA
	for _, extension := range chain.TSA.Extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 37}) {
			template.ExtraExtensions = append(template.ExtraExtensions, extension)
		}
	}
	chain.TSA = testcert.Issue(t, &template, chain.Root, key.Public(), chain.RootKey)
	config := testTSAConfig(chain)
	config.Signer, config.RSAPSS = key, true
	service, err := timestamp.NewTSA(config)
	if err != nil {
		t.Fatal(err)
	}

	request, err := timestamp.CreateRequest(t.Context(), []byte("RSA-PSS timestamp"), timestamp.RequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	response, err := service.Respond(t.Context(), request.DER())
	if err != nil {
		t.Fatal(err)
	}
	checker := verifier(t, chain)
	result, err := checker.VerifyResponse(t.Context(), response, request, testcert.Now(), pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}})
	if err != nil {
		t.Fatal(err)
	}
	authenticated, err := checker.Authenticate(t.Context(), result.Token(), timestamp.Expectation{Imprint: request.Imprint(), Nonce: request.Nonce()}, testcert.Now())
	if err != nil || authenticated.SignatureAlgorithmOID() != signature.PSS().String() {
		t.Fatal("configured RSA-PSS not used to sign token", err)
	}
}

func TestTSARespondOmitsEmptySubjectHint(t *testing.T) {
	testTSARespondOmitsSubjectHint(t, pkix.Name{})
}

func TestIssueResponseOmitsSubjectHintOutsideNameProfile(t *testing.T) {
	testTSARespondOmitsSubjectHint(t, pkix.Name{CommonName: strings.Repeat("x", 66000)})
}

func testTSARespondOmitsSubjectHint(t *testing.T, subject pkix.Name) {
	t.Helper()

	chain := testcert.New(t)
	template := *chain.TSA
	template.Subject = subject
	template.RawSubject = nil
	template.DNSNames = []string{"tsa.example.test"}
	for _, extension := range chain.TSA.Extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 37}) {
			template.ExtraExtensions = append(template.ExtraExtensions, extension)
		}
	}

	chain.TSA = testcert.Issue(t, &template, chain.Root, chain.TSAKey.Public(), chain.RootKey)
	if chain.TSA.Subject.CommonName != subject.CommonName || subject.CommonName == "" && !bytes.Equal(chain.TSA.RawSubject, der.Seq()) {
		t.Fatal("TSA certificate does not have the intended subject")
	}

	request, err := timestamp.CreateRequest(t.Context(), []byte("TSA subject alternative name"), timestamp.RequestOptions{})
	if err != nil {
		t.Fatal(err)
	}

	service, setupErr := timestamp.NewTSA(testTSAConfig(chain))
	var raw []byte
	if subject.CommonName == "" {
		if setupErr != nil {
			t.Fatal("NewTSA rejected an empty subject with a SAN", setupErr)
		}

		raw, err = service.Respond(t.Context(), request.DER())
	} else {
		if service != nil || !errors.Is(setupErr, timestamp.ErrTrust) || !errors.Is(setupErr, x509name.ErrLimit) {
			t.Fatalf("NewTSA = (%v, %v), want a subject-name limit error before serving", service != nil, setupErr)
		}

		raw, err = timestamp.IssueResponse(t.Context(), request.DER(), chain.TSAKey, chain.TSA.Raw, timestamp.IssueOptions{
			Policy: policy(), GenTime: testcert.Now(), SerialNumber: big.NewInt(1),
		})
	}

	if err != nil {
		t.Fatal(err)
	}

	checker, err := timestamp.NewVerifier(timestamp.Config{
		PKI: pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireCRL}, AllowedPolicies: []asn1.ObjectIdentifier{policy()},
	})
	if err != nil {
		t.Fatal(err)
	}

	if subject.CommonName == "" {
		if _, err := checker.VerifyResponse(t.Context(), raw, request, testcert.Now(), pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}); err != nil {
			t.Fatal("empty subject must be valid with its SAN", err)
		}
	}

	response, err := timestamp.ParseResponse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}

	// The CMS profile can authenticate the issuer/serial and signature even
	// when the independent PKIX path builder bounds the subject name.
	tsToken, err := timestamp.ParseToken(t.Context(), response.TokenDER())
	if err != nil {
		t.Fatal(err)
	}
	want := timestamp.Expectation{Imprint: request.Imprint(), Nonce: request.Nonce(), Policy: policy()}
	if _, err := checker.Authenticate(t.Context(), tsToken, want, testcert.Now()); err != nil {
		t.Fatal("signature and timestamp bindings", err)
	}

	token, err := cms.Parse(t.Context(), response.TokenDER(), cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	content := token.UnverifiedContent()
	info, err := der.Read(content, len(content))
	if err != nil {
		t.Fatal(err)
	}

	for fields := info.Bytes; len(fields) > 0; {
		var field asn1.RawValue
		fields, err = asn1.Unmarshal(fields, &field)
		if err != nil {
			t.Fatal(err)
		}

		if der.Is(field, asn1.ClassContextSpecific, 0, true) {
			t.Fatal("TSTInfo contains a name hint for the unusable subject")
		}
	}
}

func TestTSARespondRejectsInvalidRequestsBeforeCallbacks(t *testing.T) {
	config := testTSAConfig(testcert.New(t))
	config.AllowedImprintHashes = []crypto.Hash{crypto.SHA256}
	config.MaxRequestBytes = 512
	config.Clock = func(context.Context) (time.Time, error) {
		t.Fatal("read clock for rejected request")
		return time.Time{}, nil
	}
	config.NextSerial = func(context.Context) (*big.Int, error) {
		t.Fatal("allocated serial for rejected request")
		return nil, nil
	}
	config.OnError = func(context.Context, error) { t.Fatal("reported request rejection as an operational error") }
	service, err := timestamp.NewTSA(config)
	if err != nil {
		t.Fatal(err)
	}

	digest := bytes.Repeat([]byte{0x2a}, 32)
	sha256ID := der.Seq(der.OID(signature.SHA256()))
	imprint := der.Seq(sha256ID, der.Octets(digest))
	sha384ID, err := signature.HashOID(crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	unrecognized := asn1.ObjectIdentifier{1, 2, 3, 1111}
	extensionWithoutCritical := der.Seq(der.OID(unrecognized), der.Octets(nil))
	extensionWithCritical := der.Seq(der.OID(unrecognized), []byte{1, 1, 255}, der.Octets([]byte("arbitrary extension value")))
	manyExtensions := make([][]byte, 33)
	for index := range manyExtensions {
		manyExtensions[index] = der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 3, index}), der.Octets(nil))
	}

	for _, tc := range []struct {
		name string
		raw  []byte
		bit  int
	}{
		{"bad DER", []byte{0x30, 0x80}, 5},
		{"oversize", make([]byte, 513), 5},
		{"wrong version", der.Seq(der.Int(2), imprint), 2},
		{"version with wrong type", der.Seq(der.Octets(nil), imprint), 5},
		{"short digest", der.Seq(der.Int(1), der.Seq(sha256ID, der.Octets(digest[:31]))), 5},
		{"unknown algorithm", der.Seq(der.Int(1), der.Seq(der.Seq(der.OID(unrecognized)), der.Octets(digest))), 0},
		{"legacy algorithm", der.Seq(der.Int(1), der.Seq(der.Seq(der.OID(asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26})), der.Octets(digest[:20]))), 0},
		{"disallowed valid algorithm", der.Seq(der.Int(1), der.Seq(der.Seq(der.OID(sha384ID)), der.Octets(make([]byte, 48)))), 0},
		{"unknown policy", der.Seq(der.Int(1), imprint, der.OID(unrecognized)), 15},
		{"unrecognized extension", der.Seq(der.Int(1), imprint, der.Ctx(0, extensionWithoutCritical)), 16},
		{"many valid unknown extensions", der.Seq(der.Int(1), imprint, der.Ctx(0, manyExtensions...)), 16},
		{"unrecognized critical extension with all fields", der.Seq(der.Int(1), imprint, der.OID(policy()), der.Int(1), []byte{1, 1, 255}, der.Ctx(0, extensionWithCritical)), 16},
		{"malformed critical extension", der.Seq(der.Int(1), imprint, der.Ctx(0, der.Seq(der.OID(unrecognized), []byte{1, 1, 255}, der.Int(2)))), 5},
		{"duplicate extension OID", der.Seq(der.Int(1), imprint, der.Ctx(0, extensionWithoutCritical, extensionWithCritical)), 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := service.Respond(t.Context(), tc.raw)
			if err != nil {
				t.Fatal(err)
			}
			checkTSARejection(t, raw, tc.bit)
			if tc.bit == 0 && hex.EncodeToString(raw) != "3009300702010203020780" {
				t.Fatalf("badAlg reply encodes noncanonical bits: %x", raw)
			}
		})
	}
}

func TestTSAOperationalFailureResponses(t *testing.T) {
	chain := testcert.New(t)
	request, err := timestamp.CreateRequest(t.Context(), []byte("data"), timestamp.RequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	backend := errors.New("private backend details")
	for _, tc := range []struct {
		name   string
		change func(*timestamp.TSAConfig)
		bit    int
		cause  error
	}{
		{"clock down", func(c *timestamp.TSAConfig) {
			c.Clock = func(context.Context) (time.Time, error) { return time.Time{}, backend }
		}, 14, backend},
		{"zero clock", func(c *timestamp.TSAConfig) {
			c.Clock = func(context.Context) (time.Time, error) { return time.Time{}, nil }
		}, 14, timestamp.ErrPolicy},
		{"clock returns time and error", func(c *timestamp.TSAConfig) {
			c.Clock = func(context.Context) (time.Time, error) { return testcert.Now(), backend }
		}, 14, backend},
		{"UTC year overflow", func(c *timestamp.TSAConfig) {
			c.Clock = func(context.Context) (time.Time, error) {
				return time.Date(9999, 12, 31, 23, 30, 0, 0, time.FixedZone("source", -3600)), nil
			}
		}, 14, timestamp.ErrPolicy},
		{"expired certificate", func(c *timestamp.TSAConfig) {
			c.Clock = func(context.Context) (time.Time, error) { return chain.TSA.NotAfter.Add(time.Nanosecond), nil }
		}, 25, timestamp.ErrTrust},
		{"serial source down", func(c *timestamp.TSAConfig) {
			c.NextSerial = func(context.Context) (*big.Int, error) { return nil, backend }
		}, 25, backend},
		{"serial and error", func(c *timestamp.TSAConfig) {
			c.NextSerial = func(context.Context) (*big.Int, error) { return big.NewInt(1), backend }
		}, 25, backend},
		{"nil serial", func(c *timestamp.TSAConfig) {
			c.NextSerial = func(context.Context) (*big.Int, error) { return nil, nil }
		}, 25, timestamp.ErrPolicy},
		{"zero serial", func(c *timestamp.TSAConfig) {
			c.NextSerial = func(context.Context) (*big.Int, error) { return big.NewInt(0), nil }
		}, 25, timestamp.ErrPolicy},
		{"negative serial", func(c *timestamp.TSAConfig) {
			c.NextSerial = func(context.Context) (*big.Int, error) { return big.NewInt(-1), nil }
		}, 25, timestamp.ErrPolicy},
		{"oversize serial", func(c *timestamp.TSAConfig) {
			c.NextSerial = func(context.Context) (*big.Int, error) { return new(big.Int).Lsh(big.NewInt(1), 160), nil }
		}, 25, timestamp.ErrPolicy},
		{"signer failure", func(c *timestamp.TSAConfig) { c.Signer = tsaFailedSigner{c.Signer, backend} }, 25, backend},
		{"response limit", func(c *timestamp.TSAConfig) { c.MaxResponseBytes = 64 }, 25, timestamp.ErrPolicy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reports []error
			config := testTSAConfig(chain)
			config.OnError = func(_ context.Context, err error) { reports = append(reports, err) }
			tc.change(&config)
			service, err := timestamp.NewTSA(config)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := service.Respond(t.Context(), request.DER())
			if err != nil {
				t.Fatal(err)
			}
			checkTSARejection(t, raw, tc.bit)
			if len(reports) != 1 || !errors.Is(reports[0], tc.cause) || bytes.Contains(raw, []byte(backend.Error())) {
				t.Fatalf("missing operational error or disclosed details: %v, %x", reports, raw)
			}
		})
	}
}

type tsaFailedSigner struct {
	crypto.Signer
	err error
}

func (s tsaFailedSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, s.err
}

// Each allocator starts from scratch. Exclusive directory creation records
// reservations in a shared test directory across service reconstruction.
// This fixture does not model power loss or a distributed storage protocol.
func serialReservations(dir string) func(context.Context) (*big.Int, error) {
	return func(ctx context.Context) (*big.Int, error) {
		for n := int64(1); ; n++ {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			err := os.Mkdir(filepath.Join(dir, strconv.FormatInt(n, 10)), 0o700)
			if errors.Is(err, os.ErrExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			return big.NewInt(n), nil
		}
	}
}

func TestTSASerialReservationsAcrossRotation(t *testing.T) {
	chain := testcert.New(t)
	dir := t.TempDir()
	req, err := timestamp.CreateRequest(t.Context(), []byte("reservation"), timestamp.RequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	backend := errors.New("backend unavailable")
	// Keep the TSA identity and reservation store while replacing the key.
	for i, step := range []string{"initial", "clock failure", "signer failure", "restart", "rotate"} {
		if step == "rotate" {
			template := *chain.TSA
			template.SerialNumber = big.NewInt(5)
			template.ExtraExtensions = chain.TSA.Extensions
			chain.TSAKey = testcert.Key(t)
			chain.TSA = testcert.Issue(t, &template, chain.Root, chain.TSAKey.Public(), chain.RootKey)
		}
		config := testTSAConfig(chain)
		config.NextSerial = serialReservations(dir)
		var bit int
		switch step {
		case "clock failure":
			config.Clock = func(context.Context) (time.Time, error) { return time.Time{}, backend }
			bit = 14
		case "signer failure":
			config.Signer = tsaFailedSigner{config.Signer, backend}
			bit = 25
		}
		service, err := timestamp.NewTSA(config)
		if err != nil {
			t.Fatal(step, err)
		}
		raw, err := service.Respond(t.Context(), req.DER())
		if err != nil {
			t.Fatal(step, err)
		}
		if _, err := os.Stat(filepath.Join(dir, strconv.Itoa(i+1))); err != nil {
			t.Fatal(step, "missing reservation", err)
		}
		if bit != 0 {
			checkTSARejection(t, raw, bit)
			continue
		}
		result, err := verifier(t, chain).VerifyResponse(t.Context(), raw, req, testcert.Now(), pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}})
		if err != nil {
			t.Fatal(step, err)
		}
		if got := result.Info().SerialNumber(); got.Cmp(big.NewInt(int64(i+1))) != 0 {
			t.Fatalf("%s: serial %s, want %d", step, got, i+1)
		}
	}
}

func TestTSARespondConcurrentlyReservesDistinctSerials(t *testing.T) {
	chain := testcert.New(t)
	dir := t.TempDir()
	var services [2]*timestamp.TSA
	for i := range services {
		config := testTSAConfig(chain)
		config.NextSerial = serialReservations(dir)
		service, err := timestamp.NewTSA(config)
		if err != nil {
			t.Fatal(err)
		}
		services[i] = service
	}
	request, err := timestamp.CreateRequest(t.Context(), []byte("data"), timestamp.RequestOptions{})
	if err != nil {
		t.Fatal(err)
	}

	checker := verifier(t, chain)
	evidence := pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}
	requestDER := request.DER()
	const count = 12
	var pending sync.WaitGroup
	serials := make(chan int64, count)
	for i := range count {
		service := services[i%len(services)]
		pending.Go(func() {
			raw, err := service.Respond(t.Context(), requestDER)
			if err != nil {
				t.Error(err)
				return
			}
			result, err := checker.VerifyResponse(t.Context(), raw, request, testcert.Now(), evidence)
			if err != nil {
				t.Error(err)
				return
			}
			serial := result.Info().SerialNumber()
			if !serial.IsInt64() {
				t.Errorf("unexpected serial %s", serial)
				return
			}
			serials <- serial.Int64()
		})
	}
	pending.Wait()
	close(serials)
	var issued []int64
	for serial := range serials {
		issued = append(issued, serial)
	}
	slices.Sort(issued)
	if len(issued) != count {
		t.Fatalf("issued %d tokens, want %d", len(issued), count)
	}
	for i, serial := range issued {
		if serial != int64(i+1) {
			t.Fatalf("nonunique or unexpected set of serials: %v", issued)
		}
	}
}

func TestTSARespondCancelsWithoutPartialReply(t *testing.T) {
	config := testTSAConfig(testcert.New(t))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	config.NextSerial = func(got context.Context) (*big.Int, error) {
		if got != ctx {
			t.Error("serial callback did not receive request context")
		}
		cancel()
		return big.NewInt(1), nil
	}
	config.Clock = func(context.Context) (time.Time, error) {
		t.Fatal("read clock after cancellation")
		return time.Time{}, nil
	}
	config.OnError = func(context.Context, error) { t.Fatal("reported caller cancellation as an operational error") }
	service, err := timestamp.NewTSA(config)
	if err != nil {
		t.Fatal(err)
	}
	request, err := timestamp.CreateRequest(t.Context(), []byte("data"), timestamp.RequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if raw, err := service.Respond(ctx, request.DER()); raw != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("Respond after cancellation = (%x, %v)", raw, err)
		}
	}
}

func checkTSARejection(t testing.TB, raw []byte, bit int) {
	t.Helper()
	reply, err := timestamp.ParseResponse(t.Context(), raw)
	var rejection *timestamp.ResponseError
	if !errors.As(err, &rejection) || rejection.Status != 2 || !slices.Equal(rejection.FailureBits, []int{bit}) ||
		len(rejection.Text) != 0 || reply == nil || reply.Status() != 2 || len(reply.TokenDER()) != 0 {
		t.Fatalf("invalid timestamp rejection / want bit %d: %x %v", bit, raw, err)
	}
}
