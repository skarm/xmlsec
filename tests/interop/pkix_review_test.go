//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/cryptotest"
	"time"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/internal/historicalproof"
	"github.com/skarm/xmlsec/internal/pkipast"
	"github.com/skarm/xmlsec/internal/testutil"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/internal/x509cert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/pki/ocsphttp"
)

func reviewInputs(t *testing.T) testutil.PKIXVectors {
	t.Helper()
	selected(t, "portable")
	return testutil.ReadPKIXVectors(t, "../..")
}
func reviewTime() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }

func TestCMSReviewSignedData(t *testing.T) {
	v := reviewInputs(t)
	verifier, err := pki.NewVerifier(pki.Config{Roots: [][]byte{v.Get(t, "anchor")}})
	if err != nil {
		t.Fatal(err)
	}
	trust := cms.TrustOptions{Verifier: verifier, VerificationTime: reviewTime()}
	for _, tc := range []struct {
		label string
		ok    bool
	}{
		{"ok", true},
		{"cap-digest", false},
		{"cap-signature", false},
		{"bad-version", false},
		{"digest-set", false},
		{"no-bag", true},
		{"multi", true},
		{"multi-bad", false},
		{"ski", true},
		{"bad-ski-version", false},
		{"bad-serial-version", false},
		{"signer-digest", false},
		{"wrong-content", false},
		{"wrong-digest", false},
		{"multiple-digests", false},
		{"missing-content", false},
		{"unsigned", true},
		{"ec-null", false},
		{"other", true},
		{"time-utc", true},
		{"time-future", true},
		{"time-wrong", false},
		{"cap-no-choice", false},
		{"cap-two-choices", false},
		{"cap-duplicate", false},
		{"cap-values", false},
		{"cap-unsigned", false},
		{"cap-default", true},
		{"ess-unsigned", false},
		{"ess-duplicate", false},
		{"ess-values", false},
		{"both", true},
		{"bad-v1", false},
		{"bad-v2", false},
		{"legacy", true},
		{"chain", true},
		{"unrelated", false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			msg, err := cms.Parse(t.Context(), v.Get(t, "cms-"+tc.label), cms.Limits{})
			certs := [][]byte{v.Get(t, "one")}
			if tc.label == "multi" || tc.label == "multi-bad" {
				certs = append(certs, v.Get(t, "two"))
			}
			opt := cms.VerifyOptions{ExpectedContentType: cms.DataOID(), AllowLegacyESSCertID: true, RequireCertificateBinding: true}
			var result *cms.Result
			if err == nil {
				if msg.SignerCount() != len(certs) {
					t.Fatal("signer count")
				}
				if tc.label == "ok" {
					if len(msg.Certificates()) != 3 {
						t.Fatal("bag")
					}
					if r, e := msg.Verify(t.Context(), nil, opt); e == nil || r != nil {
						t.Fatal("bag supplied trust")
					}
				}
				if tc.label == "legacy" {
					strict := opt
					strict.AllowLegacyESSCertID = false
					if r, e := msg.Verify(t.Context(), certs, strict); e == nil || r != nil {
						t.Fatal("implicit legacy")
					}
				}
				if tc.label == "other" {
					choices := msg.ExtraCertificates()
					if len(choices) != 1 || !bytes.Equal(choices[0].DER, v.Get(t, "other-choice")) {
						t.Fatal("choice")
					}
				}
				if tc.label == "unrelated" {
					if _, e := msg.Verify(t.Context(), certs, opt); e != nil {
						t.Fatal(e)
					}
				}
				result, err = msg.VerifyWithTrust(t.Context(), certs, opt, trust)
			}
			if (err == nil) != tc.ok || (result != nil) != tc.ok {
				t.Fatalf("accepted=%v err=%v", result != nil, err)
			}
			if result != nil {
				if !bytes.Equal(result.Content(), []byte("Independent\x00content")) || len(result.Signers()) != len(certs) {
					t.Fatal("result")
				}
				for _, a := range result.Signers()[0].SignedAttributes() {
					if a.OID.String() == "1.2.3.4" {
						t.Fatal("unauthenticated attribute")
					}
				}
			}
		})
	}
}

func TestPKIXReviewCertificates(t *testing.T) {
	v := reviewInputs(t)
	for _, name := range []string{"v1", "v2", "uids", "v1-extensions", "v2-extensions", "v1-uids"} {
		t.Run(name, func(t *testing.T) {
			c, err := x509cert.ParseDefault(v.Get(t, name))
			if strings.Contains(name, "-") {
				if c != nil || err == nil {
					t.Fatal("version mismatch accepted")
				}
				return
			}
			issuer, e := x509.ParseCertificate(v.Get(t, "anchor"))
			if e != nil || err != nil || c.CheckSignatureFrom(issuer) != nil {
				t.Fatal(e, err)
			}
			if name == "v1" && c.Version != 1 || name == "v2" && c.Version != 2 || name == "uids" && c.Version != 3 {
				t.Fatal(c.Version)
			}
		})
	}
	for _, cases := range []struct {
		ok     bool
		labels string
	}{
		{true, "one uids empty-san dns mail uri ian directory aia sia fresh unknown intl intl-utf8 limit-label"},
		{false, "changed-body bad-outer bad-inner zero large wrong-issuer bad-utc bad-general empty bad-public duplicate-extension aki-critical ski-critical dns-invalid mail-invalid uri-invalid ian-invalid directory-invalid aia-invalid sia-invalid fresh-invalid unknown-invalid intl-wrong intl-other empty-label hyphen end-hyphen long-label bad-domain bad-uri"},
	} {
		for _, label := range strings.Fields(cases.labels) {
			t.Run("path-"+label, func(t *testing.T) {
				root := "anchor"
				if strings.HasPrefix(label, "intl") {
					root = "intl-root"
				}
				anchor := v.Get(t, root)
				verifier, err := pki.NewVerifier(pki.Config{Roots: [][]byte{anchor}})
				if err != nil {
					t.Fatal(err)
				}
				leaf := v.Get(t, label)
				result, _, err := verifier.Verify(t.Context(), leaf, reviewTime(), pki.Evidence{})
				if (result != nil) != cases.ok || (err == nil) != cases.ok {
					t.Fatal(err)
				}
				if result != nil {
					chain := result.ChainDER()
					if len(chain) != 2 || !bytes.Equal(chain[0], leaf) || !bytes.Equal(chain[1], anchor) {
						t.Fatal("signed DER changed")
					}
				}
			})
		}
	}
}

func TestPKIXReviewCRL(t *testing.T) {
	v := reviewInputs(t)
	verifier, err := pki.NewVerifier(pki.Config{Roots: [][]byte{v.Get(t, "anchor")}, Revocation: pki.RequireCRL})
	if err != nil {
		t.Fatal(err)
	}
	for _, cases := range []struct {
		ok     bool
		labels string
	}{
		{true, "good ian aia optional entry-optional"},
		{false, "changed outer inner future wrong-aki ian-bad aia-bad fresh-bad critical entry-critical revoked absent"},
	} {
		for _, label := range strings.Fields(cases.labels) {
			t.Run(label, func(t *testing.T) {
				var input pki.Evidence
				if label != "absent" {
					input.CRLs = [][]byte{v.Get(t, "crl-"+label)}
				}
				result, report, err := verifier.Verify(t.Context(), v.Get(t, "one"), reviewTime(), input)
				if (result != nil) != cases.ok || (err == nil) != cases.ok {
					t.Fatal(err)
				}
				if label == "revoked" {
					facts := report.Evidence()
					if !errors.Is(err, pki.ErrRevoked) || len(facts) != 1 || !facts[0].InvalidityDate().Equal(reviewTime().Add(-3*time.Hour)) || !facts[0].RevokedAt().Equal(reviewTime().Add(-2*time.Hour)) {
						t.Fatal("revocation facts", err)
					}
				}
			})
		}
	}
}

func TestPKIXReviewPolicy(t *testing.T) {
	v := reviewInputs(t)
	fixture := newInteropFixture(t)
	dir := t.TempDir()
	file := func(label string) string {
		return write(t, filepath.Join(dir, label+".pem"), pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: v.Get(t, label)}))
	}
	root := file("anchor")
	id, _ := x509.ParseOID("1.2.3.4")
	for _, tc := range []struct {
		issuer, leaf string
		explicit, ok bool
	}{
		{"permissive", "none", false, true},
		{"permissive", "none", true, false},
		{"explicit", "none", false, false},
		{"explicit", "policy", true, true},
		{"permissive", "any", true, true},
		{"inhibit", "any", true, false},
		{"inhibit", "policy", true, true},
		{"cross", "cross-leaf", false, true},
		{"same-subject", "cross-leaf", false, false},
	} {
		t.Run(tc.issuer+"-"+tc.leaf, func(t *testing.T) {
			args := []string{"verify", "-show_chain", "-attime", strconv.FormatInt(reviewTime().Unix(), 10), "-policy_check", "-policy", id.String(), "-CAfile", root, "-untrusted", file(tc.issuer)}
			if tc.explicit {
				args = append(args, "-explicit_policy")
			}
			out, _ := command(t, fixture, tc.ok, nil, "openssl", append(args, file(tc.leaf))...)
			issuer, leaf := v.Get(t, tc.issuer), v.Get(t, tc.leaf)
			verifier, err := pki.NewVerifier(pki.Config{Roots: [][]byte{v.Get(t, "anchor")}, Intermediates: [][]byte{issuer}, PathPolicy: pki.PathPolicy{InitialSet: []x509.OID{id}, RequireExplicitPolicy: tc.explicit}})
			if err != nil {
				t.Fatal(err)
			}
			result, _, err := verifier.Verify(t.Context(), leaf, reviewTime(), pki.Evidence{})
			if (err == nil) != tc.ok || (result != nil) != tc.ok {
				t.Fatal(err)
			}
			if result == nil {
				return
			}
			chain := result.ChainDER()
			if !bytes.Contains(out, []byte("depth=2")) || len(chain) != 3 || !bytes.Equal(chain[0], leaf) || !bytes.Equal(chain[1], issuer) || !bytes.Equal(chain[2], v.Get(t, "anchor")) {
				t.Fatal(string(out))
			}
			if tc.explicit && (len(result.CertificatePolicies()) != 1 || !result.CertificatePolicies()[0].Equal(id)) {
				t.Fatal("policy output")
			}
		})
	}
}

func TestPKIXReviewDelta(t *testing.T) {
	v := reviewInputs(t)
	for _, tc := range []struct{ leaf, base string }{{"one", "crl-fresh"}, {"fresh", "crl-good"}} {
		for _, option := range []string{"missing", "delta", "disabled"} {
			t.Run(tc.leaf+"-"+option, func(t *testing.T) {
				cfg := pki.Config{Roots: [][]byte{v.Get(t, "anchor")}, Revocation: pki.RequireCRL, CRL: pki.CRLOptions{DisableDeltaCRLs: option == "disabled"}}
				verifier, err := pki.NewVerifier(cfg)
				if err != nil {
					t.Fatal(err)
				}
				input := pki.Evidence{CRLs: [][]byte{v.Get(t, tc.base)}}
				if option == "delta" {
					input.CRLs = append(input.CRLs, v.Get(t, "delta"))
				}
				result, _, err := verifier.Verify(t.Context(), v.Get(t, tc.leaf), reviewTime(), input)
				if option == "missing" {
					if result != nil || !errors.Is(err, pki.ErrUnavailable) {
						t.Fatal(err)
					}
				} else if result == nil || err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestOCSPReviewStatus(t *testing.T) {
	v := reviewInputs(t)
	targets := []pki.OCSPTarget{{CertificateDER: v.Get(t, "one"), IssuerDER: v.Get(t, "anchor")}}
	request, err := pki.CreateOCSPRequestMessage(t.Context(), targets, pki.OCSPRequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := pki.ParseOCSPRequestMessage(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{1, 2, 3, 5, 6} {
		raw := v.Get(t, "status-"+strconv.Itoa(code))
		encoded, err := pki.MarshalOCSPError(pki.OCSPResponseError(code))
		if err != nil || !bytes.Equal(encoded, raw) {
			t.Fatal(code, err)
		}
		results, err := pki.VerifyOCSPBatch(t.Context(), msg, raw, targets, reviewTime(), pki.OCSPBatchVerifyOptions{})
		var status pki.OCSPResponseError
		if results != nil || !errors.As(err, &status) || int(status) != code {
			t.Fatal(code, err)
		}
	}
	reserved := v.Get(t, "status-3")
	reserved[len(reserved)-1] = 4
	for _, raw := range [][]byte{v.Get(t, "status-0"), v.Get(t, "status-with-body"), reserved} {
		results, err := pki.VerifyOCSPBatch(t.Context(), msg, raw, targets, reviewTime(), pki.OCSPBatchVerifyOptions{})
		var status pki.OCSPResponseError
		if results != nil || err == nil || errors.As(err, &status) {
			t.Fatal(err)
		}
	}
}

func TestOCSPReviewCutoff(t *testing.T) {
	v := reviewInputs(t)
	at := reviewTime().Add(time.Hour)
	leaf := v.Get(t, "expired")
	root := v.Get(t, "anchor")
	for _, label := range []string{"before", "equal", "after"} {
		t.Run(label, func(t *testing.T) {
			raw := v.Get(t, "cutoff-"+label)
			cfg := pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{root}, Revocation: pki.RequireOCSP}}
			session, err := pki.NewHistoricalSession(t.Context(), cfg, at, pki.Evidence{OCSPResponses: [][]byte{raw}})
			if err != nil {
				t.Fatal(err)
			}
			source := sha256.Sum256([]byte("independent archive"))
			proofs, err := historicalproof.New(t.Context(), at, []historicalproof.Fact{
				{Digest: sha256.Sum256(leaf), Source: source, Kind: "certificate", At: at},
				{Digest: sha256.Sum256(raw), Source: source, Kind: "ocsp", At: at},
			})
			if err != nil {
				t.Fatal(err)
			}
			result, _, err := pkipast.Validate(t.Context(), session, leaf, proofs)
			ok := label != "after"
			if (result != nil) != ok || (err == nil) != ok || ok && !result.ValidationTime().Equal(at) {
				t.Fatal(err)
			}
		})
	}
}

func TestOCSPReviewMalformed(t *testing.T) {
	v := reviewInputs(t)
	chain := testcert.New(t)
	calls := 0
	h, err := ocsphttp.NewResponder(ocsphttp.ResponderConfig{
		Profile: pki.OCSPRFC6960, Signer: chain.RootKey, ResponderCertificateDER: chain.Root.Raw, Now: testcert.Now,
		StatusSource: func(context.Context, pki.OCSPCertID) (pki.OCSPResponseEntry, error) {
			calls++
			return pki.OCSPResponseEntry{}, pki.OCSPUnauthorized
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 129, 32} {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", bytes.NewReader(v.Get(t, "req-"+strconv.Itoa(n))))
		request.Header.Set("Content-Type", "application/ocsp-request")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, request)
		want := "status-1"
		if n == 32 {
			want = "status-6"
		}
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), v.Get(t, want)) {
			t.Fatal(n, rec.Code, rec.Body.Bytes())
		}
	}
	if calls != 1 {
		t.Fatal(calls)
	}
}

// Compare with the standard library's cryptographic byte stream. The test
// override is reset by testing on return. Real requests are independently
// decoded by TestOCSPGeneratedNonceOpenSSL without the override.
func TestOCSPReviewRandomSource(t *testing.T) {
	v := reviewInputs(t)
	targets := []pki.OCSPTarget{{CertificateDER: v.Get(t, "one"), IssuerDER: v.Get(t, "anchor")}}
	for _, n := range []int{32, 64, 128} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			const seed = 13579
			cryptotest.SetGlobalRandom(t, seed)
			want := make([]byte, n*2)
			if _, err := rand.Read(want); err != nil {
				t.Fatal(err)
			}
			cryptotest.SetGlobalRandom(t, seed)
			for _, expected := range [][]byte{want[:n], want[n:]} {
				raw, err := pki.CreateOCSPRequestMessage(t.Context(), targets, pki.OCSPRequestOptions{NonceSize: n})
				if err != nil {
					t.Fatal(err)
				}
				msg, err := pki.ParseOCSPRequestMessage(raw)
				if err != nil || !bytes.Equal(msg.Nonce(), expected) {
					t.Fatal("nonce differs from crypto/rand stream", err)
				}
			}
		})
	}
}

func TestCMSReviewOpenSSL(t *testing.T) {
	v := reviewInputs(t)
	fixture := newInteropFixture(t)
	root := write(t, filepath.Join(t.TempDir(), "anchor.pem"), pem.EncodeToMemory(&pem.Block{Type: certificatePEMType, Bytes: v.Get(t, "anchor")}))
	for _, tc := range []struct {
		ok     bool
		labels string
	}{
		{true, "ok multi ski other unsigned time-utc time-future both legacy chain cap-default"},
		{false, "bad-v1 bad-v2 unrelated ess-unsigned ess-duplicate ess-values multi-bad wrong-digest missing-content multiple-digests digest-set signer-digest"},
	} {
		for _, label := range strings.Fields(tc.labels) {
			t.Run(label, func(t *testing.T) {
				out, _ := command(t, fixture, tc.ok, v.Get(t, "cms-"+label), "openssl", "cms", "-verify", "-binary", "-inform", "DER", "-cades", "-purpose", "any", "-CAfile", root, "-attime", strconv.FormatInt(reviewTime().Unix(), 10))
				if tc.ok && !bytes.Equal(out, []byte("Independent\x00content")) {
					t.Fatal("OpenSSL content mismatch")
				}
			})
		}
	}
}

func TestPKIXReviewOpenSSL(t *testing.T) {
	v := reviewInputs(t)
	fixture := newInteropFixture(t)
	dir := t.TempDir()
	file := func(label, kind string) string {
		return write(t, filepath.Join(dir, label+".pem"), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: v.Get(t, label)}))
	}
	root := file("anchor", certificatePEMType)
	target := file("one", certificatePEMType)
	for _, tc := range []struct{ label, marker string }{
		{"uids", "Issuer Unique ID"},
		{"uids", "Subject Unique ID"},
		{"one", "2051 GMT"},
		{"one", "2025 GMT"},
		{"one", "Subject Key Identifier"},
		{"one", "Authority Key Identifier"},
		{"directory", "Subject Directory Attributes"},
		{"aia", "CA Issuers - URI:"},
		{"sia", "CA Repository - URI:"},
		{"ian", "Issuer Alternative Name"},
		{"mail", "User@xn--bcher-kva.example"},
		{"dns", "DNS:xn--bcher-kva.example"},
		{"uri", "URI:https://xn--bcher-kva.example/ca"},
		{"fresh", "Freshest CRL"},
		{"v1", "Version: 1"},
		{"v2", "Version: 2"},
	} {
		out, _ := command(t, fixture, true, v.Get(t, tc.label), "openssl", "x509", "-inform", "DER", "-text", "-noout")
		if !bytes.Contains(out, []byte(tc.marker)) {
			t.Fatal(tc.label, tc.marker)
		}
	}
	for _, label := range []string{"v1-ca", "v2-ca", "v3-no-usage"} {
		_, diagnostics := command(t, fixture, true, v.Get(t, "crl-good"), "openssl", "crl", "-inform", "DER", "-noout", "-verify", "-CAfile", file(label, certificatePEMType))
		if !bytes.Contains(diagnostics, []byte("verify OK")) {
			t.Fatal(label, string(diagnostics))
		}
	}
	for _, tc := range []struct{ label, reason string }{
		{"good", ""},
		{"future", "CRL is not yet valid"},
		{"wrong-aki", "unable to get certificate CRL"},
		{"critical", "unhandled critical CRL extension"},
		{"entry-critical", "unhandled critical CRL extension"},
		{"revoked", "certificate revoked"},
	} {
		path := file("crl-"+tc.label, "X509 CRL")
		_, stderr := command(t, fixture, tc.reason == "", nil, "openssl", "verify", "-attime", strconv.FormatInt(reviewTime().Unix(), 10), "-CAfile", root, "-crl_check", "-CRLfile", path, target)
		if !strings.Contains(string(stderr), tc.reason) {
			t.Fatal(tc.label, string(stderr))
		}
	}
	for _, tc := range []struct{ label, marker string }{{"ian", "Issuer Alternative Name"}, {"aia", "CA Issuers - URI:"}, {"fresh", "Freshest CRL"}, {"revoked", "Invalidity Date"}, {"delta", "Delta CRL Indicator"}} {
		label := "crl-" + tc.label
		if tc.label == "delta" {
			label = tc.label
		}
		out, _ := command(t, fixture, true, v.Get(t, label), "openssl", "crl", "-inform", "DER", "-noout", "-text", "-verify", "-CAfile", root)
		if !bytes.Contains(out, []byte(tc.marker)) {
			t.Fatal(label, tc.marker)
		}
	}
	for _, label := range []string{"before", "equal", "after"} {
		path := write(t, filepath.Join(dir, label+".der"), v.Get(t, "cutoff-"+label))
		out, _ := command(t, fixture, true, nil, "openssl", "ocsp", "-respin", path, "-CAfile", root, "-verify_other", root, "-attime", strconv.FormatInt(reviewTime().Add(time.Hour).Unix(), 10), "-no_nonce", "-resp_text")
		if !bytes.Contains(out, []byte("Archive Cutoff")) {
			t.Fatal(label)
		}
	}
}
