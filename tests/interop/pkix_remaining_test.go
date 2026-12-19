//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/pki"
)

func TestOCSPIndependentResponses(t *testing.T) {
	v := reviewInputs(t)
	root, leaf := v.Get(t, "anchor"), v.Get(t, "one")
	for _, label := range strings.Fields("good by-key wrong-key wrong-name wrong-hash wrong-serial unknown revoked never duplicate future stale future-produced reference critical single-critical bad-signature local delegated check legacy-rsa legacy-dsa") {
		t.Run(label, func(t *testing.T) {
			raw := v.Get(t, "ocsp-"+label)
			verify := func(opts pki.OCSPOptions, want bool) pki.OCSPReport {
				t.Helper()
				r, report, err := pki.VerifyOCSP(t.Context(), raw, leaf, root, reviewTime(), opts)
				if (err == nil) != want || (r != nil) != want || want && (report.Status != pki.OCSPGood || report.Signature != pki.Valid) {
					t.Fatalf("want %v, got %+v: %v", want, report, err)
				}
				return report
			}
			var opts pki.OCSPOptions
			switch label {
			case "good", "by-key", "delegated":
				verify(opts, true)
			case "local", "legacy-rsa", "legacy-dsa":
				verify(opts, false)
				cert := label
				if label == "local" {
					cert = "two"
				}
				opts.Authorities = []pki.OCSPAuthority{{IssuerCertificateDER: root, ResponderCertificateDER: v.Get(t, cert)}}
				if label != "local" {
					verify(opts, false)
					opts.AllowLegacySHA1Signatures = true
				}
				verify(opts, true)
			case "check":
				verify(opts, false)
				opts.ResponderCRLs = [][]byte{v.Get(t, "crl-good")}
				verify(opts, true)
			case "reference":
				report := verify(opts, true)
				if !report.HasCRLReference || report.CRLReference.Number != "10" || report.CRLReference.URL != "https://ca.example/list" || report.CRLReference.Time.Unix() != reviewTime().Unix()-3600 {
					t.Fatal(report)
				}
			case "never", "revoked", "unknown":
				report := verify(opts, false)
				want := pki.OCSPRevoked
				if label == "unknown" {
					want = pki.OCSPUnknown
				}
				if report.Status != want || report.NeverIssued != (label == "never") || report.Signature != pki.Valid {
					t.Fatal(report)
				}
			default:
				verify(opts, false)
			}
		})
	}
}

func TestOCSPIndependentRequests(t *testing.T) {
	v := reviewInputs(t)
	for _, label := range []string{"unsupported", "bad-locator", "critical"} {
		if r, err := pki.ParseOCSPRequestMessage(v.Get(t, "request-"+label)); err == nil || r != nil {
			t.Fatal(label)
		}
	}
	r, err := pki.ParseOCSPRequestMessage(v.Get(t, "request-negotiation"))
	if err != nil {
		t.Fatal(err)
	}
	name, aia := r.ServiceLocator(0)
	root, err := x509.ParseCertificate(v.Get(t, "anchor"))
	if err != nil || !bytes.Equal(root.RawSubject, name) || !bytes.Contains(aia, []byte("xn--bcher-kva.example/ca")) {
		t.Fatal(err)
	}
	types := r.AcceptableResponses()
	prefs := r.PreferredSignatures()
	if len(types) != 1 || types[0].String() != "1.3.6.1.5.5.7.48.1.1" || len(prefs) != 2 || prefs[0][len(prefs[0])-1] != 3 || prefs[1][len(prefs[1])-1] != 2 {
		t.Fatal(types, prefs)
	}
}

func TestCMSIndependentEvidence(t *testing.T) {
	v := reviewInputs(t)
	for _, label := range strings.Fields("ess-serial ess-mismatch policy policy-mismatch extended attribute-v1 attribute-v2 embedded-crl embedded-revoked embedded-ocsp embedded-other") {
		t.Run(label, func(t *testing.T) {
			msg, err := cms.Parse(t.Context(), v.Get(t, "cms-"+label), cms.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			cert := v.Get(t, "one")
			cfg := pki.Config{Roots: [][]byte{v.Get(t, "anchor")}}
			opt := cms.VerifyOptions{ExpectedContentType: cms.DataOID(), RequireCertificateBinding: true}
			trust := cms.TrustOptions{VerificationTime: reviewTime(), RequireESSPolicies: true}
			switch label {
			case "policy", "policy-mismatch":
				cert = v.Get(t, "leaf-"+label)
			case "extended", "attribute-v1", "attribute-v2":
				bag := msg.ExtraCertificates()
				if len(bag) != 1 || !bytes.Equal(bag[0].DER, v.Get(t, label)) {
					t.Fatal("wrong choice")
				}
			case "embedded-crl", "embedded-revoked":
				cfg.Revocation = pki.RequireCRL
			case "embedded-ocsp", "embedded-other":
				cfg.Revocation = pki.RequireOCSP
			}
			verify := func(ok bool) {
				t.Helper()
				trust.Verifier, err = pki.NewVerifier(cfg)
				if err != nil {
					t.Fatal(err)
				}
				r, e := msg.VerifyWithTrust(t.Context(), [][]byte{cert}, opt, trust)
				if (e == nil) != ok || (r != nil) != ok {
					t.Fatalf("want %v, got %v", ok, e)
				}
				if ok && cfg.Revocation != pki.NoRevocation && len(r.Evidence()) == 0 {
					t.Fatal("missing authenticated evidence")
				}
			}
			if strings.HasPrefix(label, "embedded") {
				verify(false)
				trust.UseEmbeddedRevocation = true
			}
			verify(label != "ess-mismatch" && label != "policy-mismatch" && label != "embedded-revoked" && label != "embedded-other")
			if label == "embedded-other" {
				trust.DecodeRevocation = func(_ context.Context, b cms.BagChoice) (pki.RevocationMode, []byte, error) {
					if b.Format.String() != "1.2.3.4" || !bytes.HasSuffix(b.DER, v.Get(t, "ocsp-good")) {
						return "", nil, cms.ErrSyntax
					}
					return pki.RequireOCSP, v.Get(t, "ocsp-good"), nil
				}
				verify(true)
			}
			if label == "policy" {
				called := false
				cfg.PathPolicy.CheckQualifier = func(_ context.Context, q pki.PolicyQualifier) error {
					called = true
					if q.Policy.String() != "1.2.3.4" || q.Identifier.String() != "1.3.6.1.5.5.7.2.1" || !bytes.HasSuffix(q.ValueDER, []byte("https://ca.example/policy")) {
						t.Fatal(q)
					}
					return pki.ErrPolicy
				}
				verify(false)
				if !called {
					t.Fatal("missing qualifier")
				}
			}
		})
	}
}

func TestCMSIndependentBER(t *testing.T) {
	v := reviewInputs(t)
	split := func(raw []byte) [][]byte {
		var parent asn1.RawValue
		if rest, err := asn1.Unmarshal(raw, &parent); err != nil || len(rest) != 0 {
			t.Fatal(err)
		}
		var result [][]byte
		for b := parent.Bytes; len(b) > 0; {
			var value asn1.RawValue
			var err error
			b, err = asn1.Unmarshal(b, &value)
			if err != nil {
				t.Fatal(err)
			}
			result = append(result, value.FullBytes)
		}
		return result
	}
	indefinite := func(tag byte, parts ...[]byte) []byte {
		return bytes.Join([][]byte{{tag, 128}, bytes.Join(parts, nil), {0, 0}}, nil)
	}
	original := v.Get(t, "cms-ok")
	for _, bad := range []bool{false, true} {
		ci := split(original)
		body := split(split(ci[1])[0])
		body[1] = indefinite(0x31, split(body[1])...)
		body[3] = indefinite(0xa0, split(body[3])...)
		signer := split(split(body[4])[0])
		if bad {
			signer[3] = indefinite(0xa0, split(signer[3])...)
		}
		signer[5] = indefinite(0x24, signer[5])
		body[4] = indefinite(0x31, indefinite(0x30, signer...))
		raw := indefinite(0x30, ci[0], indefinite(0xa0, indefinite(0x30, body...)))
		msg, err := cms.ParseBER(t.Context(), raw, cms.Limits{})
		if bad {
			if msg != nil || !errors.Is(err, cms.ErrSyntax) {
				t.Fatal("signed attributes repaired", err)
			}
			continue
		}
		if err != nil || !bytes.Equal(msg.DER(), original) {
			t.Fatal("normalization", err)
		}
		if _, err := msg.Verify(t.Context(), [][]byte{v.Get(t, "one")}, cms.VerifyOptions{ExpectedContentType: cms.DataOID()}); err != nil {
			t.Fatal(err)
		}
		if m, e := cms.ParseBER(t.Context(), raw, cms.Limits{MaxBytes: len(raw) - 1}); m != nil || !errors.Is(e, cms.ErrPolicy) {
			t.Fatal(e)
		}
	}
}

func TestOCSPHistoricalSignaturePolicy(t *testing.T) {
	v := reviewInputs(t)
	root, leaf := v.Get(t, "anchor"), v.Get(t, "one")
	for _, label := range []string{"legacy-rsa", "legacy-dsa"} {
		t.Run(label, func(t *testing.T) {
			cfg := pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{root}, Revocation: pki.RequireOCSP, OCSPAuthorities: []pki.OCSPAuthority{{IssuerCertificateDER: root, ResponderCertificateDER: v.Get(t, label)}}}}
			e := pki.Evidence{OCSPResponses: [][]byte{v.Get(t, "ocsp-"+label)}}
			for _, enabled := range []bool{false, true} {
				cfg.AllowLegacyOCSPSHA1Signatures = enabled
				s, err := pki.NewHistoricalSession(t.Context(), cfg, reviewTime(), e)
				if !enabled && label == "legacy-dsa" && errors.Is(err, pki.ErrPolicy) {
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				paths, err := s.Paths(t.Context(), leaf)
				if err != nil || len(paths) != 1 {
					t.Fatal(err)
				}
				facts, err := s.AuthenticateEvidence(t.Context(), paths[0])
				if err != nil || enabled != (len(facts) == 1) {
					t.Fatalf("enabled %t: %d facts, %v", enabled, len(facts), err)
				}
				if result, _, err := s.VerifyCurrent(t.Context(), leaf); err == nil || result != nil {
					t.Fatal("archival signature accepted for current time")
				}
			}
		})
	}
}
