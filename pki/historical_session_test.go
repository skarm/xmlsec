package pki_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/internal/historicalproof"
	"github.com/skarm/xmlsec/internal/pkipast"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

func TestHistoricalExpiredTargetAuthentication(t *testing.T) {
	c := makeChain(t)
	now := verificationTime().Add(3 * time.Hour)
	raw := makeCRL(t, c, false, nil)
	current, err := pki.NewVerifier(pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireCRL})
	if err != nil {
		t.Fatal(err)
	}
	if result, _, err := current.Verify(t.Context(), c.leaf.Raw, now, pki.Evidence{CRLs: [][]byte{raw}}); result != nil || !errors.Is(err, pki.ErrCertificate) {
		t.Fatal(result != nil, err)
	}
	session, err := current.NewHistoricalSession(t.Context(), pki.HistoricalOptions{}, now, pki.Evidence{CRLs: [][]byte{raw}})
	if err != nil {
		t.Fatal(err)
	}
	paths, err := session.Paths(t.Context(), c.leaf.Raw)
	if err != nil || len(paths) != 1 {
		t.Fatal(len(paths), err)
	}
	checked, err := session.CheckPath(t.Context(), paths[0])
	if err != nil || checked == nil || checked.Model() != pki.ShellModel || !checked.ReferenceTime().Equal(c.leaf.NotBefore) {
		t.Fatal(checked != nil, err)
	}
	claims, err := session.AuthenticateEvidence(t.Context(), paths[0])
	if err != nil || len(claims) != 1 {
		t.Fatal(len(claims), err)
	}
	claim := claims[0]
	if claim.AuthenticationStatus() != pki.Valid || !bytes.Equal(claim.DER(), raw) || !claim.ValidationTime().Equal(verificationTime().Add(-time.Minute)) || claim.SignerAuthority() != "issuer" {
		t.Fatal("unbound historical assertion")
	}
	chain := claim.SignerChainDER()
	if len(chain) != 1 || !bytes.Equal(chain[0], c.root.Raw) {
		t.Fatal("wrong signer path")
	}
	clear(chain[0])
	if !bytes.Equal(claim.SignerChainDER()[0], c.root.Raw) {
		t.Fatal("mutable signer path")
	}
	clear(raw)
	if len(claim.DER()) == 0 || bytes.Equal(claim.DER(), raw) {
		t.Fatal("session retained mutable evidence")
	}
	foreign, err := current.NewHistoricalSession(t.Context(), pki.HistoricalOptions{}, now, pki.Evidence{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := foreign.CheckPath(t.Context(), paths[0]); !errors.Is(err, pki.ErrPolicy) {
		t.Fatal("foreign path accepted", err)
	}
}

// A completed operation must publish its value. An observed cancellation must
// suppress it, including when a session already has the requested path cached.
func checkHistoricalCancellation(t *testing.T, operation func(context.Context) (bool, error)) {
	t.Helper()

	for checkpoint := int32(1); checkpoint <= 256; checkpoint++ {
		parent, cancel := context.WithCancel(t.Context())
		ctx := &ocspCancelAtCheckContext{Context: parent, cancel: cancel}
		ctx.remaining.Store(checkpoint)
		published, err := operation(ctx)
		canceled := parent.Err() != nil
		cancel()
		if canceled {
			if published || !errors.Is(err, context.Canceled) {
				t.Fatalf("checkpoint %d: published=%t, err=%v", checkpoint, published, err)
			}
			continue
		}
		if checkpoint == 1 || !published || err != nil {
			t.Fatalf("control at checkpoint %d: published=%t, err=%v", checkpoint, published, err)
		}
		return
	}
	t.Fatal("no successful control")
}

func TestHistoricalPathCancellation(t *testing.T) {
	c := makeChain(t)
	session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}}}, verificationTime(), pki.Evidence{})
	if err != nil {
		t.Fatal(err)
	}
	paths, err := session.Paths(t.Context(), c.leaf.Raw)
	if err != nil || len(paths) != 1 {
		t.Fatal(len(paths), err)
	}
	t.Run("cached paths", func(t *testing.T) {
		checkHistoricalCancellation(t, func(ctx context.Context) (bool, error) {
			result, err := session.Paths(ctx, c.leaf.Raw)
			return result != nil, err
		})
	})
	t.Run("assessment", func(t *testing.T) {
		if _, err := session.CheckPath(t.Context(), paths[0]); err != nil {
			t.Fatal(err)
		}
		checkHistoricalCancellation(t, func(ctx context.Context) (bool, error) {
			result, err := session.CheckPath(ctx, paths[0])
			return result != nil, err
		})
	})
}

func TestHistoricalCertificateTimeSliding(t *testing.T) {
	c := makeChain(t)
	now := verificationTime().Add(3 * time.Hour)
	raw := makeCRL(t, c, false, nil)
	input := pki.Evidence{CRLs: [][]byte{raw}}
	options := pki.HistoricalOptions{}
	config := pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireCRL}, HistoricalOptions: options}
	for _, test := range []struct {
		name    string
		objects [][]byte
		roles   []string
		proofAt time.Time
		pass    bool
	}{
		{"old authenticated data", [][]byte{c.leaf.Raw, raw}, []string{"certificate", "crl"}, verificationTime(), true},
		{"proof at control inclusive", [][]byte{c.leaf.Raw, raw}, []string{"certificate", "crl"}, now, true},
		{"missing certificate proof", [][]byte{raw}, []string{"crl"}, verificationTime(), false},
		{"missing CRL proof", [][]byte{c.leaf.Raw}, []string{"certificate"}, verificationTime(), false},
		{"wrong CRL role", [][]byte{c.leaf.Raw, raw}, []string{"certificate", "data"}, verificationTime(), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			session, err := pki.NewHistoricalSession(t.Context(), config, now, input)
			if err != nil {
				t.Fatal(err)
			}
			proofs := p7Proofs(t, now, test.objects, test.roles, test.proofAt)
			result, report, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, proofs)
			if !test.pass {
				// Verification reports retain diagnostics on failure.
				//noinspection GoDfaErrorMayBeNotNil
				if result != nil || !errors.Is(err, pki.ErrUnavailable) || report.SubIndication() != "NO_POE" {
					t.Fatal(result != nil, report.SubIndication(), err)
				}
				return
			}
			bound := verificationTime().Add(-time.Minute)
			if err != nil || result == nil || !result.ValidationTime().Equal(bound) {
				t.Fatal(result != nil, err)
			}
			steps := report.Transitions()
			if len(steps) != 1 || steps[0].Reason != "freshness" || !steps[0].Before.Equal(now) || !steps[0].After.Equal(bound) {
				t.Fatal(steps)
			}
			steps[0].Reason = "forged"
			if report.Transitions()[0].Reason != "freshness" {
				t.Fatal("mutable transitions")
			}
			if len(result.Evidence()) != 1 || !bytes.Equal(result.Path().ChainDER()[0], c.leaf.Raw) {
				t.Fatal("lost process source/path")
			}
		})
	}
	session, err := pki.NewHistoricalSession(t.Context(), config, now, input)
	if err != nil {
		t.Fatal(err)
	}
	if result, _, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, &historicalproof.Set{}); result != nil || !errors.Is(err, pki.ErrPolicy) {
		t.Fatal(result != nil, err)
	}
	different := p7Proofs(t, now.Add(time.Second), [][]byte{c.leaf.Raw, raw}, []string{"certificate", "crl"}, verificationTime())
	if result, _, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, different); result != nil || !errors.Is(err, pki.ErrPolicy) {
		t.Fatal("cross-operation proof", result != nil, err)
	}
}

func TestHistoricalRevocationAndFreshnessBoundaries(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	config := pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireCRL}
	for _, test := range []struct {
		name      string
		issued    time.Time
		next      time.Time
		model     pki.ValidityModel
		reason    int
		freshness *time.Duration
		want      time.Time
		pass      bool
	}{
		{"issued strictly before", now.Add(-time.Minute), now.Add(time.Minute), pki.ShellModel, -1, nil, now, true},
		{"issued exactly at control", now, now.Add(time.Minute), pki.ShellModel, -1, nil, time.Time{}, false},
		{"missing next update", now.Add(-time.Minute), time.Time{}, pki.ShellModel, -1, nil, now.Add(-time.Minute), true},
		{"shell revocation", now.Add(-time.Minute), now.Add(time.Minute), pki.ShellModel, 3, nil, now.Add(-2 * time.Minute), true},
		{"chain noncompromise", now.Add(-time.Minute), now.Add(time.Minute), pki.ChainModel, 3, nil, now, true},
		{"chain key compromise", now.Add(-time.Minute), now.Add(time.Minute), pki.ChainModel, 1, nil, now.Add(-2 * time.Minute), true},
		{"chain unknown reason", now.Add(-time.Minute), now.Add(time.Minute), pki.ChainModel, 0, nil, now.Add(-2 * time.Minute), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var entries []x509.RevocationListEntry
			if test.reason >= 0 {
				entries = []x509.RevocationListEntry{{SerialNumber: c.leaf.SerialNumber, RevocationTime: now.Add(-2 * time.Minute), ReasonCode: test.reason}}
			}
			next := test.next
			if next.IsZero() {
				next = now.Add(time.Minute)
			}
			raw := p6CRL(t, c, 1, test.issued, next, -1, nil, entries)
			if test.next.IsZero() {
				raw = p6TransformCRL(t, raw, c, func(fields []asn1.RawValue) [][]byte {
					parts := make([][]byte, 0, len(fields))
					for index, field := range fields {
						if index != 4 {
							parts = append(parts, field.FullBytes)
						}
					}
					return parts
				})
			}
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: config, Model: test.model, RevocationFreshness: test.freshness}, now, pki.Evidence{CRLs: [][]byte{raw}})
			if err != nil {
				t.Fatal(err)
			}
			proofs := p7Proofs(t, now, [][]byte{c.leaf.Raw, raw}, []string{"certificate", "crl"}, now)
			result, _, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, proofs)
			if test.pass {
				if err != nil || result == nil || !result.ValidationTime().Equal(test.want) {
					t.Fatal(result != nil, err)
				}
			} else if result != nil || !errors.Is(err, pki.ErrUnavailable) {
				t.Fatal(result != nil, err)
			}
		})
	}
}

func TestHistoricalCurrentPolicy(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	raw := makeCRL(t, c, false, nil)
	zero, minute, two := time.Duration(0), time.Minute, 2*time.Minute
	digest := sha256.Sum256(c.root.Raw)
	root := hex.EncodeToString(digest[:])
	for _, tc := range []struct {
		name    string
		options pki.HistoricalOptions
		sub     string
	}{
		{"implicit interval", pki.HistoricalOptions{}, ""},
		{"explicit zero", pki.HistoricalOptions{RevocationFreshness: &zero}, "TRY_LATER"},
		{"strict freshness equality", pki.HistoricalOptions{RevocationFreshness: &minute}, "TRY_LATER"},
		{"configured fresh", pki.HistoricalOptions{RevocationFreshness: &two}, ""},
		{"anchor sunset at now", pki.HistoricalOptions{TrustAnchorSunsets: map[string]time.Time{root: now}}, "NO_CERTIFICATE_CHAIN_FOUND_NO_POE"},
		{"anchor future sunset", pki.HistoricalOptions{TrustAnchorSunsets: map[string]time.Time{root: now.Add(time.Second)}}, ""},
		{"signature cutoff at now", pki.HistoricalOptions{CryptoConstraints: []pki.CryptoConstraint{{SignatureAlgorithm: x509.ECDSAWithSHA256, ReliableUntil: now}}}, "CRYPTO_CONSTRAINTS_FAILURE_NO_POE"},
		{"digest cutoff", pki.HistoricalOptions{CryptoConstraints: []pki.CryptoConstraint{{Hash: crypto.SHA256, ReliableUntil: now.Add(-time.Second)}}}, "CRYPTO_CONSTRAINTS_FAILURE_NO_POE"},
		{"weak key cutoff", pki.HistoricalOptions{CryptoConstraints: []pki.CryptoConstraint{{PublicKeyAlgorithm: x509.ECDSA, MinimumKeyBits: 384, ReliableUntil: now}}}, "CRYPTO_CONSTRAINTS_FAILURE_NO_POE"},
		{"sufficient key size", pki.HistoricalOptions{CryptoConstraints: []pki.CryptoConstraint{{PublicKeyAlgorithm: x509.ECDSA, MinimumKeyBits: 256, ReliableUntil: now}}}, ""},
		{"other digest unaffected", pki.HistoricalOptions{CryptoConstraints: []pki.CryptoConstraint{{Hash: crypto.SHA512, ReliableUntil: now}}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireCRL}, HistoricalOptions: tc.options}, now, pki.Evidence{CRLs: [][]byte{raw}})
			if err != nil {
				t.Fatal(err)
			}
			current, _, err := session.VerifyCurrent(t.Context(), c.leaf.Raw)
			if err != nil || current == nil {
				t.Fatal("current verifier changed", err)
			}
			sub, err := session.CheckCurrentPolicy(t.Context(), current)
			if sub != tc.sub || (err == nil) != (tc.sub == "") {
				t.Fatal(sub, err)
			}
			if _, err := session.CheckCurrentPolicy(t.Context(), nil); !errors.Is(err, pki.ErrPolicy) {
				t.Fatal("zero current result accepted", err)
			}
		})
	}
}

func TestHistoricalCurrentPolicyRechecksEvidence(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	chainOnly, err := pki.NewVerifier(pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.NoRevocation})
	if err != nil {
		t.Fatal(err)
	}
	current, _, err := chainOnly.Verify(t.Context(), c.leaf.Raw, now, pki.Evidence{})
	if err != nil || current == nil {
		t.Fatal(err)
	}
	revoked := func(reason int) []byte {
		return makeCRL(t, c, false, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: c.leaf.SerialNumber, RevocationTime: now.Add(-time.Minute), ReasonCode: reason}}})
	}
	strongHash := makeCRL(t, c, false, &x509.RevocationList{Number: big.NewInt(1), SignatureAlgorithm: x509.ECDSAWithSHA384, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)})
	for _, tc := range []struct {
		name        string
		lists       [][]byte
		constraints []pki.CryptoConstraint
		sub         string
		want        error
	}{
		{"fresh good evidence", [][]byte{makeCRL(t, c, false, nil)}, nil, "", nil},
		{"missing revocation evidence", nil, nil, "TRY_LATER", pki.ErrUnavailable},
		{"revoked leaf", [][]byte{revoked(1)}, nil, "REVOKED_NO_POE", pki.ErrRevoked},
		{"held leaf", [][]byte{revoked(6)}, nil, "TRY_LATER", pki.ErrRevoked},
		{"CRL algorithm cutoff", [][]byte{strongHash}, []pki.CryptoConstraint{{SignatureAlgorithm: x509.ECDSAWithSHA384, ReliableUntil: now}}, "CRYPTO_CONSTRAINTS_FAILURE_NO_POE", pki.ErrPolicy},
		{"CRL algorithm still reliable", [][]byte{strongHash}, []pki.CryptoConstraint{{SignatureAlgorithm: x509.ECDSAWithSHA384, ReliableUntil: now.Add(time.Second)}}, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireCRL}, CryptoConstraints: tc.constraints}, now, pki.Evidence{CRLs: tc.lists})
			if err != nil {
				t.Fatal(err)
			}
			for _, bad := range []time.Time{{}, now.Add(time.Nanosecond)} {
				if trust, _, cause := session.ValidateCertificateFreshnessAt(t.Context(), c.leaf.Raw, bad); trust != nil || !errors.Is(cause, pki.ErrPolicy) {
					t.Fatal("accepted invalid proof time", bad, cause)
				}
			}
			proof := now.Add(-2 * time.Minute)
			trust, assessment, cause := session.ValidateCertificateFreshnessAt(t.Context(), c.leaf.Raw, proof)
			if (tc.want == nil) != (trust != nil) || (cause == nil) != (trust != nil) || assessment.SubIndication != tc.sub || !assessment.At.Equal(now) || !assessment.FreshnessAt.Equal(proof) {
				t.Fatal("proof time changed a current policy decision", assessment, cause)
			}
			sub, err := session.CheckCurrentPolicy(t.Context(), current)
			if sub != tc.sub || tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("policy reassessment: %s, %v; want %s, %v", sub, err, tc.sub, tc.want)
			}
			if current.RevocationStatus() != pki.NotChecked {
				t.Fatal("policy assessment mutated the original Result")
			}
		})
	}
}

func TestHistoricalCurrentPolicyRevokedIntermediate(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	key := testcert.Key(t)
	ca := testcert.Issue(t, &x509.Certificate{SerialNumber: big.NewInt(44), Subject: pkix.Name{CommonName: "revocable intermediate"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{4, 5, 6}}, c.root, key.Public(), c.rootKey)
	leaf := testcert.Issue(t, c.leaf, ca, c.leafKey.Public(), key)
	config := pki.Config{Roots: [][]byte{c.root.Raw}, Intermediates: [][]byte{ca.Raw}, Revocation: pki.NoRevocation}
	base, err := pki.NewVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	current, _, err := base.Verify(t.Context(), leaf.Raw, now, pki.Evidence{})
	if err != nil || current == nil || len(current.ChainDER()) != 3 {
		t.Fatal("three-certificate control chain failed", err)
	}
	config.Revocation = pki.RequireCRL
	leafList := makeCRL(t, chainData{root: ca, rootKey: key, leaf: leaf}, false, nil)
	for _, revoked := range []bool{false, true} {
		caList := makeCRL(t, chainData{root: c.root, rootKey: c.rootKey, leaf: ca}, revoked, nil)
		session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: config}, now, pki.Evidence{CRLs: [][]byte{caList, leafList}})
		if err != nil {
			t.Fatal(err)
		}
		sub, err := session.CheckCurrentPolicy(t.Context(), current)
		if revoked {
			if sub != "REVOKED_CA_NO_POE" || !errors.Is(err, pki.ErrRevoked) {
				t.Fatal("good leaf status concealed revoked issuer", sub, err)
			}
		} else if sub != "" || err != nil {
			t.Fatal("unrevoked intermediate rejected", sub, err)
		}
	}
}

func TestHistoricalOCSPRejectsForgedEvidenceWithoutPoisoningGood(t *testing.T) {
	c := makeChain(t)
	issued := verificationTime()
	now := issued.Add(3 * time.Hour)
	good := p7Response(t, c, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: issued, ThisUpdate: issued.Add(-time.Minute), NextUpdate: issued.Add(time.Minute)})
	forged := rewriteOCSPData(t, good, testcert.Key(t), ocspFieldBytes)
	want := sha256.Sum256(good)
	for _, tc := range []struct {
		name      string
		responses [][]byte
		valid     bool
	}{
		{"forged response only", [][]byte{forged}, false},
		{"forged before valid", [][]byte{forged, good}, true},
		{"forged after valid", [][]byte{good, forged}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireOCSP}}, now, pki.Evidence{OCSPResponses: tc.responses})
			if err != nil {
				t.Fatal(err)
			}
			paths, err := session.Paths(t.Context(), c.leaf.Raw)
			if err != nil || len(paths) != 1 {
				t.Fatal("control certificate path failed", len(paths), err)
			}
			facts, err := session.AuthenticateEvidence(t.Context(), paths[0])
			if err != nil {
				t.Fatal(err)
			}
			if tc.valid {
				if len(facts) != 1 || facts[0].Kind() != pki.EvidenceOCSP || facts[0].FingerprintSHA256() != hex.EncodeToString(want[:]) || facts[0].AuthenticationStatus() != pki.Valid {
					t.Fatal("forged response contaminated authenticated assertions", facts)
				}
			} else if len(facts) != 0 {
				t.Fatal("forged response became authenticated evidence", facts)
			}
			objects := make([][]byte, 1, 1+len(tc.responses))
			roles := make([]string, 1, 1+len(tc.responses))
			objects[0], roles[0] = c.leaf.Raw, "certificate"
			for _, raw := range tc.responses {
				objects = append(objects, raw)
				roles = append(roles, "ocsp")
			}
			result, _, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, p7Proofs(t, now, objects, roles, issued))
			if tc.valid {
				if result == nil || err != nil {
					t.Fatal("forged extra response poisoned valid evidence", err)
				}
			} else if result != nil || !errors.Is(err, pki.ErrUnavailable) {
				t.Fatal("proof of forged bytes substituted for authentication", result != nil, err)
			}
		})
	}
}

func TestHistoricalCurrentPolicyDelegatedResponder(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	issued := now.Add(-time.Minute)
	base, err := pki.NewVerifier(pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.NoRevocation})
	if err != nil {
		t.Fatal(err)
	}
	current, _, err := base.Verify(t.Context(), c.leaf.Raw, now, pki.Evidence{})
	if err != nil {
		t.Fatal(err)
	}
	request, err := pki.CreateOCSPRequest(c.leaf.Raw, c.root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		expires     time.Time
		noCheck     bool
		constraints []pki.CryptoConstraint
		sub         string
		want        error
	}{
		{"valid nocheck responder", now.Add(time.Hour), true, nil, "", nil},
		{"responder expired after issuance", now.Add(-time.Second), true, nil, "REVOCATION_OUT_OF_BOUNDS_NO_POE", pki.ErrUnavailable},
		{"responder status required", now.Add(time.Hour), false, nil, "TRY_LATER", pki.ErrUnavailable},
		{"nocheck does not waive crypto cutoff", now.Add(time.Hour), true, []pki.CryptoConstraint{{SignatureAlgorithm: x509.ECDSAWithSHA384, ReliableUntil: now}}, "CRYPTO_CONSTRAINTS_FAILURE_NO_POE", pki.ErrPolicy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := testcert.Key(t)
			template := &x509.Certificate{SerialNumber: big.NewInt(44), SignatureAlgorithm: x509.ECDSAWithSHA384, Subject: pkix.Name{CommonName: "current policy responder"}, NotBefore: now.Add(-time.Hour), NotAfter: tc.expires, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}}
			if tc.noCheck {
				template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}, Value: []byte{5, 0}}}
			}
			responder := testcert.Issue(t, template, c.root, key.Public(), c.rootKey)
			raw, err := pki.CreateOCSPResponse(t.Context(), request, c.leaf.Raw, c.root.Raw, responder.Raw, key, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: issued, ThisUpdate: issued, NextUpdate: now.Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireOCSP}, CryptoConstraints: tc.constraints}, now, pki.Evidence{OCSPResponses: [][]byte{raw}})
			if err != nil {
				t.Fatal(err)
			}
			sub, err := session.CheckCurrentPolicy(t.Context(), current)
			if sub != tc.sub || tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("responder policy: %s, %v; want %s, %v", sub, err, tc.sub, tc.want)
			}
		})
	}
}

func TestHistoricalNoCheckCertificateStillNeedsPreCutoffProof(t *testing.T) {
	c := makeChain(t)
	issued := verificationTime()
	now := issued.Add(3 * time.Hour)
	cutoff := issued.Add(-30 * time.Second)
	key := testcert.Key(t)
	responder := testcert.Issue(t, &x509.Certificate{SerialNumber: big.NewInt(44), SignatureAlgorithm: x509.ECDSAWithSHA384, Subject: pkix.Name{CommonName: "historical nocheck responder"}, NotBefore: issued.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}, Value: []byte{5, 0}}}}, c.root, key.Public(), c.rootKey)
	request, err := pki.CreateOCSPRequest(c.leaf.Raw, c.root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pki.CreateOCSPResponse(t.Context(), request, c.leaf.Raw, c.root.Raw, responder.Raw, key, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: issued, ThisUpdate: issued.Add(-time.Minute), NextUpdate: issued.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		at   time.Time
		pass bool
	}{
		{"proof before cutoff", cutoff.Add(-time.Second), true},
		{"proof exactly at cutoff", cutoff, false},
		{"proof after cutoff", cutoff.Add(time.Second), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireOCSP}, CryptoConstraints: []pki.CryptoConstraint{{SignatureAlgorithm: x509.ECDSAWithSHA384, ReliableUntil: cutoff}}}, now, pki.Evidence{OCSPResponses: [][]byte{raw}})
			if err != nil {
				t.Fatal(err)
			}
			source := sha256.Sum256([]byte("independent responder certificate proof"))
			proofs, err := historicalproof.New(t.Context(), now, []historicalproof.Fact{{Digest: sha256.Sum256(c.leaf.Raw), Source: source, At: issued.Add(-2 * time.Minute), Kind: "certificate"}, {Digest: sha256.Sum256(raw), Source: source, At: issued, Kind: "ocsp"}, {Digest: sha256.Sum256(responder.Raw), Source: source, At: tc.at, Kind: "certificate"}})
			if err != nil {
				t.Fatal(err)
			}
			result, report, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, proofs)
			if tc.pass {
				if err != nil {
					t.Fatal(err)
				} else if result == nil || !result.ValidationTime().Equal(cutoff) {
					t.Fatal("pre-cutoff proof did not protect responder certificate", result != nil, report.Transitions(), err)
				}
				found := false
				for _, transition := range report.Transitions() {
					if transition.Reason == "cryptographic-constraints" && transition.After.Equal(cutoff) {
						found = true
					}
				}
				if !found {
					t.Fatal("responder certificate cutoff was not applied", report.Transitions())
				}
			} else if result != nil || !errors.Is(err, pki.ErrUnavailable) {
				t.Fatal("late proof bypassed responder certificate cutoff", result != nil, err)
			}
		})
	}
}

func TestHistoricalCryptoAndSunsetProofs(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	raw := makeCRL(t, c, false, nil)
	cutoff := now.Add(-30 * time.Second)
	hash := sha256.Sum256(c.root.Raw)
	root := hex.EncodeToString(hash[:])
	for _, tc := range []struct {
		name    string
		options pki.HistoricalOptions
		proofAt time.Time
		want    time.Time
		pass    bool
	}{
		{"algorithm protected before cutoff", pki.HistoricalOptions{CryptoConstraints: []pki.CryptoConstraint{{Hash: crypto.SHA256, ReliableUntil: cutoff}}}, now.Add(-45 * time.Second), cutoff, true},
		{"proof exactly at cutoff", pki.HistoricalOptions{CryptoConstraints: []pki.CryptoConstraint{{Hash: crypto.SHA256, ReliableUntil: cutoff}}}, cutoff, time.Time{}, false},
		{"current observation cannot rescue old algorithm", pki.HistoricalOptions{CryptoConstraints: []pki.CryptoConstraint{{Hash: crypto.SHA256, ReliableUntil: cutoff}}}, now, time.Time{}, false},
		{"anchor cutoff initial bound", pki.HistoricalOptions{TrustAnchorSunsets: map[string]time.Time{root: cutoff}}, now.Add(-45 * time.Second), cutoff, true},
		{"certificate exists only after sunset", pki.HistoricalOptions{TrustAnchorSunsets: map[string]time.Time{root: cutoff}}, now, time.Time{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireCRL}, HistoricalOptions: tc.options}, now, pki.Evidence{CRLs: [][]byte{raw}})
			if err != nil {
				t.Fatal(err)
			}
			result, report, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, p7Proofs(t, now, [][]byte{c.leaf.Raw, raw}, []string{"certificate", "crl"}, tc.proofAt))
			if tc.pass {
				if err != nil {
					t.Fatal(err)
				} else if result == nil || !result.ValidationTime().Equal(tc.want) || len(report.Transitions()) != 1 {
					t.Fatal(result != nil, report.Transitions(), err)
				}
			} else if result != nil || !errors.Is(err, pki.ErrUnavailable) {
				t.Fatal(result != nil, err)
			}
		})
	}
}

func TestHistoricalOCSPAndConflictingSources(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	two := 2 * time.Minute
	old := p7Response(t, c, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: now, ThisUpdate: now.Add(-10 * time.Minute), NextUpdate: now.Add(time.Minute)})
	latest := p7Response(t, c, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: now, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Minute)})
	revoked := p7Response(t, c, pki.OCSPResponseTemplate{Status: pki.OCSPRevoked, ProducedAt: now, ThisUpdate: now.Add(-30 * time.Second), NextUpdate: now.Add(time.Minute), RevokedAt: now.Add(-5 * time.Minute), RevocationReason: 1})
	unknown := p7Response(t, c, pki.OCSPResponseTemplate{Status: pki.OCSPUnknown, ProducedAt: now, ThisUpdate: now.Add(-30 * time.Second), NextUpdate: now.Add(time.Minute)})
	goodCRL := makeCRL(t, c, false, nil)
	for _, tc := range []struct {
		name      string
		mode      pki.RevocationMode
		responses [][]byte
		crls      [][]byte
		want      time.Time
		pass      bool
	}{
		{"thisUpdate controls freshness", pki.RequireOCSP, [][]byte{old}, nil, now.Add(-10 * time.Minute), true},
		{"latest status replaces stale good", pki.RequireOCSP, [][]byte{old, latest}, nil, now, true},
		{"latest revocation beats earlier good", pki.RequireOCSP, [][]byte{latest, revoked}, nil, now.Add(-5 * time.Minute), true},
		{"latest unknown is not old good", pki.RequireOCSP, [][]byte{latest, unknown}, nil, time.Time{}, false},
		{"OCSP revocation not hidden by CRL", pki.RequireCRL, [][]byte{revoked}, [][]byte{goodCRL}, now.Add(-5 * time.Minute), true},
		{"configured CRL family still required", pki.RequireCRL, [][]byte{latest}, nil, time.Time{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := pki.Evidence{CRLs: tc.crls, OCSPResponses: tc.responses}
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: tc.mode}, RevocationFreshness: &two}, now, input)
			if err != nil {
				t.Fatal(err)
			}
			objects := make([][]byte, 1, 1+len(tc.responses)+len(tc.crls))
			objects[0] = c.leaf.Raw
			roles := make([]string, 1, 1+len(tc.responses)+len(tc.crls))
			roles[0] = "certificate"
			for _, raw := range tc.responses {
				objects = append(objects, raw)
				roles = append(roles, "ocsp")
			}
			for _, raw := range tc.crls {
				objects = append(objects, raw)
				roles = append(roles, "crl")
			}
			result, _, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, p7Proofs(t, now, objects, roles, now))
			if tc.pass {
				if err != nil || result == nil || !result.ValidationTime().Equal(tc.want) {
					t.Fatal(result != nil, err)
				}
			} else if result != nil || !errors.Is(err, pki.ErrUnavailable) {
				t.Fatal(result != nil, err)
			}
		})
	}
	t.Run("conflicting authenticated statuses with identical thisUpdate", func(t *testing.T) {
		conflict := p7Response(t, c, pki.OCSPResponseTemplate{Status: pki.OCSPRevoked, ProducedAt: now, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Minute), RevokedAt: now.Add(-5 * time.Minute), RevocationReason: 1})
		for _, reversed := range []bool{false, true} {
			responses := [][]byte{latest, conflict}
			if reversed {
				responses[0], responses[1] = responses[1], responses[0]
			}
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireOCSP}}, now, pki.Evidence{OCSPResponses: responses})
			if err != nil {
				t.Fatal(err)
			}
			paths, err := session.Paths(t.Context(), c.leaf.Raw)
			if err != nil || len(paths) != 1 {
				t.Fatal(len(paths), err)
			}
			facts, err := session.AuthenticateEvidence(t.Context(), paths[0])
			if err != nil || len(facts) != 2 {
				t.Fatal("both conflicting signatures must authenticate", len(facts), err)
			}
			proofs := p7Proofs(t, now, [][]byte{c.leaf.Raw, latest, conflict}, []string{"certificate", "ocsp", "ocsp"}, now)
			// Verification reports retain diagnostics on failure.
			//noinspection GoDfaErrorMayBeNotNil
			if result, report, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, proofs); result != nil || !errors.Is(err, pki.ErrEvidence) || report.SubIndication() != "NO_POE" {
				t.Fatal("input order resolved contradictory authenticated status", reversed, result != nil, report.SubIndication(), err)
			}
		}
	})
}

func TestHistoricalExpiredRetention(t *testing.T) {
	c := makeChain(t)
	now := verificationTime().Add(3 * time.Hour)
	issued := now.Add(-time.Minute)
	base := p6CRL(t, c, 1, issued, now.Add(time.Hour), -1, nil, nil)
	response := p7Response(t, c, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: now, ThisUpdate: issued, NextUpdate: now.Add(time.Hour)})
	for _, kind := range []string{"crl", "ocsp"} {
		for _, tc := range []struct {
			name     string
			from     time.Time
			present  bool
			critical bool
			pass     bool
		}{
			{"no retention", time.Time{}, false, false, false},
			{"inclusive expiry cutoff", c.leaf.NotAfter, true, false, true},
			{"earlier cutoff", c.leaf.NotAfter.Add(-time.Second), true, false, true},
			{"cutoff excludes target", c.leaf.NotAfter.Add(time.Second), true, false, false},
			{"critical extension rejected", c.leaf.NotAfter, true, true, false},
		} {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				input := pki.Evidence{}
				mode := pki.RequireCRL
				raw := base
				extension := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 60}, Critical: tc.critical, Value: der.Wrap(0, asn1.TagGeneralizedTime, false, []byte(tc.from.UTC().Format("20060102150405Z")))}
				if kind == "ocsp" {
					mode = pki.RequireOCSP
					raw = response
					extension.Id = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 6}
				}
				if tc.present {
					if kind == "crl" {
						raw = p6ReplaceCRLExtension(t, raw, c, extension)
					} else {
						raw = p7SingleExtension(t, raw, c, extension)
					}
				}
				if kind == "crl" {
					input.CRLs = [][]byte{raw}
				} else {
					input.OCSPResponses = [][]byte{raw}
				}
				session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: mode}}, now, input)
				if err != nil {
					t.Fatal(err)
				}
				result, _, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, p7Proofs(t, now, [][]byte{c.leaf.Raw, raw}, []string{"certificate", kind}, now))
				if tc.pass {
					if err != nil || result == nil || !result.ValidationTime().Equal(now) {
						t.Fatal(result != nil, err)
					}
				} else if result != nil || err == nil {
					t.Fatal("unsupported retention accepted", result != nil, err)
				}
			})
		}
	}
}

func TestHistoricalModelAndPathAlternatives(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	caKey := testcert.Key(t)
	template := &x509.Certificate{SerialNumber: big.NewInt(17), Subject: pkix.Name{CommonName: "historical intermediate"}, NotBefore: now.Add(-10 * time.Hour), NotAfter: now.Add(-2 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{8, 8, 8}}
	ca := testcert.Issue(t, template, c.root, caKey.Public(), c.rootKey)
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(18), Subject: c.leaf.Subject, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	for _, tc := range []struct {
		name       string
		model      pki.ValidityModel
		generation time.Time
		pass       bool
	}{
		{"shell disjoint intervals", pki.ShellModel, time.Time{}, false},
		{"chain fallback notBefore outside issuer", pki.ChainModel, time.Time{}, false},
		{"chain explicit generation", pki.ChainModel, now.Add(-3 * time.Hour), true},
		{"generation exactly issuer expiry", pki.ChainModel, ca.NotAfter, true},
		{"generation after issuer expiry", pki.ChainModel, ca.NotAfter.Add(time.Second), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local := *leafTemplate
			if !tc.generation.IsZero() {
				local.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 36, 8, 3, 1}, Value: der.Wrap(0, asn1.TagGeneralizedTime, false, []byte(tc.generation.UTC().Format("20060102150405Z")))}}
			}
			leaf := testcert.Issue(t, &local, ca, c.leafKey.Public(), caKey)
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}}, Model: tc.model}, now, pki.Evidence{Intermediates: [][]byte{ca.Raw}})
			if err != nil {
				t.Fatal(err)
			}
			paths, err := session.Paths(t.Context(), leaf.Raw)
			if err != nil || len(paths) != 1 {
				t.Fatal(len(paths), err)
			}
			assessment, err := session.CheckPath(t.Context(), paths[0])
			if tc.pass {
				if err != nil || assessment == nil || !assessment.ReferenceTime().Equal(leaf.NotBefore) {
					t.Fatal(err)
				}
			} else if assessment != nil || !errors.Is(err, pki.ErrCertificate) {
				t.Fatal(assessment != nil, err)
			}
		})
	}
	// Two exact issuer certificates with the same issuer subject/AKI are two prospective
	// paths. The invalid path must not mask the independently valid alternative.
	badTemplate := *c.root
	badTemplate.SerialNumber = big.NewInt(91)
	badKey := testcert.Key(t)
	badTemplate.PublicKey = badKey.Public()
	bad := testcert.Issue(t, &badTemplate, &badTemplate, badKey.Public(), badKey)
	validTemplate := *c.root
	validTemplate.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 6}, Value: make([]byte, 64)}}
	validRoot := testcert.Issue(t, &validTemplate, &validTemplate, c.rootKey.Public(), c.rootKey)
	originalCRL := makeCRL(t, c, false, nil)

	for _, pathLimit := range []int{1, 2} {
		t.Run("path limit "+big.NewInt(int64(pathLimit)).String(), func(t *testing.T) {
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{bad.Raw, validRoot.Raw}, Revocation: pki.RequireCRL}, MaxPaths: pathLimit}, now, pki.Evidence{CRLs: [][]byte{originalCRL}})
			if err != nil {
				t.Fatal(err)
			}
			paths, err := session.Paths(t.Context(), c.leaf.Raw)
			if pathLimit == 1 {
				if paths != nil || !errors.Is(err, pki.ErrLimit) {
					t.Fatal(len(paths), err)
				}
				return
			}
			if err != nil || len(paths) != 2 {
				t.Fatal(len(paths), err)
			}
			valid := 0
			for _, path := range paths {
				if _, err := session.CheckPath(t.Context(), path); err == nil {
					valid++
				}
			}
			if valid != 1 {
				t.Fatal("bad issuer constraints ignored", valid)
			}
			if !bytes.Equal(paths[0].ChainDER()[1], bad.Raw) {
				t.Fatal("fixture must enumerate rejected path first")
			}
			result, _, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, p7Proofs(t, now, [][]byte{c.leaf.Raw, originalCRL}, []string{"certificate", "crl"}, now))
			if err != nil || result == nil || !bytes.Equal(result.Path().ChainDER()[1], validRoot.Raw) {
				t.Fatal("failed first path masked valid alternate", result != nil, err)
			}
		})
	}
}

func TestHistoricalPathCandidatesAndDepth(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	key := testcert.Key(t)
	template := &x509.Certificate{SerialNumber: big.NewInt(40), Subject: pkix.Name{CommonName: "ambiguous intermediate"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{4, 5, 6}}
	valid := testcert.Issue(t, template, c.root, key.Public(), c.rootKey)
	wrongKeyTemplate := *template
	wrongKeyTemplate.SerialNumber = big.NewInt(41)
	wrongKey := testcert.Issue(t, &wrongKeyTemplate, c.root, testcert.Key(t).Public(), c.rootKey)
	wrongIDTemplate := *template
	wrongIDTemplate.SerialNumber = big.NewInt(42)
	wrongIDTemplate.SubjectKeyId = []byte{9, 9, 9}
	wrongID := testcert.Issue(t, &wrongIDTemplate, c.root, key.Public(), c.rootKey)
	leaf := testcert.Issue(t, c.leaf, valid, c.leafKey.Public(), key)
	for _, intermediates := range [][][]byte{{wrongKey.Raw, wrongID.Raw, valid.Raw}, {valid.Raw, wrongID.Raw, wrongKey.Raw}} {
		session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}}}, now, pki.Evidence{Intermediates: intermediates})
		if err != nil {
			t.Fatal(err)
		}
		paths, err := session.Paths(t.Context(), leaf.Raw)
		if err != nil || len(paths) != 2 {
			t.Fatal("AKI mismatch was included or matching candidate lost", len(paths), err)
		}
		accepted := 0
		for _, path := range paths {
			chain := path.ChainDER()
			if len(chain) != 3 || bytes.Equal(chain[1], wrongID.Raw) {
				t.Fatal("unexpected candidate path", len(chain))
			}
			assessment, err := session.CheckPath(t.Context(), path)
			if bytes.Equal(chain[1], valid.Raw) {
				if assessment == nil || err != nil {
					t.Fatal("valid selected path rejected", err)
				}
				accepted++
			} else if assessment != nil || !errors.Is(err, pki.ErrCertificate) {
				t.Fatal("wrong-key issuer borrowed another path's validity", assessment != nil, err)
			}
		}
		current, _, err := session.VerifyCurrent(t.Context(), leaf.Raw)
		if err != nil || current == nil || accepted != 1 || !bytes.Equal(current.ChainDER()[1], valid.Raw) {
			t.Fatal("invalid prospective path masked the valid chain", accepted, err)
		}
	}
	for _, maximum := range []int{2, 3} {
		session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, MaxChainDepth: maximum}}, now, pki.Evidence{Intermediates: [][]byte{valid.Raw}})
		if err != nil {
			t.Fatal(err)
		}
		paths, err := session.Paths(t.Context(), leaf.Raw)
		if maximum == 2 {
			if paths != nil || !errors.Is(err, pki.ErrLimit) || !errors.Is(err, pki.ErrPolicy) {
				t.Fatal("path search returned partial success beyond depth limit", len(paths), err)
			}
		} else if err != nil || len(paths) != 1 {
			t.Fatal("exact chain-depth boundary rejected", len(paths), err)
		}
	}
}

func TestHistoricalPathCandidatesStayFixedAcrossTargetLookups(t *testing.T) {
	t.Parallel()
	c := makeChain(t)
	now := verificationTime()
	key := testcert.Key(t)
	intermediate := testcert.Issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(40), Subject: pkix.Name{CommonName: "separate target"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}, c.root, key.Public(), c.rootKey)
	leaf := testcert.Issue(t, c.leaf, intermediate, c.leafKey.Public(), key)
	config := pki.HistoricalConfig{PKI: pki.Config{
		Roots: [][]byte{c.root.Raw}, AllowCALeaf: true,
		MaxEvidenceBytes: max(len(c.root.Raw), len(intermediate.Raw)+len(leaf.Raw)),
	}}
	for _, tc := range []struct {
		name                                       string
		retainIntermediate, queryIntermediateFirst bool
	}{
		{"leaf_before_intermediate_without_evidence", false, false},
		{"leaf_after_intermediate_without_evidence", false, true},
		{"leaf_before_intermediate_with_evidence", true, false},
		{"leaf_after_intermediate_with_evidence", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var evidence pki.Evidence
			if tc.retainIntermediate {
				evidence.Intermediates = [][]byte{intermediate.Raw}
			}
			session, err := pki.NewHistoricalSession(t.Context(), config, now, evidence)
			if err != nil {
				t.Fatal(err)
			}
			query := func(raw []byte, depth int) {
				t.Helper()
				wantPaths := 0
				if depth > 0 {
					wantPaths = 1
				}

				input := bytes.Clone(raw)
				paths, err := session.Paths(t.Context(), input)
				clear(input)
				if err != nil || len(paths) != wantPaths {
					t.Fatalf("Paths returned %d paths, error=%v, want %d paths", len(paths), err, wantPaths)
				}
				if depth > 0 {
					chain := paths[0].ChainDER()
					if len(chain) != depth || !bytes.Equal(chain[0], raw) || !bytes.Equal(chain[len(chain)-1], c.root.Raw) {
						t.Fatalf("unexpected target, anchor or chain length %d (want %d)", len(chain), depth)
					}
					if depth == 3 && !bytes.Equal(chain[1], intermediate.Raw) {
						t.Fatal("wrong intermediate in prospective path")
					}
				}
			}
			leafDepth := 0
			if tc.retainIntermediate {
				leafDepth = 3
			}
			if !tc.queryIntermediateFirst {
				query(leaf.Raw, leafDepth)
			}
			query(intermediate.Raw, 2)
			query(leaf.Raw, leafDepth)
			query(intermediate.Raw, 2)
		})
	}
}

func TestHistoricalCurrentPolicyMatchesExactAlternativePath(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	key := testcert.Key(t)
	template := &x509.Certificate{SerialNumber: big.NewInt(40), Subject: pkix.Name{CommonName: "equivalent intermediate key"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{4, 5, 6}}
	first := testcert.Issue(t, template, c.root, key.Public(), c.rootKey)
	secondTemplate := *template
	secondTemplate.SerialNumber = big.NewInt(41)
	second := testcert.Issue(t, &secondTemplate, c.root, key.Public(), c.rootKey)
	leaf := testcert.Issue(t, c.leaf, first, c.leafKey.Public(), key)
	rootList := makeCRL(t, c, false, nil)
	leafList := makeCRL(t, chainData{root: first, rootKey: key, leaf: leaf}, false, nil)
	session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireCRL}}, now, pki.Evidence{Intermediates: [][]byte{first.Raw, second.Raw}, CRLs: [][]byte{rootList, leafList}})
	if err != nil {
		t.Fatal(err)
	}
	paths, err := session.Paths(t.Context(), leaf.Raw)
	if err != nil || len(paths) != 2 {
		t.Fatal("expected two valid prospective chains", len(paths), err)
	}
	for _, path := range paths {
		if assessment, err := session.CheckPath(t.Context(), path); assessment == nil || err != nil {
			t.Fatal("control candidate is not valid", err)
		}
	}
	// Select the last discovered exact chain, regardless of randomized DER order.
	// Policy evaluation must skip the earlier alternative and find this Result's
	// original intermediate certificate, even though both intermediates share a key.
	selected := paths[len(paths)-1].ChainDER()
	verifier, err := pki.NewVerifier(pki.Config{Roots: [][]byte{c.root.Raw}, Intermediates: [][]byte{selected[1]}, Revocation: pki.NoRevocation})
	if err != nil {
		t.Fatal(err)
	}
	current, _, err := verifier.Verify(t.Context(), leaf.Raw, now, pki.Evidence{})
	if err != nil || current == nil || !bytes.Equal(current.ChainDER()[1], selected[1]) {
		t.Fatal("control Result did not retain the selected chain", err)
	}
	if sub, err := session.CheckCurrentPolicy(t.Context(), current); err != nil || sub != "" {
		t.Fatal("an earlier equivalent-key path masked the exact Result chain", sub, err)
	}
}

func TestHistoricalPathPreservesNameAndUsageConstraints(t *testing.T) {
	c := makeChain(t)
	at := verificationTime()
	for _, tc := range []struct {
		name, dns string
		caUsage   []x509.ExtKeyUsage
		pass      bool
	}{
		{"permitted DNS subtree", "service.allowed.example", nil, true},
		{"outside permitted subtree", "outside.example", nil, false},
		{"excluded DNS subtree", "blocked.allowed.example", nil, false},
		{"intermediate EKU restricts signer purpose", "service.allowed.example", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := testcert.Key(t)
			ca := testcert.Issue(t, &x509.Certificate{SerialNumber: big.NewInt(40), Subject: pkix.Name{CommonName: "constrained historical intermediate"}, NotBefore: at.Add(-2 * time.Hour), NotAfter: at.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: tc.caUsage, SubjectKeyId: []byte{4, 5, 6}, PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{"allowed.example"}, ExcludedDNSDomains: []string{"blocked.allowed.example"}}, c.root, key.Public(), c.rootKey)
			leaf := testcert.Issue(t, &x509.Certificate{SerialNumber: big.NewInt(41), Subject: c.leaf.Subject, DNSNames: []string{tc.dns}, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(30 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}, ca, c.leafKey.Public(), key)
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}}, at.Add(3*time.Hour), pki.Evidence{Intermediates: [][]byte{ca.Raw}})
			if err != nil {
				t.Fatal(err)
			}
			if current, _, err := session.VerifyCurrent(t.Context(), leaf.Raw); current != nil || !errors.Is(err, pki.ErrCertificate) {
				t.Fatal("expired control chain unexpectedly passed current validation", err)
			}
			paths, err := session.Paths(t.Context(), leaf.Raw)
			if err != nil || len(paths) != 1 {
				t.Fatal("candidate enumeration conflated structure with trust", len(paths), err)
			}
			assessment, err := session.CheckPath(t.Context(), paths[0])
			if tc.pass {
				if assessment == nil || err != nil || !assessment.ReferenceTime().Equal(leaf.NotBefore) {
					t.Fatal("valid historical chain rejected", err)
				}
			} else if assessment != nil || !errors.Is(err, pki.ErrCertificate) {
				t.Fatal("historical calendar adaptation removed chain constraints", assessment != nil, err)
			}
		})
	}
}

func TestHistoricalEvidenceCertificatesNeverBecomeAnchors(t *testing.T) {
	c := makeChain(t)
	key := testcert.Key(t)
	template := *c.root
	template.Subject = pkix.Name{CommonName: "root supplied only as evidence"}
	template.PublicKey = key.Public()
	template.RawSubject, template.RawIssuer = nil, nil
	root := testcert.Issue(t, &template, &template, key.Public(), key)
	leaf := testcert.Issue(t, c.leaf, root, c.leafKey.Public(), key)
	for _, tc := range []struct {
		name  string
		roots [][]byte
		pass  bool
	}{
		{"untrusted root in intermediates", [][]byte{c.root.Raw}, false},
		{"issuer explicitly pinned", [][]byte{root.Raw}, true},
		{"multiple explicit anchors", [][]byte{c.root.Raw, root.Raw}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: tc.roots}}, verificationTime(), pki.Evidence{Intermediates: [][]byte{root.Raw}})
			if err != nil {
				t.Fatal(err)
			}
			paths, err := session.Paths(t.Context(), leaf.Raw)
			if err != nil {
				t.Fatal(err)
			}
			current, _, err := session.VerifyCurrent(t.Context(), leaf.Raw)
			if tc.pass {
				if len(paths) != 1 || current == nil || err != nil || !bytes.Equal(current.ChainDER()[1], root.Raw) {
					t.Fatal("explicit trust anchor rejected", len(paths), err)
				}
				if assessment, err := session.CheckPath(t.Context(), paths[0]); assessment == nil || err != nil {
					t.Fatal("pinned historical path rejected", err)
				}
			} else if len(paths) != 0 || current != nil || !errors.Is(err, pki.ErrCertificate) {
				t.Fatal("untrusted evidence promoted to a trust anchor", len(paths), current != nil, err)
			}
		})
	}
}

func TestTSAAlternativeChainsApplyRevocationToExactCertificates(t *testing.T) {
	c := makeChain(t)
	other := testcert.New(t)
	now := verificationTime()
	key := testcert.Key(t)
	template := &x509.Certificate{SerialNumber: big.NewInt(40), Subject: pkix.Name{CommonName: "cross-signed TSA issuer"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{4, 5, 6}}
	first := testcert.Issue(t, template, c.root, key.Public(), c.rootKey)
	secondTemplate := *template
	secondTemplate.SerialNumber = big.NewInt(41)
	second := testcert.Issue(t, &secondTemplate, other.Root, key.Public(), other.RootKey)
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	if err != nil {
		t.Fatal(err)
	}
	leaf := testcert.Issue(t, &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "cross-signed path TSA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku}}}, first, c.leafKey.Public(), key)
	policy := asn1.ObjectIdentifier{1, 2, 3, 4, 1}
	request, err := timestamp.CreateRequest(t.Context(), []byte("alternative TSA paths"), timestamp.RequestOptions{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	response, err := timestamp.IssueResponse(t.Context(), request.DER(), c.leafKey, leaf.Raw, timestamp.IssueOptions{Policy: policy, SerialNumber: big.NewInt(1), GenTime: now, ExtraCertificates: [][]byte{first.Raw, second.Raw, c.root.Raw, other.Root.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                      string
		first, second, tsaRevoked bool
	}{
		{"both issuer certificates valid", false, false, false},
		{"first issuer certificate revoked", true, false, false},
		{"second issuer certificate revoked", false, true, false},
		{"both issuer certificates revoked", true, true, false},
		{"TSA revoked under every chain", false, false, true},
		{"alternate issuer cannot hide TSA revocation", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lists := [][]byte{
				makeCRL(t, chainData{root: c.root, rootKey: c.rootKey, leaf: first}, tc.first, nil),
				makeCRL(t, chainData{root: other.Root, rootKey: other.RootKey, leaf: second}, tc.second, nil),
				makeCRL(t, chainData{root: first, rootKey: key, leaf: leaf}, tc.tsaRevoked, nil),
			}
			for _, mode := range []pki.RevocationMode{pki.RequireCRL, pki.RequireOCSP} {
				t.Run(string(mode), func(t *testing.T) {
					proof := pki.Evidence{CRLs: lists}
					if mode == pki.RequireOCSP {
						proof = pki.Evidence{}
						for _, pair := range []struct {
							certificate, issuer *x509.Certificate
							signer              crypto.Signer
							revoked             bool
						}{
							{first, c.root, c.rootKey, tc.first},
							{second, other.Root, other.RootKey, tc.second},
							{leaf, first, key, tc.tsaRevoked},
						} {
							query, err := pki.CreateOCSPRequest(pair.certificate.Raw, pair.issuer.Raw, crypto.SHA256, nil)
							if err != nil {
								t.Fatal(err)
							}
							status := pki.OCSPGood
							if pair.revoked {
								status = pki.OCSPRevoked
							}
							raw, err := pki.CreateOCSPResponse(t.Context(), query, pair.certificate.Raw, pair.issuer.Raw, pair.issuer.Raw, pair.signer, pki.OCSPResponseTemplate{Status: status, ProducedAt: now, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), RevokedAt: now.Add(-time.Minute), RevocationReason: 1})
							if err != nil {
								t.Fatal(err)
							}
							proof.OCSPResponses = append(proof.OCSPResponses, raw)
						}
					}
					for _, reversed := range []bool{false, true} {
						roots, intermediates := [][]byte{c.root.Raw, other.Root.Raw}, [][]byte{first.Raw, second.Raw}
						if reversed {
							roots[0], roots[1] = roots[1], roots[0]
							intermediates[0], intermediates[1] = intermediates[1], intermediates[0]
						}
						config := pki.Config{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}, Revocation: mode}
						verifier, err := pki.NewVerifier(config)
						if err != nil {
							t.Fatal(err)
						}
						result, report, err := verifier.Verify(t.Context(), leaf.Raw, now, proof)
						tsa, setupErr := timestamp.NewVerifier(timestamp.Config{PKI: config, AllowedPolicies: []asn1.ObjectIdentifier{policy}})
						if setupErr != nil {
							t.Fatal(setupErr)
						}
						stamp, stampErr := tsa.VerifyResponse(t.Context(), response, request, now, proof)
						if tc.tsaRevoked || tc.first && tc.second {
							// Verification reports retain diagnostics on failure.
							//noinspection GoDfaErrorMayBeNotNil
							if result != nil || stamp != nil || !errors.Is(err, pki.ErrRevoked) || !errors.Is(stampErr, pki.ErrRevoked) || report.Revocation != pki.Invalid {
								t.Fatal("alternative path bypassed revocation", reversed, result != nil, stamp != nil, report, err, stampErr)
							}
							continue
						}
						if result == nil || stamp == nil || err != nil || stampErr != nil || report.Revocation != pki.Valid {
							t.Fatal("revoked alternate issuer poisoned valid path", reversed, report, err, stampErr)
						}
						for _, chain := range [][][]byte{result.ChainDER(), stamp.Trust().ChainDER()} {
							if len(chain) != 3 || tc.first && !bytes.Equal(chain[1], second.Raw) || tc.second && !bytes.Equal(chain[1], first.Raw) {
								t.Fatal("result retained a revoked intermediate", reversed)
							}
						}
						for _, accepted := range []*pki.Result{result, stamp.Trust()} {
							chain := accepted.ChainDER()
							status := "good"
							if mode == pki.RequireCRL {
								status = "not-listed"
							}
							expected := map[string]bool{}
							for _, raw := range chain[:len(chain)-1] {
								digest := sha256.Sum256(raw)
								expected[hex.EncodeToString(digest[:])] = true
							}
							for _, fact := range accepted.Evidence() {
								if fact.AssertedStatus() != status || !expected[fact.TargetCertificateSHA256()] || fact.AuthenticationStatus() != pki.Valid {
									t.Fatal("accepted result contains status from a rejected path")
								}
								delete(expected, fact.TargetCertificateSHA256())
							}
							if len(expected) != 0 {
								t.Fatal("accepted result lost evidence for its selected path")
							}
						}
					}
				})
			}
		})
	}
}

func TestAlternativeChainsRespectDepthPolicy(t *testing.T) {
	c := makeChain(t)
	other := testcert.New(t)
	now := verificationTime()
	bridgeKey, issuerKey := testcert.Key(t), testcert.Key(t)
	bridge := testcert.Issue(t, &x509.Certificate{SerialNumber: big.NewInt(50), Subject: pkix.Name{CommonName: "long path bridge"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{5, 0}}, c.root, bridgeKey.Public(), c.rootKey)
	template := &x509.Certificate{SerialNumber: big.NewInt(51), Subject: pkix.Name{CommonName: "alternative depth issuer"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{5, 1}}
	long := testcert.Issue(t, template, bridge, issuerKey.Public(), bridgeKey)
	shortTemplate := *template
	shortTemplate.SerialNumber = big.NewInt(52)
	short := testcert.Issue(t, &shortTemplate, other.Root, issuerKey.Public(), other.RootKey)
	leaf := testcert.Issue(t, &x509.Certificate{SerialNumber: big.NewInt(53), Subject: c.leaf.Subject, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}, long, c.leafKey.Public(), issuerKey)
	for _, tc := range []struct {
		maximum, length int
		anchor          *x509.Certificate
	}{
		{4, 4, c.root},
		{3, 3, other.Root},
		{2, 0, nil},
	} {
		t.Run(strconv.Itoa(tc.maximum), func(t *testing.T) {
			verifier, err := pki.NewVerifier(pki.Config{Roots: [][]byte{c.root.Raw, other.Root.Raw}, Intermediates: [][]byte{long.Raw, bridge.Raw, short.Raw}, MaxChainDepth: tc.maximum})
			if err != nil {
				t.Fatal(err)
			}
			result, report, err := verifier.Verify(t.Context(), leaf.Raw, now, pki.Evidence{})
			if tc.length == 0 {
				// Verification reports retain diagnostics on failure.
				//noinspection GoDfaErrorMayBeNotNil
				if result != nil || !errors.Is(err, pki.ErrPolicy) || report.Chain != pki.Invalid || report.Revocation != pki.NotChecked {
					t.Fatal("all candidate paths exceed the configured depth", result != nil, report, err)
				}
				return
			}
			if result == nil || err != nil || report.Chain != pki.Valid || report.ChainLength != tc.length {
				t.Fatal("depth-rejected candidate masked a valid alternative", report, err)
			}
			chain := result.ChainDER()
			if len(chain) != tc.length || !bytes.Equal(chain[len(chain)-1], tc.anchor.Raw) {
				t.Fatal("wrong accepted path or anchor")
			}
		})
	}
}

func TestHistoricalDelegatedSourcePaths(t *testing.T) {
	c := makeChain(t)
	now := verificationTime().Add(3 * time.Hour)
	request, err := pki.CreateOCSPRequest(c.leaf.Raw, c.root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name             string
		noCheck          bool
		crl              bool
		certificateProof bool
		pass             bool
	}{
		{"delegated nocheck", true, false, true, true},
		{"delegated CRL dependency", false, true, true, true},
		{"missing responder status", false, false, true, false},
		{"nocheck does not waive responder PoE", true, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := testcert.Key(t)
			template := &x509.Certificate{SerialNumber: big.NewInt(44), Subject: pkix.Name{CommonName: "historical responder"}, NotBefore: c.leaf.NotBefore, NotAfter: c.leaf.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}}
			if tc.noCheck {
				template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}, Value: []byte{5, 0}}}
			}
			responder := testcert.Issue(t, template, c.root, key.Public(), c.rootKey)
			response, err := pki.CreateOCSPResponse(t.Context(), request, c.leaf.Raw, c.root.Raw, responder.Raw, key, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: verificationTime(), ThisUpdate: verificationTime().Add(-time.Minute), NextUpdate: verificationTime().Add(time.Minute)})
			if err != nil {
				t.Fatal(err)
			}
			input := pki.Evidence{OCSPResponses: [][]byte{response}}
			objects, roles := [][]byte{c.leaf.Raw, response}, []string{"certificate", "ocsp"}
			if tc.certificateProof {
				objects = append(objects, responder.Raw)
				roles = append(roles, "certificate")
			}
			if tc.crl {
				raw := makeCRL(t, c, false, nil)
				input.CRLs = [][]byte{raw}
				objects = append(objects, raw)
				roles = append(roles, "crl")
			}
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireOCSP}}, now, input)
			if err != nil {
				t.Fatal(err)
			}
			paths, err := session.Paths(t.Context(), c.leaf.Raw)
			if err != nil || len(paths) != 1 {
				t.Fatal(len(paths), err)
			}
			facts, err := session.AuthenticateEvidence(t.Context(), paths[0])
			if err != nil || len(facts) < 1 {
				t.Fatal(len(facts), err)
			}
			var selected *pki.VerifiedEvidence
			for _, fact := range facts {
				if fact.Kind() == pki.EvidenceOCSP {
					selected = fact
				}
			}
			if selected == nil || selected.SignerAuthority() != "delegated" || len(selected.SignerChainDER()) != 2 || !bytes.Equal(selected.SignerChainDER()[0], responder.Raw) {
				t.Fatal("wrong historical signer path")
			}
			result, report, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, p7Proofs(t, now, objects, roles, verificationTime()))
			if tc.pass {
				if err != nil {
					t.Fatal(err)
				} else if result == nil || !result.ValidationTime().Equal(verificationTime().Add(-time.Minute)) {
					t.Fatal(result != nil, report.Transitions(), err)
				}
			} else if result != nil || !errors.Is(err, pki.ErrUnavailable) {
				t.Fatal(result != nil, err)
			}
		})
	}
}

func TestHistoricalLocalOCSPAuthorityBindsExactCertificates(t *testing.T) {
	c := makeChain(t)
	other := testcert.New(t)
	now := verificationTime()
	// Reissuing the same CA key does not transfer an issuer-scoped grant.
	issuerTemplate := *c.root
	issuerTemplate.SerialNumber = big.NewInt(240)
	issuerAlias := testcert.Issue(t, &issuerTemplate, &issuerTemplate, c.rootKey.Public(), c.rootKey)
	responderTemplate := *other.Leaf
	responderTemplate.SerialNumber = big.NewInt(241)
	responderAlias := testcert.Issue(t, &responderTemplate, other.Root, other.LeafKey.Public(), other.RootKey)
	if !bytes.Equal(issuerAlias.RawSubject, c.root.RawSubject) || !bytes.Equal(issuerAlias.RawSubjectPublicKeyInfo, c.root.RawSubjectPublicKeyInfo) || bytes.Equal(issuerAlias.Raw, c.root.Raw) || !bytes.Equal(responderAlias.RawSubjectPublicKeyInfo, other.Leaf.RawSubjectPublicKeyInfo) {
		t.Fatal("control aliases must retain names/keys but have distinct encodings")
	}
	query, err := pki.CreateOCSPRequest(c.leaf.Raw, c.root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pki.CreateOCSPResponse(t.Context(), query, c.leaf.Raw, c.root.Raw, other.Leaf.Raw, other.LeafKey, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: now, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	exact := pki.OCSPAuthority{ResponderCertificateDER: other.Leaf.Raw, IssuerCertificateDER: c.root.Raw}
	wrongIssuer := pki.OCSPAuthority{ResponderCertificateDER: other.Leaf.Raw, IssuerCertificateDER: issuerAlias.Raw}
	reissuedResponder := pki.OCSPAuthority{ResponderCertificateDER: responderAlias.Raw, IssuerCertificateDER: c.root.Raw}
	for _, tc := range []struct {
		name   string
		grants []pki.OCSPAuthority
		pass   bool
		alias  bool
	}{
		{"received responder certificate grants no authority", nil, false, false},
		{"exact issuer and responder", []pki.OCSPAuthority{exact}, true, false},
		{"same issuer name and key but different certificate", []pki.OCSPAuthority{wrongIssuer}, false, false},
		{"explicit reissued responder with same signing key", []pki.OCSPAuthority{reissuedResponder}, true, true},
		{"unrelated scope before exact grant", []pki.OCSPAuthority{wrongIssuer, exact}, true, false},
		{"unrelated scope after exact grant", []pki.OCSPAuthority{exact, wrongIssuer}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireOCSP, OCSPAuthorities: tc.grants}
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: config}, now, pki.Evidence{OCSPResponses: [][]byte{raw}})
			if err != nil {
				t.Fatal(err)
			}
			paths, err := session.Paths(t.Context(), c.leaf.Raw)
			if err != nil || len(paths) != 1 {
				t.Fatal(len(paths), err)
			}
			facts, err := session.AuthenticateEvidence(t.Context(), paths[0])
			if err != nil || tc.pass && len(facts) != 1 || !tc.pass && len(facts) != 0 {
				t.Fatal("issuer-scoped historical authentication", len(facts), err)
			}
			current, _, currentErr := session.VerifyCurrent(t.Context(), c.leaf.Raw)
			past, _, pastErr := pkipast.Validate(t.Context(), session, c.leaf.Raw, p7Proofs(t, now, [][]byte{c.leaf.Raw, raw}, []string{"certificate", "ocsp"}, now))
			if !tc.pass {
				if current != nil || past != nil || !errors.Is(currentErr, pki.ErrUnavailable) || !errors.Is(pastErr, pki.ErrUnavailable) {
					t.Fatal("grant crossed an exact certificate boundary", current != nil, past != nil, currentErr, pastErr)
				}
				return
			}
			if current == nil || past == nil || currentErr != nil || pastErr != nil || !past.ValidationTime().Equal(now) {
				t.Fatal("explicit scoped authority rejected", currentErr, pastErr)
			}
			if sub, err := session.CheckCurrentPolicy(t.Context(), current); sub != "" || err != nil {
				t.Fatal("scoped authority lost during current policy evaluation", sub, err)
			}
			fact := facts[0]
			signerPath := fact.SignerChainDER()
			responder := other.Leaf
			if tc.alias {
				responder = responderAlias
			}
			if fact.SignerAuthority() != "local" || fact.AuthenticationStatus() != pki.Valid || len(signerPath) != 1 || !bytes.Equal(signerPath[0], responder.Raw) {
				t.Fatal("local grant was confused with a delegated PKIX chain")
			}
			if chain := current.ChainDER(); len(chain) != 2 || !bytes.Equal(chain[1], c.root.Raw) {
				t.Fatal("local OCSP grant changed the target trust anchor")
			}
		})
	}
	t.Run("two explicitly authorized signer certificates remain ambiguous", func(t *testing.T) {
		for _, reversed := range []bool{false, true} {
			grants := []pki.OCSPAuthority{exact, reissuedResponder}
			if reversed {
				grants[0], grants[1] = grants[1], grants[0]
			}
			if result, _, err := pki.VerifyOCSP(t.Context(), raw, c.leaf.Raw, c.root.Raw, now, pki.OCSPOptions{Authorities: grants}); result != nil || !errors.Is(err, pki.ErrEvidence) {
				t.Fatal("ambiguous local authority selected by input order", reversed, err)
			}
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireOCSP, OCSPAuthorities: grants}}, now, pki.Evidence{OCSPResponses: [][]byte{raw}})
			if err != nil {
				t.Fatal(err)
			}
			paths, err := session.Paths(t.Context(), c.leaf.Raw)
			if err != nil || len(paths) != 1 {
				t.Fatal(len(paths), err)
			}
			if facts, err := session.AuthenticateEvidence(t.Context(), paths[0]); facts != nil || !errors.Is(err, pki.ErrEvidence) {
				t.Fatal("historical authentication published ambiguous signer facts", reversed, len(facts), err)
			}
			if result, _, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, p7Proofs(t, now, [][]byte{c.leaf.Raw, raw}, []string{"certificate", "ocsp"}, now)); result != nil || !errors.Is(err, pki.ErrEvidence) {
				t.Fatal("past validation accepted an ambiguous local authority", reversed, err)
			}
		}
	})
}

func TestHistoricalOCSPSourcePathsKeepSelectedAnchor(t *testing.T) {
	c := makeChain(t)
	other := testcert.New(t)
	issued, now := verificationTime(), verificationTime().Add(3*time.Hour)
	issuerKey, responderKey := testcert.Key(t), testcert.Key(t)
	template := &x509.Certificate{SerialNumber: big.NewInt(250), Subject: pkix.Name{CommonName: "historical cross-signed OCSP issuer"}, NotBefore: issued.Add(-time.Hour), NotAfter: issued.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{2, 5, 0}}
	first := testcert.Issue(t, template, c.root, issuerKey.Public(), c.rootKey)
	secondTemplate := *template
	secondTemplate.SerialNumber = big.NewInt(251)
	second := testcert.Issue(t, &secondTemplate, other.Root, issuerKey.Public(), other.RootKey)
	leaf := testcert.Issue(t, c.leaf, first, c.leafKey.Public(), issuerKey)
	responder := testcert.Issue(t, &x509.Certificate{SerialNumber: big.NewInt(252), Subject: pkix.Name{CommonName: "cross-signed issuer responder"}, NotBefore: issued.Add(-time.Hour), NotAfter: issued.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}, Value: []byte{5, 0}}}}, first, responderKey.Public(), issuerKey)
	response := func(target, issuer, signer *x509.Certificate, key crypto.Signer) []byte {
		t.Helper()
		query, err := pki.CreateOCSPRequest(target.Raw, issuer.Raw, crypto.SHA256, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := pki.CreateOCSPResponse(t.Context(), query, target.Raw, issuer.Raw, signer.Raw, key, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: issued, ThisUpdate: issued.Add(-time.Minute), NextUpdate: now.Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	responses := [][]byte{response(leaf, first, responder, responderKey), response(first, c.root, c.root, c.rootKey), response(second, other.Root, other.Root, other.RootKey)}
	sunset := now.Add(-30 * time.Minute)
	anchor := sha256.Sum256(c.root.Raw)
	session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw, other.Root.Raw}, Revocation: pki.RequireOCSP}, TrustAnchorSunsets: map[string]time.Time{hex.EncodeToString(anchor[:]): sunset}}, now, pki.Evidence{Intermediates: [][]byte{first.Raw, second.Raw}, OCSPResponses: responses})
	if err != nil {
		t.Fatal(err)
	}
	paths, err := session.Paths(t.Context(), leaf.Raw)
	if err != nil || len(paths) != 2 {
		t.Fatal("expected two exact historical chains", len(paths), err)
	}
	leafDigest := sha256.Sum256(leaf.Raw)
	for _, path := range paths {
		chain := path.ChainDER()
		if len(chain) != 3 {
			t.Fatal("unexpected target chain length", len(chain))
		}
		facts, err := session.AuthenticateEvidence(t.Context(), path)
		if err != nil || len(facts) != 2 {
			t.Fatal("wrong path-bound historical assertions", len(facts), err)
		}
		found := false
		for _, fact := range facts {
			if fact.TargetCertificateSHA256() != hex.EncodeToString(leafDigest[:]) {
				continue
			}
			found = true
			source := fact.SignerChainDER()
			if fact.SignerAuthority() != "delegated" || len(source) != 3 || !bytes.Equal(source[0], responder.Raw) || !bytes.Equal(source[1], chain[1]) || !bytes.Equal(source[2], chain[2]) {
				t.Fatal("responder path borrowed another target chain's anchor")
			}
		}
		if !found {
			t.Fatal("missing delegated target status")
		}
		for _, omitExactIssuer := range []bool{false, true} {
			objects, roles := [][]byte{leaf.Raw, responder.Raw}, []string{"certificate", "certificate"}
			for _, certificate := range []*x509.Certificate{first, second} {
				if !omitExactIssuer || !bytes.Equal(certificate.Raw, chain[1]) {
					objects, roles = append(objects, certificate.Raw), append(roles, "certificate")
				}
			}
			for _, raw := range responses {
				objects, roles = append(objects, raw), append(roles, "ocsp")
			}
			result, _, err := pkipast.ValidatePath(t.Context(), session, path, p7Proofs(t, now, objects, roles, issued))
			if omitExactIssuer {
				if result != nil || !errors.Is(err, pki.ErrUnavailable) {
					t.Fatal("equivalent CA key substituted for exact certificate PoE", result != nil, err)
				}
				continue
			}
			want := now
			if bytes.Equal(chain[2], c.root.Raw) {
				want = sunset
			}
			if result == nil || err != nil || !result.ValidationTime().Equal(want) || result.Path().FingerprintSHA256() != path.FingerprintSHA256() {
				t.Fatal("historical chain inherited another anchor's policy", result != nil, err)
			}
		}
	}
}

func TestHistoricalOCSPAuthorizationCyclesAndDepth(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cyclic  bool
		maximum int
		want    error
	}{
		{"dependency exceeds depth two", false, 2, pki.ErrLimit},
		{"dependency exactly at depth three", false, 3, nil},
		{"dependency below depth four", false, 4, nil},
		{"depth limit precedes cycle", true, 2, pki.ErrLimit},
		{"authorization cycle at depth three", true, 3, pki.ErrUnavailable},
		{"cycle remains rejected with larger budget", true, 4, pki.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, input := historicalResponderGraph(t, tc.cyclic)
			now := verificationTime().Add(30 * time.Minute)
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, MaxChainDepth: tc.maximum, Revocation: pki.RequireOCSP}}, now, input)
			if err != nil {
				t.Fatal(err)
			}
			paths, err := session.Paths(t.Context(), c.leaf.Raw)
			if err != nil || len(paths) != 1 || len(paths[0].ChainDER()) != 2 {
				t.Fatal("target chain itself must fit the depth budget", len(paths), err)
			}
			facts, err := session.AuthenticateEvidence(t.Context(), paths[0])
			if err != nil || len(facts) != 1 || facts[0].Kind() != pki.EvidenceOCSP || facts[0].SignerAuthority() != "delegated" {
				t.Fatal("control OCSP signature must authenticate before dependency evaluation", len(facts), err)
			}
			base, err := pki.NewVerifier(pki.Config{Roots: [][]byte{c.root.Raw}})
			if err != nil {
				t.Fatal(err)
			}
			current, _, err := base.Verify(t.Context(), c.leaf.Raw, now, pki.Evidence{})
			if err != nil || current == nil {
				t.Fatal(err)
			}
			sub, policyErr := session.CheckCurrentPolicy(t.Context(), current)
			objects, roles := [][]byte{c.leaf.Raw}, []string{"certificate"}
			for index, group := range [][][]byte{input.Intermediates, input.CRLs, input.OCSPResponses} {
				for _, raw := range group {
					objects, roles = append(objects, raw), append(roles, []string{"certificate", "crl", "ocsp"}[index])
				}
			}
			proofs := p7Proofs(t, now, objects, roles, verificationTime())
			// Repeat evaluation after failure to verify that active-path state is local
			// to the operation and does not poison this session's authenticated cache.
			for range 2 {
				result, report, pastErr := pkipast.Validate(t.Context(), session, c.leaf.Raw, proofs)
				if tc.want == nil {
					if result == nil || policyErr != nil || sub != "" || pastErr != nil || !result.ValidationTime().Equal(now) {
						t.Fatal("valid dependency rejected at exact depth boundary", sub, policyErr, report.Transitions(), pastErr)
					}
					continue
				}
				// Verification reports retain diagnostics on failure.
				//noinspection GoDfaErrorMayBeNotNil
				if result != nil || !errors.Is(policyErr, tc.want) || !errors.Is(pastErr, tc.want) || sub != "REVOCATION_OUT_OF_BOUNDS_NO_POE" || report.SubIndication() != "NO_POE" {
					t.Fatal("cycle/depth failure returned acceptance or wrong cause", result != nil, sub, policyErr, pastErr)
				}
				if errors.Is(tc.want, pki.ErrLimit) {
					if !errors.Is(policyErr, pki.ErrPolicy) || !errors.Is(pastErr, pki.ErrPolicy) || !strings.Contains(pastErr.Error(), "authorization depth") {
						t.Fatal("lost authorization-depth diagnostic", policyErr, pastErr)
					}
				} else if errors.Is(pastErr, pki.ErrLimit) || !strings.Contains(pastErr.Error(), "authorization cycle") {
					t.Fatal("cycle was treated as ordinary depth exhaustion", pastErr)
				}
			}
		})
	}
}

func TestHistoricalCertificateCyclesAndEscapingPath(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	firstKey, secondKey := testcert.Key(t), testcert.Key(t)
	firstTemplate := &x509.Certificate{SerialNumber: big.NewInt(270), Subject: pkix.Name{CommonName: "cycle CA A"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{2, 7, 0}}
	secondTemplate := &x509.Certificate{SerialNumber: big.NewInt(271), Subject: pkix.Name{CommonName: "cycle CA B"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{2, 7, 1}}
	first := testcert.Issue(t, firstTemplate, secondTemplate, firstKey.Public(), secondKey)
	second := testcert.Issue(t, secondTemplate, firstTemplate, secondKey.Public(), firstKey)
	if first.CheckSignatureFrom(second) != nil || second.CheckSignatureFrom(first) != nil {
		t.Fatal("cyclic issuer graph must contain valid certificate signatures")
	}
	escapeTemplate := *firstTemplate
	escapeTemplate.SerialNumber = big.NewInt(272)
	escape := testcert.Issue(t, &escapeTemplate, c.root, firstKey.Public(), c.rootKey)
	leaf := testcert.Issue(t, c.leaf, first, c.leafKey.Public(), firstKey)
	rootCRL := makeCRL(t, c, false, nil)
	leafCRL := makeCRL(t, chainData{root: escape, rootKey: firstKey}, false, nil)
	proofs := p7Proofs(t, now, [][]byte{leaf.Raw, first.Raw, second.Raw, escape.Raw, rootCRL, leafCRL}, []string{"certificate", "certificate", "certificate", "certificate", "crl", "crl"}, now)
	for _, tc := range []struct {
		name                string
		intermediates       [][]byte
		maximum, candidates int
		want                error
	}{
		{"unanchored cycle terminates", [][]byte{first.Raw, second.Raw}, 3, 0, pki.ErrUnavailable},
		{"anchored control at exact path depth", [][]byte{escape.Raw}, 3, 1, nil},
		{"cycle does not mask anchored escape", [][]byte{first.Raw, second.Raw, escape.Raw}, 5, 2, nil},
		{"overdeep candidate prevents partial historical success", [][]byte{first.Raw, second.Raw, escape.Raw}, 4, 0, pki.ErrLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireCRL, MaxChainDepth: tc.maximum}}, now, pki.Evidence{Intermediates: tc.intermediates, CRLs: [][]byte{rootCRL, leafCRL}})
			if err != nil {
				t.Fatal(err)
			}
			paths, pathErr := session.Paths(t.Context(), leaf.Raw)
			if errors.Is(tc.want, pki.ErrLimit) {
				if paths != nil || !errors.Is(pathErr, pki.ErrLimit) || !errors.Is(pathErr, pki.ErrPolicy) {
					t.Fatal("overdeep search published partial candidates", len(paths), pathErr)
				}
			} else if pathErr != nil || len(paths) != tc.candidates {
				t.Fatal("cyclic issuer graph did not terminate with exact candidates", len(paths), pathErr)
			}
			valid := 0
			for _, path := range paths {
				seen := make(map[[32]byte]bool)
				for _, raw := range path.ChainDER() {
					digest := sha256.Sum256(raw)
					if seen[digest] {
						t.Fatal("candidate repeated an exact certificate")
					}
					seen[digest] = true
				}
				assessment, err := session.CheckPath(t.Context(), path)
				if err == nil && assessment != nil {
					valid++
				} else if assessment != nil || !errors.Is(err, pki.ErrCertificate) {
					t.Fatal("unexpected failure of cyclic prospective path", err)
				}
			}
			result, _, err := pkipast.Validate(t.Context(), session, leaf.Raw, proofs)
			if tc.want != nil {
				if result != nil || !errors.Is(err, tc.want) {
					t.Fatal("cycle/depth failure returned a historical result", result != nil, err)
				}
				return
			}
			if result == nil || err != nil || valid != 1 || len(result.Path().ChainDER()) != 3 || !bytes.Equal(result.Path().ChainDER()[1], escape.Raw) {
				t.Fatal("cyclic branch hid independently valid anchored path", valid, result != nil, err)
			}
		})
	}
}

func historicalResponderGraph(t *testing.T, cyclic bool) (chainData, pki.Evidence) {
	t.Helper()
	c := makeChain(t)
	issued := verificationTime()
	firstKey, secondKey := testcert.Key(t), testcert.Key(t)
	firstName, secondName := pkix.Name{CommonName: "historical OCSP dependency"}, pkix.Name{CommonName: "historical CRL dependency"}
	firstDER, err := asn1.Marshal(firstName.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	secondDER, err := asn1.Marshal(secondName.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	point := func(uri string, issuer []byte) pkix.Extension {
		fields := [][]byte{p6PointName(uri)}
		if len(issuer) != 0 {
			fields = append(fields, der.Wrap(2, 2, true, der.Ctx(4, issuer)))
		}
		return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 31}, Value: der.Seq(der.Seq(fields...))}
	}
	first := testcert.Issue(t, &x509.Certificate{SerialNumber: big.NewInt(260), Subject: firstName, NotBefore: issued.Add(-time.Hour), NotAfter: issued.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, SubjectKeyId: []byte{2, 6, 0}, ExtraExtensions: []pkix.Extension{point("urn:status:second", secondDER)}}, c.root, firstKey.Public(), c.rootKey)
	lastPoint := point("urn:status:root", nil)
	if cyclic {
		lastPoint = point("urn:status:first", firstDER)
	}
	second := testcert.Issue(t, &x509.Certificate{SerialNumber: big.NewInt(261), Subject: secondName, NotBefore: issued.Add(-time.Hour), NotAfter: issued.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign, SubjectKeyId: []byte{2, 6, 1}, ExtraExtensions: []pkix.Extension{lastPoint}}, c.root, secondKey.Public(), c.rootKey)
	secondCRL := p6CRL(t, chainData{root: second, rootKey: secondKey}, 1, issued.Add(-time.Minute), issued.Add(2*time.Hour), -1, der.Seq(p6PointName("urn:status:second"), der.Wrap(2, 4, false, []byte{255})), nil)
	lastCRL := p6CRL(t, c, 1, issued.Add(-time.Minute), issued.Add(2*time.Hour), -1, der.Seq(p6PointName("urn:status:root")), nil)
	if cyclic {
		lastCRL = p6CRL(t, chainData{root: first, rootKey: firstKey}, 1, issued.Add(-time.Minute), issued.Add(2*time.Hour), -1, der.Seq(p6PointName("urn:status:first"), der.Wrap(2, 4, false, []byte{255})), nil)
	}
	query, err := pki.CreateOCSPRequest(c.leaf.Raw, c.root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pki.CreateOCSPResponse(t.Context(), query, c.leaf.Raw, c.root.Raw, first.Raw, firstKey, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: issued, ThisUpdate: issued.Add(-time.Minute), NextUpdate: issued.Add(2 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return c, pki.Evidence{Intermediates: [][]byte{first.Raw, second.Raw}, CRLs: [][]byte{secondCRL, lastCRL}, OCSPResponses: [][]byte{raw}}
}

func TestHistoricalDelegatedResponderAuthority(t *testing.T) {
	c := makeChain(t)
	issued, now := verificationTime(), verificationTime().Add(3*time.Hour)
	key, wrongIssuerKey := testcert.Key(t), testcert.Key(t)
	other := testcert.New(t)
	request, err := pki.CreateOCSPRequest(c.leaf.Raw, c.root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	fallback := p7Response(t, c, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: issued, ThisUpdate: issued.Add(-time.Minute), NextUpdate: now.Add(time.Hour)})
	for _, tc := range []struct {
		name                  string
		mutate                func(*x509.Certificate)
		wrongIssuer, wrongKey bool
		authorized            bool
	}{
		{name: "authorized delegated responder", authorized: true},
		{name: "missing OCSP signing EKU", mutate: func(c *x509.Certificate) { c.ExtKeyUsage = nil }},
		{name: "unrelated EKU", mutate: func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping} }},
		{name: "missing digital signature usage", mutate: func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }},
		{name: "CA cannot be delegated responder", mutate: func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = true, true }},
		{name: "unhandled critical extension", mutate: func(c *x509.Certificate) {
			c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 99}, Critical: true, Value: []byte{5, 0}})
		}},
		{name: "critical nocheck", mutate: func(c *x509.Certificate) { c.ExtraExtensions[0].Critical = true }},
		{name: "nocheck must be DER NULL", mutate: func(c *x509.Certificate) { c.ExtraExtensions[0].Value = []byte{4, 0} }},
		{name: "different issuing CA", wrongIssuer: true},
		{name: "claimed issuer with invalid certificate signature", wrongKey: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			template := &x509.Certificate{SerialNumber: big.NewInt(145), Subject: pkix.Name{CommonName: "historical authority responder"}, NotBefore: issued.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}, Value: []byte{5, 0}}}}
			if tc.mutate != nil {
				tc.mutate(template)
			}
			parent, signer := c.root, crypto.Signer(c.rootKey)
			if tc.wrongIssuer {
				parent, signer = other.Root, other.RootKey
			}
			if tc.wrongKey {
				fakeParent := *c.root
				fakeParent.PublicKey = wrongIssuerKey.Public()
				parent, signer = &fakeParent, wrongIssuerKey
			}
			responder := testcert.Issue(t, template, parent, key.Public(), signer)
			raw, err := pki.CreateOCSPResponse(t.Context(), request, c.leaf.Raw, c.root.Raw, responder.Raw, key, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: issued, ThisUpdate: issued.Add(-time.Minute), NextUpdate: now.Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			for _, addFallback := range []bool{false, true} {
				input := pki.Evidence{OCSPResponses: [][]byte{raw}}
				objects, roles := [][]byte{c.leaf.Raw, responder.Raw, raw}, []string{"certificate", "certificate", "ocsp"}
				if addFallback {
					input.OCSPResponses = append(input.OCSPResponses, fallback)
					objects, roles = append(objects, fallback), append(roles, "ocsp")
				}
				session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireOCSP}}, now, input)
				if err != nil {
					t.Fatal(err)
				}
				paths, err := session.Paths(t.Context(), c.leaf.Raw)
				if err != nil || len(paths) != 1 {
					t.Fatal(len(paths), err)
				}
				facts, err := session.AuthenticateEvidence(t.Context(), paths[0])
				wantFacts := 0
				if tc.authorized {
					wantFacts++
				}
				if addFallback {
					wantFacts++
				}
				if err != nil || len(facts) != wantFacts {
					t.Fatal("authenticated an unauthorized responder", len(facts), wantFacts, err)
				}
				result, _, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, p7Proofs(t, now, objects, roles, issued))
				if tc.authorized || addFallback {
					if result == nil || err != nil || !result.ValidationTime().Equal(now) {
						t.Fatal("unauthorized response poisoned independently valid status", result != nil, err)
					}
				} else if result != nil || !errors.Is(err, pki.ErrUnavailable) {
					t.Fatal("cryptographic signature was mistaken for delegation", result != nil, err)
				}
			}
		})
	}
}

func TestHistoricalDelegatedResponderRevocationAndProofs(t *testing.T) {
	c := makeChain(t)
	issued, now := verificationTime(), verificationTime().Add(30*time.Minute)
	key := testcert.Key(t)
	responder := testcert.Issue(t, &x509.Certificate{SerialNumber: big.NewInt(146), Subject: pkix.Name{CommonName: "responder requiring status"}, NotBefore: issued.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}}, c.root, key.Public(), c.rootKey)
	request, err := pki.CreateOCSPRequest(c.leaf.Raw, c.root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pki.CreateOCSPResponse(t.Context(), request, c.leaf.Raw, c.root.Raw, responder.Raw, key, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: issued, ThisUpdate: issued.Add(-time.Minute), NextUpdate: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	base, err := pki.NewVerifier(pki.Config{Roots: [][]byte{c.root.Raw}})
	if err != nil {
		t.Fatal(err)
	}
	current, _, err := base.Verify(t.Context(), c.leaf.Raw, now, pki.Evidence{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                       string
		reason                     int
		certificateProof, crlProof bool
		pass                       bool
		targetRevoked              bool
	}{
		{"good responder status", -1, true, true, true, false},
		{"responder key revoked after issuance", 1, true, true, true, false},
		{"responder put on hold", 6, true, true, true, false},
		{"response PoE does not prove responder certificate", -1, false, true, false, false},
		{"response PoE does not prove responder CRL", -1, true, false, false, false},
		{"target revocation cannot advance an earlier source bound", 1, true, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var entries []x509.RevocationListEntry
			revokedAt := issued.Add(10 * time.Minute)
			if tc.reason >= 0 {
				entries = []x509.RevocationListEntry{{SerialNumber: responder.SerialNumber, RevocationTime: revokedAt, ReasonCode: tc.reason}}
			}
			crl := p6CRL(t, c, 1, now.Add(-time.Minute), now.Add(time.Hour), -1, nil, entries)
			response := raw
			if tc.targetRevoked {
				response, err = pki.CreateOCSPResponse(t.Context(), request, c.leaf.Raw, c.root.Raw, responder.Raw, key, pki.OCSPResponseTemplate{Status: pki.OCSPRevoked, ProducedAt: now.Add(-time.Minute), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), RevokedAt: issued.Add(20 * time.Minute), RevocationReason: 1})
				if err != nil {
					t.Fatal(err)
				}
			}
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireOCSP}}, now, pki.Evidence{OCSPResponses: [][]byte{response}, CRLs: [][]byte{crl}})
			if err != nil {
				t.Fatal(err)
			}
			sub, policyErr := session.CheckCurrentPolicy(t.Context(), current)
			if tc.reason < 0 {
				if policyErr != nil || sub != "" {
					t.Fatal("valid current responder rejected", sub, policyErr)
				}
			} else {
				want := "REVOKED_CA_NO_POE"
				if tc.targetRevoked {
					want = "REVOKED_NO_POE"
				}
				if !errors.Is(policyErr, pki.ErrRevoked) || sub != want {
					t.Fatal("current policy ignored authenticated revocation", sub, policyErr)
				}
			}
			objects, roles := [][]byte{c.leaf.Raw, response}, []string{"certificate", "ocsp"}
			if tc.certificateProof {
				objects, roles = append(objects, responder.Raw), append(roles, "certificate")
			}
			if tc.crlProof {
				objects, roles = append(objects, crl), append(roles, "crl")
			}
			result, report, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, p7Proofs(t, now, objects, roles, now))
			if !tc.pass {
				want := pki.ErrUnavailable
				if tc.targetRevoked {
					want = pki.ErrEvidence
				}
				// Verification reports retain diagnostics on failure.
				//noinspection GoDfaErrorMayBeNotNil
				if result != nil || !errors.Is(err, want) || report.SubIndication() != "NO_POE" {
					t.Fatal("borrowed response proof for a source dependency", result != nil, report.SubIndication(), err)
				}
				return
			}
			want := now
			if tc.reason >= 0 {
				want = revokedAt
			}
			if err != nil {
				t.Fatal(err)
			} else if result == nil || !result.ValidationTime().Equal(want) {
				t.Fatal("wrong historical source-signer bound", result != nil, report.Transitions(), err)
			}
			if tc.reason >= 0 {
				found := false
				digest := sha256.Sum256(responder.Raw)
				for _, transition := range report.Transitions() {
					if transition.Reason == "revocation" && transition.CertificateSHA256 == hex.EncodeToString(digest[:]) && transition.After.Equal(revokedAt) {
						found = true
					}
				}
				if !found {
					t.Fatal("responder revocation missing from historical explanation", report.Transitions())
				}
			}
		})
	}
}

func TestHistoricalDeltaAndReasonCoverage(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	held := []x509.RevocationListEntry{{SerialNumber: c.leaf.SerialNumber, RevocationTime: now.Add(-20 * time.Minute), ReasonCode: 6}}
	base := p6CRL(t, c, 1, now.Add(-10*time.Minute), now.Add(-time.Minute), -1, nil, held)
	release := p6CRL(t, c, 2, now.Add(-time.Minute), now.Add(time.Hour), 1, nil, []x509.RevocationListEntry{{SerialNumber: c.leaf.SerialNumber, RevocationTime: now.Add(-30 * time.Second), ReasonCode: 8}})
	left := p6CRL(t, c, 1, now.Add(-time.Minute), now.Add(time.Hour), -1, der.Seq(der.Wrap(2, 3, false, []byte{3, 0x78})), nil)
	// Reason masks cover bits1..8. The pair partitions the whole RFC5280 set.
	right := p6CRL(t, c, 1, now.Add(-time.Minute), now.Add(time.Hour), -1, der.Seq(der.Wrap(2, 3, false, []byte{7, 0x07, 0x80})), nil)
	for _, tc := range []struct {
		name          string
		raws          [][]byte
		omitBaseProof bool
		pass          bool
		want          time.Time
	}{
		{"held base", [][]byte{base}, false, true, now.Add(-20 * time.Minute)},
		{"fresh delta supersedes expired base", [][]byte{base, release}, false, true, now},
		{"delta without base", [][]byte{release}, false, false, time.Time{}},
		{"delta missing base PoE", [][]byte{base, release}, true, false, time.Time{}},
		{"partial reason scope", [][]byte{left}, false, false, time.Time{}},
		{"complete reason union", [][]byte{left, right}, false, true, now},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireCRL}}, now, pki.Evidence{CRLs: tc.raws})
			if err != nil {
				t.Fatal(err)
			}
			objects, roles := [][]byte{c.leaf.Raw}, []string{"certificate"}
			for _, raw := range tc.raws {
				if tc.omitBaseProof && bytes.Equal(raw, base) {
					continue
				}
				objects = append(objects, raw)
				roles = append(roles, "crl")
			}
			result, _, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, p7Proofs(t, now, objects, roles, now))
			if tc.pass {
				if err != nil || result == nil || !result.ValidationTime().Equal(tc.want) {
					t.Fatal(result != nil, err)
				}
				if len(tc.raws) == 2 && bytes.Equal(tc.raws[1], release) {
					found := false
					for _, fact := range result.Evidence() {
						if bytes.Equal(fact.DER(), release) {
							found = len(fact.Dependencies()) == 1 && fact.CoveredReasons() == 255
						}
					}
					if !found {
						t.Fatal("lost effective delta dependencies")
					}
				}
			} else if result != nil || !errors.Is(err, pki.ErrUnavailable) {
				t.Fatal(result != nil, err)
			}
		})
	}
}

func TestHistoricalSessionBoundsAndSnapshots(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	raw := makeCRL(t, c, false, nil)
	base := pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireCRL}
	rootDigest := sha256.Sum256(c.root.Raw)
	root := hex.EncodeToString(rootDigest[:])
	freshness := 2 * time.Minute
	options := pki.HistoricalOptions{RevocationFreshness: &freshness, TrustAnchorSunsets: map[string]time.Time{root: now.Add(time.Hour)}, CryptoConstraints: []pki.CryptoConstraint{{Hash: crypto.SHA256, ReliableUntil: now.Add(time.Hour)}}}
	ownedRaw := bytes.Clone(raw)
	session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: base, HistoricalOptions: options}, now, pki.Evidence{CRLs: [][]byte{ownedRaw}})
	if err != nil {
		t.Fatal(err)
	}
	clear(ownedRaw)
	freshness = 0
	options.TrustAnchorSunsets[root] = now.Add(-time.Hour)
	options.CryptoConstraints[0].ReliableUntil = now.Add(-time.Hour)
	current, _, err := session.VerifyCurrent(t.Context(), c.leaf.Raw)
	if err != nil || current == nil {
		t.Fatal(err)
	}
	if sub, err := session.CheckCurrentPolicy(t.Context(), current); err != nil || sub != "" {
		t.Fatal("mutable historical options", sub, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := session.Paths(ctx, c.leaf.Raw); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	paths, err := session.Paths(t.Context(), c.leaf.Raw)
	if err != nil || len(paths) != 1 {
		t.Fatal(len(paths), err)
	}
	if _, err := session.CheckPath(ctx, paths[0]); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := session.AuthenticateEvidence(ctx, paths[0]); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, _, err := pkipast.Validate(ctx, session, c.leaf.Raw, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, _, err := session.VerifyCurrent(ctx, c.leaf.Raw); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := session.CheckCurrentPolicy(ctx, current); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	var zero pki.HistoricalSession
	if _, err := zero.Paths(t.Context(), c.leaf.Raw); !errors.Is(err, pki.ErrPolicy) {
		t.Fatal("zero session accepted", err)
	}
	if _, err := session.CheckPath(t.Context(), &pki.HistoricalPath{}); !errors.Is(err, pki.ErrPolicy) {
		t.Fatal("zero path accepted", err)
	}
	other := makeChain(t)
	otherTemplate := *other.root
	otherTemplate.Subject = pkix.Name{CommonName: "another historical authority"}
	otherTemplate.RawSubject = nil
	otherTemplate.RawIssuer = nil
	otherRoot := testcert.Issue(t, &otherTemplate, &otherTemplate, other.rootKey.Public(), other.rootKey)
	foreignLeaf := testcert.Issue(t, c.leaf, otherRoot, other.leafKey.Public(), other.rootKey)
	empty, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: base}, now, pki.Evidence{})
	if err != nil {
		t.Fatal(err)
	}
	// Verification reports retain diagnostics on failure.
	//noinspection GoDfaErrorMayBeNotNil
	if result, report, err := pkipast.Validate(t.Context(), empty, foreignLeaf.Raw, p7Proofs(t, now, nil, nil, now)); result != nil || !errors.Is(err, pki.ErrUnavailable) || report.SubIndication() != "NO_CERTIFICATE_CHAIN_FOUND" {
		t.Fatal(result != nil, report.SubIndication(), err)
	}
	for _, tc := range []struct {
		name    string
		options pki.HistoricalOptions
	}{
		{"unknown model", pki.HistoricalOptions{Model: "ignored"}},
		{"negative path count", pki.HistoricalOptions{MaxPaths: -1}},
		{"excessive path count", pki.HistoricalOptions{MaxPaths: 257}},
		{"unknown sunset anchor", pki.HistoricalOptions{TrustAnchorSunsets: map[string]time.Time{"unknown": now}}},
		{"multiple crypto selectors", pki.HistoricalOptions{CryptoConstraints: []pki.CryptoConstraint{{Hash: crypto.SHA256, SignatureAlgorithm: x509.ECDSAWithSHA256, ReliableUntil: now}}}},
		{"unknown crypto selector", pki.HistoricalOptions{CryptoConstraints: []pki.CryptoConstraint{{SignatureAlgorithm: x509.SignatureAlgorithm(999), ReliableUntil: now}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if result, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: base, HistoricalOptions: tc.options}, now, pki.Evidence{}); result != nil || !errors.Is(err, pki.ErrPolicy) {
				t.Fatal(result != nil, err)
			}
		})
	}
	raw = makeCRL(t, c, false, &x509.RevocationList{Number: big.NewInt(4), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Value: make([]byte, 1024)}}})
	tooSmall := base
	tooSmall.MaxEvidenceBytes = len(raw) - 1
	if result, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: tooSmall}, now, pki.Evidence{CRLs: [][]byte{raw}}); result != nil || !errors.Is(err, pki.ErrLimit) {
		t.Fatal(result != nil, err)
	}
	fitting := base
	fitting.MaxEvidenceBytes = len(raw)
	if result, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: fitting}, now, pki.Evidence{CRLs: [][]byte{raw}}); result == nil || err != nil {
		t.Fatal(result != nil, err)
	}
}

func TestHistoricalIssuerToTargetOrder(t *testing.T) {
	c := makeChain(t)
	at := verificationTime()
	now := at.Add(3 * time.Hour)
	caKey := testcert.Key(t)
	template := &x509.Certificate{SerialNumber: big.NewInt(100), Subject: pkix.Name{CommonName: "historical time-order intermediate"}, NotBefore: at.Add(-8 * time.Hour), NotAfter: at.Add(8 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{4, 5, 6}}
	ca := testcert.Issue(t, template, c.root, caKey.Public(), c.rootKey)
	leaf := testcert.Issue(t, c.leaf, ca, c.leafKey.Public(), caKey)
	caList := p6CRL(t, c, 1, at.Add(time.Hour), at.Add(2*time.Hour), -1, nil, nil)
	leafList := p6CRL(t, chainData{root: ca, rootKey: caKey}, 1, at.Add(-10*time.Minute), at.Add(-5*time.Minute), -1, nil, nil)
	source := sha256.Sum256([]byte("issuer to target chronological vector"))
	facts := []historicalproof.Fact{{Digest: sha256.Sum256(ca.Raw), Source: source, At: at.Add(-30 * time.Minute), Kind: "certificate"}, {Digest: sha256.Sum256(leaf.Raw), Source: source, At: at.Add(-30 * time.Minute), Kind: "certificate"}, {Digest: sha256.Sum256(caList), Source: source, At: at.Add(time.Hour), Kind: "crl"}, {Digest: sha256.Sum256(leafList), Source: source, At: at.Add(-10 * time.Minute), Kind: "crl"}}
	proofs, err := historicalproof.New(t.Context(), now, facts)
	if err != nil {
		t.Fatal(err)
	}
	for _, reverse := range []bool{false, true} {
		t.Run(strconv.FormatBool(reverse), func(t *testing.T) {
			lists := [][]byte{caList, leafList}
			if reverse {
				lists[0], lists[1] = lists[1], lists[0]
			}
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireCRL}}, now, pki.Evidence{Intermediates: [][]byte{ca.Raw}, CRLs: lists})
			if err != nil {
				t.Fatal(err)
			}
			result, report, err := pkipast.Validate(t.Context(), session, leaf.Raw, proofs)
			if err != nil || result == nil || !result.ValidationTime().Equal(at.Add(-10*time.Minute)) {
				t.Fatal(result != nil, err)
			}
			transitions := report.Transitions()
			caDigest := sha256.Sum256(ca.Raw)
			leafDigest := sha256.Sum256(leaf.Raw)
			if len(transitions) != 2 || transitions[0].CertificateSHA256 != hex.EncodeToString(caDigest[:]) || !transitions[0].After.Equal(at.Add(time.Hour)) || transitions[1].CertificateSHA256 != hex.EncodeToString(leafDigest[:]) || !transitions[1].Before.Equal(at.Add(time.Hour)) {
				t.Fatal("wrong processing order", transitions)
			}
		})
	}
}

func TestHistoricalGenerationEncodings(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	caKey := testcert.Key(t)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(55), Subject: pkix.Name{CommonName: "generation encoding intermediate"}, NotBefore: now.Add(-8 * time.Hour), NotAfter: now.Add(8 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{6, 7, 8}}
	ca := testcert.Issue(t, caTemplate, c.root, caKey.Public(), c.rootKey)
	for _, tc := range []struct {
		name     string
		value    []byte
		critical bool
	}{
		{"wrong ASN1 type", der.Octets([]byte("20261008110000Z")), false},
		{"offset encoding", der.Wrap(0, asn1.TagGeneralizedTime, false, []byte("20261008110000+0000")), false},
		{"fractional encoding", der.Wrap(0, asn1.TagGeneralizedTime, false, []byte("20261008110000.5Z")), false},
		{"unsupported critical semantics", der.Wrap(0, asn1.TagGeneralizedTime, false, []byte("20261008110000Z")), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local := *c.leaf
			local.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 36, 8, 3, 1}, Value: tc.value, Critical: tc.critical}}
			leaf := testcert.Issue(t, &local, ca, c.leafKey.Public(), caKey)
			session, err := pki.NewHistoricalSession(
				t.Context(),
				pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}}, Model: pki.ChainModel},
				now,
				pki.Evidence{Intermediates: [][]byte{ca.Raw}},
			)
			if err != nil {
				t.Fatal(err)
			}
			paths, err := session.Paths(t.Context(), leaf.Raw)
			if err != nil || len(paths) != 1 {
				t.Fatal(len(paths), err)
			}
			if result, err := session.CheckPath(t.Context(), paths[0]); result != nil || !errors.Is(err, pki.ErrCertificate) {
				t.Fatal("invalid generation metadata accepted", result != nil, err)
			}
		})
	}
}

func TestHistoricalAuthenticationBindings(t *testing.T) {
	c := makeChain(t)
	other := makeChain(t)
	now := verificationTime()
	foreignList := makeCRL(t, other, false, nil)
	ownList := makeCRL(t, c, false, nil)
	for _, tc := range []struct {
		name   string
		source []byte
		pass   bool
	}{
		{"matching source anchor", ownList, true},
		{"other explicitly trusted source anchor", foreignList, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw, other.root.Raw}, Revocation: pki.RequireCRL}}, now, pki.Evidence{CRLs: [][]byte{tc.source}})
			if err != nil {
				t.Fatal(err)
			}
			paths, err := session.Paths(t.Context(), c.leaf.Raw)
			if err != nil {
				t.Fatal(err)
			}
			var path *pki.HistoricalPath
			for _, candidate := range paths {
				chain := candidate.ChainDER()
				if bytes.Equal(chain[len(chain)-1], c.root.Raw) {
					path = candidate
				}
			}
			if path == nil {
				t.Fatal("missing selected target path")
			}
			claims, err := session.AuthenticateEvidence(t.Context(), path)
			if err != nil || (len(claims) == 1) != tc.pass {
				t.Fatal("wrong source anchor binding", len(claims), err)
			}
		})
	}
	template := *c.leaf
	template.SerialNumber = big.NewInt(777)
	unrelated := testcert.Issue(t, &template, c.root, c.leafKey.Public(), c.rootKey)
	foreign := p7Response(t, chainData{root: c.root, rootKey: c.rootKey, leaf: unrelated}, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: now, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Minute)})
	correct := p7Response(t, c, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: now, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Minute)})
	duplicate := rewriteOCSPData(t, correct, c.rootKey, func(fields []asn1.RawValue) [][]byte {
		entries, err := der.Sequence(fields[2], 1, 64)
		if err != nil {
			t.Fatal(err)
		}
		fields[2].FullBytes = der.Seq(entries[0].FullBytes, entries[0].FullBytes)
		return ocspFieldBytes(fields)
	})
	for _, tc := range []struct {
		name      string
		responses [][]byte
		pass      bool
		want      error
	}{
		{"foreign status is not target status", [][]byte{foreign}, false, nil},
		{"foreign response does not mask matching source", [][]byte{foreign, correct}, true, nil},
		{"ambiguous matching response rejected", [][]byte{duplicate}, false, pki.ErrEvidence},
		{"good response does not hide duplicate match", [][]byte{correct, duplicate}, false, pki.ErrEvidence},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireOCSP}}, now, pki.Evidence{OCSPResponses: tc.responses})
			if err != nil {
				t.Fatal(err)
			}
			paths, err := session.Paths(t.Context(), c.leaf.Raw)
			if err != nil || len(paths) != 1 {
				t.Fatal(len(paths), err)
			}
			claims, err := session.AuthenticateEvidence(t.Context(), paths[0])
			if tc.want != nil {
				if len(claims) != 0 || !errors.Is(err, tc.want) {
					t.Fatal(len(claims), err)
				}
				return
			}
			if err != nil || (len(claims) == 1) != tc.pass {
				t.Fatal(len(claims), err)
			}
		})
	}
}

func TestHistoricalSourceIssuanceBounds(t *testing.T) {
	c := makeChain(t)
	at := verificationTime()
	now := at.Add(28 * time.Hour)
	for _, tc := range []struct {
		name   string
		issued time.Time
		pass   bool
	}{
		{"CRL signer lifetime inclusive", c.root.NotAfter, true},
		{"CRL issued after signer expiry", c.root.NotAfter.Add(time.Second), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := p6CRL(t, c, 1, tc.issued, tc.issued.Add(time.Hour), -1, nil, nil)
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireCRL}}, now, pki.Evidence{CRLs: [][]byte{raw}})
			if err != nil {
				t.Fatal(err)
			}
			paths, err := session.Paths(t.Context(), c.leaf.Raw)
			if err != nil || len(paths) != 1 {
				t.Fatal(len(paths), err)
			}
			facts, err := session.AuthenticateEvidence(t.Context(), paths[0])
			if err != nil || (len(facts) == 1) != tc.pass {
				t.Fatal(len(facts), err)
			}
		})
	}
	request, err := pki.CreateOCSPRequest(c.leaf.Raw, c.root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, valid := range []bool{false, true} {
		t.Run("OCSP signer issuance lifetime "+strconv.FormatBool(valid), func(t *testing.T) {
			key := testcert.Key(t)
			end := at.Add(-time.Minute)
			if valid {
				end = at.Add(time.Minute)
			}
			template := &x509.Certificate{SerialNumber: big.NewInt(222), Subject: pkix.Name{CommonName: "issued status signer"}, NotBefore: at.Add(-time.Hour), NotAfter: end, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}, Value: []byte{5, 0}}}}
			responder := testcert.Issue(t, template, c.root, key.Public(), c.rootKey)
			raw, err := pki.CreateOCSPResponse(t.Context(), request, c.leaf.Raw, c.root.Raw, responder.Raw, key, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: at, ThisUpdate: at.Add(-time.Minute), NextUpdate: at.Add(time.Minute)})
			if err != nil {
				t.Fatal(err)
			}
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireOCSP}}, now, pki.Evidence{OCSPResponses: [][]byte{raw}})
			if err != nil {
				t.Fatal(err)
			}
			paths, err := session.Paths(t.Context(), c.leaf.Raw)
			if err != nil || len(paths) != 1 {
				t.Fatal(len(paths), err)
			}
			facts, err := session.AuthenticateEvidence(t.Context(), paths[0])
			if err != nil || (len(facts) == 1) != valid {
				t.Fatal(len(facts), err)
			}
		})
	}
}

func TestHistoricalEmbeddedCertificates(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	responderTemplate := *c.leaf
	responderTemplate.SerialNumber = big.NewInt(78)
	responderTemplate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
	responder := testcert.Issue(t, &responderTemplate, c.root, c.leafKey.Public(), c.rootKey)
	request, err := pki.CreateOCSPRequest(c.leaf.Raw, c.root.Raw, crypto.SHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pki.CreateOCSPResponse(t.Context(), request, c.leaf.Raw, c.root.Raw, responder.Raw, c.leafKey, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: now, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	certificates, err := pki.InspectOCSPCertificates(t.Context(), raw)
	if err != nil || len(certificates) != 1 || !bytes.Equal(certificates[0], responder.Raw) {
		t.Fatal(len(certificates), err)
	}
	t.Run("cancellation", func(t *testing.T) {
		checkHistoricalCancellation(t, func(ctx context.Context) (bool, error) {
			result, err := pki.InspectOCSPCertificates(ctx, raw)
			return result != nil, err
		})
	})
	clear(certificates[0])
	next, err := pki.InspectOCSPCertificates(t.Context(), raw)
	if err != nil || !bytes.Equal(next[0], responder.Raw) {
		t.Fatal("inspection retained caller storage", err)
	}
	// The parser reports actual byte containment only. It must not pretend that
	// syntactic inspection verified an envelope signature or conferred trust.
	broken := rewriteOCSPData(t, raw, c.leafKey, ocspFieldBytes)
	value, err := der.Read(broken, len(broken))
	if err != nil {
		t.Fatal(err)
	}
	outer, err := der.Sequence(value, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	response, err := der.Explicit(outer[1], 0)
	if err != nil {
		t.Fatal(err)
	}
	responseFields, err := der.Sequence(response, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	basic, err := der.Read(responseFields[1].Bytes, len(broken))
	if err != nil {
		t.Fatal(err)
	}
	fields, err := der.Sequence(basic, 3, 4)
	if err != nil {
		t.Fatal(err)
	}
	signatureBits := bytes.Clone(fields[2].FullBytes)
	signatureBits[len(signatureBits)-1] ^= 1
	fields[2].FullBytes = signatureBits
	broken = der.Seq(outer[0].FullBytes, der.Ctx(0, der.Seq(responseFields[0].FullBytes, der.Octets(der.Seq(ocspFieldBytes(fields)...)))))
	if certificates, err := pki.InspectOCSPCertificates(t.Context(), broken); err != nil || len(certificates) != 1 || !bytes.Equal(certificates[0], responder.Raw) {
		t.Fatal("inspection confused containment and authentication", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := pki.InspectOCSPCertificates(ctx, raw); result != nil || !errors.Is(err, context.Canceled) {
		t.Fatal(result != nil, err)
	}
	if result, err := pki.InspectOCSPCertificates(nil, raw); result != nil || !errors.Is(err, pki.ErrPolicy) {
		t.Fatal(result != nil, err)
	}
	if result, err := pki.InspectOCSPCertificates(t.Context(), raw[:len(raw)-1]); result != nil || !errors.Is(err, pki.ErrEvidence) {
		t.Fatal(result != nil, err)
	}
}

func TestHistoricalConstraintIndications(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	raw := makeCRL(t, c, false, nil)
	for _, tc := range []struct {
		name  string
		usage x509.ExtKeyUsage
		pass  bool
	}{
		{"configured signer usage", x509.ExtKeyUsageCodeSigning, true},
		{"wrong configured usage", x509.ExtKeyUsageServerAuth, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, KeyUsages: []x509.ExtKeyUsage{tc.usage}, Revocation: pki.RequireCRL}}, now, pki.Evidence{CRLs: [][]byte{raw}})
			if err != nil {
				t.Fatal(err)
			}
			result, report, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, p7Proofs(t, now, [][]byte{c.leaf.Raw, raw}, []string{"certificate", "crl"}, now))
			if tc.pass {
				if err != nil {
					t.Fatal(err)
				} else if result == nil || report.SubIndication() != "" {
					t.Fatal(result != nil, report.SubIndication(), err)
				}
			} else {
				// Verification reports retain diagnostics on failure.
				// noinspection GoDfaErrorMayBeNotNil
				if result != nil || !errors.Is(err, pki.ErrCertificate) || report.SubIndication() != "CHAIN_CONSTRAINTS_FAILURE" {
					t.Fatal(result != nil, report.SubIndication(), err)
				}
			}
		})
	}
}

func TestHistoricalMixedCryptoCutoffs(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	raw := makeCRL(t, c, false, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), SignatureAlgorithm: x509.ECDSAWithSHA384})
	sourceCutoff := now.Add(-20 * time.Second)
	certificateCutoff := now.Add(-10 * time.Second)
	for _, tc := range []struct {
		name    string
		proofAt time.Time
		pass    bool
	}{
		{"both signed materials protected", now.Add(-45 * time.Second), true},
		{"source proof exactly at earliest cutoff", sourceCutoff, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, err := pki.NewHistoricalSession(t.Context(), pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireCRL}, CryptoConstraints: []pki.CryptoConstraint{{Hash: crypto.SHA256, ReliableUntil: certificateCutoff}, {Hash: crypto.SHA384, ReliableUntil: sourceCutoff}}}, now, pki.Evidence{CRLs: [][]byte{raw}})
			if err != nil {
				t.Fatal(err)
			}
			result, _, err := pkipast.Validate(t.Context(), session, c.leaf.Raw, p7Proofs(t, now, [][]byte{c.leaf.Raw, raw}, []string{"certificate", "crl"}, tc.proofAt))
			if tc.pass {
				if err != nil || result == nil || !result.ValidationTime().Equal(sourceCutoff) {
					t.Fatal(result != nil, err)
				}
			} else if result != nil || !errors.Is(err, pki.ErrUnavailable) {
				t.Fatal(result != nil, err)
			}
		})
	}
}

func TestHistoricalFreshnessDependenciesAreTargetBound(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	proofTime := now.Add(-time.Hour)
	caKey := testcert.Key(t)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(300), Subject: pkix.Name{CommonName: "mixed composite intermediate"}, NotBefore: now.Add(-8 * time.Hour), NotAfter: now.Add(8 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{3, 0, 0}}
	ca := testcert.Issue(t, caTemplate, c.root, caKey.Public(), c.rootKey)
	local := *c.leaf
	local.NotBefore = now.Add(-6 * time.Hour)
	local.NotAfter = now.Add(6 * time.Hour)
	point := der.Seq(der.Wrap(2, 2, true, der.Ctx(4, c.root.RawSubject)))
	local.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 31}, Value: der.Seq(point)}}
	leaf := testcert.Issue(t, &local, ca, c.leafKey.Public(), caKey)
	scope := der.Seq(der.Wrap(2, 4, false, []byte{255}))
	base := p6CRL(t, c, 1, now.Add(-2*time.Hour), now.Add(10*time.Minute), -1, scope, nil)
	delta := p6CRL(t, c, 2, proofTime, now.Add(-30*time.Minute), 1, scope, nil)
	signerEvidence := pki.Evidence{Intermediates: [][]byte{ca.Raw}, CRLs: [][]byte{base, delta}}
	verifier, err := pki.NewVerifier(pki.Config{Roots: [][]byte{c.root.Raw}, Revocation: pki.RequireCRL})
	if err != nil {
		t.Fatal(err)
	}
	// This is a core-phase fixture after format cryptographic validation. Its
	// timestamp actually hashes the exact bundle whose children receive PoE.
	signatureValue := []byte("already verified core-phase signature value")
	protected := [][]byte{signatureValue, leaf.Raw, ca.Raw, c.root.Raw, base}
	roles := []string{"signature", "certificate", "certificate", "certificate", "crl"}
	objects := make([]historical.Object, 0, len(protected)+1)
	children := make([][32]byte, 0, len(protected))
	for index, raw := range protected {
		objects = append(objects, historical.Object{Bytes: raw, Kind: historicalproof.Kind(roles[index])})
		children = append(children, sha256.Sum256(raw))
	}
	bundle := bytes.Join(protected, nil)
	objects = append(objects, historical.Object{Bytes: bundle, Kind: "data", Contains: children})
	tsaChain := testcert.New(t)
	policy := asn1.ObjectIdentifier{1, 2, 3, 5, 8}
	tsa, err := timestamp.NewVerifier(timestamp.Config{PKI: pki.Config{Roots: [][]byte{tsaChain.Root.Raw}, Revocation: pki.RequireCRL}, Certificates: [][]byte{tsaChain.TSA.Raw}, AllowedPolicies: []asn1.ObjectIdentifier{policy}})
	if err != nil {
		t.Fatal(err)
	}
	request, err := timestamp.CreateRequest(t.Context(), bundle, timestamp.RequestOptions{Hash: crypto.SHA256, Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	response, err := timestamp.IssueResponse(t.Context(), request.DER(), tsaChain.TSAKey, tsaChain.TSA.Raw, timestamp.IssueOptions{Policy: policy, SerialNumber: big.NewInt(77), GenTime: proofTime})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := timestamp.ParseResponse(t.Context(), response)
	if err != nil {
		t.Fatal(err)
	}
	token, err := timestamp.ParseToken(t.Context(), envelope.TokenDER())
	if err != nil {
		t.Fatal(err)
	}
	zero := time.Duration(0)
	input := historical.Input{Signature: sha256.Sum256(signatureValue), Certificate: leaf.Raw, SignatureMethod: x509.ECDSAWithSHA256, Hashes: []crypto.Hash{crypto.SHA256}, Objects: objects, Timestamps: []historical.Candidate{{Token: token, Imprint: request.Imprint(), Covered: [][32]byte{sha256.Sum256(bundle)}, Archive: true}}}
	config := historical.Config{Signer: verifier, TSA: tsa, MissingAccuracy: &zero, RequireAllTimestamps: true}
	for _, archive := range []bool{false, true} {
		t.Run(strconv.FormatBool(archive), func(t *testing.T) {
			selected := input
			if !archive {
				selected.Timestamps = nil
			}
			report, err := historical.Validate(t.Context(), config, selected, now, signerEvidence, pki.Evidence{CRLs: [][]byte{testcert.CRL(t, tsaChain)}})
			if !archive {
				// Verification reports retain diagnostics on failure.
				//noinspection GoDfaErrorMayBeNotNil
				if err == nil || report.Indication == historical.Passed || report.SubIndication != "TRY_LATER" {
					t.Fatal("missing historical proof accepted", report.SubIndication, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			} else if report.Indication != historical.Passed || !report.Validation.Equal(proofTime) {
				t.Fatal("another target's delta dependency suppressed signer head", report.Indication, report.SubIndication, err)
			}
			leafHash := sha256.Sum256(leaf.Raw)
			caHash := sha256.Sum256(ca.Raw)
			leafHead, caComposite := false, false
			for _, fact := range report.Past.Evidence() {
				if fact.TargetCertificateSHA256() == hex.EncodeToString(leafHash[:]) && bytes.Equal(fact.DER(), base) && len(fact.Dependencies()) == 0 {
					leafHead = true
				}
				if fact.TargetCertificateSHA256() == hex.EncodeToString(caHash[:]) && bytes.Equal(fact.DER(), delta) && len(fact.Dependencies()) == 1 {
					caComposite = true
				}
			}
			if !leafHead || !caComposite {
				t.Fatal("fixture did not select distinct target composite roles", leafHead, caComposite)
			}
		})
	}
}

func p7Proofs(t *testing.T, now time.Time, objects [][]byte, roles []string, at time.Time) *historicalproof.Set {
	t.Helper()
	source := sha256.Sum256([]byte("published historical building-block vector"))
	facts := make([]historicalproof.Fact, 0, len(objects))
	for index, object := range objects {
		facts = append(facts, historicalproof.Fact{Digest: sha256.Sum256(object), Source: source, At: at, Kind: historicalproof.Kind(roles[index])})
	}
	set, err := historicalproof.New(t.Context(), now, facts)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// An issuer's stale status moves the control time for its child. A child
// response or proof first seen after that boundary must not be used, even
// if it would otherwise be preferred at the original validation time.
func TestHistoricalIntermediateStatusTransitions(t *testing.T) {
	c := makeChain(t)
	now := verificationTime()
	key := testcert.Key(t)
	ca := testcert.Issue(t, &x509.Certificate{SerialNumber: big.NewInt(44), Subject: pkix.Name{CommonName: "intermediate status"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{4, 5, 6}}, c.root, key.Public(), c.rootKey)
	leaf := testcert.Issue(t, c.leaf, ca, c.leafKey.Public(), key)
	bound := now.Add(-10 * time.Minute)
	earlier := bound.Add(-10 * time.Minute)
	limit := 10 * time.Minute
	for _, mode := range []pki.RevocationMode{pki.RequireCRL, pki.RequireOCSP} {
		t.Run(string(mode), func(t *testing.T) {
			issue := func(pair chainData, issued time.Time, number int64) []byte {
				t.Helper()
				if mode == pki.RequireCRL {
					return makeCRL(t, pair, false, &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: issued, NextUpdate: now.Add(time.Hour)})
				}
				return p7Response(t, pair, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: issued, ThisUpdate: issued, NextUpdate: now.Add(time.Hour)})
			}
			parent := issue(chainData{root: c.root, rootKey: c.rootKey, leaf: ca}, bound, 1)
			child := chainData{root: ca, rootKey: key, leaf: leaf}
			old := issue(child, earlier, 1)
			newer := issue(child, bound.Add(time.Second), 2)
			evidence := pki.Evidence{}
			inputs := [][]byte{newer, old, parent}
			kind := historicalproof.CRL
			if mode == pki.RequireOCSP {
				kind = historicalproof.OCSP
				evidence.OCSPResponses = inputs
			} else {
				evidence.CRLs = inputs
			}
			cfg := pki.HistoricalConfig{PKI: pki.Config{Roots: [][]byte{c.root.Raw}, Intermediates: [][]byte{ca.Raw}, Revocation: mode}, RevocationFreshness: &limit}
			session, err := pki.NewHistoricalSession(t.Context(), cfg, now, evidence)
			if err != nil {
				t.Fatal(err)
			}
			digest := func(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
			for _, late := range []int{-1, 0, 1} {
				facts := []historicalproof.Fact{
					{Digest: sha256.Sum256(leaf.Raw), Kind: historicalproof.Certificate, At: bound},
					{Digest: sha256.Sum256(old), Kind: kind, At: bound},
					{Digest: sha256.Sum256(ca.Raw), Kind: historicalproof.Certificate, At: now},
					{Digest: sha256.Sum256(parent), Kind: kind, At: now},
					{Digest: sha256.Sum256(newer), Kind: kind, At: now},
				}
				if late >= 0 {
					facts[late].At = bound.Add(time.Nanosecond)
				}
				for i := range facts {
					facts[i].Source = sha256.Sum256([]byte("historical chain proof"))
				}
				proofs, err := historicalproof.New(t.Context(), now, facts)
				if err != nil {
					t.Fatal(err)
				}
				result, report, err := pkipast.Validate(t.Context(), session, leaf.Raw, proofs)
				changes := report.Transitions()
				if len(changes) == 0 || changes[0].Reason != "freshness" || changes[0].CertificateSHA256 != digest(ca.Raw) || changes[0].EvidenceSHA256 != digest(parent) || !changes[0].Before.Equal(now) || !changes[0].After.Equal(bound) {
					t.Fatal("wrong issuer transition", changes, err)
				}
				if late >= 0 {
					if result != nil || !errors.Is(err, pki.ErrUnavailable) || report.SubIndication() != "NO_POE" || len(changes) != 1 {
						t.Fatal("late child proof accepted", late, changes, err)
					}
					continue
				}
				if err != nil || result == nil || !result.ValidationTime().Equal(earlier) || len(result.Evidence()) != 2 || len(changes) != 2 || changes[1].Reason != "freshness" || changes[1].CertificateSHA256 != digest(leaf.Raw) || changes[1].EvidenceSHA256 != digest(old) || !changes[1].Before.Equal(bound) || !changes[1].After.Equal(earlier) {
					t.Fatal("wrong child transition", changes, err)
				}
			}
		})
	}
}
