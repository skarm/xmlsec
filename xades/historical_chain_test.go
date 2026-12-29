package xades_test

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

// The signer timestamp proves the signature. Only the archive proves that
// the leaf certificate and its old status were present by the issuer slide.
func TestHistoricalChainFreshness(t *testing.T) {
	now := testcert.Now()
	limit := 10 * time.Minute
	bound := now.Add(-limit)
	earlier := bound.Add(-limit)
	c := testcert.New(t)
	export := os.Getenv("XMLSEC_P7_EXPORT_CHAIN")
	if export != "" {
		if err := os.MkdirAll(export, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(export, "chain-root.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Root.Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	key := testcert.Key(t)
	ca := testcert.Issue(t, &x509.Certificate{SerialNumber: big.NewInt(44), Subject: pkix.Name{CommonName: "intermediate status"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{4, 5, 6}}, c.Root, key.Public(), c.RootKey)
	c.Leaf = testcert.Issue(t, c.Leaf, ca, c.LeafKey.Public(), key)
	basic, _, err := xades.SignBasicEnveloped(t.Context(), input(t), c.LeafKey, c.Leaf.Raw, xades.SignOptions{SignatureMethod: xmldsig.ECDSASHA256, ClaimedSigningTime: earlier.Add(-time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	tsa := timeOptions(t, c)
	tsa.At = bound
	tsa.Evidence = pki.Evidence{CRLs: [][]byte{datedCRL(t, c, earlier, 1)}}
	for _, mode := range []pki.RevocationMode{pki.RequireCRL, pki.RequireOCSP} {
		t.Run(string(mode), func(t *testing.T) {
			issue := func(cert, issuer *x509.Certificate, signer crypto.Signer, at time.Time, number int64) []byte {
				t.Helper()
				next := now.Add(time.Hour)
				if mode == pki.RequireCRL {
					crl, e := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: at, NextUpdate: next}, issuer, signer)
					if e != nil {
						t.Fatal(e)
					}
					return crl
				}
				req, e := pki.CreateOCSPRequest(cert.Raw, issuer.Raw, crypto.SHA256, nil)
				if e != nil {
					t.Fatal(e)
				}
				response, e := pki.CreateOCSPResponse(t.Context(), req, cert.Raw, issuer.Raw, issuer.Raw, signer, pki.OCSPResponseTemplate{Status: pki.OCSPGood, ProducedAt: at, ThisUpdate: at, NextUpdate: next})
				if e != nil {
					t.Fatal(e)
				}
				return response
			}
			evidence := func(values ...[]byte) pki.Evidence {
				if mode == pki.RequireCRL {
					return pki.Evidence{CRLs: values}
				}
				return pki.Evidence{OCSPResponses: values}
			}
			parent := issue(ca, c.Root, c.RootKey, bound, 2)
			old := issue(c.Leaf, ca, key, earlier, 1)
			newer := issue(c.Leaf, ca, key, bound.Add(time.Second), 2)
			trust := pki.Config{Roots: [][]byte{c.Root.Raw}, Intermediates: [][]byte{ca.Raw}, Revocation: mode}
			closed, e := xades.NewValidator(xades.ValidatorConfig{SignerPKI: trust, TSA: tsa.TSA, MinimumLevel: xades.LevelLT})
			if e != nil {
				t.Fatal(e)
			}
			zero := time.Duration(0)
			config := xades.HistoricalConfig{SignerPKI: pki.HistoricalConfig{PKI: trust, HistoricalOptions: pki.HistoricalOptions{RevocationFreshness: &limit}}, TSA: tsa.TSA, MissingTSAAccuracy: &zero, RequireAllTimestamps: true}
			v := newHistoricalValidator(t, config)
			config.RecheckSignerFreshness = true
			retry := newHistoricalValidator(t, config)
			for _, tc := range []struct {
				name               string
				signature, archive time.Time
			}{
				{"on time", earlier, bound},
				{"late archive", earlier, bound.Add(time.Second)},
				{"late signature", earlier.Add(time.Second), bound},
			} {
				t.Run(tc.name, func(t *testing.T) {
					stamped, _, e := xades.AddSignatureTimestamp(t.Context(), basic, xmldsig.Signatures(basic)[0], c.Leaf.Raw, datedTSA{chain: c, gen: tc.signature}, xades.AddTimestampOptions{Validation: tsa})
					if e != nil {
						t.Fatal(e)
					}
					embedded, _, e := closed.EmbedValidationMaterial(t.Context(), stamped, xmldsig.Signatures(stamped)[0], c.Leaf.Raw, bound, xades.ValidationEvidence{Signer: evidence(parent, old), TSA: tsa.Evidence})
					if e != nil {
						t.Fatal(e)
					}
					archived, _, e := closed.AddArchiveTimestamp(t.Context(), embedded, xmldsig.Signatures(embedded)[0], c.Leaf.Raw, tc.archive, &archiveTransport{key: c.TSAKey, cert: c.TSA.Raw, root: c.Root.Raw, now: tc.archive}, xades.AddArchiveOptions{})
					if e != nil {
						t.Fatal(e)
					}
					if export != "" {
						raw, err := archived.XML(t.Context())
						if err != nil {
							t.Fatal(err)
						}
						prefix := strings.TrimPrefix(string(mode), "require-")
						if err = os.WriteFile(filepath.Join(export, "chain-"+prefix+"-"+strings.ReplaceAll(tc.name, " ", "-")+".xml"), raw, 0o600); err != nil {
							t.Fatal(err)
						}
					}
					got, detail, e := retry.Validate(t.Context(), archived, xmldsig.Signatures(archived)[0], c.Leaf.Raw, now, xades.ValidationEvidence{})
					if e != nil || got == nil || got.CurrentSignerTrust() == nil || got.PastSignerTrust() != nil || !detail.ValidationTime().Equal(now) || !detail.BestSignatureTime().Equal(tc.signature) || detail.InitialCertificateAssessment().StaleEvidence == nil || !detail.SignerCertificateAssessment().FreshnessAt.Equal(tc.signature) || len(detail.SignerCertificateAssessment().Evidence) != 2 {
						t.Fatal("current path freshness retry", e)
					}
					if tc.name == "late signature" {
						boundary := time.Second
						config.SignerPKI.RevocationFreshness = &boundary
						strict := newHistoricalValidator(t, config)
						got, detail, e = strict.Validate(t.Context(), archived, xmldsig.Signatures(archived)[0], c.Leaf.Raw, now, xades.ValidationEvidence{})
						if e == nil || got != nil || detail.SubIndication() != "TRY_LATER" {
							t.Fatal("stale leaf at proof time", e)
						}
					}
					result, report, e := v.Validate(t.Context(), archived, xmldsig.Signatures(archived)[0], c.Leaf.Raw, now, xades.ValidationEvidence{Signer: evidence(newer)})
					if !report.BestSignatureTime().Equal(tc.signature) || report.SignerCertificateAssessment().SubIndication != "TRY_LATER" {
						t.Fatal("wrong proof or initial assessment", report.BestSignatureTime(), report.SubIndication(), e)
					}
					var slides []xades.HistoricalStep
					for _, step := range report.Steps() {
						switch step.Action {
						case "freshness":
							slides = append(slides, step)
						case "recheck-freshness":
							t.Fatal("single-target retry crossed an issuer transition")
						}
					}
					digest := func(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }
					want, sub := 2, ""
					if tc.archive.After(bound) {
						want, sub = 1, "NO_POE"
					}
					if len(slides) != want || slides[0].ObjectSHA256 != digest(ca.Raw) || slides[0].SourceSHA256 != digest(parent) || !slides[0].Before.Equal(now) || !slides[0].After.Equal(bound) || slides[0].SubIndication != sub {
						t.Fatal("wrong issuer transition", slides, e)
					}
					if want == 2 && (slides[1].ObjectSHA256 != digest(c.Leaf.Raw) || slides[1].SourceSHA256 != digest(old) || !slides[1].Before.Equal(bound) || !slides[1].After.Equal(earlier) || slides[1].SubIndication != "") {
						t.Fatal("wrong signer transition", slides, e)
					}
					if tc.archive.After(bound) || tc.signature.After(earlier) {
						if e == nil || result != nil || report.Indication() != xades.Indeterminate || report.SubIndication() != "TRY_LATER" || !report.ValidationTime().IsZero() {
							t.Fatal("late proof", report.SubIndication(), e)
						}
						return
					}
					if e != nil || result == nil || report.Indication() != xades.Passed || !report.ValidationTime().Equal(earlier) || result.CurrentSignerTrust() != nil || result.PastSignerTrust() == nil || !result.PastSignerTrust().ValidationTime().Equal(earlier) {
						t.Fatal("missing past signature recovery", report.SubIndication(), e)
					}
				})
			}
		})
	}
}
