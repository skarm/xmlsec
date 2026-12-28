package xades_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func checkSignerStatus(t *testing.T) map[string][]byte {
	t.Helper()
	c := testcert.New(t)
	now := testcert.Now()
	doc := basicDocument(t, c)
	old := datedCRL(t, c, now.Add(-time.Minute), 1)
	good := datedCRL(t, c, now, 2)
	changed := bytes.Clone(good)
	changed[len(changed)-1] ^= 1
	entry := x509.RevocationListEntry{SerialNumber: c.Leaf.SerialNumber, RevocationTime: now.Add(-90 * time.Second), ReasonCode: 1}
	revoked := datedCRL(t, c, now, 2, entry)
	entry.ReasonCode = 6
	hold := datedCRL(t, c, now, 2, entry)
	cfg := historicalCounterOptions(t, c)
	validator := newHistoricalValidator(t, cfg)
	for _, mode := range baselineScopes() {
		result, report, err := validator.ValidateProcess(t.Context(), mode, doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, now, xades.ValidationEvidence{Signer: pki.Evidence{CRLs: [][]byte{changed}}})
		if err == nil || result != nil || len(report.SignerCertificateAssessment().Evidence) > 0 {
			t.Fatal("modified status accepted", mode, err)
		}
	}
	minute := time.Minute
	for _, tc := range []struct {
		name   string
		raw    []byte
		sub    string
		fresh  *time.Duration
		reason int
	}{
		{"good", good, "", nil, 0},
		{"revoked", revoked, "REVOKED_NO_POE", nil, 1},
		{"suspended", hold, "TRY_LATER", nil, 6},
		{"stale", good, "TRY_LATER", &minute, 0},
	} {
		cfg.SignerPKI.RevocationFreshness = tc.fresh
		validator := newHistoricalValidator(t, cfg)
		for _, mode := range baselineScopes() {
			result, report, err := validator.ValidateProcess(t.Context(), mode, doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, now, xades.ValidationEvidence{Signer: pki.Evidence{CRLs: [][]byte{tc.raw, old}}})
			detail := report.SignerCertificateAssessment()
			if (result == nil) != (tc.sub != "") || (err != nil) != (tc.sub != "") || detail.SubIndication != tc.sub || !detail.At.Equal(now) || len(detail.Path.ChainDER()) != 2 || !bytes.Equal(detail.Path.ChainDER()[1], c.Root.Raw) || len(detail.Evidence) != 1 || !bytes.Equal(detail.Evidence[0].DER(), tc.raw) {
				t.Fatal(tc.name, mode, err, detail.SubIndication, len(detail.Evidence))
			}
			if (tc.sub == "TRY_LATER") != detail.RetryAt.Equal(now.Add(time.Hour)) {
				t.Fatal(tc.name, detail.RetryAt)
			}
			if tc.reason != 0 {
				reason, present := detail.Evidence[0].RevocationReason()
				if !present || reason != tc.reason || !detail.Evidence[0].RevokedAt().Equal(entry.RevocationTime) {
					t.Fatal(tc.name, reason)
				}
			}
			detail.Evidence[0] = nil
			if report.SignerCertificateAssessment().Evidence[0] == nil {
				t.Fatal("mutable diagnostics")
			}
		}
	}
	return map[string][]byte{"root.der": c.Root.Raw, "leaf.der": c.Leaf.Raw, "doc.xml": mustXML(t, doc), "old.crl": old, "good.crl": good, "revoked.crl": revoked, "hold.crl": hold, "changed.crl": changed}
}

func TestHistoricalCertificateStatus(t *testing.T) {
	t.Parallel()
	checkSignerStatus(t)
}

func TestHistoricalCertificateRetention(t *testing.T) {
	t.Parallel()
	c := expiredChain(t)
	now := testcert.Now()
	doc := basicDocument(t, c)
	validator := newHistoricalValidator(t, historicalCounterOptions(t, c))
	for _, cutoff := range []time.Time{{}, c.Leaf.NotAfter, c.Leaf.NotAfter.Add(time.Second)} {
		raw := retainedCRL(t, c, cutoff)
		for _, mode := range baselineScopes() {
			result, report, err := validator.ValidateProcess(t.Context(), mode, doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, now, xades.ValidationEvidence{Signer: pki.Evidence{CRLs: [][]byte{raw}}})
			detail := report.SignerCertificateAssessment()
			want := "CERTIFICATE_CHAIN_GENERAL_FAILURE"
			if cutoff.Equal(c.Leaf.NotAfter) {
				want = "OUT_OF_BOUNDS_NOT_REVOKED"
			}
			if result != nil || err == nil || detail.SubIndication != want || report.Indication() != xades.Indeterminate || (len(detail.Evidence) == 1) != cutoff.Equal(c.Leaf.NotAfter) {
				t.Fatal(mode, cutoff, err, detail.SubIndication, report.SubIndication())
			}
		}
	}
}

func TestHistoricalSignerPathChoice(t *testing.T) {
	t.Parallel()
	c := testcert.New(t)
	now := testcert.Now()
	config := historicalCounterOptions(t, c).SignerPKI
	alternate := *c.Root
	alternate.SerialNumber = big.NewInt(500)
	root := testcert.Issue(t, &alternate, &alternate, c.RootKey.Public(), c.RootKey)
	config.PKI.Roots = append(config.PKI.Roots, root.Raw)
	config.TrustAnchorSunsets = map[string]time.Time{fmt.Sprintf("%x", sha256.Sum256(c.Root.Raw)): now}
	session, err := pki.NewHistoricalSession(t.Context(), config, now, pki.Evidence{CRLs: [][]byte{testcert.CRL(t, c)}})
	if err != nil {
		t.Fatal(err)
	}
	result, report, err := session.ValidateCurrentCertificate(t.Context(), c.Leaf.Raw)
	if err != nil || result == nil || !bytes.Equal(result.ChainDER()[1], root.Raw) || !bytes.Equal(report.Path.ChainDER()[1], root.Raw) {
		t.Fatal(err, report)
	}
}

func TestHistoricalScopedLaterRevocation(t *testing.T) {
	t.Parallel()
	c := testcert.New(t)
	now := testcert.Now()
	proof := now.Add(-2 * time.Hour)
	doc := timedPastDocument(t, c, proof, nil)
	cfg := historicalCounterOptions(t, c)
	zero := time.Duration(0)
	cfg.MissingTSAAccuracy = &zero
	validator := newHistoricalValidator(t, cfg)
	later := datedCRL(t, c, now, 2, x509.RevocationListEntry{SerialNumber: c.Leaf.SerialNumber, RevocationTime: proof.Add(-time.Minute), ReasonCode: 1})
	evidence := xades.ValidationEvidence{Signer: pki.Evidence{CRLs: [][]byte{datedCRL(t, c, proof, 1), later}}, TSA: timeOptions(t, c).Evidence}
	result, report, err := validator.ValidateProcess(t.Context(), xades.ProcessWithTime, doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, now, evidence)
	if result != nil || report.Indication() == xades.Passed || !errors.Is(err, xades.ErrHistorical) {
		t.Fatal(err, report.SubIndication())
	}
}

func checkRoleConstraints(t *testing.T, c testcert.Chain, doc *document.Document, evidence xades.ValidationEvidence) {
	t.Helper()
	now := testcert.Now()
	zero := time.Duration(0)
	proof := now.Add(-10 * time.Second)

	cfg := historicalCounterOptions(t, c)
	cfg.MissingTSAAccuracy = &zero
	cfg.RequireAllTimestamps = true

	for _, tc := range []struct {
		signer, tsa time.Duration
	}{{time.Hour, time.Hour}, {time.Hour, time.Minute}, {time.Minute, time.Hour}, {50 * time.Second, time.Hour}} {
		signer, tsa := tc.signer, tc.tsa
		cfg.SignerPKI.RevocationFreshness = &signer
		cfg.TSAHistory.RevocationFreshness = &tsa
		validator := newHistoricalValidator(t, cfg)
		signer, tsa = 0, 0
		for _, mode := range baselineScopes() {
			result, report, err := validator.ValidateProcess(t.Context(), mode, doc, xmldsig.Signatures(doc)[0], c.Leaf.Raw, now, evidence)
			issuer := report.TimestampCertificateAssessment(0)
			leaf := report.SignerCertificateAssessment()
			if !issuer.At.Equal(now) || len(issuer.Evidence) != 1 || issuer.Evidence[0].TargetCertificateSHA256() != fmt.Sprintf("%x", sha256.Sum256(c.TSA.Raw)) {
				t.Fatal("wrong TSA input", mode, err)
			}
			if tc.tsa <= time.Minute {
				if issuer.SubIndication != "TRY_LATER" || err == nil || result != nil || !leaf.At.IsZero() {
					t.Fatal("TSA policy", mode, err, issuer.SubIndication, leaf.SubIndication)
				}
				continue
			}
			control := now
			if mode == xades.ProcessWithTime {
				control = proof
			}
			if issuer.SubIndication != "" || !leaf.At.Equal(control) || len(leaf.Evidence) != 1 || leaf.Evidence[0].TargetCertificateSHA256() != fmt.Sprintf("%x", sha256.Sum256(c.Leaf.Raw)) {
				t.Fatal("wrong signer input", mode, err)
			}
			fresh := tc.signer > control.Sub(now.Add(-time.Minute))
			if (leaf.SubIndication == "") != fresh || !fresh && leaf.SubIndication != "TRY_LATER" || (mode != xades.ProcessHistorical || fresh) && ((err == nil) != fresh || (result != nil) != fresh) {
				t.Fatal(mode, tc, err, leaf.SubIndication)
			}
			issuer.Evidence[0] = nil
			if report.TimestampCertificateAssessment(0).Evidence[0] == nil || !report.TimestampCertificateAssessment(1).At.IsZero() {
				t.Fatal("mutable TSA diagnostics")
			}
		}
	}
}

func TestHistoricalRoleConstraints(t *testing.T) {
	t.Parallel()
	checkFreshnessPair(t, testcert.New(t))
}

func retainedCRL(t *testing.T, c testcert.Chain, cutoff time.Time) []byte {
	t.Helper()
	now := testcert.Now()
	list := &x509.RevocationList{Number: big.NewInt(2), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}
	if !cutoff.IsZero() {
		encoded, err := asn1.MarshalWithParams(cutoff, "generalized")
		if err != nil {
			t.Fatal(err)
		}
		list.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 60}, Value: encoded}}
	}
	raw, err := x509.CreateRevocationList(rand.Reader, list, c.Root, c.RootKey)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
