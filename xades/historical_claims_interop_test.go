//go:build interop

package xades_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestHistoricalJDKClaims(t *testing.T) {
	dir := t.TempDir()
	chain := testcert.New(t)
	if err := os.WriteFile(filepath.Join(dir, "signer.der"), chain.Leaf.Raw, 0o600); err != nil {
		t.Fatal(err)
	}
	at := testcert.Now()
	cfg := historicalCounterOptions(t, chain)
	cfg.Claims = xades.HistoricalClaimConstraints{SigningTimeFrom: at, SigningTimeThrough: at, CountryName: "KZ", ObjectReference: "#data", MIMEType: "application/xml"}
	validator := newHistoricalValidator(t, cfg)
	material := xades.ValidationEvidence{Signer: pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}}
	for name, data := range map[string][]byte{"root.der": chain.Root.Raw, "status.crl": material.Signer.CRLs[0]} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	unconstrained := newHistoricalValidator(t, historicalCounterOptions(t, chain))
	for _, tc := range []struct {
		name, country, mime string
		claimed             time.Time
		failed              string
	}{
		{"match", "KZ", "application/xml", at, ""},
		{"time", "KZ", "application/xml", at.Add(time.Nanosecond), "claimed-signing-time"},
		{"format", "KZ", "text/plain", at, "data-object-format"},
		{"country", "DE", "application/xml", at, "production-place"},
		{"absent", "", "application/xml", at, "production-place"},
		{"mismatch", "DE", "text/plain", at.Add(-time.Second), "claimed-signing-time,data-object-format,production-place"},
	} {
		var place *xades.ProductionPlace
		if tc.country != "" {
			place = &xades.ProductionPlace{CountryName: tc.country}
		}
		src := input(t)
		doc, _, err := xades.SignBaseline(t.Context(), src, src.Root(), chain.LeafKey, chain.Leaf.Raw, xades.BaselineSignOptions{
			Template:   xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "data", URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}}},
			Properties: xades.BaselineProperties{SigningTime: tc.claimed, ProductionPlace: place, DataObjects: []xades.DataObjectFormat{{ObjectReference: "#data", MIMEType: tc.mime}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, tc.name+".xml"), mustXML(t, doc), 0o600); err != nil {
			t.Fatal(err)
		}
		sig := xmldsig.Signatures(doc)[0]
		open, _, err := unconstrained.Validate(t.Context(), doc, sig, chain.Leaf.Raw, at, material)
		if err != nil {
			t.Fatal(err)
		}
		b := open.Baseline()
		if b.SigningTimeLexical() != tc.claimed.Format(time.RFC3339Nano) || len(b.DataObjects()) != 1 || b.DataObjects()[0].MIMEType != tc.mime || (b.ProductionPlace() == nil) != (place == nil) || place != nil && b.ProductionPlace().CountryName != tc.country {
			t.Fatalf("unconstrained %s", tc.name)
		}
		result, report, err := validator.Validate(t.Context(), doc, xmldsig.Signatures(doc)[0], chain.Leaf.Raw, at, material)
		var failed []string
		for _, step := range report.Steps() {
			if step.SubIndication == "SIG_CONSTRAINTS_FAILURE" {
				failed = append(failed, step.Action)
			}
		}
		if strings.Join(failed, ",") != tc.failed {
			t.Fatalf("%s: wrong constraints %v", tc.name, failed)
		}
		if tc.name == "match" {
			if result == nil || err != nil || report.Indication() != xades.Passed {
				t.Fatal(err)
			}
		} else if result != nil || !errors.Is(err, xades.ErrHistoricalConstraint) || report.SubIndication() != "SIG_CONSTRAINTS_FAILURE" {
			t.Fatal("mismatch", err)
		}
	}
	if out, err := exec.CommandContext(t.Context(), "javac", "-d", dir, "testdata/BaselineProperties.java", "testdata/HistoricalClaims.java").CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", "-cp", dir, "HistoricalClaims", dir, at.Format(time.RFC3339Nano)).CombinedOutput(); err != nil {
		t.Fatalf("claims: %v %s", err, out)
	}
}
