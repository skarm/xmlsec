//go:build interop

package xades //nolint:testpackage // Reuses the historical sealing issuer and its exact trust settings.

import (
	"bytes"
	"crypto"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestAdESSealingJDKOpenSSL(t *testing.T) {
	f := newSealingFixture(t)
	f.cfg.EvidenceRecords.UseSignedDataRevocation = true
	dir := t.TempDir()
	save := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	load := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	save("leaf.der", f.chain.Leaf.Raw)
	save("root.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.chain.Root.Raw}))
	for index, format := range []SealingEvidenceRecordFormat{SealingEvidenceDER, SealingEvidenceXML} {
		doc, item := f.timedSource(t)
		input := f.input
		if format == SealingEvidenceXML {
			// The signer and TSA share an issuer. Supply its CRL once.
			item.Material.CRLs = nil
			input = ValidationEvidence{}
		}
		save("tsa.der", f.chain.TSA.Raw)
		save("status.crl", f.input.TSA.CRLs[0])
		for i := range 4 {
			issuer, _ := f.issuer(t, f.at.Add(time.Duration(i-10)*time.Second), int64(index*4+i+1))
			options := SealingEvidenceRecordOptions{Format: format, Parallel: i%2 == 1, CollectPreviousSignedData: i == 2}
			if i == 0 {
				options.ValidationData = []SealingTimestampData{item}
				if format == SealingEvidenceXML {
					options.SignerValidation = ValidationMaterial{CRLs: f.input.Signer.CRLs}
				}
			}
			next, _, err := f.validator(t).AddSealingEvidenceRecord(t.Context(), doc, xmldsig.Signatures(doc)[0], f.chain.Leaf.Raw, f.at, input, issuer, options)
			if err != nil {
				t.Fatal(err)
			}
			doc = next
		}
		raw, err := doc.XML(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		save([]string{"der.xml", "xml.xml"}[index], raw)
		first, _ := f.issuer(t, f.at.Add(-2*time.Second), int64(50+2*index))
		second, _ := f.issuer(t, f.at.Add(-time.Second), int64(51+2*index))
		renewal := SealingRenewalPolicy{Interval: 7 * time.Second, CollectPrevious: format == SealingEvidenceXML, CollectTimestamp: format == SealingEvidenceXML}
		renewed, _, err := f.validator(t).RenewDueSealingEvidenceRecords(t.Context(), doc, xmldsig.Signatures(doc)[0], f.chain.Leaf.Raw, f.at, input, []ers.TokenIssuer{first, second}, renewal)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := renewed.XML(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		save([]string{"der-renewed.xml", "xml-renewed.xml"}[index], wire)
	}
	manifest, _ := f.manifestGroup(t, []reference.Transform{{Algorithm: c14n.Exclusive}})
	issuer, _ := f.issuer(t, f.at.Add(-time.Minute), 23)
	sealed, verified, err := f.validator(t).AddSealingEvidenceRecord(t.Context(), manifest, xmldsig.Signatures(manifest)[0], f.chain.Leaf.Raw, f.at, f.input, issuer, SealingEvidenceRecordOptions{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sealed.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	save("manifest.xml", raw)
	for _, name := range []string{"external", "mixed"} {
		test := distributedSignature(t, f, name == "mixed")
		for i := range 4 {
			issuer, _ := test.issuer(t, test.at.Add(time.Duration(i-10)*time.Second), int64(100+i))
			_, result, err := test.validator(t).AddSealingEvidenceRecord(t.Context(), test.doc, xmldsig.Signatures(test.doc)[0], test.chain.Leaf.Raw, test.at, test.input, issuer, SealingEvidenceRecordOptions{Parallel: i%2 == 1, CollectPreviousSignedData: i == 2})
			if err != nil {
				t.Fatal(err)
			}
			test.cfg.Baseline.Indirect = result.Baseline().IndirectProperties()
		}
		p := test.cfg.Baseline.Indirect
		for prefix, doc := range map[string]*document.Document{"sig": test.doc, "signed": p.Document, "one": p.Evidence[0].Document, "two": p.Evidence[1].Document} {
			if doc == nil {
				continue
			}
			wire, err := doc.XML(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			save(name+"-"+prefix+".xml", wire)
		}
	}
	exports := []string{"--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security=ALL-UNNAMED", "--add-exports", "java.xml.crypto/com.sun.org.apache.xml.internal.security.c14n=ALL-UNNAMED"}
	if out, err := exec.CommandContext(t.Context(), "javac", append(exports, "-d", dir, "testdata/BaselineProperties.java", "testdata/AdESSealing.java")...).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "java", append(exports, "-cp", dir, "AdESSealing", dir)...).CombinedOutput(); err != nil {
		t.Fatalf("seal: %v %s", err, out)
	}
	recordID := verified.EvidenceRecords()[0].InitialTokenSHA256()
	var ids []string
	var indirect bool
	for _, proof := range verified.Report().Proofs() {
		if proof.SourceSHA256 != hex.EncodeToString(recordID[:]) || !proof.At.Equal(f.at.Add(-time.Minute+time.Millisecond)) {
			continue
		}
		if proof.Kind == "digest" {
			ids = append(ids, proof.ObjectSHA256)
		}
		if proof.Kind == "data" && proof.ObjectSHA256 == string(load("policy.id")) {
			indirect = true
		}
	}
	slices.Sort(ids)
	if !indirect || !slices.Equal(ids, strings.Fields(string(load("manifest.ids")))) {
		t.Fatalf("indirect proof %v, digest facts %v", indirect, ids)
	}
	for _, kind := range []string{"der", "xml"} {
		for i := range 2 {
			peer := kind + strconv.Itoa(i+2)
			input, token := load(peer+".previous"), load(peer+".renewal")
			if kind == "der" {
				input, token = lastSealingToken(t, input), lastSealingToken(t, token)
			}
			checkSealingImprint(t, dir, f.at, peer+" renewal", input, token)
		}
	}
	for _, name := range []string{"der", "xml", "manifest", "external", "mixed"} {
		count := 4
		if name == "manifest" {
			count = 1
		}
		for i := range count {
			prefix := name + strconv.Itoa(i)
			group := load(name + strconv.Itoa(i/2) + ".group")
			record := load(prefix + ".record")
			if name != "xml" {
				record = lastSealingToken(t, record)
			}
			if name != "manifest" && i < 2 && !bytes.Contains(record, load("status.crl")) {
				t.Fatal("missing selected CRL", prefix)
			}
			checkSealingImprint(t, dir, f.at, prefix, group, record)
		}
	}
}

func lastSealingToken(t *testing.T, record []byte) []byte {
	t.Helper()
	for range 4 {
		var fields []asn1.RawValue
		if rest, err := asn1.Unmarshal(record, &fields); len(rest) != 0 || err != nil || len(fields) == 0 {
			t.Fatal("DER sequence", err)
		}
		record = fields[len(fields)-1].FullBytes
	}
	return record
}

func checkSealingImprint(t *testing.T, dir string, at time.Time, prefix string, group, token []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "token.der"), token, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, valid := range []bool{true, false} {
		if !valid {
			group = group[32:]
		}
		if err := os.WriteFile(filepath.Join(dir, "group"), group, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "openssl", "ts", "-verify", "-token_in", "-in", "token.der", "-data", "group", "-CAfile", "root.pem", "-attime", strconv.FormatInt(at.Unix(), 10))
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if (err == nil) != valid || !valid && !bytes.Contains(out, []byte("message imprint mismatch")) {
			t.Fatalf("%s valid=%v: %v %s", prefix, valid, err, out)
		}
	}
}

func TestAdESSignedDataOpenSSL(t *testing.T) {
	f := newSealingFixture(t)
	ctx := t.Context()
	issuer, _ := f.issuer(t, f.at.Add(-time.Minute), 9)
	input := bytes.Repeat([]byte("sealed input"), 4)
	imprint, err := timestamp.ImprintFor(ctx, input, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := issuer.Issue(ctx, imprint)
	if err != nil {
		t.Fatal(err)
	}
	token, err := timestamp.ParseToken(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	next, err := token.WithValidationData(ctx, pki.Evidence{CRLs: f.input.TSA.CRLs, OCSPResponses: [][]byte{sealingOCSP(t, f)}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "root.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.chain.Root.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	var signerInfos []byte
	for i, data := range [][]byte{raw, next.DER()} {
		var outer struct {
			Type    asn1.ObjectIdentifier
			Content asn1.RawValue
		}
		if rest, err := asn1.Unmarshal(data, &outer); err != nil || len(rest) != 0 {
			t.Fatal("CMS ContentInfo", err)
		}
		var fields []asn1.RawValue
		if rest, err := asn1.Unmarshal(outer.Content.Bytes, &fields); err != nil || len(rest) != 0 || len(fields) < 4 {
			t.Fatal("CMS SignedData", err)
		}
		if i == 0 {
			signerInfos = fields[len(fields)-1].FullBytes
		} else if !bytes.Equal(fields[0].FullBytes, []byte{2, 1, 5}) || !bytes.Equal(signerInfos, fields[len(fields)-1].FullBytes) {
			t.Fatal("expected v5 and byte-identical signerInfos")
		}
		cmd := exec.CommandContext(ctx, "openssl", "cms", "-verify", "-inform", "DER", "-CAfile", "root.pem", "-attime", strconv.FormatInt(f.at.Unix(), 10), "-purpose", "any")
		cmd.Dir = dir
		cmd.Stdin = bytes.NewReader(data)
		if out, err := cmd.CombinedOutput(); err != nil || !bytes.Contains(out, imprint.Digest) {
			t.Fatalf("CMS signature: %v %s", err, out)
		}
	}
}
