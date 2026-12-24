//go:build interop

package xades //nolint:testpackage // Reuses the historical sealing issuer and its exact trust settings.

import (
	"bytes"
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
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestAdESSealingJDKOpenSSL(t *testing.T) {
	f := newSealingFixture(t)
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
		save("tsa.der", f.chain.TSA.Raw)
		save("status.crl", f.input.TSA.CRLs[0])
		for i := range 4 {
			issuer, _ := f.issuer(t, f.at.Add(time.Duration(i-10)*time.Second), int64(index*4+i+1))
			options := SealingEvidenceRecordOptions{Format: format, Parallel: i%2 == 1}
			if i == 0 {
				options.ValidationData = []SealingTimestampData{item}
			}
			next, _, err := f.validator(t).AddSealingEvidenceRecord(t.Context(), doc, xmldsig.Signatures(doc)[0], f.chain.Leaf.Raw, f.at, f.input, issuer, options)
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
	for _, name := range []string{"der", "xml", "manifest"} {
		count := 4
		if name == "manifest" {
			count = 1
		}
		for i := range count {
			prefix := name + strconv.Itoa(i)
			group := load(name + strconv.Itoa(i/2) + ".group")
			record := load(prefix + ".record")
			if name != "xml" {
				for range 4 {
					var fields []asn1.RawValue
					if rest, err := asn1.Unmarshal(record, &fields); len(rest) != 0 || err != nil || len(fields) == 0 {
						t.Fatal("DER sequence", err)
					}
					record = fields[len(fields)-1].FullBytes
				}
			}
			save("token.der", record)
			for _, valid := range []bool{true, false} {
				if !valid {
					group = group[32:]
				}
				save("group", group)
				cmd := exec.CommandContext(t.Context(), "openssl", "ts", "-verify", "-token_in", "-in", "token.der", "-data", "group", "-CAfile", "root.pem", "-attime", strconv.FormatInt(f.at.Unix(), 10))
				cmd.Dir = dir
				out, err := cmd.CombinedOutput()
				if (err == nil) != valid || !valid && !bytes.Contains(out, []byte("message imprint mismatch")) {
					t.Fatalf("%s valid=%v: %v %s", prefix, valid, err, out)
				}
			}
		}
	}
}
