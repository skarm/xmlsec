//go:build interop

package keyinfo_test

import (
	"bytes"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/keyinfo"
)

func TestJDKKeyInfo(t *testing.T) {
	const label = "  A & B\tπ  "
	var want strings.Builder
	emit := func(k string, b []byte) { want.WriteString(k + " " + enc(b) + "\n") }
	emit("Name", []byte(label))
	template := keyinfo.Template{Names: []string{label}}
	for _, alg := range []string{"RSA", "DSA"} {
		data, err := os.ReadFile(filepath.Join("..", "testdata", "legacy-dsig", strings.ToLower(alg)+"-public.pem"))
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(data)
		if block == nil {
			t.Fatal(alg)
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		template.Keys = append(template.Keys, keyinfo.PublicKeyValue{Key: key})
		emit(alg, block.Bytes)
	}
	k := ec(t, elliptic.P256())
	template.Keys = append(template.Keys, keyinfo.PublicKeyValue{Key: &k.PublicKey})
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	emit("EC", spki)
	der := cert(t, k)
	template.Certificates = [][]byte{der}
	emit("DER", der)
	for _, alg := range []struct{ name, uri string }{{"SHA-256", lexicon.DigestSHA256}, {"SHA-384", lexicon.DigestSHA384}, {"SHA-512", lexicon.DigestSHA512}} {
		d, err := keyinfo.NewCertificateDigest(alg.uri, der)
		if err != nil {
			t.Fatal(err)
		}
		emit(alg.name, d.Value)
	}
	d, err := keyinfo.Build(t.Context(), template)
	if err != nil {
		t.Fatal(err)
	}
	src := asXML(t, d)
	extra := pgpHint + mgmtHint + spkiHint("(3:tag)") + extensionHint
	src = strings.Replace(src, "</ds:KeyInfo>", extra+"</ds:KeyInfo>", 1)
	emit("PGP", []byte{1, 2, 3, 4, 5, 6, 7, 8})
	emit("MgmtData", []byte("  a&b  "))
	emit("SPKIData", []byte(enc([]byte("(3:tag)"))))
	emit("Alternative", []byte("opaque"))
	cmd := exec.CommandContext(t.Context(), "java", filepath.Join("testdata", "KeyInfoPeer.java"))
	cmd.Stdin = strings.NewReader(src)
	cmd.Stderr = os.Stderr
	got, err := cmd.Output()
	if err != nil || string(got) != want.String() {
		t.Fatalf("JDK KeyInfo: %v, got %s want %s", err, got, want.String())
	}
}

func TestJDKCertificateGroups(t *testing.T) {
	chain := testcert.New(t)
	other := testcert.New(t)
	template := *chain.Leaf
	template.Subject.CommonName = " #a,π+\t  "
	template.SerialNumber = big.NewInt(100)
	second := testcert.Issue(t, &template, chain.Root, &chain.LeafKey.PublicKey, chain.RootKey)
	groups := make([]keyinfo.X509Data, 0, 3)
	var want strings.Builder
	for i, leaf := range []*x509.Certificate{chain.Leaf, second, other.Leaf} {
		issuer, err := keyinfo.FormatDistinguishedName(leaf.RawIssuer)
		if err != nil {
			t.Fatal(err)
		}
		subject, err := keyinfo.FormatDistinguishedName(leaf.RawSubject)
		if err != nil {
			t.Fatal(err)
		}
		groups = append(groups, keyinfo.X509Data{Certificates: [][]byte{leaf.Raw}, SubjectNames: []string{subject}, IssuerSerials: []keyinfo.IssuerSerial{{Issuer: issuer, Serial: leaf.SerialNumber.String()}}})
		state := "valid"
		if i == 2 {
			state = "invalid"
		}
		want.WriteString(state + " " + enc(leaf.RawSubjectPublicKeyInfo) + "\n")
	}
	firstPath := checkedPath(t, chain.Leaf, chain.Root)
	secondPath := checkedPath(t, second, chain.Root)
	for _, n := range []int{2, 3} {
		d, err := keyinfo.Build(t.Context(), keyinfo.Template{X509Data: groups[:n]})
		if err != nil {
			t.Fatal(err)
		}
		r, err := keyinfo.Parse(t.Context(), d, d.Root(), keyinfo.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := r.CheckX509Data(t.Context(), 0, firstPath, secondPath); (err == nil) != (n == 2) {
			t.Fatalf("%d groups: %v", n, err)
		}
		if n == 3 {
			cmd := exec.CommandContext(t.Context(), "java", filepath.Join("testdata", "KeyInfoPeer.java"), enc(chain.Root.Raw), strconv.FormatInt(testcert.Now().UnixMilli(), 10))
			cmd.Stdin = strings.NewReader(asXML(t, d))
			cmd.Stderr = os.Stderr
			got, err := cmd.Output()
			if err != nil || string(got) != want.String() {
				t.Fatalf("JDK PKIX: %v, got %s want %s", err, got, want.String())
			}
		}
	}
}

func TestJDKExplicitEC(t *testing.T) {
	raw, err := exec.CommandContext(t.Context(), "java", filepath.Join("testdata", "ExplicitEC.java")).CombinedOutput()
	if err != nil {
		t.Fatal(err, string(raw))
	}
	params, err := keyinfo.ParseECParameters(t.Context(), parseXML(t, string(raw)).Root(), keyinfo.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	curve := elliptic.P256().Params()
	if params.Field.Kind != "Prime" || params.CoFactor != "1" || len(params.Base) != 65 || params.Base[0] != 4 {
		t.Fatal(params)
	}
	for _, item := range []struct {
		got  []byte
		want *big.Int
	}{
		{params.Field.P, curve.P},
		{params.A, new(big.Int).Sub(curve.P, big.NewInt(3))},
		{params.B, curve.B},
		{params.Base[1:33], curve.Gx},
		{params.Base[33:], curve.Gy},
		{params.Order, curve.N},
	} {
		if new(big.Int).SetBytes(item.got).Cmp(item.want) != 0 {
			t.Fatal("JDK P-256 parameter mismatch")
		}
	}
}

func TestJDKRFC4050(t *testing.T) {
	raw, err := exec.CommandContext(t.Context(), "java", filepath.Join("testdata", "ExplicitEC.java"), "rfc4050").CombinedOutput()
	if err != nil {
		t.Fatal(err, string(raw))
	}
	params, err := keyinfo.ParseRFC4050KeyValue(t.Context(), parseXML(t, string(raw)).Root(), keyinfo.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	curve := elliptic.P256().Params()
	if params.NamedCurve != lexicon.CurveP256 || params.PublicKey.X != curve.Gx.String() || params.PublicKey.Y != curve.Gy.String() {
		t.Fatal("JDK P-256 RFC4050 mismatch")
	}
}

func TestGnuPGPacket(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("requires GnuPG")
	}
	packet := []byte{198, 12, 4, 0, 0, 0, 1, 1, 0, 2, 3, 0, 2, 3}
	cmd := exec.CommandContext(t.Context(), "gpg", "--no-options", "--homedir", t.TempDir(), "--batch", "--list-packets")
	cmd.Stdin = bytes.NewReader(packet)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	d := parseXML(t, wrap("<ds:PGPData><ds:PGPKeyPacket>"+enc(packet)+"</ds:PGPKeyPacket></ds:PGPData>"))
	r, err := keyinfo.Parse(t.Context(), d, d.Root(), metadataOptions())
	if err != nil {
		t.Fatal(err)
	}
	key := r.PGPData()[0]
	if len(key.PacketKeyID) != 8 || !strings.Contains(string(out), fmt.Sprintf("keyid: %X", key.PacketKeyID)) || !strings.Contains(string(out), fmt.Sprintf("version 4, algo %d,", key.Algorithm)) {
		t.Fatalf("GnuPG mismatch: %s", out)
	}
}

func TestLibgcryptExpressions(t *testing.T) {
	flags, err := exec.CommandContext(t.Context(), "pkg-config", "--cflags", "--libs", "libgcrypt").Output()
	if err != nil {
		t.Skip("requires pkg-config and libgcrypt")
	}
	bin := filepath.Join(t.TempDir(), "sexp")
	args := append([]string{"-o", bin, filepath.Join("testdata", "sexp.c")}, strings.Fields(string(flags))...)
	if data, err := exec.CommandContext(t.Context(), "cc", args...).CombinedOutput(); err != nil {
		t.Fatal(err, string(data))
	}
	expressions := []string{"(3:tag)", "(3:x)", "()()", "(01:x)", "(3:tag(3:key3:abc))", "([4:text]3:abc)", "()"}
	data, err := exec.CommandContext(t.Context(), bin, expressions...).Output()
	if err != nil {
		t.Fatal(err)
	}
	verdict := strings.Fields(string(data))
	if len(verdict) != len(expressions) {
		t.Fatal(verdict)
	}
	for i, expr := range expressions {
		d := parseXML(t, wrap(spkiHint(expr)))
		r, err := keyinfo.Parse(t.Context(), d, d.Root(), metadataOptions())
		if (err == nil) != (verdict[i] == "valid") || (r != nil) != (err == nil) {
			t.Fatalf("%s: %v, libgcrypt %s", expr, err, verdict[i])
		}
	}
}
