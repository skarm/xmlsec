// Run go run ./testdata/pkix-review from the module root with OpenSSL on PATH.
// This generator is independent of the project's DER and verification code.
// Only public objects are saved. OpenSSL signs the exact SET or TBS bytes,
// including semantically invalid cases, so signature failure cannot mask them.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
func check(err error) {
	if err != nil {
		panic(err)
	}
}

var vectors = map[string][]byte{}
var now = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
var start = now.AddDate(-1, 0, 0)
var end = now.AddDate(25, 0, 0)
var sig = seq(oid("1.2.840.10045.4.3.2"))
var wrongSig = seq(oid("1.2.840.10045.4.3.3"))
var hashID = oid("2.16.840.1.101.3.4.2.1")
var hash = seq(hashID)
var otherHash = seq(oid("2.16.840.1.101.3.4.2.2"))
var dataID = oid("1.2.840.113549.1.7.1")
var payload = []byte("Independent\x00content")

func id(s string) asn1.ObjectIdentifier {
	var v asn1.ObjectIdentifier
	for _, part := range strings.Split(s, ".") {
		v = append(v, must(strconv.Atoi(part)))
	}
	return v
}
func enc(x any) []byte    { return must(asn1.Marshal(x)) }
func oid(s string) []byte { return enc(id(s)) }
func raw(tag byte, fields ...[]byte) []byte {
	return enc(asn1.RawValue{Class: int(tag >> 6), Tag: int(tag & 31), IsCompound: tag&32 != 0, Bytes: bytes.Join(fields, nil)})
}
func seq(f ...[]byte) []byte { return raw(0x30, f...) }
func set(f ...[]byte) []byte { slices.SortFunc(f, bytes.Compare); return raw(0x31, f...) }
func fields(der []byte) [][]byte {
	var outer asn1.RawValue
	if len(must(asn1.Unmarshal(der, &outer))) != 0 {
		panic("trailing bytes")
	}
	var parts [][]byte
	for b := outer.Bytes; len(b) > 0; {
		var v asn1.RawValue
		b = must(asn1.Unmarshal(b, &v))
		parts = append(parts, v.FullBytes)
	}
	return parts
}
func digest(b []byte) []byte     { h := sha256.Sum256(b); return h[:] }
func general(t time.Time) []byte { return must(asn1.MarshalWithParams(t, "generalized")) }

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	path string
}

func (a authority) sign(b []byte) []byte {
	cmd := exec.Command("openssl", "dgst", "-sha256", "-sign", a.path)
	cmd.Stdin = bytes.NewReader(b)
	cmd.Stderr = os.Stderr
	s := must(cmd.Output())
	if !ecdsa.VerifyASN1(&a.key.PublicKey, digest(b), s) {
		panic("OpenSSL signature")
	}
	return s
}
func (a authority) signed(body []byte) []byte { return seq(body, sig, raw(3, []byte{0}, a.sign(body))) }
func (a authority) issue(label, cn string, key *ecdsa.PrivateKey, isCA bool, extras ...pkix.Extension) *x509.Certificate {
	usage := x509.KeyUsageDigitalSignature
	if isCA {
		usage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(int64(len(vectors) + 1)), Subject: pkix.Name{CommonName: cn}, NotBefore: start, NotAfter: end,
		BasicConstraintsValid: true, IsCA: isCA, KeyUsage: usage, SubjectKeyId: digest(must(x509.MarshalPKIXPublicKey(key.Public())))[:20], ExtraExtensions: extras}
	if cn == "" {
		tpl.Subject = pkix.Name{}
	}
	if a.cert == nil {
		a.cert = tpl
	}
	der := must(x509.CreateCertificate(rand.Reader, tpl, a.cert, key.Public(), a.key))
	vectors[label] = der
	return must(x509.ParseCertificate(der))
}
func create(dir, label, cn string, issuer *authority, ca bool) authority {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	a := authority{key: key, path: filepath.Join(dir, label+".pem")}
	check(os.WriteFile(a.path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: must(x509.MarshalECPrivateKey(key))}), 0600))
	if issuer == nil {
		issuer = &a
	}
	a.cert = issuer.issue(label, cn, key, ca)
	return a
}
func main() {
	dir := must(os.MkdirTemp("", "pkix-review-"))
	defer os.RemoveAll(dir)
	root := create(dir, "anchor", "Review Authority", nil, true)
	one := create(dir, "one", "One", &root, false)
	two := create(dir, "two", "Two", &root, false)
	messages(root, one, two)
	certificates(root, one, two)
	lists(root, one)
	responses(root, one)
	reviewRemaining(dir, root, one, two)
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	check(json.NewEncoder(w).Encode(vectors))
	check(w.Close())
	check(os.WriteFile("testdata/pkix-review/vectors.json.gz", buf.Bytes(), 0644))
	fmt.Println(len(vectors), "public test objects")
}

func attr(arc string, values ...[]byte) []byte {
	return seq(oid("1.2.840.113549.1.9."+arc), set(values...))
}
func signer(label string, a, root, two authority) []byte {
	c := a.cert
	version := 1
	sid := seq(c.RawIssuer, enc(c.SerialNumber))
	d, alg := hash, sig
	ct, md := attr("3", dataID), attr("4", enc(digest(payload)))
	protected, choice := hash, raw(0xa1, fields(sig)...)
	var unsigned []byte
	switch label {
	case "ski", "bad-ski-version":
		sid = raw(0x80, c.SubjectKeyId)
		if label == "ski" {
			version = 3
		}
	case "bad-serial-version":
		version = 3
	case "signer-digest":
		d = otherHash
	case "wrong-content":
		ct = attr("3", oid("1.2.3"))
	case "wrong-digest":
		md = attr("4", enc(make([]byte, 32)))
	case "multiple-digests":
		md = attr("4", enc(digest(payload)), enc(digest(payload)))
	case "missing-content":
		ct = nil
	case "unsigned":
		unsigned = raw(0xa1, seq(oid("1.2.3.4"), set(enc(12))))
	case "ec-null":
		alg = seq(fields(sig)[0], asn1.NullBytes)
	case "cap-no-choice":
		choice = nil
	case "cap-two-choices":
		choice = bytes.Join([][]byte{choice, raw(0xa2, oid("1.2.840.113549.2.9"))}, nil)
	case "cap-digest":
		protected = otherHash
	case "cap-signature":
		choice = raw(0xa1, fields(wrongSig)...)
	case "cap-default":
		protected = seq(hashID, asn1.NullBytes)
	}
	attrs := [][]byte{md}
	if ct != nil {
		attrs = append(attrs, ct)
	}
	capValue := seq(protected, choice)
	capAttr := attr("52", capValue)
	switch label {
	case "cap-duplicate":
		attrs = append(attrs, capAttr, capAttr)
	case "cap-values":
		attrs = append(attrs, attr("52", capValue, capValue))
	case "cap-unsigned":
		unsigned = raw(0xa1, capAttr)
	default:
		attrs = append(attrs, capAttr)
	}
	switch label {
	case "time-utc":
		attrs = append(attrs, attr("5", enc(now)))
	case "time-future":
		attrs = append(attrs, attr("5", general(end)))
	case "time-wrong":
		attrs = append(attrs, attr("5", general(now)))
	case "both", "bad-v1", "bad-v2", "legacy":
		h := sha1.Sum(c.Raw)
		if label == "bad-v1" {
			h[0] ^= 1
		}
		attrs = append(attrs, attr("16.2.12", seq(seq(seq(enc(h[:]))))))
	}
	h := digest(c.Raw)
	if label == "bad-v2" {
		h[0] ^= 1
	}
	ids := [][]byte{seq(enc(h))}
	if label == "chain" {
		ids = append(ids, seq(enc(digest(root.cert.Raw))))
	}
	if label == "unrelated" {
		ids = append(ids, seq(enc(digest(two.cert.Raw))))
	}
	value := seq(seq(ids...))
	if label == "ess-serial" || label == "ess-mismatch" {
		serial := c.SerialNumber
		if label == "ess-mismatch" {
			serial = two.cert.SerialNumber
		}
		value = seq(seq(seq(enc(h), seq(seq(raw(0xa4, c.RawIssuer)), enc(serial)))))
	}
	if label == "policy" || label == "policy-mismatch" {
		p := "1.2.3.4"
		if label == "policy-mismatch" {
			p = "1.2.3.5"
		}
		value = seq(seq(ids...), seq(seq(oid(p))))
	}
	ess := attr("16.2.47", value)
	switch label {
	case "ess-unsigned":
		unsigned = raw(0xa1, ess)
	case "ess-duplicate":
		attrs = append(attrs, ess, ess)
	case "ess-values":
		attrs = append(attrs, attr("16.2.47", value, value))
	case "legacy":
	default:
		attrs = append(attrs, ess)
	}
	signed := set(attrs...)
	signature := a.sign(signed)
	signed[0] = 0xa0
	return seq(enc(version), sid, d, signed, alg, enc(signature), unsigned)
}

func messages(root, one, two authority) {
	for _, label := range strings.Fields(`ok bad-version digest-set no-bag multi multi-bad ski bad-ski-version
bad-serial-version signer-digest wrong-content wrong-digest multiple-digests missing-content
unsigned ec-null other time-utc time-future time-wrong cap-no-choice cap-two-choices
cap-duplicate cap-values cap-unsigned cap-default cap-digest cap-signature ess-unsigned
ess-duplicate ess-values both bad-v1 bad-v2 legacy chain unrelated`) {
		infos := [][]byte{signer(label, one, root, two)}
		certs := [][]byte{one.cert.Raw, two.cert.Raw, root.cert.Raw}
		d := hash
		version := 1
		switch label {
		case "ski", "bad-version", "bad-ski-version":
			version = 3
		case "other":
			version = 5
			vectors["other-choice"] = raw(0xa3, oid("1.2.3.4"), enc(9))
			certs = append(certs, vectors["other-choice"])
		case "digest-set", "signer-digest":
			d = otherHash
		case "multi", "multi-bad":
			other := "ok"
			if label == "multi-bad" {
				other = "wrong-digest"
			}
			infos = append(infos, signer(other, two, root, one))
		}
		bag := set(certs...)
		bag[0] = 0xa0
		if label == "no-bag" {
			bag = nil
		}
		sd := seq(enc(version), set(d), seq(dataID, raw(0xa0, enc(payload))), bag, set(infos...))
		vectors["cms-"+label] = seq(oid("1.2.840.113549.1.7.2"), raw(0xa0, sd))
	}
}

func ext(s string, b []byte, critical bool) pkix.Extension {
	return pkix.Extension{Id: id(s), Value: b, Critical: critical}
}

var dns = raw(0x82, []byte("xn--bcher-kva.example"))
var uri = raw(0x86, []byte("https://xn--bcher-kva.example/ca"))
var fresh = ext("2.5.29.46", seq(seq(raw(0xa0, raw(0xa0, uri)))), false)
var ian = ext("2.5.29.18", seq(dns), false)
var aia = ext("1.3.6.1.5.5.7.1.1", seq(seq(oid("1.3.6.1.5.5.7.48.2"), uri)), false)
var unknown = ext("1.2.3.4", asn1.NullBytes, false)

func certificates(root, one, two authority) {
	original := one.cert.RawTBSCertificate
	for _, label := range strings.Fields("v1 v2 v1-extensions v2-extensions v1-uids uids zero large bad-inner wrong-issuer bad-utc bad-general expired bad-public duplicate-extension ski-critical aki-critical") {
		b := fields(original)
		switch label {
		case "v1", "v2", "v1-extensions", "v2-extensions", "v1-uids":
			b[0] = nil
			if strings.HasPrefix(label, "v2") {
				b[0] = raw(0xa0, enc(1))
			}
			if !strings.HasSuffix(label, "extensions") {
				b = b[:7]
			}
			if label == "v1-uids" {
				b = append(b, raw(0x81, []byte{0, 1}))
			}
		case "uids":
			b = append(b[:7], raw(0x81, []byte{0, 1}), raw(0x82, []byte{0, 2}), b[7])
		case "zero":
			b[1] = enc(0)
		case "large":
			b[1] = enc(new(big.Int).Lsh(big.NewInt(1), 160))
		case "bad-inner":
			b[2] = wrongSig
		case "wrong-issuer":
			b[3] = two.cert.RawSubject
		case "bad-utc":
			b[4] = seq(raw(23, []byte("2501010000Z")), general(end))
		case "bad-general":
			b[4] = seq(enc(start), raw(24, []byte("20510101000000.1Z")))
		case "expired":
			b[4] = seq(enc(start), enc(now))
		case "bad-public":
			b[6] = seq(fields(b[6])[0], raw(3, make([]byte, 66)))
		default:
			extensions := slices.Clone(one.cert.Extensions)
			if label == "duplicate-extension" {
				extensions = append(extensions, extensions[0])
			}
			for i, e := range extensions {
				if label == "ski-critical" && e.Id.String() == "2.5.29.14" || label == "aki-critical" && e.Id.String() == "2.5.29.35" {
					extensions[i].Critical = true
				}
			}
			b[7] = raw(0xa3, enc(extensions))
		}
		vectors[label] = root.signed(seq(b...))
	}
	outer := fields(one.cert.Raw)
	vectors["bad-outer"] = seq(original, wrongSig, outer[2])
	b := fields(original)
	b[1] = enc(7)
	vectors["changed-body"] = seq(seq(b...), sig, outer[2])
	for _, label := range []string{"v1-ca", "v2-ca", "v3-no-usage"} {
		b := fields(root.cert.RawTBSCertificate)
		if label == "v3-no-usage" {
			exts := slices.DeleteFunc(slices.Clone(root.cert.Extensions), func(e pkix.Extension) bool { return e.Id.String() == "2.5.29.15" })
			b[7] = raw(0xa3, enc(exts))
		} else {
			b = b[:7]
			b[0] = nil
			if label == "v2-ca" {
				b[0] = raw(0xa0, enc(1))
			}
		}
		vectors[label] = root.signed(seq(b...))
	}
	san := func(n []byte) pkix.Extension { return ext("2.5.29.17", seq(n), false) }
	for _, item := range []struct {
		name string
		e    pkix.Extension
	}{
		{"dns", san(dns)}, {"mail", san(raw(0x81, []byte("User@xn--bcher-kva.example")))}, {"uri", san(uri)},
		{"ian", ian}, {"aia", aia}, {"fresh", fresh}, {"unknown", unknown},
		{"sia", ext("1.3.6.1.5.5.7.1.11", seq(seq(oid("1.3.6.1.5.5.7.48.5"), uri)), false)},
		{"directory", ext("2.5.29.9", seq(seq(oid("2.5.4.3"), set(enc("A")))), false)},
	} {
		root.issue(item.name, "One", one.key, false, item.e)
		invalid := item.e
		invalid.Value = seq()
		invalid.Critical = item.name == "unknown"
		root.issue(item.name+"-invalid", "One", one.key, false, invalid)
	}
	for _, item := range []struct {
		label string
		tag   byte
		name  string
	}{
		{"empty-label", 2, "xn--bcher-kva..example"}, {"hyphen", 2, "-invalid.example"}, {"end-hyphen", 2, "invalid-.example"},
		{"long-label", 2, strings.Repeat("a", 64) + ".example"}, {"limit-label", 2, strings.Repeat("a", 63) + ".example"},
		{"bad-domain", 1, "User@-invalid.example"}, {"bad-uri", 6, "relative/path"},
	} {
		root.issue(item.label, "One", one.key, false, san(raw(0x80+item.tag, []byte(item.name))))
	}
	root.issue("empty-san", "", one.key, false, ext("2.5.29.17", seq(dns), true))
	root.issue("empty", "", one.key, false)
	policy := func(s string) pkix.Extension { return ext("2.5.29.32", seq(seq(oid(s))), false) }
	common := policy("1.2.3.4")
	root.issue("explicit", "Intermediate", two.key, true, common, ext("2.5.29.36", seq(raw(0x80, []byte{0})), true))
	root.issue("inhibit", "Intermediate", two.key, true, common, ext("2.5.29.54", enc(0), true))
	two.cert = root.issue("permissive", "Intermediate", two.key, true, common)
	two.issue("policy", "One", one.key, false, common)
	two.issue("any", "One", one.key, false, policy("2.5.29.32.0"))
	two.issue("none", "One", one.key, false)
	two.cert = root.issue("cross", "Cross CA", two.key, true)
	two.issue("cross-leaf", "Cross leaf", one.key, false)
	root.issue("same-subject", "Cross CA", one.key, true)
	name := func(domain, cn string, tag byte) []byte {
		return seq(set(seq(oid("0.9.2342.19200300.100.1.25"), raw(22, []byte(domain)))), set(seq(oid("2.5.4.3"), raw(tag, []byte(cn)))))
	}
	ca := fields(root.cert.RawTBSCertificate)
	ca[3] = name("xn--bcher-kva", "Review  Authority", 12)
	ca[5] = ca[3]
	vectors["intl-root"] = root.signed(seq(ca...))
	for _, item := range []struct {
		label, domain, cn string
		tag               byte
	}{
		{"intl", "XN--BCHER-KVA", " review authority ", 19}, {"intl-utf8", "XN--BCHER-KVA", " review authority ", 12},
		{"intl-wrong", "XN--OTHER", "review authority", 19}, {"intl-other", "xn--bcher-kva", "Other", 19},
	} {
		b := fields(original)
		b[3] = name(item.domain, item.cn, item.tag)
		vectors[item.label] = root.signed(seq(b...))
	}
}

func lists(root, one authority) {
	hour := time.Hour
	for _, label := range strings.Fields("good future wrong-aki ian aia fresh ian-bad aia-bad fresh-bad critical optional entry-critical entry-optional revoked delta inner outer changed") {
		this := now.Add(-hour)
		number := 10
		aki := root.cert.SubjectKeyId
		var exts, entry []pkix.Extension
		var revoked []byte
		alg := sig
		switch label {
		case "future":
			this = now.Add(hour)
		case "wrong-aki":
			aki = one.cert.SubjectKeyId
		case "ian", "aia", "fresh", "ian-bad", "aia-bad", "fresh-bad":
			e := map[string]pkix.Extension{"ian": ian, "aia": aia, "fresh": fresh}[strings.TrimSuffix(label, "-bad")]
			if strings.HasSuffix(label, "-bad") {
				e.Value = seq()
			}
			exts = append(exts, e)
		case "critical", "optional":
			e := unknown
			e.Critical = label == "critical"
			exts = append(exts, e)
		case "entry-critical", "entry-optional", "revoked":
			serial := one.cert.SerialNumber
			if label != "revoked" {
				serial = big.NewInt(3)
				e := unknown
				e.Critical = label == "entry-critical"
				entry = append(entry, e)
			}
			entry = append(entry, ext("2.5.29.24", general(now.Add(-3*hour)), false), ext("2.5.29.21", enc(asn1.Enumerated(1)), false))
			revoked = seq(seq(enc(serial), enc(now.Add(-2*hour)), enc(entry)))
		case "delta":
			number = 11
			this = now.Add(-hour / 2)
			exts = append(exts, ext("2.5.29.27", enc(10), true))
		case "inner":
			alg = wrongSig
		}
		exts = append(exts, ext("2.5.29.20", enc(number), false), ext("2.5.29.35", seq(raw(0x80, aki)), false))
		body := seq(enc(1), alg, root.cert.RawSubject, enc(this), enc(now.Add(2*hour)), revoked, raw(0xa0, enc(exts)))
		obj := root.signed(body)
		if label == "outer" {
			obj = seq(body, wrongSig, fields(obj)[2])
		}
		if label == "changed" {
			obj = bytes.Replace(obj, enc(this), enc(now.Add(-2*hour)), 1)
		}
		if label == "delta" {
			vectors[label] = obj
		} else {
			vectors["crl-"+label] = obj
		}
	}
}

func responses(root, one authority) {
	bits := fields(root.cert.RawSubjectPublicKeyInfo)[1]
	var key asn1.BitString
	must(asn1.Unmarshal(bits, &key))
	cid := seq(hash, enc(digest(root.cert.RawSubject)), enc(digest(key.Bytes)), enc(one.cert.SerialNumber))
	for _, n := range []int{0, 32, 129} {
		nonce := ext("1.3.6.1.5.5.7.48.1.2", enc(make([]byte, n)), false)
		vectors[fmt.Sprintf("req-%d", n)] = seq(seq(seq(seq(cid)), raw(0xa2, seq(enc(nonce)))))
	}
	for _, n := range []int{0, 1, 2, 3, 5, 6} {
		vectors[fmt.Sprintf("status-%d", n)] = seq(enc(asn1.Enumerated(n)))
	}
	for _, item := range []struct {
		name   string
		offset time.Duration
	}{{"before", -time.Hour}, {"equal", 0}, {"after", time.Second}} {
		cutoff := ext("1.3.6.1.5.5.7.48.1.6", general(now.Add(item.offset)), false)
		single := seq(cid, raw(0x80), general(now.Add(time.Hour/2)), raw(0xa0, general(now.Add(2*time.Hour))), raw(0xa1, seq(enc(cutoff))))
		data := seq(raw(0xa1, root.cert.RawSubject), general(now.Add(time.Hour)), seq(single))
		response := raw(0xa0, seq(oid("1.3.6.1.5.5.7.48.1.1"), enc(root.signed(data))))
		vectors["cutoff-"+item.name] = seq(enc(asn1.Enumerated(0)), response)
		if item.name == "equal" {
			vectors["status-with-body"] = seq(enc(asn1.Enumerated(3)), response)
		}
	}
}
