package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const ocspBase = "1.3.6.1.5.5.7.48.1."

func reviewRemaining(dir string, root, one, two authority) {
	bits := fields(root.cert.RawSubjectPublicKeyInfo)[1]
	var key asn1.BitString
	must(asn1.Unmarshal(bits, &key))
	byKey := sha1.Sum(key.Bytes)
	cid := seq(hash, enc(digest(root.cert.RawSubject)), enc(digest(key.Bytes)), enc(one.cert.SerialNumber))
	basic := oid(ocspBase + "1")
	for label := range strings.FieldsSeq("negotiation unsupported critical bad-locator") {
		types := seq(basic)
		if label == "unsupported" {
			types = seq(oid("1.2.3"))
		}
		locator := seq(root.cert.RawSubject, aia.Value)
		if label == "bad-locator" {
			locator = seq(enc(1))
		}
		single := seq(cid, raw(0xa0, seq(enc(ext(ocspBase+"7", locator, false)))))
		extensions := seq(enc(ext(ocspBase+"4", types, false)), enc(ext(ocspBase+"8", seq(seq(wrongSig), seq(sig)), false)))
		if label == "critical" {
			extensions = seq(enc(ext("1.2.3.4", asn1.NullBytes, true)))
		}
		vectors["request-"+label] = seq(seq(seq(single), raw(0xa2, extensions)))
	}
	for _, label := range strings.Fields("good by-key wrong-key wrong-name wrong-hash wrong-serial unknown revoked never duplicate future stale future-produced reference critical single-critical bad-signature local delegated check legacy-rsa legacy-dsa") {
		id := cid
		responder := raw(0xa1, root.cert.RawSubject)
		signer := root
		var extSingle, extResp, certs []byte
		produced, this, next := now, now.Add(-time.Hour), now.Add(time.Hour)
		status := raw(0x80)
		switch label {
		case "wrong-hash":
			id = seq(hash, enc(digest(root.cert.RawSubject)), enc(digest(nil)), enc(one.cert.SerialNumber))
		case "wrong-serial":
			id = seq(hash, enc(digest(root.cert.RawSubject)), enc(digest(key.Bytes)), enc(two.cert.SerialNumber))
		case "wrong-name":
			responder = raw(0xa1, two.cert.RawSubject)
		case "by-key", "wrong-key":
			h := byKey
			if label == "wrong-key" {
				h[0] ^= 1
			}
			responder = raw(0xa2, enc(h[:]))
		case "unknown":
			status = raw(0x82)
		case "revoked":
			status = raw(0xa1, general(this), raw(0xa0, enc(asn1.Enumerated(1))))
		case "never":
			status = raw(0xa1, general(time.Unix(0, 0).UTC()), raw(0xa0, enc(asn1.Enumerated(6))))
			extResp = raw(0xa1, seq(enc(ext(ocspBase+"9", asn1.NullBytes, false))))
		case "future":
			this = next
		case "stale":
			next = now.Add(-time.Minute)
		case "future-produced":
			produced = now.Add(2 * time.Hour)
		case "reference":
			ref := seq(raw(0xa0, raw(22, []byte("https://ca.example/list"))), raw(0xa1, enc(10)), raw(0xa2, general(this)))
			extSingle = raw(0xa1, seq(enc(ext(ocspBase+"3", ref, false))))
		case "critical":
			extResp = raw(0xa1, seq(enc(ext("1.2.3.4", asn1.NullBytes, true))))
		case "single-critical":
			extSingle = raw(0xa1, seq(enc(ext("1.2.3.4", asn1.NullBytes, true))))
		case "local", "delegated", "check", "legacy-rsa", "legacy-dsa":
			signer = two
			eku := ext("2.5.29.37", seq(oid("1.3.6.1.5.5.7.3.9")), false)
			if label == "delegated" {
				signer.cert = root.issue("delegate", "Delegate", two.key, false, eku, ext(ocspBase+"5", asn1.NullBytes, false))
			}
			if label == "check" {
				signer.cert = root.issue("checked", "Checked", two.key, false, eku)
			}
			if strings.HasPrefix(label, "legacy") {
				signer = legacyResponder(dir, label, root, two)
			}
			responder = raw(0xa1, signer.cert.RawSubject)
			certs = raw(0xa0, seq(signer.cert.Raw))
		}
		single := seq(id, status, general(this), raw(0xa0, general(next)), extSingle)
		entries := seq(single)
		if label == "duplicate" {
			entries = seq(single, seq(id, raw(0x82), general(this)))
		}
		tbs := seq(responder, general(produced), entries, extResp)
		var signature []byte
		algorithm := sig
		if strings.HasPrefix(label, "legacy") {
			algorithm = seq(oid("1.2.840.113549.1.1.5"), asn1.NullBytes)
			if label == "legacy-dsa" {
				algorithm = seq(oid("1.2.840.10040.4.3"))
			}
			signature = openssl(tbs, "dgst", "-sha1", "-sign", signer.path)
		} else {
			signature = signer.sign(tbs)
		}
		if label == "bad-signature" {
			signature[len(signature)-1] ^= 1
		}
		body := seq(tbs, algorithm, raw(3, []byte{0}, signature), certs)
		vectors["ocsp-"+label] = seq(enc(asn1.Enumerated(0)), raw(0xa0, seq(basic, enc(body))))
	}
	signedExtras(root, one, two)
}
func openssl(input []byte, args ...string) []byte {
	c := exec.Command("openssl", args...)
	c.Stdin = bytes.NewReader(input)
	c.Stderr = os.Stderr
	return must(c.Output())
}
func legacyResponder(dir, label string, root, two authority) authority {
	path := filepath.Join(dir, label+".pem")
	if label == "legacy-rsa" {
		openssl(nil, "genrsa", "-out", path, "2048")
	} else {
		params := path + ".params"
		openssl(nil, "genpkey", "-genparam", "-algorithm", "DSA", "-pkeyopt", "dsa_paramgen_bits:1024", "-pkeyopt", "dsa_paramgen_q_bits:160", "-out", params)
		openssl(nil, "genpkey", "-paramfile", params, "-out", path)
	}
	spki := openssl(nil, "pkey", "-in", path, "-pubout", "-outform", "DER")
	body := fields(two.cert.RawTBSCertificate)
	body[6] = spki
	der := root.signed(seq(body...))
	vectors[label] = der
	return authority{path: path, cert: must(x509.ParseCertificate(der))}
}

func signedExtras(root, one, two authority) {
	names := seq(raw(0xa4, root.cert.RawSubject))
	attrSet := seq(oid("1.2.3.4"), set(enc(9)))
	tail := [][]byte{names, sig, enc(15), seq(general(start), general(end)), seq(attrSet)}
	for tag, body := range [][]byte{
		seq(enc(0), one.cert.Raw, set(attrSet)),
		seq(append([][]byte{raw(0xa1, names)}, tail...)...),
		seq(append([][]byte{enc(1), seq(raw(0xa1, raw(0xa4, one.cert.RawSubject)))}, tail...)...),
	} {
		signed := root.signed(body)
		signed[0] = 0xa0 + byte(tag)
		vectors[[]string{"extended", "attribute-v1", "attribute-v2"}[tag]] = signed
	}
	for label := range strings.FieldsSeq("ess-serial ess-mismatch policy policy-mismatch extended attribute-v1 attribute-v2 embedded-crl embedded-revoked embedded-ocsp embedded-other") {
		version := 1
		a := one
		if strings.HasPrefix(label, "policy") {
			cps := seq(oid("1.3.6.1.5.5.7.2.1"), raw(22, []byte("https://ca.example/policy")))
			a.cert = root.issue("leaf-"+label, "One", one.key, false, ext("2.5.29.32", seq(seq(oid("1.2.3.4"), seq(cps))), false))
		}
		var rev []byte
		certs := [][]byte{a.cert.Raw}
		switch label {
		case "extended", "attribute-v1", "attribute-v2":
			version = map[string]int{"extended": 1, "attribute-v1": 3, "attribute-v2": 4}[label]
			certs = append(certs, vectors[label])
		case "embedded-crl":
			rev = raw(0xa1, vectors["crl-good"])
		case "embedded-revoked":
			rev = raw(0xa1, vectors["crl-revoked"])
		case "embedded-ocsp", "embedded-other":
			version = 5
			format := "1.3.6.1.5.5.7.16.2"
			if label == "embedded-other" {
				format = "1.2.3.4"
			}
			rev = raw(0xa1, raw(0xa1, oid(format), vectors["ocsp-good"]))
		}
		bag := set(certs...)
		bag[0] = 0xa0
		sd := seq(enc(version), set(hash), seq(dataID, raw(0xa0, enc(payload))), bag, rev, set(signer(label, a, root, two)))
		vectors["cms-"+label] = seq(oid("1.2.840.113549.1.7.2"), raw(0xa0, sd))
	}
}
