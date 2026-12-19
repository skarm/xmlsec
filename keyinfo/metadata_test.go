package keyinfo_test

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/keyinfo"
)

const (
	pgpHint  = `<ds:PGPData><ds:PGPKeyID>AQIDBAUGBwg=</ds:PGPKeyID></ds:PGPData>`
	mgmtHint = `<ds:MgmtData>  a&amp;b  </ds:MgmtData>`
)

func metadataOptions() keyinfo.Options {
	return keyinfo.Options{AllowedKeyData: []document.Name{{Space: ns, Local: "PGPData"}, {Space: ns, Local: "SPKIData"}, {Space: ns, Local: "MgmtData"}}}
}

func spkiHint(s string) string {
	return "<ds:SPKIData><ds:SPKISexp>" + enc([]byte(s)) + "</ds:SPKISexp></ds:SPKIData>"
}

func TestMetadataHints(t *testing.T) {
	const sexp = "(3:tag([4:text]3:a)b))"
	body := pgpHint + mgmtHint + spkiHint(sexp)
	for _, raw := range []string{pgpHint, mgmtHint, spkiHint(sexp)} {
		requireErr(t, wrap(raw), keyinfo.Options{}, keyinfo.ErrUnsupported)
	}
	d := parseXML(t, wrap(body))
	r, err := keyinfo.Parse(t.Context(), d, d.Root(), metadataOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Candidates()) != 0 || len(r.KeyNames()) != 0 || len(r.PGPData()) != 1 || len(r.ManagementData()) != 1 || len(r.SPKIExpressions()) != 1 {
		t.Fatal(r)
	}
	r.PGPData()[0].KeyID[0] = 0
	r.SPKIExpressions()[0][0][0] = 0
	r.ManagementData()[0] = ""
	if r.PGPData()[0].KeyID[0] != 1 || string(r.SPKIExpressions()[0][0]) != sexp || r.ManagementData()[0] != "  a&b  " {
		t.Fatal("metadata changed")
	}
	for _, bad := range []string{"<ds:MgmtData><ds:KeyName/></ds:MgmtData>", "<ds:PGPData/>", "<ds:PGPData><ds:PGPKeyID>AQ==</ds:PGPKeyID></ds:PGPData>", "<ds:SPKIData/>", spkiHint("(3:x)"), spkiHint("()()"), spkiHint("(01:a)"), spkiHint("([2:ab])"), spkiHint("(18446744073709551616:x)")} {
		requireErr(t, wrap(bad), metadataOptions(), keyinfo.ErrInput)
	}
	opt := metadataOptions()
	opt.Limits.MaxTotalBytes = 8
	requireErr(t, wrap(body), opt, keyinfo.ErrLimit)
}

func TestPGPPacketBoundary(t *testing.T) {
	for _, packet := range [][]byte{{198, 12, 4, 0, 0, 0, 1, 1, 0, 2, 3, 0, 2, 3}, {152, 12, 4, 0, 0, 0, 1, 1, 0, 2, 3, 0, 2, 3}} {
		for _, n := range []int{len(packet), len(packet) - 1} {
			src := wrap("<ds:PGPData><ds:PGPKeyPacket>" + enc(packet[:n]) + "</ds:PGPKeyPacket></ds:PGPData>")
			d := parseXML(t, src)
			r, err := keyinfo.Parse(t.Context(), d, d.Root(), metadataOptions())
			if n != len(packet) {
				if !errors.Is(err, keyinfo.ErrInput) {
					t.Fatal(err)
				}
				continue
			}
			if err != nil || !bytes.Equal(r.PGPData()[0].KeyPacket, packet) {
				t.Fatal(err)
			}
		}
	}
}

func TestCertificateDigestDER(t *testing.T) {
	der := cert(t, ec(t, elliptic.P256()))
	a, b, c := sha256.Sum256(der), sha512.Sum384(der), sha512.Sum512(der)
	for alg, want := range map[string][]byte{lexicon.DigestSHA256: a[:], lexicon.DigestSHA384: b[:], lexicon.DigestSHA512: c[:]} {
		got, err := keyinfo.NewCertificateDigest(alg, der)
		if err != nil || got.Algorithm != alg || !bytes.Equal(got.Value, want) {
			t.Fatal(alg, err)
		}
	}
	if _, err := keyinfo.NewCertificateDigest(lexicon.DigestSHA1, der); !errors.Is(err, keyinfo.ErrUnsupported) {
		t.Fatal(err)
	}
	if _, err := keyinfo.NewCertificateDigest(lexicon.DigestSHA256, append(bytes.Clone(der), 0)); !errors.Is(err, keyinfo.ErrInput) {
		t.Fatal(err)
	}
}

const extensionHint = `<x:Alternative xmlns:x="urn:external"><ds:KeyName>opaque</ds:KeyName></x:Alternative>`

func TestKeyInfoExtensionBoundary(t *testing.T) {
	name := document.Name{Space: "urn:external", Local: "Alternative"}
	opt := keyinfo.Options{AllowedKeyData: []document.Name{name}}
	d := parseXML(t, wrap(extensionHint))
	r, err := keyinfo.Parse(t.Context(), d, d.Root(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Extensions()) != 1 || r.Extensions()[0].Name() != name || len(r.KeyNames()) != 0 || len(r.Candidates()) != 0 {
		t.Fatal("extension exposed trusted data")
	}
	requireErr(t, wrap(extensionHint), keyinfo.Options{}, keyinfo.ErrUnsupported)
	requireErr(t, wrap("<ds:KeyValue>"+extensionHint+"</ds:KeyValue>"), opt, keyinfo.ErrUnsupported)
	for _, space := range []string{"", ns, ns11, lexicon.NamespaceXML, lexicon.NamespaceXMLNS} {
		requireErr(t, wrap(extensionHint), keyinfo.Options{AllowedKeyData: []document.Name{{Space: space, Local: name.Local}}}, keyinfo.ErrPolicy)
	}
}

func TestMetadataExtensions(t *testing.T) {
	opt := metadataOptions()
	opt.AllowedKeyData = append(opt.AllowedKeyData, document.Name{Space: "urn:external", Local: "Alternative"})
	id := []byte{0xa6, 0x52, 0x16, 0x8f, 0x0e, 0x27, 0x4c, 0x4b}
	packet := []byte{198, 12, 4, 0, 0, 0, 1, 1, 0, 2, 3, 0, 2, 3}
	pgp := func() string {
		return "<ds:PGPData><ds:PGPKeyID>" + enc(id) + "</ds:PGPKeyID><ds:PGPKeyPacket>" + enc(packet) + "</ds:PGPKeyPacket>" + extensionHint + "</ds:PGPData>"
	}
	atom := "<ds:SPKISexp>" + enc([]byte("(3:tag)")) + "</ds:SPKISexp>"
	d := parseXML(t, wrap(pgp()+"<ds:SPKIData>"+atom+extensionHint+atom+"</ds:SPKIData>"))
	r, err := keyinfo.Parse(t.Context(), d, d.Root(), opt)
	if err != nil || len(r.Extensions()) != 2 || len(r.SPKIExpressions()[0]) != 2 || !bytes.Equal(r.PGPData()[0].PacketKeyID, id) {
		t.Fatal(r, err)
	}
	id[0] ^= 1
	requireErr(t, wrap(pgp()), opt, keyinfo.ErrInput)
	packet[9] = 0
	requireErr(t, wrap(pgp()), opt, keyinfo.ErrInput)
	requireErr(t, wrap("<ds:SPKIData>"+atom+extensionHint+extensionHint+"</ds:SPKIData>"), opt, keyinfo.ErrUnsupported)
}
