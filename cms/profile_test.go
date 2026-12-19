package cms_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/fips140"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
)

// Check the wire input separately from the CMS verifier.
func TestSignedDataWireProfile(t *testing.T) {
	c := testcert.New(t)
	data := []byte{0, 1, 13, 10, 0xff}
	digest := sha256.Sum256(data)
	certHash := sha256.Sum256(c.Leaf.Raw)
	contentType := asn1.ObjectIdentifier{1, 2, 3, 4}
	for _, ski := range []bool{false, true} {
		for _, detached := range []bool{false, true} {
			raw, err := cms.Sign(t.Context(), data, []cms.Signer{{Key: c.LeafKey, CertificateDER: c.Leaf.Raw, SubjectKeyIdentifier: ski}}, cms.SignOptions{ContentType: contentType, Detached: detached})
			if err != nil {
				t.Fatal(err)
			}
			_, f := cmsEnvelopeFields(t, raw)
			if !bytes.Equal(f[0].FullBytes, der.Int(3)) {
				t.Fatal("non-data version")
			}
			ec, err := der.Sequence(f[2], 1, 2)
			if err != nil || !der.OIDEqual(ec[0], contentType) || (len(ec) == 1) != detached {
				t.Fatal("content type or placement", err)
			}
			if !detached && !bytes.Equal(ec[1].FullBytes, der.Ctx(0, der.Octets(data))) {
				t.Fatal("content octets")
			}
			rewriteSigner(t, raw, func(fields []asn1.RawValue) [][]byte {
				version := 1
				if ski {
					version = 3
				}
				if !bytes.Equal(fields[0].FullBytes, der.Int(version)) || !bytes.Equal(f[1].FullBytes, der.Set(fields[2].FullBytes)) {
					t.Fatal("version or digest set")
				}
				if ski && !bytes.Equal(fields[1].Bytes, c.Leaf.SubjectKeyId) {
					t.Fatal("SKI")
				}
				attrs, err := der.SetFields(fields[3], 2, 0, 4)
				if err != nil || len(attrs) != 4 {
					t.Fatal(err)
				}
				content := der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}), der.Set(der.OID(contentType)))
				md := der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}), der.Set(der.Octets(digest[:])))
				if !bytes.Contains(fields[3].Bytes, content) || !bytes.Contains(fields[3].Bytes, md) {
					t.Fatal("content binding")
				}
				var found bool
				for _, a := range attrs {
					p, _ := der.Sequence(a, 2, 2)
					if !der.OIDEqual(p[0], asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}) {
						continue
					}
					set, _ := der.SetFields(p[1], 0, asn1.TagSet, 1)
					top, _ := der.Sequence(set[0], 1, 1)
					ids, _ := der.Sequence(top[0], 1, 1)
					id, _ := der.Sequence(ids[0], 2, 2)
					found = bytes.Equal(id[0].FullBytes, der.Octets(certHash[:]))
				}
				if !found {
					t.Fatal("ESS default or complete certificate hash")
				}
				signed := sha256.Sum256(der.Wrap(0, asn1.TagSet, true, fields[3].Bytes))
				incorrect := sha256.Sum256(fields[3].FullBytes)
				if !ecdsa.VerifyASN1(&c.LeafKey.PublicKey, signed[:], fields[5].Bytes) || ecdsa.VerifyASN1(&c.LeafKey.PublicKey, incorrect[:], fields[5].Bytes) {
					t.Fatal("signature input")
				}
				return signerBytes(fields)
			})
		}
	}
}

func TestESSBothVersions(t *testing.T) {
	if fips140.Enforced() {
		t.Skip("SHA-1 unavailable")
	}
	c := testcert.New(t)
	raw, err := cms.Sign(t.Context(), []byte("both"), []cms.Signer{{Key: c.LeafKey, CertificateDER: c.Leaf.Raw}}, cms.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	oid := der.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12})
	for _, tc := range []struct {
		name  string
		allow bool
		want  error
	}{{"valid", true, nil}, {"disabled", false, cms.ErrPolicy}, {"bad v1", true, cms.ErrCertificate}, {"bad v2", true, cms.ErrCertificate}, {"duplicate", true, cms.ErrSyntax}, {"two values", true, cms.ErrSyntax}} {
		t.Run(tc.name, func(t *testing.T) {
			changed := rewriteSigner(t, raw, func(f []asn1.RawValue) [][]byte {
				attrs, _ := der.Children(f[3])
				values := signerBytes(attrs)
				for i := range values {
					values[i] = bytes.Clone(values[i])
				}
				h := sha1.Sum(c.Leaf.Raw)
				if tc.name == "bad v1" {
					h[0] ^= 1
				}
				hash := sha256.Sum256(c.Leaf.Raw)
				for _, a := range values {
					if bytes.Contains(a, hash[:]) {
						if tc.name == "bad v2" {
							a[bytes.Index(a, hash[:])] ^= 1
						}
						if tc.name == "duplicate" {
							values = append(values, a)
						}
						if tc.name == "two values" {
							v, _ := der.Read(a, len(a))
							parts, _ := der.Sequence(v, 2, 2)
							sets, _ := der.Children(parts[1])
							for i, b := range values {
								if bytes.Equal(b, a) {
									values[i] = der.Seq(parts[0].FullBytes, der.Set(sets[0].FullBytes, sets[0].FullBytes))
								}
							}
						}
					}
				}
				values = append(values, der.Seq(oid, der.Set(der.Seq(der.Seq(der.Seq(der.Octets(h[:])))))))
				set := der.Set(values...)
				alg, _ := signature.Algorithm(f[4])
				sig, err := signature.Sign(t.Context(), c.LeafKey, alg, set)
				if err != nil {
					t.Fatal(err)
				}
				set[0] = 0xa0
				parts := signerBytes(f)
				parts[3], parts[5] = set, der.Octets(sig)
				return parts
			})
			msg, err := cms.Parse(t.Context(), changed, cms.Limits{})
			if err == nil {
				_, err = msg.Verify(t.Context(), [][]byte{c.Leaf.Raw}, cms.VerifyOptions{ExpectedContentType: cms.DataOID(), AllowLegacyESSCertID: tc.allow, RequireCertificateBinding: true})
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}
