package cms_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
)

func TestCMSDigestedData(t *testing.T) {
	content := []byte{0, 0, 'd', 'a', 't', 'a', 0}
	customType := asn1.ObjectIdentifier{1, 2, 3, 4}
	for _, tt := range []struct {
		name    string
		options cms.DigestOptions
		version int
		text    []byte
	}{
		{name: "attached", options: cms.DigestOptions{}, text: content},
		{name: "detached custom type", options: cms.DigestOptions{Hash: crypto.SHA384, Detached: true, ContentType: customType}, version: 2, text: content},
		{name: "detached empty", options: cms.DigestOptions{Hash: crypto.SHA512, Detached: true}, text: []byte{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wire, err := cms.Digest(t.Context(), tt.text, tt.options)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := cms.ParseDigestedData(t.Context(), wire, cms.Limits{})
			if err != nil || parsed.Detached() != tt.options.Detached || !bytes.Equal(parsed.DER(), wire) {
				t.Fatalf("parse round trip = %v, %v", parsed, err)
			}
			wantType := tt.options.ContentType
			if wantType == nil {
				wantType = cms.DataOID()
			}
			if !parsed.ContentType().Equal(wantType) {
				t.Fatalf("content type = %s", parsed.ContentType())
			}
			_, fields := readCMSProfileFields(t, wire)
			var version int
			if der.Decode(fields[0], &version) != nil || version != tt.version {
				t.Fatalf("encoded version = %d, want %d", version, tt.version)
			}
			clear(wire)
			var external []byte
			if tt.options.Detached {
				external = tt.text
			}
			verified, err := parsed.Check(t.Context(), external)
			if err != nil || !bytes.Equal(verified, tt.text) {
				t.Fatalf("verified = %q, %v", verified, err)
			}
			clear(verified)
			if tt.options.Detached {
				if out, err := parsed.Check(t.Context(), nil); out != nil || !errors.Is(err, cms.ErrPolicy) {
					t.Fatalf("missing detached content = %x, %v", out, err)
				}
			}
		})
	}
}

func TestCMSDigestedDataRejectsInvalidInput(t *testing.T) {
	wire, err := cms.Digest(t.Context(), []byte("payload"), cms.DigestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	oid, fields := readCMSProfileFields(t, wire)
	damaged := replaceCMSProfileField(oid, fields, 3, der.Octets(make([]byte, crypto.SHA256.Size())))
	parsed, err := cms.ParseDigestedData(t.Context(), damaged, cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := parsed.Check(t.Context(), nil); out != nil || !errors.Is(err, cms.ErrSignature) {
		t.Fatalf("invalid digest check = %x, %v", out, err)
	}
	for _, tt := range []struct {
		name   string
		raw    []byte
		limits cms.Limits
		want   error
	}{
		{name: "wrong version", raw: replaceCMSProfileField(oid, fields, 0, der.Int(2)), want: cms.ErrSyntax},
		{name: "short digest", raw: replaceCMSProfileField(oid, fields, 3, der.Octets(nil)), want: cms.ErrSyntax},
		{name: "unsupported digest", raw: replaceCMSProfileField(oid, fields, 1, der.Seq(der.OID(asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}))), want: cms.ErrUnsupported},
		{name: "trailing input", raw: append(bytes.Clone(wire), 0), want: cms.ErrSyntax},
		{name: "container budget", raw: wire, limits: cms.Limits{MaxBytes: len(wire) - 1}, want: cms.ErrPolicy},
		{name: "content budget", raw: wire, limits: cms.Limits{MaxContentBytes: 6}, want: cms.ErrPolicy},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if result, err := cms.ParseDigestedData(t.Context(), tt.raw, tt.limits); result != nil || !errors.Is(err, tt.want) {
				t.Fatalf("parsed = %v, %v; want %v", result != nil, err, tt.want)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := cms.Digest(ctx, nil, cms.DigestOptions{}); result != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled generation = %x, %v", result, err)
	}
}

func TestCMSDigestedDataBER(t *testing.T) {
	content := []byte("first\x00\x00second")
	wire, err := cms.Digest(t.Context(), content, cms.DigestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	legacy := cmsProfileBER(t, wire, 2, content)
	if p, err := cms.ParseDigestedData(t.Context(), legacy, cms.Limits{}); p != nil || !errors.Is(err, cms.ErrSyntax) {
		t.Fatalf("strict parser accepted BER: %v, %v", p != nil, err)
	}
	parsed, err := cms.ParseDigestedDataBER(t.Context(), legacy, cms.Limits{})
	if err != nil || !bytes.Equal(parsed.DER(), wire) {
		t.Fatalf("BER digest round trip = %v, %v", parsed != nil, err)
	}
	if result, err := parsed.Check(t.Context(), nil); err != nil || !bytes.Equal(result, content) {
		t.Fatalf("normalized digest check = %q, %v", result, err)
	}
	if parsed, err := cms.ParseDigestedDataBER(t.Context(), legacy, cms.Limits{MaxContentBytes: len(content) - 1}); parsed != nil || !errors.Is(err, cms.ErrPolicy) {
		t.Fatalf("overlong flattened content = %v, %v", parsed != nil, err)
	}
}

func TestCMSAuthenticatedData(t *testing.T) {
	first := cmsAuthRecipient(t, 11)
	second := cmsAuthRecipient(t, 12)
	recipients := []cms.KeyTransportRecipient{
		{CertificateDER: first.CertificateDER}, {CertificateDER: second.CertificateDER, UseSubjectKeyID: true},
	}
	customType := asn1.ObjectIdentifier{1, 2, 3, 8}
	content := []byte("content MAC with transport")
	for _, tt := range []struct {
		name    string
		options cms.AuthenticateOptions
		content []byte
	}{
		{name: "SHA-256 attributes", content: content},
		{name: "SHA-384 detached custom type", content: content, options: cms.AuthenticateOptions{Hash: crypto.SHA384, Detached: true, ContentType: customType}},
		{name: "SHA-512 direct MAC", content: []byte{}, options: cms.AuthenticateOptions{Hash: crypto.SHA512, Detached: true, OmitAttributes: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wire, err := cms.Authenticate(t.Context(), tt.content, recipients, tt.options)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := cms.ParseAuthenticatedData(t.Context(), wire, cms.Limits{})
			if err != nil || parsed.RecipientCount() != 2 || !bytes.Equal(parsed.DER(), wire) || parsed.Detached() != tt.options.Detached {
				t.Fatalf("parse authenticated data = %v, %v", parsed != nil, err)
			}
			clear(wire)
			options := cms.AuthenticatedVerifyOptions{ExpectedContentType: tt.options.ContentType, DirectMAC: tt.options.OmitAttributes}
			if tt.options.Detached {
				options.DetachedContent = tt.content
			}
			for _, key := range []cms.KeyTransportKey{first, second} {
				result, err := parsed.Verify(t.Context(), key, options)
				if err != nil || !bytes.Equal(result.Content(), tt.content) {
					t.Fatalf("verify recipient = %v, %v", result != nil, err)
				}
				wantType := tt.options.ContentType
				if wantType == nil {
					wantType = cms.DataOID()
				}
				if !result.ContentType().Equal(wantType) {
					t.Fatalf("returned content type = %s", result.ContentType())
				}
				wantAttributes := 3
				if tt.options.OmitAttributes {
					wantAttributes = 0
				}
				if attrs := result.Attributes(); len(attrs) != wantAttributes {
					t.Fatalf("attributes = %d, want %d", len(attrs), wantAttributes)
				} else if len(attrs) > 0 {
					clear(attrs[0].ValuesDER[0])
					if bytes.Equal(attrs[0].ValuesDER[0], result.Attributes()[0].ValuesDER[0]) {
						t.Fatal("attribute bytes shared with caller")
					}
				}
			}
			options.DirectMAC = !options.DirectMAC
			if result, err := parsed.Verify(t.Context(), first, options); result != nil || !errors.Is(err, cms.ErrPolicy) {
				t.Fatalf("wrong MAC mode = %v, %v", result != nil, err)
			}
		})
	}
}

func TestCMSAuthenticatedDataBERTampering(t *testing.T) {
	key := cmsAuthRecipient(t, 31)
	recipient := cms.KeyTransportRecipient{CertificateDER: key.CertificateDER}
	content := []byte("nested BER payload")
	wire, err := cms.Authenticate(t.Context(), content, []cms.KeyTransportRecipient{recipient}, cms.AuthenticateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	legacy := cmsProfileBER(t, wire, 4, content)
	parsed, err := cms.ParseAuthenticatedDataBER(t.Context(), legacy, cms.Limits{})
	if err != nil || !bytes.Equal(parsed.DER(), wire) {
		t.Fatalf("normalized authenticated DER = %v, %v", parsed != nil, err)
	}
	if result, err := parsed.Verify(t.Context(), key, cms.AuthenticatedVerifyOptions{}); err != nil || !bytes.Equal(result.Content(), content) {
		t.Fatalf("BER verification = %v, %v", result != nil, err)
	}
	damaged := bytes.Clone(legacy)
	offset := bytes.Index(damaged, []byte("nested"))
	if offset < 0 {
		t.Fatal("BER test did not locate content")
	}
	damaged[offset] ^= 1
	altered, err := cms.ParseAuthenticatedDataBER(t.Context(), damaged, cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := altered.Verify(t.Context(), key, cms.AuthenticatedVerifyOptions{}); result != nil || !errors.Is(err, cms.ErrSignature) {
		t.Fatalf("changed BER payload = %v, %v", result != nil, err)
	}
	oid, fields := readCMSProfileFields(t, wire)
	attrs, err := der.Children(fields[5])
	if err != nil || len(attrs) < 2 {
		t.Fatal("missing authenticated attributes", err)
	}
	opaque := append([]byte{0x30, 0x80}, replaceCMSProfileField(nil, fields, 5, indefiniteBER(0xa2, cmsProfileBytes(attrs)...))...)
	opaque = der.Seq(oid, der.Ctx(0, append(opaque, 0, 0)))
	if parsed, err := cms.ParseAuthenticatedDataBER(t.Context(), opaque, cms.Limits{}); parsed != nil || !errors.Is(err, cms.ErrSyntax) {
		t.Fatalf("BER enablement accepted non-DER authenticated attributes = %v, %v", parsed != nil, err)
	}
}

func TestCMSAuthenticatedDataRejectsFailures(t *testing.T) {
	key := cmsAuthRecipient(t, 41)
	wrong := cmsAuthRecipient(t, 42)
	recipient := cms.KeyTransportRecipient{CertificateDER: key.CertificateDER}
	content := []byte("bound content")
	wire, err := cms.Authenticate(t.Context(), content, []cms.KeyTransportRecipient{recipient}, cms.AuthenticateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	oid, fields := readCMSProfileFields(t, wire)
	parsed, err := cms.ParseAuthenticatedData(t.Context(), wire, cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := parsed.Verify(t.Context(), wrong, cms.AuthenticatedVerifyOptions{}); result != nil || !errors.Is(err, cms.ErrSignature) {
		t.Fatalf("unknown recipient = %v, %v", result != nil, err)
	}
	if result, err := parsed.Verify(t.Context(), key, cms.AuthenticatedVerifyOptions{ExpectedContentType: asn1.ObjectIdentifier{1, 2, 3}}); result != nil || !errors.Is(err, cms.ErrPolicy) {
		t.Fatalf("wrong expected content type = %v, %v", result != nil, err)
	}
	noDigest := cmsProfileBytes(fields)
	noDigest = append(noDigest[:3], noDigest[4:]...)
	if v, err := cms.ParseAuthenticatedData(t.Context(), der.Seq(oid, der.Ctx(0, der.Seq(noDigest...))), cms.Limits{}); v != nil || !errors.Is(err, cms.ErrSyntax) {
		t.Fatalf("attributes without digestAlgorithm = %v, %v", v != nil, err)
	}
	altered := replaceCMSProfileField(oid, fields, 6, der.Octets(make([]byte, crypto.SHA256.Size())))
	parsed, err = cms.ParseAuthenticatedData(t.Context(), altered, cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := parsed.Verify(t.Context(), key, cms.AuthenticatedVerifyOptions{}); result != nil || !errors.Is(err, cms.ErrSignature) {
		t.Fatalf("bad MAC = %v, %v", result != nil, err)
	}
}

func TestCMSAuthenticatedDataAlgorithmProtection(t *testing.T) {
	key := cmsAuthRecipient(t, 51)
	wire, err := cms.Authenticate(t.Context(), []byte("algorithm protection"),
		[]cms.KeyTransportRecipient{{CertificateDER: key.CertificateDER}}, cms.AuthenticateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	oid, fields := readCMSProfileFields(t, wire)
	recipients, err := der.SetFields(fields[1], asn1.ClassUniversal, asn1.TagSet, 1)
	if err != nil || len(recipients) != 1 {
		t.Fatal("expected one transported MAC key", err)
	}
	transport, err := der.Sequence(recipients[0], 4, 4)
	if err != nil {
		t.Fatal(err)
	}
	macKey, err := key.PrivateKey.Decrypt(rand.Reader, transport[3].Bytes, &rsa.OAEPOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	wrongHash := der.Seq(der.OID(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}))
	macIdentifier := der.Ctx(2, der.OID(asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}))
	protectedOID := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 52}
	attrs, err := der.Children(fields[5])
	if err != nil {
		t.Fatal(err)
	}
	values := cmsProfileBytes(attrs)
	for i, value := range attrs {
		parts, err := der.Sequence(value, 2, 2)
		if err != nil {
			t.Fatal(err)
		}
		if der.OIDEqual(parts[0], protectedOID) {
			values[i] = der.Seq(parts[0].FullBytes, der.Set(der.Seq(wrongHash, macIdentifier)))
			break
		}
	}
	macInput := der.Set(values...)
	mac := hmac.New(sha256.New, macKey)
	mac.Write(macInput)
	macInput[0] = 0xa2
	body := cmsProfileBytes(fields)
	body[5], body[6] = macInput, der.Octets(mac.Sum(nil))
	parsed, err := cms.ParseAuthenticatedData(t.Context(), der.Seq(oid, der.Ctx(0, der.Seq(body...))), cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := parsed.Verify(t.Context(), key, cms.AuthenticatedVerifyOptions{}); result != nil || !errors.Is(err, cms.ErrSignature) {
		t.Fatalf("valid MAC with incorrect protected digest identifier = %v, %v", result != nil, err)
	}
}

func cmsAuthRecipient(t *testing.T, serial int64) cms.KeyTransportKey {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	at := testcert.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "CMS MAC recipient"},
		NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour),
		KeyUsage: x509.KeyUsageKeyEncipherment, SubjectKeyId: []byte{1, 2, byte(serial)},
	}
	cert := testcert.Issue(t, template, template, rsaKey.Public(), rsaKey)
	return cms.KeyTransportKey{CertificateDER: cert.Raw, PrivateKey: rsaKey}
}

func readCMSProfileFields(t *testing.T, raw []byte) ([]byte, []asn1.RawValue) {
	t.Helper()
	root, err := der.Read(raw, len(raw))
	if err != nil {
		t.Fatal(err)
	}
	fields, err := der.Sequence(root, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	body, err := der.Explicit(fields[1], 0)
	if err != nil {
		t.Fatal(err)
	}
	values, err := der.Children(body)
	if err != nil {
		t.Fatal(err)
	}
	return fields[0].FullBytes, values
}

func cmsProfileBytes(values []asn1.RawValue) [][]byte {
	output := make([][]byte, len(values))
	for i, value := range values {
		output[i] = value.FullBytes
	}
	return output
}

func replaceCMSProfileField(oid []byte, fields []asn1.RawValue, index int, value []byte) []byte {
	parts := cmsProfileBytes(fields)
	parts[index] = value
	if oid == nil {
		return bytes.Join(parts, nil)
	}
	return der.Seq(oid, der.Ctx(0, der.Seq(parts...)))
}

func cmsProfileBER(t *testing.T, source []byte, contentField int, payload []byte) []byte {
	t.Helper()
	oid, fields := readCMSProfileFields(t, source)
	ec, err := der.Sequence(fields[contentField], 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	mid := len(payload) / 2
	chunks := indefiniteBER(0x24, der.Octets(payload[:mid]), indefiniteBER(0x24, der.Octets(payload[mid:])))
	parts := cmsProfileBytes(fields)
	parts[contentField] = indefiniteBER(0x30, ec[0].FullBytes, indefiniteBER(0xa0, chunks))
	return indefiniteBER(0x30, oid, indefiniteBER(0xa0, indefiniteBER(0x30, parts...)))
}
