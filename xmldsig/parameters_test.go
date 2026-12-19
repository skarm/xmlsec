package xmldsig_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xmldsig"
)

func TestVerifyParameterizedPSSKnownAnswers(t *testing.T) {
	t.Parallel()

	dir := filepath.Join("..", "testdata", "parameters")
	der, err := os.ReadFile(filepath.Join(dir, "rsa.spki.der"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		hash crypto.Hash
		mgf  crypto.Hash
		salt int
	}{
		{"pss-256-mgf256-salt0", crypto.SHA256, crypto.SHA256, 0},
		{"pss-256-mgf384-salt0", crypto.SHA256, crypto.SHA384, 0},
		{"pss-512-mgf256-salt20", crypto.SHA512, crypto.SHA256, 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			raw, err := os.ReadFile(filepath.Join(dir, tc.name+".xml"))
			if err != nil {
				t.Fatal(err)
			}
			root := coreParse(t, string(raw)).Root()
			signedInfo := findImportElement(t, root, document.Name{Space: xmldsig.Namespace, Local: "SignedInfo"})
			signatureValue := findImportElement(t, root, document.Name{Space: xmldsig.Namespace, Local: "SignatureValue"})
			value, err := base64.StdEncoding.DecodeString(signatureValue.Text())
			if err != nil {
				t.Fatal(err)
			}
			var message bytes.Buffer
			if err := c14n.WriteElement(t.Context(), &message, signedInfo, c14n.Options{Algorithm: c14n.Exclusive}); err != nil {
				t.Fatal(err)
			}

			policy := xmldsig.ParameterizedPolicy()
			parameters := xmldsig.PSSParameters{Hash: tc.hash, MGFHash: tc.mgf, SaltLength: tc.salt, TrailerField: 1}
			verify := func(input []byte, parameters xmldsig.PSSParameters) error {
				return xmldsig.VerifyMessageWithParameters(t.Context(), input, value, key, xmldsig.RSAPSS, xmldsig.SignatureParameters{PSS: &parameters}, policy)
			}
			if err := verify(message.Bytes(), parameters); err != nil {
				t.Fatalf("known-answer verification: %v", err)
			}
			if err := verify(append(bytes.Clone(message.Bytes()), ' '), parameters); !errors.Is(err, xmldsig.ErrSignature) {
				t.Errorf("verification of changed message = %v, want ErrSignature", err)
			}
			parameters.SaltLength++
			if err := verify(message.Bytes(), parameters); !errors.Is(err, xmldsig.ErrSignature) {
				t.Errorf("verification with incorrect salt length = %v, want ErrSignature", err)
			}
			parameters.SaltLength = tc.salt
			parameters.MGFHash = crypto.SHA512
			if err := verify(message.Bytes(), parameters); !errors.Is(err, xmldsig.ErrSignature) {
				t.Errorf("verification with incorrect MGF hash = %v, want ErrSignature", err)
			}
		})
	}
}

func TestParameterizedMessageReadersRejectInvalidInputsBeforeReading(t *testing.T) {
	t.Parallel()

	key := ecKey(t, elliptic.P256())
	rsaSigner := rsaKey(t)
	for _, tc := range []struct {
		name   string
		key    crypto.Signer
		method string
		params xmldsig.SignatureParameters
		policy xmldsig.Policy
		want   error
	}{
		{"invalid policy", key, xmldsig.ECDSASHA256, xmldsig.SignatureParameters{}, xmldsig.Policy{AllowedSignatureMethods: []string{}}, xmldsig.ErrPolicy},
		{"fixed method parameters", key, xmldsig.ECDSASHA256, xmldsig.SignatureParameters{PSS: &xmldsig.PSSParameters{}}, xmldsig.Policy{}, xmldsig.ErrStructure},
		{"unsupported message digest", rsaSigner, xmldsig.RSAPSS, xmldsig.SignatureParameters{PSS: &xmldsig.PSSParameters{Hash: crypto.SHA3_256}}, xmldsig.ParameterizedPolicy(), xmldsig.ErrAlgorithm},
		{"unsupported mask digest", rsaSigner, xmldsig.RSAPSS, xmldsig.SignatureParameters{PSS: &xmldsig.PSSParameters{MGFHash: crypto.SHA3_256}}, xmldsig.ParameterizedPolicy(), xmldsig.ErrAlgorithm},
		{"unsupported trailer", rsaSigner, xmldsig.RSAPSS, xmldsig.SignatureParameters{PSS: &xmldsig.PSSParameters{TrailerField: 2}}, xmldsig.ParameterizedPolicy(), xmldsig.ErrAlgorithm},
		{"salt does not fit", rsaSigner, xmldsig.RSAPSS, xmldsig.SignatureParameters{PSS: &xmldsig.PSSParameters{SaltLength: 223}}, xmldsig.ParameterizedPolicy(), xmldsig.ErrPolicy},
		{"method disabled", rsaSigner, xmldsig.RSAPSS, xmldsig.SignatureParameters{}, xmldsig.Policy{}, xmldsig.ErrPolicy},
		{"shared-secret method", rsaSigner, xmldsig.HMACSHA256, xmldsig.SignatureParameters{}, xmldsig.HMACPolicy(), xmldsig.ErrKey},
		{"key algorithm mismatch", key, xmldsig.RSASHA256, xmldsig.SignatureParameters{}, xmldsig.Policy{}, xmldsig.ErrKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			reader := &parameterInput{Reader: strings.NewReader("payload")}
			value, err := xmldsig.SignMessageWithParametersReader(t.Context(), reader, tc.key, tc.method, tc.params, tc.policy)
			if value != nil || !errors.Is(err, tc.want) || reader.reads != 0 {
				t.Errorf("sign = (%x, %v), reads = %d, want nil, %v and no reads", value, err, reader.reads, tc.want)
			}
			err = xmldsig.VerifyMessageWithParametersReader(t.Context(), reader, nil, tc.key.Public(), tc.method, tc.params, tc.policy)
			if !errors.Is(err, tc.want) || reader.reads != 0 {
				t.Errorf("verify = %v, reads = %d, want %v and no reads", err, reader.reads, tc.want)
			}
		})
	}
}

func TestParameterizedMessageReadersPreserveOwnershipAndErrors(t *testing.T) {
	t.Parallel()

	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	message := []byte("exact input\x00\xff")
	params := xmldsig.SignatureParameters{}
	policy := xmldsig.ModernPolicy()
	policy.MaxCanonicalBytes = len(message)
	expected := ed25519.Sign(key, message)

	sign := func(ctx context.Context, src io.Reader) ([]byte, error) {
		return xmldsig.SignMessageWithParametersReader(ctx, src, key, xmldsig.Ed25519, params, policy)
	}
	verify := func(ctx context.Context, src io.Reader, signature []byte) error {
		return xmldsig.VerifyMessageWithParametersReader(ctx, src, signature, key.Public(), xmldsig.Ed25519, params, policy)
	}

	src := &parameterInput{Reader: iotest.OneByteReader(bytes.NewReader(message))}
	value, err := sign(t.Context(), src)
	if err != nil || !bytes.Equal(value, expected) || src.reads < len(message) || src.closed {
		t.Fatalf("sign = %x, %v, read calls = %d, closed = %t", value, err, src.reads, src.closed)
	}
	src = &parameterInput{Reader: iotest.OneByteReader(bytes.NewReader(message))}
	if err := verify(t.Context(), src, expected); err != nil || src.reads < len(message) || src.closed {
		t.Errorf("verify = %v, read calls = %d, closed = %t", err, src.reads, src.closed)
	}

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	sourceError := errors.New("reader failed")
	var absent *strings.Reader
	for _, tc := range []struct {
		name string
		ctx  context.Context
		src  func() io.Reader
		want error
	}{
		{"missing context", nil, func() io.Reader { return bytes.NewReader(message) }, xmldsig.ErrPolicy},
		{"cancelled", cancelled, func() io.Reader { return bytes.NewReader(message) }, context.Canceled},
		{"typed nil reader", t.Context(), func() io.Reader { return absent }, xmldsig.ErrPolicy},
		{"above limit", t.Context(), func() io.Reader { return bytes.NewReader(append(bytes.Clone(message), '!')) }, xmldsig.ErrPolicy},
		{"read failure", t.Context(), func() io.Reader { return iotest.ErrReader(sourceError) }, sourceError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got, err := sign(tc.ctx, tc.src()); got != nil || !errors.Is(err, tc.want) {
				t.Errorf("sign = (%x, %v), want nil and %v", got, err, tc.want)
			}
			if err := verify(tc.ctx, tc.src(), expected); !errors.Is(err, tc.want) {
				t.Errorf("verify = %v, want %v", err, tc.want)
			}
		})
	}
}

type parameterInput struct {
	io.Reader
	reads  int
	closed bool
}

func (r *parameterInput) Read(p []byte) (int, error) {
	r.reads++
	return r.Reader.Read(p)
}

func (r *parameterInput) Close() error {
	r.closed = true
	return nil
}

func TestParameterizedPSSMessages(t *testing.T) {
	ctx := t.Context()
	key := pssKey(t, 2048)
	msg := []byte("message with exact bytes\x00\xff")
	policy := xmldsig.ParameterizedPolicy()

	for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		for _, salt := range []int{1, 20, h.Size(), 80, 256 - h.Size() - 2} {
			t.Run(fmt.Sprintf("%v-salt%d", h, salt), func(t *testing.T) {
				p := xmldsig.SignatureParameters{PSS: &xmldsig.PSSParameters{Hash: h, SaltLength: salt}}

				value, e := xmldsig.SignMessageWithParameters(ctx, msg, key, xmldsig.RSAPSS, p, policy)
				if e != nil {
					t.Fatal(e)
				}

				hash := h.New()
				hash.Write(msg)

				if e = rsa.VerifyPSS(&key.PublicKey, h, hash.Sum(nil), value, &rsa.PSSOptions{Hash: h, SaltLength: salt}); e != nil {
					t.Fatal("stdlib rejects generated signature", e)
				}

				other, e := rsa.SignPSS(rand.Reader, key, h, hash.Sum(nil), &rsa.PSSOptions{Hash: h, SaltLength: salt})
				if e != nil {
					t.Fatal(e)
				}

				if e = xmldsig.VerifyMessageWithParameters(ctx, msg, other, &key.PublicKey, xmldsig.RSAPSS, p, policy); e != nil {
					t.Fatal(e)
				}

				p.PSS.SaltLength++
				if e = xmldsig.VerifyMessageWithParameters(ctx, msg, value, &key.PublicKey, xmldsig.RSAPSS, p, policy); e == nil {
					t.Fatal("accepted wrong salt length")
				}
			})
		}
	}
	// Non-byte-aligned modulus: k=257 bytes but emLen=256. Verify both paths.
	odd := pssKey(t, 2049)

	value, e := xmldsig.SignMessageWithParameters(ctx, msg, odd, xmldsig.RSAPSS, xmldsig.SignatureParameters{}, policy)
	if e != nil {
		t.Fatal(e)
	}

	if e = xmldsig.VerifyMessageWithParameters(ctx, msg, value, &odd.PublicKey, xmldsig.RSAPSS, xmldsig.SignatureParameters{}, policy); e != nil {
		t.Fatal(e)
	}

	for _, bad := range [][]byte{value[1:], append(bytes.Clone(value), 0), bytes.Repeat([]byte{0xff}, len(value)), make([]byte, len(value))} {
		if e = xmldsig.VerifyMessageWithParameters(ctx, msg, bad, &odd.PublicKey, xmldsig.RSAPSS, xmldsig.SignatureParameters{}, policy); !errors.Is(e, xmldsig.ErrSignature) {
			t.Fatalf("bad encoding: %v", e)
		}
	}
}

func TestParameterizedProviderAndPreflight(t *testing.T) {
	ctx := t.Context()
	key := pssKey(t, 2048)
	provider := &pssProvider{PrivateKey: key}
	param := xmldsig.SignatureParameters{PSS: &xmldsig.PSSParameters{Hash: crypto.SHA384, SaltLength: 24}}

	value, e := xmldsig.SignMessageWithParameters(ctx, []byte("m"), provider, xmldsig.RSAPSS, param, xmldsig.ParameterizedPolicy())
	if e != nil || len(value) == 0 || provider.calls != 1 || provider.seen != ctx || provider.params.MGFHash != crypto.SHA384 || provider.params.TrailerField != 1 {
		t.Fatalf("provider %v %+v", e, provider)
	}

	provider.bad = true
	if value, e = xmldsig.SignMessageWithParameters(ctx, []byte("m"), provider, xmldsig.RSAPSS, param, xmldsig.ParameterizedPolicy()); value != nil || !errors.Is(e, xmldsig.ErrSignature) {
		t.Fatalf("bad provider accepted %v", e)
	}

	provider.bad = false

	provider.mutateDigest = true
	if value, err := xmldsig.SignMessageWithParametersReader(ctx, strings.NewReader("original"), provider, xmldsig.RSAPSS, param, xmldsig.ParameterizedPolicy()); value != nil || !errors.Is(err, xmldsig.ErrSignature) {
		t.Fatalf("mutating provider accepted: %v", err)
	}

	provider.mutateDigest = false

	provider.err = errors.New("provider-failure")
	if _, e = xmldsig.SignMessageWithParameters(ctx, []byte("m"), provider, xmldsig.RSAPSS, param, xmldsig.ParameterizedPolicy()); !errors.Is(e, provider.err) {
		t.Fatal(e)
	}

	provider.err = nil
	canceled, cancel := context.WithCancel(ctx)

	provider.cancel = cancel
	if value, e = xmldsig.SignMessageWithParameters(canceled, []byte("m"), provider, xmldsig.RSAPSS, param, xmldsig.ParameterizedPolicy()); value != nil || !errors.Is(e, context.Canceled) {
		t.Fatalf("canceled provider %v", e)
	}

	for _, p := range []xmldsig.PSSParameters{{Hash: crypto.SHA256, MGFHash: crypto.SHA384, SaltLength: 32}, {Hash: crypto.SHA256, SaltLength: 0}} {
		// Native crypto.Signer cannot express these. Reject BEFORE reading
		// any external payload, not after performing an expensive operation.
		d, s, e := xmldsig.BuildTemplate(ctx, nil, document.Element{}, xmldsig.SignatureTemplate{SignatureMethod: xmldsig.RSAPSS, SignatureParameters: xmldsig.SignatureParameters{PSS: &p}, References: []xmldsig.ReferenceTemplate{{URI: uriUrnData}}})
		if e != nil {
			t.Fatal(e)
		}

		reads := 0
		opt := xmldsig.SignatureOptions{Policy: xmldsig.ParameterizedPolicy(), External: &xmldsig.ExternalReferences{AllowedURIs: []string{uriUrnData}, Resolver: xmldsig.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
			reads++
			return io.NopCloser(strings.NewReader(dataLiteral)), nil
		})}}

		out, e := xmldsig.SignTemplate(ctx, d, s, key, xmldsig.TemplateSignOptions{Validation: opt})
		if out != nil || !errors.Is(e, xmldsig.ErrAlgorithm) || reads != 0 {
			t.Fatalf("missing capability not preflighted %v reads=%d", e, reads)
		}
	}
}

func TestParameterizedPSSXML(t *testing.T) {
	ctx := t.Context()

	key := pssKey(t, 2048)
	for _, params := range []xmldsig.SignatureParameters{{}, {PSS: &xmldsig.PSSParameters{Hash: crypto.SHA384, SaltLength: 20}}, {PSS: &xmldsig.PSSParameters{Hash: crypto.SHA512, MGFHash: crypto.SHA512, SaltLength: 64}}} {
		d, s := paramTemplate(t, xmldsig.RSAPSS, params)
		before := coreXML(t, d)
		opt := xmldsig.SignatureOptions{Policy: xmldsig.ParameterizedPolicy(), RequiredElements: []document.Element{coreFind(d, nameObject, "a")}, ExpectedURIs: []string{"#a", "#b"}}

		signed, e := xmldsig.SignTemplate(ctx, d, s, key, xmldsig.TemplateSignOptions{Validation: opt})
		if e != nil {
			t.Fatal(e)
		}

		if before != coreXML(t, d) {
			t.Fatal("mutated original")
		}

		opt.RequiredElements = []document.Element{coreFind(signed, nameObject, "a")}

		r, report, e := xmldsig.VerifySignatureDetailed(ctx, signed, signed.Root(), &key.PublicKey, opt)
		if e != nil {
			t.Fatal(e)
		}

		if report.Status != xmldsig.Valid || len(r.References()) != 2 || !r.CoversElement(opt.RequiredElements[0]) || r.CoversElement(signed.Root()) {
			t.Fatalf("bad result %+v", report)
		}

		p := r.Parameters()

		p.PSS.Hash = crypto.SHA1
		if r.Parameters().PSS.Hash == crypto.SHA1 {
			t.Fatal("mutable result parameters")
		}

		raw := coreXML(t, signed)
		modified := coreParse(t, strings.Replace(raw, "payload-b", "changed-b", 1))
		opt.RequiredElements = nil

		r, report, e = xmldsig.VerifySignatureDetailed(ctx, modified, modified.Root(), &key.PublicKey, opt)
		// Verification reports retain diagnostics on failure.
		//noinspection GoDfaErrorMayBeNotNil
		if r != nil || !errors.Is(e, xmldsig.ErrDigest) || report.SignatureValue != xmldsig.Valid || report.References[0].Status != xmldsig.Valid || report.References[1].Status != xmldsig.Invalid {
			t.Fatalf("second digest bypass %v %+v", e, report)
		}

		if _, e = xmldsig.VerifySignature(ctx, signed, signed.Root(), &key.PublicKey, xmldsig.SignatureOptions{AllowUnspecifiedCoverage: true}); !errors.Is(e, xmldsig.ErrPolicy) {
			t.Fatalf("implicit opt-in %v", e)
		}
	}
}

func TestSignatureParameterXMLRejects(t *testing.T) {
	key := &countSigner{Signer: pssKey(t, 2048)}
	p := xmldsig.SignatureParameters{PSS: &xmldsig.PSSParameters{Hash: crypto.SHA256, SaltLength: 32, TrailerField: 1}}
	draft, _ := paramTemplate(t, xmldsig.RSAPSS, p)
	raw := coreXML(t, draft)

	cases := []struct {
		name string
		edit func(string) string
	}{
		{"duplicate salt", func(s string) string {
			return strings.Replace(s, "<pss:SaltLength>32</pss:SaltLength>", "<pss:SaltLength>32</pss:SaltLength><pss:SaltLength>32</pss:SaltLength>", 1)
		}},
		{"salt after trailer", func(s string) string {
			const salt, trailer = "<pss:SaltLength>32</pss:SaltLength>", "<pss:TrailerField>1</pss:TrailerField>"
			return strings.Replace(s, salt+trailer, trailer+salt, 1)
		}},
		{"zero trailer", func(s string) string {
			return strings.Replace(s, "<pss:TrailerField>1</pss:TrailerField>", "<pss:TrailerField>0</pss:TrailerField>", 1)
		}},
		{"negative salt", func(s string) string { return strings.Replace(s, ">32</pss:SaltLength>", ">-1</pss:SaltLength>", 1) }},
		{"huge integer", func(s string) string {
			return strings.Replace(s, ">32</pss:SaltLength>", ">999999999999999999999999</pss:SaltLength>", 1)
		}},
		{"oversized salt", func(s string) string { return strings.Replace(s, ">32</pss:SaltLength>", ">230</pss:SaltLength>", 1) }},
		{"parameter splice", func(s string) string {
			return strings.Replace(s, ">32</pss:SaltLength>", ">3<!--split-->2</pss:SaltLength>", 1)
		}},
		{"wrong namespace", func(s string) string { return strings.ReplaceAll(s, "pss:SaltLength", "ds:SaltLength") }},
		{"MGF algorithm", func(s string) string { return strings.Replace(s, xmldsig.MGF1, "urn:unknown:mgf", 1) }},
		{"SHA1", func(s string) string { return strings.Replace(s, xmldsig.SHA256, xmldsig.Namespace+"sha1", 1) }},
		{"fixed method parameters", func(s string) string {
			return strings.Replace(s, `Algorithm="`+xmldsig.RSAPSS+`"`, `Algorithm="`+xmldsig.RSAPSSSHA256+`"`, 1)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			changed := tc.edit(raw)
			if changed == raw {
				t.Fatal("test mutation did not apply")
			}

			d := coreParse(t, changed)
			before := key.calls

			out, e := xmldsig.SignTemplate(t.Context(), d, d.Root(), key, xmldsig.TemplateSignOptions{Validation: xmldsig.SignatureOptions{Policy: xmldsig.ParameterizedPolicy()}})
			if out != nil || e == nil || key.calls != before {
				t.Fatalf("invalid parameter accepted or reached provider %v", e)
			}
		})
	}

	for _, p := range []xmldsig.SignatureParameters{{PSS: &xmldsig.PSSParameters{Hash: crypto.SHA1, SaltLength: 20}}, {PSS: &xmldsig.PSSParameters{Hash: crypto.SHA256, SaltLength: -1}}, {HMACOutputLength: 256}} {
		_, _, e := xmldsig.BuildTemplate(t.Context(), nil, document.Element{}, xmldsig.SignatureTemplate{SignatureMethod: xmldsig.RSAPSS, SignatureParameters: p, References: []xmldsig.ReferenceTemplate{{URI: "#a"}}})
		if e == nil {
			t.Fatal("builder accepted inappropriate parameters")
		}
	}
}

func TestParameterizedContextAdapter(t *testing.T) {
	ctx := t.Context()
	base := &pssProvider{PrivateKey: pssKey(t, 2048)}
	provider := &contextPSSProvider{base}

	adapted, e := xmldsig.AdaptContextSigner(provider)
	if e != nil {
		t.Fatal(e)
	}

	params := xmldsig.SignatureParameters{PSS: &xmldsig.PSSParameters{Hash: crypto.SHA512, SaltLength: 16}}

	value, e := xmldsig.SignMessageWithParameters(ctx, []byte("external context"), adapted, xmldsig.RSAPSS, params, xmldsig.ParameterizedPolicy())
	if e != nil || value == nil || base.calls != 1 || base.seen != ctx {
		t.Fatalf("capability lost %v", e)
	}

	plain, e := xmldsig.AdaptContextSigner(&contextTestSigner{key: base.PrivateKey})
	if e != nil {
		t.Fatal(e)
	}

	if _, ok := plain.(xmldsig.ParameterizedPSSSigner); ok {
		t.Fatal("adapter invents a capability")
	}
}

func TestPSSPolicyAndLegacyIsolation(t *testing.T) {
	ctx := t.Context()
	key := pssKey(t, 2048)
	msg := []byte("m")
	params := xmldsig.SignatureParameters{PSS: &xmldsig.PSSParameters{Hash: crypto.SHA384, SaltLength: 20}}
	p := xmldsig.ParameterizedPolicy()

	p.AllowedDigestMethods = []string{xmldsig.SHA256}
	if _, e := xmldsig.SignMessageWithParameters(ctx, msg, key, xmldsig.RSAPSS, params, p); !errors.Is(e, xmldsig.ErrPolicy) {
		t.Fatal(e)
	}

	p = xmldsig.ParameterizedPolicy()

	p.MinPSSSaltBytes = 24
	if _, e := xmldsig.SignMessageWithParameters(ctx, msg, key, xmldsig.RSAPSS, params, p); !errors.Is(e, xmldsig.ErrPolicy) {
		t.Fatal(e)
	}

	if _, e := xmldsig.SignMessage(ctx, msg, key, xmldsig.RSAPSS, xmldsig.ParameterizedPolicy()); !errors.Is(e, xmldsig.ErrAlgorithm) {
		t.Fatalf("old API ignores PSS parameters %v", e)
	}

	if _, e := xmldsig.SignMessage(ctx, msg, key, xmldsig.HMACSHA256, xmldsig.HMACPolicy()); !errors.Is(e, xmldsig.ErrAlgorithm) {
		t.Fatalf("old API uses RSA for HMAC %v", e)
	}

	doc := coreParse(t, `<r ID="r">x</r>`)
	if out, e := xmldsig.SignEnveloped(ctx, doc, key, xmldsig.SignOptions{SignatureMethod: xmldsig.RSAPSS, Policy: xmldsig.ParameterizedPolicy()}); out != nil || !errors.Is(e, xmldsig.ErrAlgorithm) {
		t.Fatalf("legacy root profile silently widened %v", e)
	}
}

func FuzzVerifyParameters(f *testing.F) {
	dir := filepath.Join("..", "testdata", "parameters")

	pubBytes, e := os.ReadFile(filepath.Join(dir, "rsa.spki.der"))
	if e != nil {
		f.Fatal(e)
	}

	pub, e := x509.ParsePKIXPublicKey(pubBytes)
	if e != nil {
		f.Fatal(e)
	}

	testKey := testMACKey()

	for _, name := range []string{"pss-256-mgf384-salt0.xml", "pss-default.xml", "pss-512-mgf256-salt20.wrong-salt.xml", "hmac-384-bits192.xml", "hmac-512-bits0.bad-digest.xml"} {
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			f.Fatal(e)
		}

		f.Add(b)
	}

	f.Add([]byte(`<ds:Signature xmlns:ds="` + xmldsig.Namespace + `"/>`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 64<<10 {
			return
		}

		lim := document.DefaultLimits()
		lim.MaxBytes = 64 << 10
		lim.MaxNodes = 2048
		lim.MaxDepth = 32

		d, e := document.Parse(t.Context(), raw, lim)
		if e != nil {
			return
		}

		p := xmldsig.ParameterizedPolicy()
		p.MaxCanonicalBytes = 256 << 10

		p.MaxReferences = 4
		if r, _, e := xmldsig.VerifySignatureDetailed(t.Context(), d, d.Root(), pub, xmldsig.SignatureOptions{Policy: p, AllowUnspecifiedCoverage: true}); (r != nil) != (e == nil) {
			t.Fatal("partial public-key result")
		}

		p = xmldsig.HMACPolicy()
		p.AllowHMACTruncation = true
		p.MaxCanonicalBytes = 256 << 10

		p.MaxReferences = 4
		if r, _, e := xmldsig.VerifyHMACSignatureDetailed(t.Context(), d, d.Root(), testKey, xmldsig.SignatureOptions{Policy: p, AllowUnspecifiedCoverage: true}); (r != nil) != (e == nil) {
			t.Fatal("partial HMAC result")
		}
	})
}

func FuzzHMACMessage(f *testing.F) {
	f.Add([]byte("abc"), 128, uint8(0))
	f.Add([]byte{}, 192, uint8(1))
	f.Add([]byte("binary\xff"), 0, uint8(2))
	f.Add([]byte("x"), -1, uint8(1))
	f.Fuzz(func(t *testing.T, msg []byte, bits int, selector uint8) {
		if len(msg) > 64<<10 {
			return
		}

		methods := []string{xmldsig.HMACSHA256, xmldsig.HMACSHA384, xmldsig.HMACSHA512}
		p := xmldsig.HMACPolicy()
		p.AllowHMACTruncation = true

		tag, e := xmldsig.ComputeHMAC(t.Context(), msg, testMACKey(), methods[int(selector)%3], bits, p)
		if e != nil {
			if tag != nil {
				t.Fatal("partial tag")
			}

			return
		}

		if e = xmldsig.VerifyHMAC(t.Context(), msg, tag, testMACKey(), methods[int(selector)%3], bits, p); e != nil {
			t.Fatal(e)
		}

		tag[0] ^= 1
		if e = xmldsig.VerifyHMAC(t.Context(), msg, tag, testMACKey(), methods[int(selector)%3], bits, p); e == nil {
			t.Fatal("modified tag accepted")
		}
	})
}

func pssKey(t testing.TB, bits int) *rsa.PrivateKey {
	t.Helper()

	k, e := rsa.GenerateKey(rand.Reader, bits)
	if e != nil {
		t.Fatal(e)
	}

	return k
}

type pssProvider struct {
	*rsa.PrivateKey
	calls        int
	seen         context.Context
	params       xmldsig.PSSParameters
	bad          bool
	cancel       context.CancelFunc
	err          error
	mutateDigest bool
}

func (s *pssProvider) SignPSS(ctx context.Context, r io.Reader, d []byte, p xmldsig.PSSParameters) ([]byte, error) {
	s.calls++
	s.seen = ctx

	s.params = p
	if s.cancel != nil {
		s.cancel()
	}

	if s.err != nil {
		return nil, s.err
	}

	if s.bad {
		return make([]byte, s.Size()), nil
	}

	if s.mutateDigest {
		d[0] ^= 1
	}

	return rsa.SignPSS(r, s.PrivateKey, p.Hash, d, &rsa.PSSOptions{Hash: p.Hash, SaltLength: p.SaltLength})
}

func paramTemplate(t testing.TB, method string, params xmldsig.SignatureParameters) (*document.Document, document.Element) {
	t.Helper()

	a, b := "payload-a", "payload-b"

	d, s, e := xmldsig.BuildTemplate(t.Context(), nil, document.Element{}, xmldsig.SignatureTemplate{ID: "s", SignatureMethod: method, SignatureParameters: params, References: []xmldsig.ReferenceTemplate{{URI: "#a", Transforms: []reference.Transform{{Algorithm: c14n.Exclusive}}}, {URI: "#b", Transforms: []reference.Transform{{Algorithm: c14n.Exclusive}}}}, Objects: []xmldsig.ObjectTemplate{{ID: "a", Text: &a}, {ID: "b", Text: &b}}})
	if e != nil {
		t.Fatal(e)
	}

	return d, s
}

type contextPSSProvider struct{ *pssProvider }

func (s *contextPSSProvider) Sign(ctx context.Context, r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return s.pssProvider.Sign(r, d, o)
}

func TestIntersectPoliciesConstraints(t *testing.T) {
	first := xmldsig.Policy{
		AllowLegacySigning:      true,
		AllowedSignatureMethods: []string{xmldsig.RSASHA512, xmldsig.ECDSASHA256, xmldsig.RSASHA256},
		AllowedDigestMethods:    []string{xmldsig.SHA512, xmldsig.SHA256, xmldsig.SHA384},
		MinRSABits:              2048,
		MaxRSABits:              6144,
		MaxReferences:           4,
		MaxCanonicalBytes:       2000,
		MinPSSSaltBytes:         8,
		MaxPSSSaltBytes:         80,
		MinHMACKeyBytes:         64,
		MaxHMACKeyBytes:         256,
		MinHMACOutputBits:       192,
		AllowHMACTruncation:     true,
	}
	second := xmldsig.Policy{
		AllowedSignatureMethods: []string{xmldsig.RSASHA256, xmldsig.RSASHA512},
		AllowedDigestMethods:    []string{xmldsig.SHA256, xmldsig.SHA512},
		MinRSABits:              3072,
		MaxRSABits:              8192,
		MaxReferences:           8,
		MaxCanonicalBytes:       1000,
		MinPSSSaltBytes:         16,
		MaxPSSSaltBytes:         128,
		MinHMACKeyBytes:         32,
		MaxHMACKeyBytes:         128,
		MinHMACOutputBits:       256,
	}
	want := xmldsig.Policy{
		AllowedSignatureMethods: []string{xmldsig.RSASHA512, xmldsig.RSASHA256},
		AllowedDigestMethods:    []string{xmldsig.SHA512, xmldsig.SHA256},
		MinRSABits:              3072,
		MaxRSABits:              6144,
		MaxReferences:           4,
		MaxCanonicalBytes:       1000,
		MinPSSSaltBytes:         16,
		MaxPSSSaltBytes:         80,
		MinHMACKeyBytes:         64,
		MaxHMACKeyBytes:         128,
		MinHMACOutputBits:       256,
	}
	got, err := xmldsig.IntersectPolicies(first, second)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("intersection = %+v, %v; want %+v", got, err, want)
	}

	// Reversing the policies must retain the same bounds and permissions;
	// only the explicitly documented first-input algorithm order changes.
	reverse, err := xmldsig.IntersectPolicies(second, first)
	want.AllowedSignatureMethods = []string{xmldsig.RSASHA256, xmldsig.RSASHA512}
	want.AllowedDigestMethods = []string{xmldsig.SHA256, xmldsig.SHA512}
	if err != nil || !reflect.DeepEqual(reverse, want) {
		t.Fatalf("reverse intersection = %+v, %v; want %+v", reverse, err, want)
	}

	// Force a review of the security composition contract when Policy gains a
	// field, so a new restriction cannot silently fall back to its zero default.
	covered := []string{
		"AllowLegacySigning", "AllowedSignatureMethods", "AllowedDigestMethods", "Ed25519Context",
		"MinRSABits", "MaxRSABits", "MaxReferences", "MaxCanonicalBytes",
		"MinPSSSaltBytes", "MaxPSSSaltBytes", "MinHMACKeyBytes",
		"MaxHMACKeyBytes", "MinHMACOutputBits", "AllowHMACTruncation",
	}
	typ := reflect.TypeFor[xmldsig.Policy]()
	if typ.NumField() != len(covered) {
		t.Fatalf("Policy has %d fields; composition tests cover %d", typ.NumField(), len(covered))
	}

	for field := range typ.Fields() {
		if !slices.Contains(covered, field.Name) {
			t.Errorf("unreviewed Policy field %s", field.Name)
		}
	}
}

func TestIntersectPoliciesDefaultsAndPermissions(t *testing.T) {
	defaults, err := xmldsig.IntersectPolicies(xmldsig.Policy{}, xmldsig.Policy{})
	if err != nil || !reflect.DeepEqual(defaults, xmldsig.DefaultPolicy()) {
		t.Fatalf("zero/default intersection = %+v, %v", defaults, err)
	}

	for _, empty := range []xmldsig.Policy{{AllowedSignatureMethods: []string{}}, {AllowedDigestMethods: []string{}}} {
		if _, err := xmldsig.IntersectPolicies(empty, xmldsig.Policy{}); !errors.Is(err, xmldsig.ErrPolicy) {
			t.Fatalf("explicit empty allowlist: %v", err)
		}
	}

	for _, left := range []bool{false, true} {
		for _, right := range []bool{false, true} {
			first := xmldsig.DefaultPolicy()
			first.AllowLegacySigning = left
			first.AllowHMACTruncation = left
			second := xmldsig.DefaultPolicy()
			second.AllowLegacySigning = right
			second.AllowHMACTruncation = right
			got, err := xmldsig.IntersectPolicies(first, second)
			if err != nil || got.AllowLegacySigning != (left && right) || got.AllowHMACTruncation != (left && right) {
				t.Fatalf("permissions %v/%v: %+v, %v", left, right, got, err)
			}
		}
	}

	legacy := xmldsig.LegacyVerificationPolicy()
	got, err := xmldsig.IntersectPolicies(legacy, legacy)
	if fips140.Enabled() {
		if !errors.Is(err, xmldsig.ErrPolicy) || !reflect.DeepEqual(got, xmldsig.Policy{}) {
			t.Fatalf("FIPS legacy intersection = %+v, %v; want zero and policy error", got, err)
		}

		return
	}

	if err != nil || !slices.Contains(got.AllowedSignatureMethods, xmldsig.RSASHA1) || !slices.Contains(got.AllowedDigestMethods, xmldsig.SHA1) {
		t.Fatalf("explicit legacy algorithms were lost: %+v, %v", got, err)
	}
}

func TestIntersectPoliciesRejectsIncompatible(t *testing.T) {
	cases := []struct {
		name   string
		first  xmldsig.Policy
		second xmldsig.Policy
		want   error
	}{
		{
			name:   "disjoint signatures",
			first:  xmldsig.Policy{AllowedSignatureMethods: []string{xmldsig.RSASHA256}},
			second: xmldsig.Policy{AllowedSignatureMethods: []string{xmldsig.ECDSASHA256}},
			want:   xmldsig.ErrPolicy,
		},
		{
			name:   "disjoint digests",
			first:  xmldsig.Policy{AllowedDigestMethods: []string{xmldsig.SHA256}},
			second: xmldsig.Policy{AllowedDigestMethods: []string{xmldsig.SHA512}},
			want:   xmldsig.ErrPolicy,
		},
		{name: "RSA range", first: xmldsig.Policy{MaxRSABits: 2048}, second: xmldsig.Policy{MinRSABits: 3072}, want: xmldsig.ErrPolicy},
		{name: "PSS range", first: xmldsig.Policy{MaxPSSSaltBytes: 16}, second: xmldsig.Policy{MinPSSSaltBytes: 32}, want: xmldsig.ErrPolicy},
		{name: "HMAC range", first: xmldsig.Policy{MaxHMACKeyBytes: 32}, second: xmldsig.Policy{MinHMACKeyBytes: 64}, want: xmldsig.ErrPolicy},
		{name: "invalid first", first: xmldsig.Policy{MaxReferences: -1}, want: xmldsig.ErrPolicy},
		{name: "invalid second", second: xmldsig.Policy{MaxCanonicalBytes: -1}, want: xmldsig.ErrPolicy},
		{name: "unknown signature", first: xmldsig.Policy{AllowedSignatureMethods: []string{"urn:unknown:signature"}}, want: xmldsig.ErrAlgorithm},
		{name: "unknown digest", second: xmldsig.Policy{AllowedDigestMethods: []string{"urn:unknown:digest"}}, want: xmldsig.ErrAlgorithm},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := xmldsig.IntersectPolicies(tc.first, tc.second)
			if !errors.Is(err, tc.want) || !reflect.DeepEqual(got, xmldsig.Policy{}) {
				t.Fatalf("intersection = %+v, %v; want zero and %v", got, err, tc.want)
			}
		})
	}
}

func TestIntersectPoliciesOwnsAllowlists(t *testing.T) {
	first := xmldsig.Policy{
		AllowedSignatureMethods: []string{xmldsig.RSASHA512, xmldsig.RSASHA256},
		AllowedDigestMethods:    []string{xmldsig.SHA512, xmldsig.SHA256},
	}
	second := xmldsig.Policy{
		AllowedSignatureMethods: []string{xmldsig.RSASHA256, xmldsig.RSASHA512},
		AllowedDigestMethods:    []string{xmldsig.SHA256, xmldsig.SHA512},
	}
	beforeFirst, beforeSecond := first, second
	beforeFirst.AllowedSignatureMethods = slices.Clone(first.AllowedSignatureMethods)
	beforeFirst.AllowedDigestMethods = slices.Clone(first.AllowedDigestMethods)
	beforeSecond.AllowedSignatureMethods = slices.Clone(second.AllowedSignatureMethods)
	beforeSecond.AllowedDigestMethods = slices.Clone(second.AllowedDigestMethods)
	got, err := xmldsig.IntersectPolicies(first, second)
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(first, beforeFirst) || !reflect.DeepEqual(second, beforeSecond) {
		t.Fatal("intersection mutated an input policy")
	}

	first.AllowedSignatureMethods[0] = xmldsig.ECDSASHA256
	first.AllowedDigestMethods[0] = xmldsig.SHA384
	second.AllowedSignatureMethods[1] = xmldsig.ECDSASHA384
	second.AllowedDigestMethods[1] = xmldsig.SHA384
	if !slices.Equal(got.AllowedSignatureMethods, beforeFirst.AllowedSignatureMethods) || !slices.Equal(got.AllowedDigestMethods, beforeFirst.AllowedDigestMethods) {
		t.Fatal("intersection result aliases an input allowlist")
	}

	got.AllowedSignatureMethods[1] = xmldsig.ECDSASHA512
	got.AllowedDigestMethods[1] = xmldsig.SHA384
	if first.AllowedSignatureMethods[1] != xmldsig.RSASHA256 || first.AllowedDigestMethods[1] != xmldsig.SHA256 || second.AllowedSignatureMethods[0] != xmldsig.RSASHA256 || second.AllowedDigestMethods[0] != xmldsig.SHA256 {
		t.Fatal("mutating the result changed an input allowlist")
	}
}
