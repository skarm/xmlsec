package xmldsig_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/cloudflare/circl/sign/ed448"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/keyinfo"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xmldsig"
)

const testEdDSAContext = "urn:test:xml-ed25519ctx"

func TestEdDSAVariantsRFC8032(t *testing.T) {
	t.Parallel()
	if fips140.Enabled() {
		t.Skip("variants disabled in the Go FIPS profile")
	}

	vectors := []struct {
		method, seed, public, message, context, signature string
	}{
		{
			// RFC 8032 section 7.2, foo.
			method:  xmldsig.Ed25519ctx,
			seed:    "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6",
			public:  "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
			message: "f726936d19c800494e3fdaff20b276a8",
			context: "foo",
			signature: "55a4cc2f70a54e04288c5f4cd1e45a7bb520b36292911876cada7323198dd87a" +
				"8b36950b95130022907a7fb7c4e9b2d5f6cca685a587b4b21f4b888e4e7edb0d",
		},
		{
			// RFC 8032 section 7.4, Blank.
			method: xmldsig.Ed448,
			seed:   "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
			public: "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
			signature: "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f" +
				"2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a" +
				"9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db" +
				"b61149f05a7363268c71d95808ff2e652600",
		},
		{
			// RFC 8032 section 7.5, TEST abc without a context.
			method:  xmldsig.Ed448ph,
			seed:    "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49",
			public:  "259b71c19f83ef77a7abd26524cbdb3161b590a48f7d17de3ee0ba9c52beb743c09428a131d6b1b57303d90d8132c276d5ed3d5d01c0f53880",
			message: "616263",
			signature: "822f6901f7480f3d5f562c592994d9693602875614483256505600bbc281ae38" +
				"1f54d6bce2ea911574932f52a4e6cadd78769375ec3ffd1b801a0d9b3f4030cd" +
				"433964b6457ea39476511214f97469b57dd32dbc560a9a94d00bff07620464a3" +
				"ad203df7dc7ce360c3cd3696d9d9fab90f00",
		},
	}
	for _, v := range vectors {
		t.Run(v.method[strings.LastIndexByte(v.method, '#')+1:], func(t *testing.T) {
			t.Parallel()

			seed, public := edDSAHex(t, v.seed), edDSAHex(t, v.public)
			var signer crypto.Signer
			var key crypto.PublicKey

			if v.method == xmldsig.Ed25519ctx {
				signer, key = ed25519.NewKeyFromSeed(seed), ed25519.PublicKey(public)
			} else {
				signer, key = ed448.NewKeyFromSeed(seed), ed448.PublicKey(public)
			}

			message, want := edDSAHex(t, v.message), edDSAHex(t, v.signature)
			policy := edDSATestPolicy(v.method)
			policy.Ed25519Context = v.context
			checkEdDSAVector(t, v.method, signer, key, policy, message, want)
		})
	}
}

func checkEdDSAVector(t *testing.T, method string, signer crypto.Signer, key crypto.PublicKey, policy xmldsig.Policy, message, want []byte) {
	t.Helper()

	ctx := t.Context()
	params := xmldsig.SignatureParameters{}
	value, err := xmldsig.SignMessage(ctx, message, signer, method, policy)
	if err != nil || !bytes.Equal(value, want) {
		t.Fatalf("RFC vector signing = %x, %v, want %x", value, err, want)
	}

	value, err = xmldsig.SignMessageWithParametersReader(ctx, iotest.OneByteReader(bytes.NewReader(message)), signer, method, params, policy)
	if err != nil || !bytes.Equal(value, want) {
		t.Fatalf("RFC vector reader signing = %x, %v, want %x", value, err, want)
	}

	if err := xmldsig.VerifyMessage(ctx, message, want, key, method, policy); err != nil {
		t.Fatalf("RFC vector verification: %v", err)
	}

	if err := xmldsig.VerifyMessageWithParametersReader(ctx, iotest.DataErrReader(bytes.NewReader(message)), want, key, method, params, policy); err != nil {
		t.Fatalf("RFC vector reader verification: %v", err)
	}

	bad := bytes.Clone(want)
	bad[len(bad)-1] ^= 0x80
	if err := xmldsig.VerifyMessage(ctx, message, bad, key, method, policy); !errors.Is(err, xmldsig.ErrSignature) {
		t.Fatalf("altered RFC signature = %v, want ErrSignature", err)
	}
}

func TestEdDSAVariantsXMLRoundTrip(t *testing.T) {
	t.Parallel()
	if fips140.Enabled() {
		t.Skip("variants disabled in the Go FIPS profile")
	}

	for _, method := range []string{xmldsig.Ed25519ctx, xmldsig.Ed448, xmldsig.Ed448ph} {
		t.Run(method[strings.LastIndexByte(method, '#')+1:], func(t *testing.T) {
			t.Parallel()

			key, policy := edDSATestKey(method), edDSATestPolicy(method)
			checkEdDSAEnveloped(t, method, key, policy)
			checkEdDSADetached(t, method, key, policy)
			checkEdDSATemplate(t, method, key, policy)
		})
	}
}

func checkEdDSAEnveloped(t *testing.T, method string, key crypto.Signer, policy xmldsig.Policy) {
	t.Helper()

	ctx := t.Context()
	source := coreParse(t, `<r ID="root">payload</r>`)
	options := xmldsig.SignOptions{SignatureMethod: method, Policy: policy}
	if method == xmldsig.Ed448 {
		// Let the key choose its pure method.
		options.SignatureMethod = ""
	}

	signed, err := xmldsig.SignEnveloped(ctx, source, key, options)
	if err != nil {
		t.Fatal(err)
	}

	verified, err := xmldsig.Verify(ctx, signed, key.Public(), xmldsig.VerifyOptions{Policy: policy})
	if err != nil || verified.SignatureMethod() != method {
		t.Fatalf("enveloped verification = %v, %v", verified, err)
	}

	if strings.Contains(coreXML(t, signed), testEdDSAContext) {
		t.Fatal("out-of-band context leaked into the XML")
	}

	if method == xmldsig.Ed25519ctx {
		bad := policy
		bad.Ed25519Context += "/different"
		if out, err := xmldsig.Verify(ctx, signed, key.Public(), xmldsig.VerifyOptions{Policy: bad}); out != nil || !errors.Is(err, xmldsig.ErrSignature) {
			t.Fatalf("wrong context on enveloped XML = %v, %v", out, err)
		}
	}
}

func checkEdDSADetached(t *testing.T, method string, key crypto.Signer, policy xmldsig.Policy) {
	t.Helper()

	ctx := t.Context()
	const uri = "urn:test:edwards-signature-data"
	data := sourceMap(map[string][]byte{uri: {0, 0xff, '\r', '\n'}})
	signed, err := xmldsig.SignDetached(ctx, []xmldsig.DetachedReference{{URI: uri}}, key, data, xmldsig.DetachedSignOptions{
		Policy: policy, SignatureMethod: method,
	})
	if err != nil {
		t.Fatal(err)
	}

	verified, err := xmldsig.VerifyDetached(ctx, signed, key.Public(), data, xmldsig.DetachedVerifyOptions{Policy: policy, ExpectedURIs: []string{uri}})
	if err != nil || verified.SignatureMethod() != method {
		t.Fatalf("detached verification = %v, %v", verified, err)
	}
}

func checkEdDSATemplate(t *testing.T, method string, key crypto.Signer, policy xmldsig.Policy) {
	t.Helper()

	ctx := t.Context()
	ki, err := keyinfo.Build(ctx, keyinfo.Template{Keys: []keyinfo.PublicKeyValue{{Key: key.Public(), Format: keyinfo.DERKeyValue}}})
	if err != nil {
		t.Fatal(err)
	}

	source := coreParse(t, `<r><v ID="data">payload</v></r>`)
	draft, sig, err := xmldsig.BuildTemplate(ctx, source, source.Root(), xmldsig.SignatureTemplate{
		SignatureMethod: method, KeyInfo: ki,
		References: []xmldsig.ReferenceTemplate{{URI: "#data", Transforms: []reference.Transform{{Algorithm: c14n.Exclusive}}}},
	})
	if err != nil {
		t.Fatal(err)
	}

	opts := xmldsig.SignatureOptions{Policy: policy, ExpectedURIs: []string{"#data"}}
	signed, err := xmldsig.SignTemplate(ctx, draft, sig, key, xmldsig.TemplateSignOptions{Validation: opts})
	if err != nil {
		t.Fatal(err)
	}

	want, err := signature.MarshalPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}

	verified, err := xmldsig.VerifySignatureWithKeyInfo(ctx, signed, xmldsig.Signatures(signed)[0], xmldsig.KeyInfoVerifyOptions{
		Signature: opts,
		SelectTrustedKey: func(_ context.Context, result *keyinfo.Result) (int, error) {
			for i, candidate := range result.Candidates() {
				if bytes.Equal(candidate.SPKI(), want) {
					return i, nil
				}
			}

			return -1, xmldsig.ErrKeyInfoTrust
		},
	})
	if err != nil || verified.SignatureMethod() != method {
		t.Fatalf("template verification with KeyInfo = %v, %v", verified, err)
	}
}

func edDSAHex(t *testing.T, text string) []byte {
	t.Helper()

	value, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}

	return value
}

func edDSATestKey(method string) crypto.Signer {
	if method == xmldsig.Ed25519ctx {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x2a}, ed25519.SeedSize))
	}

	return ed448.NewKeyFromSeed(bytes.Repeat([]byte{0x3e}, ed448.SeedSize))
}

func edDSATestPolicy(method string) xmldsig.Policy {
	p := xmldsig.DefaultPolicy()
	p.AllowedSignatureMethods = []string{method}
	if method == xmldsig.Ed25519ctx {
		p.Ed25519Context = testEdDSAContext
	}

	return p
}

func TestEdDSAVariantsPolicyAndLimits(t *testing.T) {
	t.Parallel()
	if fips140.Enabled() {
		t.Skip("variants disabled in the Go FIPS profile")
	}

	for _, method := range []string{xmldsig.Ed25519ctx, xmldsig.Ed448, xmldsig.Ed448ph} {
		t.Run(method[strings.LastIndexByte(method, '#')+1:], func(t *testing.T) {
			t.Parallel()

			key, policy := edDSATestKey(method), edDSATestPolicy(method)
			provider := &edDSAContextProvider{key: key}
			signer, err := xmldsig.AdaptContextSigner(provider)
			if err != nil {
				t.Fatal(err)
			}

			ctx := t.Context()
			message := []byte{0, 0xff, '\r', '\n'}
			deny := xmldsig.ModernPolicy()
			deny.Ed25519Context = testEdDSAContext
			reader := &observedReader{Reader: bytes.NewReader(message)}
			if out, err := xmldsig.SignMessageReader(ctx, reader, signer, method, deny); out != nil || !errors.Is(err, xmldsig.ErrPolicy) || reader.reads != 0 || provider.received != nil {
				t.Fatalf("disabled method processed input: %x %v, reads=%d", out, err, reader.reads)
			}

			budget := policy
			budget.MaxCanonicalBytes = len(message) - 1
			if out, err := xmldsig.SignMessageReader(ctx, iotest.OneByteReader(bytes.NewReader(message)), signer, method, budget); out != nil || !errors.Is(err, xmldsig.ErrPolicy) || provider.received != nil {
				t.Fatalf("byte budget = %x, %v", out, err)
			}

			budget.MaxCanonicalBytes++
			out, err := xmldsig.SignMessageReader(ctx, bytes.NewBuffer(message), signer, method, budget)
			if err != nil || provider.received != ctx || provider.hash != 0 {
				t.Fatalf("context provider did not receive whole-message contract: %x, %v", out, err)
			}

			if err := xmldsig.VerifyMessageReader(ctx, iotest.OneByteReader(bytes.NewReader(message)), out, key.Public(), method, budget); err != nil {
				t.Fatal(err)
			}

			wrongMethod := xmldsig.Ed448ph
			switch method {
			case xmldsig.Ed25519ctx:
				wrongMethod = xmldsig.Ed25519
				provider.override = crypto.Hash(0)
			case xmldsig.Ed448:
				provider.override = ed448.SignerOptions{Scheme: ed448.ED448Ph}
			case xmldsig.Ed448ph:
				wrongMethod = xmldsig.Ed448
				provider.override = ed448.SignerOptions{Scheme: ed448.ED448}
			}

			if err := xmldsig.VerifyMessage(ctx, message, out, key.Public(), wrongMethod, edDSATestPolicy(wrongMethod)); !errors.Is(err, xmldsig.ErrSignature) {
				t.Fatalf("cross-variant verification = %v, want ErrSignature", err)
			}

			if out, err := xmldsig.SignMessage(ctx, message, signer, method, policy); out != nil || !errors.Is(err, xmldsig.ErrSignature) {
				t.Fatalf("mismatched provider method = %x, %v", out, err)
			}
		})
	}
}

type edDSAContextProvider struct {
	key      crypto.Signer
	received context.Context
	hash     crypto.Hash
	override crypto.SignerOpts
}

func (p *edDSAContextProvider) Public() crypto.PublicKey { return p.key.Public() }

func (p *edDSAContextProvider) Sign(ctx context.Context, r io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	p.received = ctx
	p.hash = opts.HashFunc()
	if p.override != nil {
		opts = p.override
	}

	return p.key.Sign(r, message, opts)
}

func TestEd25519ctxPolicyContext(t *testing.T) {
	t.Parallel()
	if fips140.Enabled() {
		t.Skip("Ed25519ctx disabled in the Go FIPS profile")
	}

	const method = xmldsig.Ed25519ctx
	ctx := t.Context()
	key, policy := edDSATestKey(method), edDSATestPolicy(method)
	message := []byte("context binding")
	expected, err := key.Sign(rand.Reader, message, &ed25519.Options{Context: policy.Ed25519Context})
	if err != nil {
		t.Fatal(err)
	}

	for _, forbidden := range []string{"", strings.Repeat("x", 256)} {
		bad := policy
		bad.Ed25519Context = forbidden
		reader := &observedReader{Reader: bytes.NewReader(message)}
		if out, err := xmldsig.SignMessageReader(ctx, reader, key, method, bad); out != nil || !errors.Is(err, xmldsig.ErrPolicy) || reader.reads != 0 {
			t.Fatalf("invalid context length %d reached signing: %x, %v", len(forbidden), out, err)
		}

		if err := xmldsig.VerifyMessageReader(ctx, reader, expected, key.Public(), method, bad); !errors.Is(err, xmldsig.ErrPolicy) || reader.reads != 0 {
			t.Fatalf("invalid context length %d reached verification: %v", len(forbidden), err)
		}
	}

	exact := policy
	exact.Ed25519Context = strings.Repeat("\xff", 254) + "\x00"
	sig, err := xmldsig.SignMessage(ctx, message, key, method, exact)
	if err != nil {
		t.Fatal(err)
	}

	if err := xmldsig.VerifyMessage(ctx, message, sig, key.Public(), method, exact); err != nil {
		t.Fatalf("255-byte context with non-UTF-8 bytes = %v", err)
	}

	other := policy
	other.Ed25519Context = "other"
	if err := xmldsig.VerifyMessage(ctx, message, expected, key.Public(), method, other); !errors.Is(err, xmldsig.ErrSignature) {
		t.Fatalf("different context verified: %v", err)
	}

	if intersected, err := xmldsig.IntersectPolicies(policy, policy); err != nil ||
		intersected.Ed25519Context != policy.Ed25519Context || !slices.Equal(intersected.AllowedSignatureMethods, []string{method}) {
		t.Fatalf("matching Ed25519ctx restrictions not retained: %+v, %v", intersected, err)
	}

	if _, err := xmldsig.IntersectPolicies(policy, other); !errors.Is(err, xmldsig.ErrPolicy) {
		t.Fatalf("disjoint Ed25519ctx restrictions = %v", err)
	}

	policy.AllowedSignatureMethods = append(policy.AllowedSignatureMethods, xmldsig.Ed25519)
	other.AllowedSignatureMethods = append(other.AllowedSignatureMethods, xmldsig.Ed25519)
	if intersected, err := xmldsig.IntersectPolicies(policy, other); err != nil ||
		intersected.Ed25519Context != "" || !slices.Equal(intersected.AllowedSignatureMethods, []string{xmldsig.Ed25519}) {
		t.Fatalf("incompatible contexts must disable only Ed25519ctx: %+v, %v", intersected, err)
	}
}

func TestEd25519ctxRejectsXMLContext(t *testing.T) {
	t.Parallel()
	if fips140.Enabled() {
		t.Skip("Ed25519ctx disabled in the Go FIPS profile")
	}

	const method = xmldsig.Ed25519ctx
	template := coreTemplate("test", method, c14n.Exclusive, coreRef("#data", c14n.Exclusive), "")
	template = strings.Replace(template, method+`"/>`, method+`"><Context>foo</Context></ds:SignatureMethod>`, 1)
	draft := coreParse(t, `<r><v ID="data">payload</v>`+template+`</r>`)
	provider := &coreCountSigner{Signer: edDSATestKey(method)}
	opts := xmldsig.TemplateSignOptions{Validation: xmldsig.SignatureOptions{Policy: edDSATestPolicy(method)}}

	signed, err := xmldsig.SignTemplate(t.Context(), draft, xmldsig.Signatures(draft)[0], provider, opts)
	if signed != nil || !errors.Is(err, xmldsig.ErrAlgorithm) || provider.calls != 0 {
		t.Fatalf("XML context reached signing: signed=%v, error=%v, calls=%d", signed != nil, err, provider.calls)
	}
}

func TestEd448InvalidKeys(t *testing.T) {
	t.Parallel()
	if fips140.Enabled() {
		t.Skip("Ed448 disabled in the Go FIPS profile")
	}

	policy := edDSATestPolicy(xmldsig.Ed448)
	for _, size := range []int{0, ed448.PrivateKeySize - 1, ed448.PrivateKeySize + 1} {
		key := make(ed448.PrivateKey, size)
		for _, signer := range []crypto.Signer{key, &key} {
			value, err := xmldsig.SignMessage(t.Context(), nil, signer, xmldsig.Ed448, policy)
			if value != nil || !errors.Is(err, xmldsig.ErrKey) {
				t.Fatalf("Ed448 private key %T, length %d = %x, %v", signer, size, value, err)
			}
		}
	}

	noncanonical := make(ed448.PublicKey, ed448.PublicKeySize)
	noncanonical[len(noncanonical)-1] = 0xff
	identity := make(ed448.PublicKey, ed448.PublicKeySize)
	identity[0] = 1
	for _, key := range []ed448.PublicKey{noncanonical, identity, make(ed448.PublicKey, ed448.PublicKeySize-1)} {
		if err := xmldsig.VerifyMessage(t.Context(), nil, nil, key, xmldsig.Ed448, policy); !errors.Is(err, xmldsig.ErrKey) {
			t.Fatalf("invalid Ed448 public key was passed to signature verification: %v", err)
		}
	}
}

func TestEdDSAVariantsRejectedInFIPS(t *testing.T) {
	t.Parallel()
	if !fips140.Enabled() {
		t.Skip("requires Go FIPS mode")
	}

	for _, method := range []string{xmldsig.Ed25519ctx, xmldsig.Ed448, xmldsig.Ed448ph} {
		key, policy := edDSATestKey(method), edDSATestPolicy(method)
		ctx := t.Context()
		reader := &observedReader{Reader: strings.NewReader("unconsumed")}
		if out, err := xmldsig.SignMessageReader(ctx, reader, key, method, policy); out != nil || !errors.Is(err, xmldsig.ErrPolicy) || reader.reads != 0 {
			t.Fatalf("FIPS signing %s = %x, %v, reads=%d", method, out, err, reader.reads)
		}

		if err := xmldsig.VerifyMessageReader(ctx, reader, nil, key.Public(), method, policy); !errors.Is(err, xmldsig.ErrPolicy) || reader.reads != 0 {
			t.Fatalf("FIPS verifying %s = %v, reads=%d", method, err, reader.reads)
		}
	}
}
