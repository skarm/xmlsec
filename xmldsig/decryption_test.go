package xmldsig_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xmldsig"
	"github.com/skarm/xmlsec/xmlenc"
)

func signatureDecryptionOptions(algorithm string, decrypt reference.DecryptionProcessor) reference.Options {
	opt := reference.DefaultOptions()
	opt.AllowedTransforms = append(opt.AllowedTransforms, algorithm)
	opt.Decryption = decrypt

	return opt
}

func TestSignatureWithXMLDecryptionTransform(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	signer := coreEC(t)
	key := bytes.Repeat([]byte{0x71}, 32)
	const alreadyEncrypted = `<xenc:EncryptedData xmlns:xenc="` + xmlenc.Namespace + `" Id="skip"></xenc:EncryptedData>`
	const signedElement = `<target ID="tbs"><secret>payee</secret>` + alreadyEncrypted + `</target>`
	doc := coreParse(t, `<root>`+signedElement+`</root>`)
	template := xmldsig.SignatureTemplate{
		SignatureMethod: xmldsig.ECDSASHA256,
		References: []xmldsig.ReferenceTemplate{{URI: "#tbs", Transforms: []reference.Transform{{
			Algorithm: reference.DecryptXML, ExceptURIs: []string{"#skip"},
		}}}},
	}
	draft, sig, err := xmldsig.BuildTemplate(ctx, doc, doc.Root(), template)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	processor := reference.DecryptionProcessorFunc(func(ctx context.Context, selected document.Element, maximum int) ([]byte, error) {
		calls++
		return xmlenc.DecryptForSignatureWithKey(ctx, selected, key, xmlenc.SymmetricOptions{}, maximum)
	})
	opt := xmldsig.SignatureOptions{ExpectedURIs: []string{"#tbs"}, Processing: signatureDecryptionOptions(reference.DecryptXML, processor)}

	signed, err := xmldsig.SignTemplate(ctx, draft, sig, signer, xmldsig.TemplateSignOptions{Validation: opt})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 || !strings.Contains(coreXML(t, signed), `<dcrpt:Except xmlns:dcrpt="`+reference.DecryptionNamespace+`" URI="#skip"`) {
		t.Fatalf("Except not preserved in signed XML or decryptor used %d times", calls)
	}

	selected := signed.Root().Children()[0].Children()[0]
	encrypted, _, err := xmlenc.EncryptElementWithKey(ctx, signed, selected, key, xmlenc.SymmetricOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sig = xmldsig.Signatures(encrypted)[0]
	result, err := xmldsig.VerifySignature(ctx, encrypted, sig, signer.Public(), opt)
	if err != nil || calls != 1 {
		t.Fatalf("verification = %v, %v; decryptor calls = %d", result, err, calls)
	}
	checked := result.References()[0]
	want := sha256.Sum256([]byte(signedElement))
	if !bytes.Equal(checked.Digest(), want[:]) || checked.CoversElement(encrypted.Root().Children()[0]) {
		t.Fatalf("digest = %x, want %x; derivation must not claim raw element coverage", checked.Digest(), want)
	}
	specs := checked.Transforms()
	specs[0].ExceptURIs[0] = "#edited"
	if checked.Transforms()[0].ExceptURIs[0] != "#skip" {
		t.Fatal("returned transform parameters modified verified snapshot metadata")
	}

	wrongKey := opt
	wrongKey.Processing.Decryption = reference.DecryptionProcessorFunc(func(ctx context.Context, selected document.Element, maximum int) ([]byte, error) {
		return xmlenc.DecryptForSignatureWithKey(ctx, selected, make([]byte, len(key)), xmlenc.SymmetricOptions{}, maximum)
	})
	if result, err := xmldsig.VerifySignature(ctx, encrypted, sig, signer.Public(), wrongKey); result != nil || !errors.Is(err, xmlenc.ErrDecrypt) {
		t.Fatalf("wrong key verification = %v, %v", result, err)
	}

	badSignature := opt
	before := calls
	if result, err := xmldsig.VerifySignature(ctx, encrypted, sig, coreEC(t).Public(), badSignature); result != nil || !errors.Is(err, xmldsig.ErrSignature) || calls != before {
		t.Fatalf("untrusted signature = %v, %v; decryptor calls = %d", result, err, calls-before)
	}

	noPermission := opt
	noPermission.Processing = reference.Options{Decryption: processor}
	if result, err := xmldsig.VerifySignature(ctx, encrypted, sig, signer.Public(), noPermission); result != nil || !errors.Is(err, xmldsig.ErrPolicy) || calls != before {
		t.Fatalf("default policy verification = %v, %v; decryptor calls = %d", result, err, calls-before)
	}

	coverage := opt
	coverage.RequiredElements = []document.Element{encrypted.Root().Children()[0]}
	if result, err := xmldsig.VerifySignature(ctx, encrypted, sig, signer.Public(), coverage); result != nil || !errors.Is(err, xmldsig.ErrPolicy) {
		t.Fatalf("original ciphertext coverage = %v, %v", result, err)
	}
}

func TestDetachedSignatureWithBinaryDecryptionTransform(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	signer := coreEC(t)
	key := bytes.Repeat([]byte{0x41}, 16)
	options := xmlenc.SymmetricOptions{Data: xmlenc.CipherOptions{DataAlgorithm: xmlenc.AES128GCM}}
	input := []byte{0, 0xff, 13, 10}
	encrypted, err := xmlenc.EncryptBytesWithKey(ctx, input, key, options)
	if err != nil {
		t.Fatal(err)
	}
	const uri = "urn:fixture:encrypted-bytes"
	resources := sourceMap(map[string][]byte{uri: []byte(coreXML(t, encrypted))})
	processor := reference.DecryptionProcessorFunc(func(ctx context.Context, selected document.Element, maximum int) ([]byte, error) {
		return xmlenc.DecryptForSignatureWithKey(ctx, selected, key, options, maximum)
	})
	processing := signatureDecryptionOptions(reference.DecryptBinary, processor)
	signed, err := xmldsig.SignDetached(ctx, []xmldsig.DetachedReference{{URI: uri, Transforms: []reference.Transform{{
		Algorithm: reference.DecryptBinary,
	}}}}, signer, resources, xmldsig.DetachedSignOptions{Processing: processing})
	if err != nil {
		t.Fatal(err)
	}
	result, err := xmldsig.VerifyDetached(ctx, signed, signer.Public(), resources, xmldsig.DetachedVerifyOptions{
		ExpectedURIs: []string{uri}, Processing: processing,
	})
	if err != nil {
		t.Fatal(err)
	}
	checked := result.References()[0]
	var data bytes.Buffer
	size, err := checked.WriteDigestInput(ctx, &data)
	if err != nil || size != int64(len(input)) || !bytes.Equal(data.Bytes(), input) || checked.IsCanonicalXML() {
		t.Fatalf("digest input = %x, %v, size=%d", &data, err, size)
	}
}

func TestBinaryDecryptionExternalVector(t *testing.T) {
	t.Parallel()
	// SignedInfo was canonicalized by libxml2 and signed using OpenSSL's
	// P-256/SHA-256 implementation. CipherValue is GCM spec test case 2
	// in XML Encryption's nonce || ciphertext || tag representation.
	const uri = "urn:fixture:nist-gcm"
	const signedXML = `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>` +
		`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>` +
		`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/>` +
		`<ds:Reference URI="` + uri + `"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2002/07/decrypt#Binary"/>` +
		`</ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>` +
		`<ds:DigestValue>N0cI//dxndWXnsh11WzSKG9tPPfsMXo7JWMqqyjsN7s=</ds:DigestValue></ds:Reference></ds:SignedInfo>` +
		`<ds:SignatureValue>Scd2YmjHW0IgCSOHNhJR9YoXfrfcn9hxrPEJhjbte9OYKN1xCwmkZInGl/0tVT/O2AIMSA6nVGp5e6VnQL7Ebg==</ds:SignatureValue></ds:Signature>`
	const ciphertextXML = `<x:EncryptedData xmlns:x="http://www.w3.org/2001/04/xmlenc#" Type="urn:external:opaque">` +
		`<x:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm"/>` +
		`<x:CipherData><x:CipherValue>AAAAAAAAAAAAAAAAA4jazmC2o5LzKMK5cbL+eKtuR9Qs7BO99TpnshJXvd8=</x:CipherValue></x:CipherData></x:EncryptedData>`
	publicDER, err := base64.StdEncoding.DecodeString("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE82wKTMjsLbtxrV/Vs84eW7N5rDFBSeN0IU3JCwBLhjDWyYGJnqv9RjjLMGAIBR8Q66MOpZsbdAEvHnbts3DPmg==")
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.ParsePKIXPublicKey(publicDER)
	if err != nil {
		t.Fatal(err)
	}

	resources := sourceMap(map[string][]byte{uri: []byte(ciphertextXML)})
	processor := reference.DecryptionProcessorFunc(func(ctx context.Context, selected document.Element, maximum int) ([]byte, error) {
		options := xmlenc.SymmetricOptions{Data: xmlenc.CipherOptions{DataAlgorithm: xmlenc.AES128GCM}}
		return xmlenc.DecryptForSignatureWithKey(ctx, selected, make([]byte, 16), options, maximum)
	})
	verified, err := xmldsig.VerifyDetached(t.Context(), coreParse(t, signedXML), public, resources, xmldsig.DetachedVerifyOptions{
		ExpectedURIs: []string{uri}, Processing: signatureDecryptionOptions(reference.DecryptBinary, processor),
	})
	if err != nil {
		t.Fatal(err)
	}

	var got bytes.Buffer
	if _, err := verified.References()[0].WriteDigestInput(t.Context(), &got); err != nil || !bytes.Equal(got.Bytes(), make([]byte, 16)) {
		t.Fatalf("digest input = %x, %v", got.Bytes(), err)
	}
}
