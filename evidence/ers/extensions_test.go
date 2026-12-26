package ers_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/timestamp"
)

// The first object uses the all-zero AES-128-GCM known-answer vector.
// This fixture refuses other plaintexts before invoking Seal.
type archiveGCM struct {
	aead    cipher.AEAD
	plain   [][]byte
	opens   int
	corrupt bool
}

func (c *archiveGCM) Reencrypt(_ context.Context, i int, b []byte) ([]byte, error) {
	if !bytes.Equal(b, c.plain[i]) {
		return nil, ers.ErrBinding
	}
	nonce := make([]byte, 12)
	nonce[0] = byte(i)
	return c.aead.Seal(nil, nonce, b, nil), nil
}

func (c *archiveGCM) Open(_ context.Context, i int, b []byte) ([]byte, error) {
	c.opens++
	nonce := make([]byte, 12)
	nonce[0] = byte(i)
	out, err := c.aead.Open(nil, nonce, b, nil)
	if c.corrupt && i == 1 {
		return []byte("wrong"), nil
	}
	return out, err
}

func TestEncryptedArchiveLifecycle(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plain := [][]byte{make([]byte, 16), {}}
	provider := &archiveGCM{aead: aead, plain: plain}
	expected, err := hex.DecodeString("0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf")
	if err != nil {
		t.Fatal(err)
	}
	second, err := provider.Reencrypt(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	encrypted := [][]byte{expected, second}
	now := testcert.Now()
	chain := testcert.New(t)
	issuer := derERSTimestampSigner(chain, now.Add(-time.Hour))
	opts := derERSVerifier(t, chain, now)
	parameters := []byte("profile-key-ref")
	opts.Encryption = &ers.Encryption{Type: derERSPolicy(), Parameters: parameters, Provider: provider}
	record, err := ers.IssueDER(ctx, plain, 0, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	// Independently decode the IMPLICIT [1] and confirm the ciphertext leaves.
	var wire struct {
		Version    int
		Algorithms asn1.RawValue
		Encryption struct {
			Type  asn1.ObjectIdentifier
			Value []byte
		} `asn1:"tag:1"`
		Sequence asn1.RawValue
	}
	rest, err := asn1.Unmarshal(record, &wire)
	if err != nil || len(rest) != 0 || !wire.Encryption.Type.Equal(derERSPolicy()) || !bytes.Equal(wire.Encryption.Value, parameters) {
		t.Fatalf("bad DER metadata: %v", err)
	}
	for _, value := range encrypted {
		digest := sha256.Sum256(value)
		if !bytes.Contains(wire.Sequence.FullBytes, digest[:]) {
			t.Fatal("missing ciphertext leaf")
		}
	}
	if bad, err := ers.RenewTimestampDER(ctx, record, issuer, opts); bad != nil || !errors.Is(err, ers.ErrPolicy) {
		t.Fatal(err)
	}
	record, err = ers.RenewTimestampDERWithObjects(ctx, record, plain, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	record, err = ers.RenewHashTreeDER(ctx, record, plain, crypto.SHA384, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ers.VerifyDER(ctx, record, plain, opts); err != nil {
		t.Fatal(err)
	}
	xmlObjects := []ers.XMLObject{{Data: plain[0]}, {Data: plain[1]}}
	issue := ers.XMLIssueOptions{Issuer: issuer, Verification: opts, TimestampEvidence: opts.Evidence}
	xml, err := ers.IssueXML(ctx, xmlObjects, issue)
	if err != nil {
		t.Fatal(err)
	}
	// The schema uses a plain ObjectIdentifier token, without URI or
	// nested element syntax. No substitution can select another provider.
	oid := []byte("<EncryptionInformationType>1.3.6.1.4.1.55555.4998</EncryptionInformationType>")
	if !bytes.Contains(xml, oid) {
		t.Fatal("missing dotted XML encryption OID")
	}
	for _, replacement := range []string{
		"<EncryptionInformationType>urn:oid:1.3.6.1.4.1.55555.4998</EncryptionInformationType>",
		"<EncryptionInformationType><OID>1.3.6.1.4.1.55555.4998</OID></EncryptionInformationType>",
	} {
		changed := bytes.Replace(xml, oid, []byte(replacement), 1)
		if _, err := ers.VerifyXML(ctx, changed, xmlObjects, opts); !errors.Is(err, ers.ErrPolicy) {
			t.Fatal(err)
		}
	}
	xml, err = ers.RenewXML(ctx, xml, xmlObjects, issue)
	if err != nil {
		t.Fatal(err)
	}
	issue.Hash = crypto.SHA512
	xml, err = ers.RenewXML(ctx, xml, xmlObjects, issue)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ers.VerifyXML(ctx, xml, xmlObjects, opts); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		record, metadata []byte
		recover          func(context.Context, []byte, [][]byte, ers.VerifyOptions) ([][]byte, error)
	}{{record, parameters, ers.RecoverDER}, {xml, []byte(base64.StdEncoding.EncodeToString(parameters)), ers.RecoverXML}} {
		provider.corrupt = false
		out, err := tc.recover(ctx, tc.record, encrypted, opts)
		if err != nil || !slices.EqualFunc(out, plain, bytes.Equal) {
			t.Fatalf("recovery %x: %v", out, err)
		}
		opens := provider.opens
		changed := bytes.Replace(tc.record, tc.metadata, bytes.Repeat([]byte{'A'}, len(tc.metadata)), 1)
		if out, err := tc.recover(ctx, changed, encrypted, opts); err == nil || out != nil {
			t.Fatal("metadata replacement")
		}
		if out, err := tc.recover(ctx, tc.record, plain, opts); err == nil || out != nil || provider.opens != opens {
			t.Fatal("opened before verification")
		}
		provider.corrupt = true
		if out, err := tc.recover(ctx, tc.record, encrypted, opts); !errors.Is(err, ers.ErrBinding) || out != nil {
			t.Fatal("partial plaintext")
		}
	}
}

// Independent test TSA. A private content type wraps an Ed25519 assertion.
// This is a fixture format, not a registered XMLERS profile.
type testClaim struct {
	Hash   int
	Digest []byte
	Time   time.Time
}

func testAlternative(t *testing.T, xml bool) (ers.VerifyOptions, ers.TokenIssuer) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := testcert.Now()
	at := now.Add(-time.Hour)
	profile := &ers.AlternativeTimestamp{ContentType: derERSPolicy(), XMLType: "TEST-ED25519"}
	const start = `<s:Stamp xmlns:s="urn:example:tsa">`
	const end = `</s:Stamp>`
	issuer := ers.TokenIssuerFunc(func(_ context.Context, imprint timestamp.Imprint) ([]byte, error) {
		at = at.Add(time.Minute)
		payload, err := asn1.Marshal(testClaim{int(imprint.Hash), imprint.Digest, at})
		if err != nil {
			return nil, err
		}
		signed := append(ed25519.Sign(key, payload), payload...)
		if xml {
			return []byte(start + base64.StdEncoding.EncodeToString(signed) + end), nil
		}
		return der.Seq(der.OID(derERSPolicy()), der.Ctx(0, der.Octets(signed))), nil
	})
	profile.Verify = func(_ context.Context, raw []byte, _ time.Time) (ers.TimestampAssertion, error) {
		var signed []byte
		var claim testClaim
		var failed ers.TimestampAssertion
		if xml {
			if !bytes.HasPrefix(raw, []byte(start)) || !bytes.HasSuffix(raw, []byte(end)) {
				return failed, ers.ErrFormat
			}
			value, err := base64.StdEncoding.DecodeString(string(raw[len(start) : len(raw)-len(end)]))
			if err != nil {
				return failed, err
			}
			signed = value
		} else {
			var wrapper struct {
				Type  asn1.ObjectIdentifier
				Value []byte `asn1:"explicit,tag:0"`
			}
			rest, err := asn1.Unmarshal(raw, &wrapper)
			if err != nil || len(rest) != 0 || !wrapper.Type.Equal(derERSPolicy()) {
				return failed, ers.ErrFormat
			}
			signed = wrapper.Value
		}
		if len(signed) <= ed25519.SignatureSize || !ed25519.Verify(pub, signed[ed25519.SignatureSize:], signed[:ed25519.SignatureSize]) {
			return failed, ers.ErrTrust
		}
		rest, err := asn1.Unmarshal(signed[ed25519.SignatureSize:], &claim)
		if err != nil || len(rest) != 0 {
			return failed, ers.ErrFormat
		}
		accuracy := time.Second
		return ers.TimestampAssertion{Generation: claim.Time, Accuracy: &accuracy, Imprint: timestamp.Imprint{Hash: crypto.Hash(claim.Hash), Digest: claim.Digest}}, nil
	}
	return ers.VerifyOptions{Alternative: profile, Now: now}, issuer
}

func TestAlternativeTimestampLifecycle(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	objects := [][]byte{[]byte("archive")}
	opts, issuer := testAlternative(t, false)
	raw, err := ers.IssueDER(ctx, objects, 0, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = ers.RenewTimestampDER(ctx, raw, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = ers.RenewHashTreeDER(ctx, raw, objects, crypto.SHA384, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	result, err := ers.VerifyDER(ctx, raw, objects, opts)
	if err != nil || len(result.TokensSHA256()) != 3 || !result.ProofTime().Equal(opts.Now.Add(-59*time.Minute+time.Second)) {
		t.Fatal(err)
	}
	if _, err := ers.VerifyDER(ctx, raw, [][]byte{[]byte("other")}, opts); !errors.Is(err, ers.ErrBinding) {
		t.Fatal(err)
	}
	standard := derERSVerifier(t, testcert.New(t), opts.Now)
	if _, err := ers.VerifyDER(ctx, raw, objects, standard); err == nil {
		t.Fatal("implicit alternative")
	}
	early := opts
	early.Now = opts.Now.Add(-57 * time.Minute)
	if _, err := ers.VerifyDER(ctx, raw, objects, early); !errors.Is(err, ers.ErrTrust) {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	if _, err := ers.VerifyDER(ctx, raw, objects, opts); !errors.Is(err, ers.ErrTrust) {
		t.Fatal(err)
	}
	opts, issuer = testAlternative(t, true)
	xmlObjects := []ers.XMLObject{{Data: objects[0]}}
	issue := ers.XMLIssueOptions{Issuer: issuer, Verification: opts, TimestampEvidence: opts.Evidence}
	xml, err := ers.IssueXML(ctx, xmlObjects, issue)
	if err != nil {
		t.Fatal(err)
	}
	xml, err = ers.RenewXML(ctx, xml, xmlObjects, issue)
	if err != nil {
		t.Fatal(err)
	}
	issue.Hash = crypto.SHA512
	xml, err = ers.RenewXML(ctx, xml, xmlObjects, issue)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := ers.VerifyXML(ctx, xml, xmlObjects, opts); err != nil || len(result.TokensSHA256()) != 3 {
		t.Fatal(err)
	}
	if _, err := ers.VerifyXML(ctx, xml, xmlObjects, standard); !errors.Is(err, ers.ErrPolicy) {
		t.Fatal(err)
	}
	kind := bytes.Replace(xml, []byte("TEST-ED25519"), []byte("XMLENTRUST"), 1)
	if _, err := ers.VerifyXML(ctx, kind, xmlObjects, opts); !errors.Is(err, ers.ErrPolicy) {
		t.Fatal(err)
	}
	marker := []byte(`xmlns:s="urn:example:tsa">`)
	pos := bytes.Index(xml, marker)
	if pos < 0 {
		t.Fatal("missing XML token")
	}
	xml[pos+len(marker)] ^= 1
	if _, err := ers.VerifyXML(ctx, xml, xmlObjects, opts); !errors.Is(err, ers.ErrTrust) {
		t.Fatal(err)
	}
}

func TestCMSArchiveSelectionAndRenewal(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	chain := testcert.New(t)
	opts := derERSVerifier(t, chain, testcert.Now())
	issuer := derERSTimestampSigner(chain, opts.Now.Add(-time.Hour))
	content := []byte("detached signed data")
	signed, err := cms.Sign(ctx, content, []cms.Signer{{Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw}}, cms.SignOptions{Detached: true})
	if err != nil {
		t.Fatal(err)
	}
	env, err := cms.Envelop(ctx, content, []cms.KeyTransportRecipient{{KEK: &cms.KEK{ID: []byte("kek"), Key: make([]byte, 32)}}}, cms.EncryptionOptions{Detached: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ raw, content []byte }{{signed, nil}, {signed, content}, {env.DER, nil}, {env.DER, env.DetachedCiphertext}} {
		data, err := ers.IssueCMS(ctx, tc.raw, tc.content, 0, issuer, opts)
		if err != nil {
			t.Fatal(err)
		}
		// The first token must bind the original encoding, including ContentInfo.
		digest := sha256.Sum256(tc.raw)
		if !bytes.Contains(data, digest[:]) {
			t.Fatal("missing original CMS digest")
		}
		data, err = ers.RenewCMS(ctx, data, tc.content, 0, issuer, opts)
		if err != nil {
			t.Fatal(err)
		}
		data, err = ers.RenewCMS(ctx, data, tc.content, crypto.SHA384, issuer, opts)
		if err != nil {
			t.Fatal(err)
		}
		results, err := ers.VerifyCMS(ctx, data, tc.content, opts)
		if err != nil || len(results) != 1 || len(results[0].TokensSHA256()) != 3 {
			t.Fatal(err)
		}
		if _, err := ers.VerifyCMS(ctx, data, []byte("changed"), opts); err == nil {
			t.Fatal("accepted wrong selection or bytes")
		}
	}
}

// Exercise an independently generated container with existing unsigned
// attributes and two countersignatures. Each succeeding ER covers the
// preceding encoded CMS object, including earlier attributes.
func TestCMSArchiveDotNetProjection(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	raw, err := os.ReadFile("../../cms/testdata/countersignature-dotnet.der")
	if err != nil {
		t.Fatal(err)
	}
	opts, issuer := testAlternative(t, false)
	first, err := ers.IssueCMS(ctx, raw, nil, crypto.SHA256, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := cms.Parse(ctx, first, cms.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if string(parsed.UnverifiedContent()) != "Independent .NET countersignature fixture" {
		t.Fatal("content changed")
	}
	oid, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 49})
	if err != nil || bytes.Count(first, oid) != 1 {
		t.Fatal("missing id-aa-er-internal")
	}
	hash := sha256.Sum256(raw)
	leaf, err := asn1.Marshal([][]byte{hash[:]})
	if err != nil || !bytes.Contains(first, leaf) {
		t.Fatal("missing original ContentInfo in first list")
	}
	second, err := ers.IssueCMS(ctx, first, nil, crypto.SHA512, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	previous := crypto.SHA512.New()
	previous.Write(first)
	leaf, err = asn1.Marshal([][]byte{previous.Sum(nil)})
	if err != nil || !bytes.Contains(second, leaf) {
		t.Fatal("previous ER omitted from second list")
	}
	updated, err := ers.RenewCMS(ctx, second, nil, 0, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	results, err := ers.VerifyCMS(ctx, updated, nil, opts)
	if err != nil || len(results) != 2 || len(results[0].TokensSHA256()) != 1 || len(results[1].TokensSHA256()) != 2 {
		t.Fatal(err)
	}
	if _, err := ers.VerifyCMS(ctx, raw, nil, opts); !errors.Is(err, ers.ErrBinding) {
		t.Fatal(err)
	}
	changed := bytes.Replace(updated, []byte("Independent"), []byte("independent"), 1)
	if _, err := ers.VerifyCMS(ctx, changed, nil, opts); !errors.Is(err, ers.ErrBinding) {
		t.Fatal(err)
	}
	opts.MaxTimestamps = 2
	if _, err := ers.VerifyCMS(ctx, updated, nil, opts); !errors.Is(err, ers.ErrLimit) {
		t.Fatal(err)
	}
}

func TestCMSArchiveRejectsAmbiguousFirstSigner(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	chain := testcert.New(t)
	raw, err := cms.Sign(ctx, []byte("ambiguous"), []cms.Signer{
		{Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw},
		{Key: chain.TSAKey, CertificateDER: chain.TSA.Raw},
	}, cms.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	opts, issuer := testAlternative(t, false)
	if result, err := ers.IssueCMS(ctx, raw, nil, 0, issuer, opts); result != nil || !errors.Is(err, ers.ErrPolicy) {
		t.Fatal(err)
	}
	if result, err := ers.VerifyCMS(ctx, raw, nil, opts); result != nil || !errors.Is(err, ers.ErrPolicy) {
		t.Fatal(err)
	}
}

func TestAlternativeTimestampTrustBoundary(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	objects := [][]byte{[]byte("archive")}
	opts, issuer := testAlternative(t, false)
	raw, err := ers.IssueDER(ctx, objects, 0, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	standard := derERSVerifier(t, testcert.New(t), opts.Now)
	standard.Alternative = opts.Alternative
	if _, err := ers.VerifyDER(ctx, raw, objects, standard); !errors.Is(err, ers.ErrPolicy) {
		t.Fatal(err)
	}
	policy := *opts.Alternative
	policy.ContentType = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	invalid := opts
	invalid.Alternative = &policy
	if _, err := ers.VerifyDER(ctx, raw, objects, invalid); !errors.Is(err, ers.ErrPolicy) {
		t.Fatal(err)
	}
	policy = *opts.Alternative
	policy.Verify = func(ctx context.Context, b []byte, now time.Time) (ers.TimestampAssertion, error) {
		claim, err := opts.Alternative.Verify(ctx, b, now)
		claim.Accuracy = nil
		return claim, err
	}
	if _, err := ers.VerifyDER(ctx, raw, objects, invalid); !errors.Is(err, ers.ErrTrust) {
		t.Fatal(err)
	}
	policy.Verify = func(ctx context.Context, b []byte, now time.Time) (ers.TimestampAssertion, error) {
		claim, err := opts.Alternative.Verify(ctx, b, now)
		claim.Generation = now.Add(-claim.Generation.Sub(now.Add(-time.Hour)))
		return claim, err
	}
	if value, err := ers.RenewTimestampDER(ctx, raw, issuer, invalid); !errors.Is(err, ers.ErrTrust) || value != nil {
		t.Fatal(err)
	}
}

func TestCMSArchivePinnedFirstSigner(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	chain := testcert.New(t)
	opts, issuer := testAlternative(t, false)
	content := []byte("co-signed")
	first := cms.Signer{Key: chain.LeafKey, CertificateDER: chain.Leaf.Raw, SubjectKeyIdentifier: true}
	other := cms.Signer{Key: chain.TSAKey, CertificateDER: chain.TSA.Raw}
	raw, err := cms.Sign(ctx, content, []cms.Signer{first, other}, cms.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ski := der.Wrap(asn1.ClassContextSpecific, 0, false, chain.Leaf.SubjectKeyId)
	serial, err := asn1.Marshal(chain.TSA.SerialNumber)
	if err != nil {
		t.Fatal(err)
	}
	issuerSerial := der.Seq(chain.TSA.RawIssuer, serial)
	for _, pin := range [][]byte{ski, issuerSerial} {
		opts.CMSFirstSignerID = pin
		sealed, err := ers.IssueCMS(ctx, raw, content, crypto.SHA256, issuer, opts)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		if !bytes.Contains(sealed, digest[:]) {
			t.Fatal("missing original SignedData digest")
		}
		unpinned := opts
		unpinned.CMSFirstSignerID = nil
		if result, err := ers.VerifyCMS(ctx, sealed, content, unpinned); result != nil || !errors.Is(err, ers.ErrPolicy) {
			t.Fatal("inferred signer from embedded record", err)
		}
		otherOpts := opts
		otherOpts.CMSFirstSignerID = ski
		if bytes.Equal(pin, ski) {
			otherOpts.CMSFirstSignerID = issuerSerial
		}
		if result, err := ers.VerifyCMS(ctx, sealed, content, otherOpts); result != nil || !errors.Is(err, ers.ErrPolicy) {
			t.Fatal("ER on another signer", err)
		}
		if result, err := ers.RenewCMS(ctx, sealed, content, 0, issuer, otherOpts); result != nil || !errors.Is(err, ers.ErrPolicy) {
			t.Fatal("renewal on another signer", err)
		}
		second, err := ers.IssueCMS(ctx, sealed, content, crypto.SHA512, issuer, opts)
		if err != nil {
			t.Fatal(err)
		}
		for _, hash := range []crypto.Hash{0, crypto.SHA384} {
			second, err = ers.RenewCMS(ctx, second, content, hash, issuer, opts)
			if err != nil {
				t.Fatal(err)
			}
		}
		if records, err := ers.VerifyCMS(ctx, second, content, opts); err != nil || len(records) != 2 || len(records[1].TokensSHA256()) != 3 {
			t.Fatal("pinned renewal", err)
		}
	}
	for _, pin := range [][]byte{nil, {}, chain.Leaf.SubjectKeyId} {
		opts.CMSFirstSignerID = pin
		if result, err := ers.IssueCMS(ctx, raw, nil, 0, issuer, opts); result != nil || !errors.Is(err, ers.ErrPolicy) {
			t.Fatal("missing or unmatched signer pin", err)
		}
	}
	opts.CMSFirstSignerID = issuerSerial
	single, err := cms.Sign(ctx, content, []cms.Signer{first}, cms.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := ers.IssueCMS(ctx, single, nil, 0, issuer, opts); result != nil || !errors.Is(err, ers.ErrPolicy) {
		t.Fatal("single signer ignored pin", err)
	}
	env, err := cms.Envelop(ctx, content, []cms.KeyTransportRecipient{{KEK: &cms.KEK{ID: []byte("kek"), Key: make([]byte, 32)}}}, cms.EncryptionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := ers.IssueCMS(ctx, env.DER, nil, 0, issuer, opts); result != nil || !errors.Is(err, ers.ErrPolicy) {
		t.Fatal("EnvelopedData ignored pin", err)
	}
	// Different hash sizes keep SET ordering independent of the sid.
	first.SubjectKeyIdentifier = false
	first.Hash = crypto.SHA512
	raw, err = cms.Sign(ctx, content, []cms.Signer{first, other}, cms.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	serial, err = asn1.Marshal(chain.Leaf.SerialNumber)
	if err != nil {
		t.Fatal(err)
	}
	duplicate := bytes.ReplaceAll(raw, der.Seq(chain.Leaf.RawIssuer, serial), issuerSerial)
	if result, err := ers.IssueCMS(ctx, duplicate, nil, 0, issuer, opts); result != nil || !errors.Is(err, ers.ErrPolicy) {
		t.Fatal("duplicate identifier", err)
	}
}

func TestArchiveParameterSequenceDER(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := testcert.Now()
	chain := testcert.New(t)
	opts := derERSVerifier(t, chain, now)
	objects := [][]byte{make([]byte, 16)}
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	params := der.Seq(der.Octets([]byte("archive-key")), der.Octets(make([]byte, 12)))
	profile := &ers.Encryption{Type: derERSPolicy(), ParameterSequenceDER: params, Provider: &archiveGCM{aead: aead, plain: objects}}
	opts.Encryption = profile
	issuer := derERSTimestampSigner(chain, now.Add(-time.Hour))
	record, err := ers.IssueDER(ctx, objects, 0, issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	record, err = ers.RenewHashTreeDER(ctx, record, objects, crypto.SHA384, issuer, opts)
	if err != nil || !bytes.Contains(record, der.Ctx(1, der.OID(profile.Type), params)) {
		t.Fatal("missing structured metadata", err)
	}
	if _, err := ers.VerifyDER(ctx, record, objects, opts); err != nil {
		t.Fatal(err)
	}
	if _, err := ers.IssueXML(ctx, []ers.XMLObject{{Data: objects[0]}}, ers.XMLIssueOptions{Issuer: issuer, Verification: opts, TimestampEvidence: opts.Evidence}); !errors.Is(err, ers.ErrPolicy) {
		t.Fatal(err)
	}
	profile.Parameters = params
	if _, err := ers.VerifyDER(ctx, record, objects, opts); !errors.Is(err, ers.ErrPolicy) {
		t.Fatal("both parameter formats", err)
	}
	profile.ParameterSequenceDER = nil
	if _, err := ers.VerifyDER(ctx, record, objects, opts); !errors.Is(err, ers.ErrPolicy) {
		t.Fatal("octet wrapper mismatch", err)
	}
	profile.Parameters = nil
	for _, bad := range [][]byte{{}, der.Seq(), der.Octets(params), bytes.Repeat(params, 2), {0x30, 3, 2, 2, 1}, {0x30, 0x80, 0, 0}} {
		profile.ParameterSequenceDER = bad
		if raw, err := ers.IssueDER(ctx, objects, 0, issuer, opts); raw != nil || !errors.Is(err, ers.ErrPolicy) {
			t.Fatalf("invalid parameters %x: %v", bad, err)
		}
	}
	profile.ParameterSequenceDER = make([]byte, (1<<20)+1)
	if _, err := ers.IssueDER(ctx, objects, 0, issuer, opts); !errors.Is(err, ers.ErrLimit) {
		t.Fatal(err)
	}
}
