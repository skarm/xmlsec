package xmlenc_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"encoding/hex"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xmldsig"
	"github.com/skarm/xmlsec/xmlenc"
)

const xmlPBKDF2Password = "independent password"

func pbkdf2Fixture() ([]byte, xmlenc.PBKDF2Parameters) {
	return []byte(xmlPBKDF2Password), xmlenc.PBKDF2Parameters{
		Salt: []byte("snapshot-salt-v1"), Iterations: 4096, KeyBytes: 32,
	}
}

func TestXMLENCPBKDF2KnownVector(t *testing.T) {
	t.Parallel()

	password, parameters := pbkdf2Fixture()
	// OpenSSL: kdf -keylen 32 -kdfopt digest:sha256 -kdfopt pass:<password>
	// -kdfopt salt:snapshot-salt-v1 -kdfopt iter:4096 PBKDF2.
	want, err := hex.DecodeString("1cff015f832d91dc6d7cef9360185947f1b2a3ad56c7c3a1d2093edf546800e4")
	if err != nil {
		t.Fatal(err)
	}

	got, err := xmlenc.DerivePBKDF2Key(t.Context(), password, parameters)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("derived key = %x, %v", got, err)
	}

	clear(got)
	if string(password) != xmlPBKDF2Password || string(parameters.Salt) != "snapshot-salt-v1" {
		t.Fatal("derivation aliased the supplied password or salt")
	}

	canceled, cancel := context.WithCancel(t.Context())
	cancel()

	got, err = xmlenc.DerivePBKDF2Key(canceled, password, parameters)
	if got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled derivation = %x, %v", got, err)
	}
}

func TestXMLENCPBKDF2Policy(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		mutate func(*xmlenc.PBKDF2Parameters)
	}{
		{name: "unknown PRF", mutate: func(p *xmlenc.PBKDF2Parameters) { p.PRF = "urn:unknown:prf" }},
		{name: "legacy PRF", mutate: func(p *xmlenc.PBKDF2Parameters) { p.PRF = xmldsig.HMACSHA1 }},
		{name: "invalid salt", mutate: func(p *xmlenc.PBKDF2Parameters) { p.Salt = []byte{1} }},
		{name: "zero count", mutate: func(p *xmlenc.PBKDF2Parameters) { p.Iterations = 0 }},
		{name: "unbounded count", mutate: func(p *xmlenc.PBKDF2Parameters) { p.Iterations = 2_000_001 }},
		{name: "invalid key size", mutate: func(p *xmlenc.PBKDF2Parameters) { p.KeyBytes = 33 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			password, parameters := pbkdf2Fixture()
			tc.mutate(&parameters)

			if got, err := xmlenc.DerivePBKDF2Key(t.Context(), password, parameters); got != nil || !errors.Is(err, xmlenc.ErrPolicy) {
				t.Fatalf("invalid parameters = %x, %v", got, err)
			}
		})
	}

	password, parameters := pbkdf2Fixture()
	parameters.PRF, parameters.AllowLegacy = xmldsig.HMACSHA1, true
	got, err := xmlenc.DerivePBKDF2Key(t.Context(), password, parameters)
	if fips140.Enabled() {
		if got != nil || !errors.Is(err, xmlenc.ErrPolicy) {
			t.Fatalf("FIPS accepted legacy PRF = %x, %v", got, err)
		}

		if fips140.Enforced() {
			_, standard := pbkdf2Fixture()
			got, err := xmlenc.DerivePBKDF2Key(t.Context(), []byte("short"), standard)
			if got != nil || !errors.Is(err, xmlenc.ErrPolicy) {
				t.Fatalf("strict FIPS accepted a short password = %x, %v", got, err)
			}

			standard.Salt = standard.Salt[:8]
			got, err = xmlenc.DerivePBKDF2Key(t.Context(), password, standard)
			if got != nil || !errors.Is(err, xmlenc.ErrPolicy) {
				t.Fatalf("strict FIPS accepted a short salt = %x, %v", got, err)
			}
		}

		return
	}

	if err != nil || len(got) != parameters.KeyBytes {
		t.Fatalf("explicit SHA-1 policy = %x, %v", got, err)
	}
}

func TestKeyGraphPBKDF2LegacyDefaultPRF(t *testing.T) {
	t.Parallel()

	if fips140.Enabled() {
		t.Skip("legacy HMAC-SHA-1 is unavailable in Go FIPS mode")
	}

	password, parameters := pbkdf2Fixture()
	parameters.PRF, parameters.AllowLegacy = xmldsig.HMACSHA1, true
	secret, err := xmlenc.DerivePBKDF2Key(t.Context(), password, parameters)
	if err != nil {
		t.Fatal(err)
	}

	derived := pbkdf2DerivedDocument(t, parameters, "legacy-default")
	wire := graphXML(t, derived)
	defaultPRF := strings.Replace(wire, "<xenc11:PRF Algorithm=\""+xmldsig.HMACSHA1+"\">", "<xenc11:PRF>", 1)
	if wire == defaultPRF {
		t.Fatal("test setup did not omit the PRF algorithm")
	}

	data := graphData(t, secret, defaultPRF)
	graphAssert(t, data, data.Root(), pbkdf2GraphOptions(password, parameters))
}

func TestKeyGraphPBKDF2(t *testing.T) {
	t.Parallel()

	if fips140.Enforced() {
		t.Skip("the AES-GCM XML cipher is unavailable in Go FIPS-only mode")
	}

	password, parameters := pbkdf2Fixture()
	secret, err := xmlenc.DerivePBKDF2Key(t.Context(), password, parameters)
	if err != nil {
		t.Fatal(err)
	}

	key := pbkdf2DerivedDocument(t, parameters, "derived")
	wire := graphXML(t, key)
	if !strings.Contains(wire, "<xenc11:KeyLength>32</xenc11:KeyLength>") ||
		!strings.Contains(wire, "<xenc11:PRF Algorithm=\""+xmldsig.HMACSHA256+"\"") {
		t.Fatalf("derived key did not publish the exact XML wire context: %s", wire)
	}

	options := pbkdf2GraphOptions(password, parameters)
	graph := graphData(t, secret, wire)
	graphAssert(t, graph, graph.Root(), options)

	bad := pbkdf2GraphOptions(bytes.Repeat([]byte{0x71}, len(password)), parameters)
	if plaintext, err := xmlenc.DecryptBytesWithKeyGraph(t.Context(), graph, graph.Root(), bad); plaintext != nil || !errors.Is(err, xmlenc.ErrDecrypt) {
		t.Fatalf("wrong password = %x, %v", plaintext, err)
	}

	const methodStart = "<xenc11:KeyDerivationMethod"
	const methodEnd = "</xenc11:KeyDerivationMethod>"
	first, last := strings.Index(wire, methodStart), strings.Index(wire, methodEnd)
	if first < 0 || last < first {
		t.Fatal("generated DerivedKey has no derivation method")
	}

	withoutMethod := wire[:first] + wire[last+len(methodEnd):]

	graph = graphData(t, secret, withoutMethod)
	graphAssert(t, graph, graph.Root(), options)

	options.ConcatKDF = &xmlenc.ConcatKDFParameters{}
	if plaintext, err := xmlenc.DecryptBytesWithKeyGraph(t.Context(), graph, graph.Root(), options); plaintext != nil || !errors.Is(err, xmlenc.ErrPolicy) {
		t.Fatalf("ambiguous omitted method = %x, %v", plaintext, err)
	}
}

func TestKeyGraphPBKDF2RejectsBeforeCiphertextIO(t *testing.T) {
	t.Parallel()

	if fips140.Enforced() {
		t.Skip("the AES-GCM XML cipher is unavailable in Go FIPS-only mode")
	}

	password, parameters := pbkdf2Fixture()
	derived := pbkdf2DerivedDocument(t, parameters, "derived")
	wire := graphXML(t, derived)
	const cipherURI = "urn:pbkdf2:ciphertext"
	const count = "<xenc11:IterationCount>4096</xenc11:IterationCount>"
	const size = "<xenc11:KeyLength>32</xenc11:KeyLength>"
	const salt = "<xenc11:Specified>c25hcHNob3Qtc2FsdC12MQ==</xenc11:Specified>"
	const prf = "<xenc11:PRF Algorithm=\"" + xmldsig.HMACSHA256 + "\"></xenc11:PRF>"

	for _, tt := range []struct {
		name        string
		target      string
		replacement string
	}{
		{name: "misbound count", target: count, replacement: strings.Replace(count, "4096", "4097", 1)},
		{name: "out-of-range count", target: count, replacement: strings.Replace(count, "4096", strconv.Itoa(2_000_001), 1)},
		{name: "invalid count form", target: count, replacement: strings.Replace(count, "4096", "-1", 1)},
		{name: "missing key length", target: size},
		{name: "consumer key length mismatch", target: size, replacement: strings.Replace(size, "32", "16", 1)},
		{name: "other salt source", target: salt, replacement: "<xenc11:OtherSource Algorithm=\"urn:test:salt\"></xenc11:OtherSource>"},
		{name: "misbound salt", target: salt, replacement: strings.Replace(salt, "c25h", "YQ54", 1)},
		{name: "default legacy PRF", target: prf, replacement: "<xenc11:PRF></xenc11:PRF>"},
		{name: "PRF parameters", target: prf, replacement: strings.Replace(prf, "</xenc11:PRF>", "<xenc11:Parameters></xenc11:Parameters></xenc11:PRF>", 1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			changed := strings.Replace(wire, tt.target, tt.replacement, 1)
			if changed == wire {
				t.Fatalf("test did not change XML %q", tt.target)
			}

			data := graphXML(t, graphData(t, bytes.Repeat([]byte{0x66}, 32), changed))
			start, end := strings.Index(data, "<xenc:CipherData>"), strings.Index(data, "</xenc:CipherData>")
			if start < 0 || end < start {
				t.Fatal("test setup has no CipherData")
			}

			data = data[:start] + "<xenc:CipherData><xenc:CipherReference URI=\"" + cipherURI + "\"></xenc:CipherReference>" + data[end:]
			parsed := parse(t, []byte(data))
			options := pbkdf2GraphOptions(password, parameters)
			var read bool

			options.Decryption.External = &xmlenc.ExternalCipherReference{
				URI: cipherURI,
				Resolver: xmlenc.CipherResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					read = true
					return nil, errors.New("unexpected ciphertext lookup")
				}),
			}

			if plaintext, err := xmlenc.DecryptBytesWithKeyGraph(t.Context(), parsed, parsed.Root(), options); plaintext != nil || !errors.Is(err, xmlenc.ErrPolicy) {
				t.Fatalf("invalid PBKDF2 XML = %x, %v", plaintext, err)
			}

			if read {
				t.Fatal("invalid PBKDF2 parameters reached ciphertext resolver")
			}
		})
	}
}

func TestKeyGraphPBKDF2WrappingKeyAndBudget(t *testing.T) {
	t.Parallel()

	if fips140.Enforced() {
		t.Skip("the AES-GCM XML cipher is unavailable in Go FIPS-only mode")
	}

	password, parameters := pbkdf2Fixture()
	parameters.KeyBytes = 16
	kek, err := xmlenc.DerivePBKDF2Key(t.Context(), password, parameters)
	if err != nil {
		t.Fatal(err)
	}

	spec := pbkdf2DerivedDocument(t, parameters, "for-wrap")
	dataKey := bytes.Repeat([]byte{0x67}, 32)
	data := graphData(t, dataKey, graphWrapWithDerivedKEK(t, dataKey, kek, spec))
	options := pbkdf2GraphOptions(password, parameters)
	options.KeyAlgorithms = []string{xmlenc.AES128KeyWrap}
	graphAssert(t, data, data.Root(), options)

	// These two distinct plans both produce the same key. Both KDFs are
	// counted, even though the graph would reject disagreement at evaluation.
	parameters.KeyBytes = 32
	secret, err := xmlenc.DerivePBKDF2Key(t.Context(), password, parameters)
	if err != nil {
		t.Fatal(err)
	}

	first := pbkdf2DerivedDocument(t, parameters, "first")
	second := pbkdf2DerivedDocument(t, parameters, "second")
	data = graphData(t, secret, graphXML(t, first)+graphXML(t, second))
	options = pbkdf2GraphOptions(password, parameters)
	options.Limits.MaxPBKDF2Work = 2*parameters.Iterations - 1
	if plaintext, err := xmlenc.DecryptBytesWithKeyGraph(t.Context(), data, data.Root(), options); plaintext != nil || !errors.Is(err, document.ErrLimit) {
		t.Fatalf("aggregate PBKDF2 work = %x, %v", plaintext, err)
	}

	options.Limits.MaxPBKDF2Work++
	graphAssert(t, data, data.Root(), options)
}

func TestKeyGraphPBKDF2SharedMasterName(t *testing.T) {
	t.Parallel()

	if fips140.Enforced() {
		t.Skip("the AES-GCM XML cipher is unavailable in Go FIPS-only mode")
	}

	password, pbkdf2 := pbkdf2Fixture()
	pbkdf2.KeyBytes = 16
	pbkdf2KEK, err := xmlenc.DerivePBKDF2Key(t.Context(), password, pbkdf2)
	if err != nil {
		t.Fatal(err)
	}

	concat := xmlenc.ConcatKDFParameters{AlgorithmID: append([]byte{0}, []byte(xmlenc.AES128KeyWrap)...)}
	dataKey := bytes.Repeat([]byte{0x6a}, 32)
	pbkdf2Key := pbkdf2DerivedDocument(t, pbkdf2, "pbkdf2")
	pbkdf2EncryptedKey := graphWrapWithDerivedKEK(t, dataKey, pbkdf2KEK, pbkdf2Key)

	for _, tc := range []struct {
		name         string
		concatMaster string
		concatSecret []byte
		wantError    bool
	}{
		{name: "shared label and material", concatMaster: "password", concatSecret: password},
		{name: "different labels and material", concatMaster: "independent", concatSecret: []byte("other shared material")},
		{name: "shared label with different material", concatMaster: "password", concatSecret: []byte("other shared material"), wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			concatKEK, err := xmlenc.DeriveConcatKey(t.Context(), tc.concatSecret, 128, concat)
			if err != nil {
				t.Fatal(err)
			}

			concatKey, err := xmlenc.BuildDerivedKey(t.Context(), xmlenc.DerivedKeyOptions{
				ID: "concat", Parameters: concat, MasterKeyName: tc.concatMaster,
			})
			if err != nil {
				t.Fatal(err)
			}

			// Each wrapped key independently recovers the same data key.
			// Only the conflicting master-name binding should cause rejection.
			concatEncryptedKey := graphWrapWithDerivedKEK(t, dataKey, concatKEK, concatKey)
			data := graphData(t, dataKey, pbkdf2EncryptedKey+concatEncryptedKey)
			options := pbkdf2GraphOptions(password, pbkdf2)
			options.ConcatKDF = &concat
			options.KeyAlgorithms = []string{xmlenc.AES128KeyWrap}
			options.Keys = append(options.Keys, xmlenc.KeyGraphKey{
				Name: tc.concatMaster, Algorithm: xmlenc.ConcatKDF, Secret: tc.concatSecret,
			})

			if !tc.wantError {
				graphAssert(t, data, data.Root(), options)
				return
			}

			plaintext, err := xmlenc.DecryptBytesWithKeyGraph(t.Context(), data, data.Root(), options)
			if plaintext != nil || !errors.Is(err, xmlenc.ErrDecrypt) {
				t.Fatalf("conflicting master label = %x, %v", plaintext, err)
			}
		})
	}
}

func graphWrapWithDerivedKEK(t *testing.T, dataKey, kek []byte, derived *document.Document) string {
	t.Helper()

	wrapped, err := xmlenc.EncryptKey(t.Context(), dataKey, xmlenc.KeyGraphKey{Algorithm: xmlenc.AES128KeyWrap, Secret: kek}, xmlenc.EncryptedKeyOptions{
		Algorithm: xmlenc.AES128KeyWrap,
	})
	if err != nil {
		t.Fatal(err)
	}

	keyInfo := "<ds:KeyInfo xmlns:ds=\"" + xmlenc.SignatureNamespace + "\">" + graphXML(t, derived) + "</ds:KeyInfo>"

	return strings.Replace(graphXML(t, wrapped), "<xenc:CipherData>", keyInfo+"<xenc:CipherData>", 1)
}

func pbkdf2DerivedDocument(t *testing.T, parameters xmlenc.PBKDF2Parameters, id string) *document.Document {
	t.Helper()

	derived, err := xmlenc.BuildDerivedKey(t.Context(), xmlenc.DerivedKeyOptions{
		ID: id, PBKDF2: &parameters, MasterKeyName: "password",
	})
	if err != nil {
		t.Fatal(err)
	}

	return derived
}

func pbkdf2GraphOptions(password []byte, parameters xmlenc.PBKDF2Parameters) xmlenc.KeyGraphOptions {
	return xmlenc.KeyGraphOptions{
		PBKDF2: &parameters,
		Keys:   []xmlenc.KeyGraphKey{{Name: "password", Algorithm: xmlenc.PBKDF2, Secret: password}},
	}
}
