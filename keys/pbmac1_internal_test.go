package keys

import (
	"bytes"
	"context"
	"crypto"
	"crypto/fips140"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math"
	"testing"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/testutil"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
)

func TestPBMAC1SHA3RoundTrip(t *testing.T) {
	t.Parallel()
	cert := testcert.New(t)
	identity := PKCS12Identity{PrivateKey: cert.LeafKey, Certificate: cert.Leaf}
	password := []byte("public password - SHA3")
	hashes := []crypto.Hash{crypto.SHA3_224, crypto.SHA3_256, crypto.SHA3_384, crypto.SHA3_512}

	for i, hash := range hashes {
		prfIndex := (i + 1) % len(hashes)
		prf := hashes[prfIndex]
		t.Run(hash.String(), func(t *testing.T) {
			t.Parallel()

			options := PKCS12Options{
				Encryption: EncryptionOptions{Hash: crypto.SHA256, Iterations: 1000},
				PBMAC1:     PBMAC1Options{Hash: hash, PBKDF2Hash: prf},
			}
			raw, err := MarshalPKCS12(t.Context(), identity, password, options, Limits{})
			if err != nil {
				t.Fatal(err)
			}

			kdf, mac := readTestPBMAC1Algorithms(t, raw)
			wantOID := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 13 + i}
			checkTestSHA3HMAC(t, mac, wantOID)
			kdfOID, params, err := algorithm(kdf)
			if err != nil || !kdfOID.Equal(oidPBKDF2()) {
				t.Fatalf("KDF = %v, %v", kdfOID, err)
			}
			fields, err := der.Sequence(params, 4, 4)
			if err != nil {
				t.Fatal(err)
			}
			encodedSize, err := integer(fields[2])
			if err != nil || encodedSize != hash.Size() {
				t.Fatalf("keyLength = %d, %v; want %d", encodedSize, err, hash.Size())
			}
			wantOID[len(wantOID)-1] = 13 + prfIndex
			checkTestSHA3HMAC(t, fields[3], wantOID)

			parsed, err := ParsePKCS12(t.Context(), raw, password, Limits{})
			if err != nil || parsed == nil || !bytes.Equal(parsed.Certificate.Raw, identity.Certificate.Raw) {
				t.Fatalf("ParsePKCS12 = %v, %v", parsed != nil, err)
			}
			if got, err := ParsePKCS12(t.Context(), raw, []byte("wrong public password"), Limits{}); got != nil || !errors.Is(err, ErrDecrypt) {
				t.Fatalf("wrong password = %v, %v", got != nil, err)
			}
		})
	}
}

func TestPBMAC1ScryptRoundTripAndWork(t *testing.T) {
	t.Parallel()
	if fips140.Enabled() {
		t.Skip("scrypt is unavailable in FIPS mode")
	}

	cert := testcert.New(t)
	identity := PKCS12Identity{PrivateKey: cert.LeafKey, Certificate: cert.Leaf}
	password := []byte("public password - scrypt")
	opts := PKCS12Options{
		Encryption: EncryptionOptions{Iterations: 1000},
		PBMAC1: PBMAC1Options{
			Hash:   crypto.SHA3_384,
			Scrypt: &ScryptOptions{N: 4096, R: 8, P: 2},
		},
	}
	// The profile charges 4*r*p*(N+1) plus 2 output blocks for the
	// 48-byte MAC key and 1000 PBKDF2 iterations for each of the two bags.
	const work = 4*8*2*(4096+1) + 2 + 2000

	var output bytes.Buffer
	size, err := WritePKCS12(t.Context(), &output, identity, password, opts, Limits{MaxKDFWork: work})
	if err != nil || size != int64(output.Len()) || size == 0 {
		t.Fatalf("WritePKCS12 = %d, %v", size, err)
	}

	raw := output.Bytes()
	kdf, mac := readTestPBMAC1Algorithms(t, raw)
	checkTestSHA3HMAC(t, mac, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 15})
	kdfOID, params, err := algorithm(kdf)
	if err != nil || !kdfOID.Equal(oidScrypt()) {
		t.Fatalf("KDF = %v, %v", kdfOID, err)
	}

	salt, cost, keySize, err := parseScrypt(params)
	if err != nil || cost != *opts.PBMAC1.Scrypt || keySize != 48 || len(salt) != 16 {
		t.Fatalf("scrypt parameters = %v, %d, %d, %v", cost, keySize, len(salt), err)
	}

	if parsed, err := ParsePKCS12(t.Context(), raw, password, Limits{MaxKDFWork: work}); err != nil || parsed == nil ||
		!bytes.Equal(parsed.Certificate.Raw, identity.Certificate.Raw) {
		t.Fatalf("ParsePKCS12 at exact work limit = %v, %v", parsed != nil, err)
	}
	if parsed, err := ParsePKCS12(t.Context(), raw, password, Limits{MaxKDFWork: work - 1}); parsed != nil || !errors.Is(err, ErrLimit) {
		t.Fatalf("ParsePKCS12 over work limit = %v, %v", parsed != nil, err)
	}
	if parsed, err := ParsePKCS12(t.Context(), raw, password, Limits{MaxScryptMemoryBytes: 1 << 20}); parsed != nil || !errors.Is(err, ErrLimit) {
		t.Fatalf("ParsePKCS12 over memory limit = %v, %v", parsed != nil, err)
	}
	if parsed, err := ParsePKCS12(t.Context(), raw, []byte("wrong public password"), Limits{}); parsed != nil || !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong password = %v, %v", parsed != nil, err)
	}

	var refused bytes.Buffer
	if n, err := WritePKCS12(t.Context(), &refused, identity, password, opts, Limits{MaxKDFWork: work - 1}); n != 0 || refused.Len() != 0 || !errors.Is(err, ErrLimit) {
		t.Fatalf("over-budget WritePKCS12 = %d, %d, %v", n, refused.Len(), err)
	}
}

func TestPBMAC1ScryptRejectsParameters(t *testing.T) {
	t.Parallel()
	salt := der.Octets([]byte("scrypt fixture salt"))
	defaultFields := [][]byte{salt, der.Int(4096), der.Int(8), der.Int(1), der.Int(32)}

	for _, tc := range []struct {
		name       string
		which      int
		replace    []byte
		allowShort bool
		want       error
	}{
		{name: "missing key length", which: 4, want: ErrFormat},
		{name: "zero key length", which: 4, replace: der.Int(0), want: ErrFormat},
		{name: "non-default key length", which: 4, replace: der.Int(24), want: ErrPolicy},
		{name: "subminimum key length", which: 4, replace: der.Int(15), allowShort: true, want: ErrPolicy},
		{name: "oversized key length", which: 4, replace: der.Int(65), allowShort: true, want: ErrPolicy},
		{name: "negative cost", which: 1, replace: der.Int(-1), want: ErrFormat},
		{name: "nonpower cost", which: 1, replace: der.Int(5000), want: ErrFormat},
		{name: "zero block size", which: 2, replace: der.Int(0), want: ErrFormat},
		{name: "negative parallelization", which: 3, replace: der.Int(-1), want: ErrFormat},
		{name: "enormous parallelization", which: 3, replace: der.Int(math.MaxInt), want: ErrFormat},
		{name: "cost floor", which: 1, replace: der.Int(512), want: ErrLimit},
		{name: "cost ceiling", which: 1, replace: der.Int(1 << 25), want: ErrLimit},
		{name: "memory ceiling", which: 1, replace: der.Int(1 << 17), want: ErrLimit},
		{name: "work ceiling", which: 3, replace: der.Int(30), want: ErrLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if fips140.Enabled() && errors.Is(tc.want, ErrLimit) {
				t.Skip("FIPS policy rejects scrypt before work accounting")
			}
			fields := append([][]byte(nil), defaultFields...)
			fields[tc.which] = tc.replace
			cost := der.Seq(der.OID(oidScrypt()), der.Seq(fields...))
			state := testState(t.Context(), t)
			state.allowNonDefaultMACKeyLength = tc.allowShort
			macAlgorithm := der.Seq(der.OID(oidPBMAC1()), der.Seq(cost, hmacAlgorithm(crypto.SHA256)))
			macData := der.Seq(der.Seq(macAlgorithm, der.Octets(make([]byte, 32))), der.Octets(nil))
			err := verifyPKCS12MAC(state, rawValue(t, macData), nil)
			if !errors.Is(err, tc.want) || state.remaining != DefaultLimits().MaxKDFWork {
				t.Fatalf("invalid scrypt parameters reached KDF; remaining=%d, err=%v, want %v", state.remaining, err, tc.want)
			}
		})
	}
}

func TestPBMAC1ScryptRFC7914(t *testing.T) {
	t.Parallel()
	if fips140.Enabled() {
		t.Skip("scrypt is unavailable in FIPS mode")
	}

	state, err := newPasswordState(t.Context(), []byte("pleaseletmein"), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	defer state.close()

	const expected = "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2" +
		"d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"
	key, err := state.deriveScrypt([]byte("SodiumChloride"), ScryptOptions{N: 16384, R: 8, P: 1}, 64)
	defer clear(key)
	if err != nil || hex.EncodeToString(key) != expected {
		t.Fatalf("RFC 7914 scrypt key = %x, %v", key, err)
	}

	// Simulate context cancellation on the check after the synchronous
	// bounded scrypt call, and verify that no key is returned.
	cancelAfter := cancelAt(t, 3)
	state, err = newPasswordState(cancelAfter, []byte("pleaseletmein"), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	defer state.close()
	key, err = state.deriveScrypt([]byte("SodiumChloride"), ScryptOptions{N: 1024, R: 8, P: 1}, 32)
	if key != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled scrypt = %x, %v", key, err)
	}
}

func TestPBMAC1ScryptFIPSPolicy(t *testing.T) {
	if !testutil.RunFIPSTest(t) {
		return
	}

	state := testState(t.Context(), t)
	params := scryptEncoding([]byte("SodiumChloride"), ScryptOptions{N: 16384, R: 8, P: 1}, 32)
	if k, err := derivePBMAC1Key(state, rawValue(t, params), 32); k != nil || !errors.Is(err, ErrPolicy) ||
		state.remaining != DefaultLimits().MaxKDFWork {
		t.Fatalf("FIPS scrypt import = %x, %v, work left %d", k, err, state.remaining)
	}
	cert := testcert.New(t)
	options := PKCS12Options{Encryption: EncryptionOptions{Iterations: 1000}, PBMAC1: PBMAC1Options{Scrypt: &ScryptOptions{}}}
	identity := PKCS12Identity{PrivateKey: cert.LeafKey, Certificate: cert.Leaf}
	if raw, err := MarshalPKCS12(t.Context(), identity, []byte("public password - FIPS"), options, Limits{}); raw != nil || !errors.Is(err, ErrPolicy) {
		t.Fatalf("FIPS scrypt export = %v, %v", raw != nil, err)
	}
}

func TestPBMAC1ExportOptionConflicts(t *testing.T) {
	t.Parallel()

	for _, options := range []PKCS12Options{
		{ClassicMAC: true, PBMAC1: PBMAC1Options{Hash: crypto.SHA3_256}},
		{PBMAC1: PBMAC1Options{Hash: crypto.SHA1}},
		{PBMAC1: PBMAC1Options{PBKDF2Hash: crypto.SHA1}},
		{PBMAC1: PBMAC1Options{Scrypt: &ScryptOptions{}, PBKDF2Hash: crypto.SHA256}},
		{PBMAC1: PBMAC1Options{Scrypt: &ScryptOptions{N: -1}}},
	} {
		options.Encryption = EncryptionOptions{Hash: crypto.SHA256, Iterations: 1000}
		if _, err := normalizePBMAC1(options); !errors.Is(err, ErrPolicy) {
			t.Fatalf("invalid options %+v = %v", options.PBMAC1, err)
		}
	}

	if !fips140.Enabled() {
		options, err := normalizePBMAC1(PKCS12Options{
			Encryption: EncryptionOptions{Hash: crypto.SHA256, Iterations: 1000},
			PBMAC1:     PBMAC1Options{Scrypt: &ScryptOptions{}},
		})
		if err != nil || options.Scrypt == nil || *options.Scrypt != (ScryptOptions{N: 32768, R: 8, P: 1}) || options.PBKDF2Hash != 0 {
			t.Fatalf("scrypt defaults = %+v, %v", options, err)
		}
	}
}

func TestPBMAC1SHA3DoesNotWidenOtherProfiles(t *testing.T) {
	t.Parallel()

	salt := []byte("public fixture salt")
	params := der.Seq(kdfEncoding(salt, 1000, 32, crypto.SHA3_256),
		der.Seq(der.OID(oidAES256CBC()), der.Octets(make([]byte, 16))))
	pbes2 := der.Seq(der.OID(oidPBES2()), params)
	if _, err := parsePBES2(rawValue(t, pbes2)); !errors.Is(err, ErrPolicy) {
		t.Fatalf("PBES2 accepted SHA-3 PRF: %v", err)
	}

	sha3Digest := der.Seq(der.OID(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 8}))
	if _, err := digestHash(rawValue(t, sha3Digest)); !errors.Is(err, ErrPolicy) {
		t.Fatalf("classic MAC accepted SHA-3: %v", err)
	}
}

func readTestPBMAC1Algorithms(t *testing.T, raw []byte) (kdf, mac asn1.RawValue) {
	t.Helper()
	pfx, err := der.Sequence(rawValue(t, raw), 3, 3)
	if err != nil {
		t.Fatal(err)
	}
	macData, err := der.Sequence(pfx[2], 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	digestInfo, err := der.Sequence(macData[0], 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	alg, params, err := algorithm(digestInfo[0])
	if err != nil || !alg.Equal(oidPBMAC1()) {
		t.Fatalf("MAC algorithm = %v, %v", alg, err)
	}
	fields, err := der.Sequence(params, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	return fields[0], fields[1]
}

func checkTestSHA3HMAC(t *testing.T, encoded asn1.RawValue, expected asn1.ObjectIdentifier) {
	t.Helper()
	oid, params, err := algorithm(encoded)
	if err != nil || !oid.Equal(expected) || len(params.FullBytes) != 0 {
		t.Fatalf("HMAC identifier = %v, params %x, %v; want %v with absent params", oid, params.FullBytes, err, expected)
	}
}
