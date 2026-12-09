package pki

import (
	"bytes"
	"crypto"
	"crypto/fips140"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
)

func TestOCSPLightweightRequestPolicy(t *testing.T) {
	for _, tc := range []struct {
		name       string
		hashes     []crypto.Hash
		issuing    bool
		extensions bool
		nonceLen   int
		wantError  bool
	}{
		{name: "sha256", hashes: []crypto.Hash{crypto.SHA256}},
		{name: "multiple entries", hashes: []crypto.Hash{crypto.SHA256, crypto.SHA256}, wantError: true},
		{name: "old client", hashes: []crypto.Hash{crypto.SHA1}, issuing: true},
		{name: "new client with sha1", hashes: []crypto.Hash{crypto.SHA1}, wantError: true},
		{name: "different hash", hashes: []crypto.Hash{crypto.SHA384}, issuing: true, wantError: true},
		{name: "per entry extensions", hashes: []crypto.Hash{crypto.SHA256}, extensions: true, wantError: true},
		{name: "ignore inbound per entry extensions", hashes: []crypto.Hash{crypto.SHA256}, extensions: true, issuing: true},
		{name: "short requester nonce", hashes: []crypto.Hash{crypto.SHA256}, nonceLen: 16, wantError: true},
		{name: "short inbound nonce", hashes: []crypto.Hash{crypto.SHA256}, nonceLen: 16, issuing: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := &OCSPRequestMessage{singleRequestExtensions: tc.extensions, nonce: make([]byte, tc.nonceLen)}
			for _, hash := range tc.hashes {
				algorithm, err := signature.DigestAlgorithm(hash)
				if err != nil {
					t.Fatal(err)
				}
				request.ids = append(request.ids, certID{alg: algorithm})
			}

			err := validateOCSPProfileRequest(OCSPRFC9919, request, tc.issuing)
			if tc.wantError && !errors.Is(err, ErrPolicy) || !tc.wantError && err != nil {
				t.Fatalf("validateOCSPProfileRequest = %v, want policy error %v", err, tc.wantError)
			}
			var generalError error
			if !tc.issuing && tc.nonceLen > 0 && tc.nonceLen < minimumOCSPRequestNonceBytes {
				generalError = ErrPolicy
			}

			if err := validateOCSPProfileRequest(OCSPRFC6960, request, tc.issuing); !errors.Is(err, generalError) {
				t.Fatalf("general profile validation = %v, want %v", err, generalError)
			}
		})
	}
}

func TestOCSPLightweightResponderIdentifier(t *testing.T) {
	responder := testcert.New(t).Root
	byName, err := profileOCSPResponderID(OCSPRFC6960, responder)
	if err != nil || !bytes.Equal(byName, der.Ctx(1, responder.RawSubject)) {
		t.Fatalf("byName = %x, %v", byName, err)
	}

	byKey, err := profileOCSPResponderID(OCSPRFC9919, responder)
	if fips140.Enabled() {
		if byKey != nil || !errors.Is(err, ErrPolicy) {
			t.Fatalf("byKey under FIPS = %x, %v", byKey, err)
		}
		return
	}

	if err != nil {
		t.Fatal(err)
	}
	var id asn1.RawValue
	if err := der.Unmarshal(byKey, &id); err != nil || id.Tag != 2 {
		t.Fatalf("byKey identifier tag = %d, %v", id.Tag, err)
	}
	if match, err := responderMatches(t.Context(), id, responder); err != nil || !match {
		t.Fatalf("encoded byKey did not identify its responder: %v", err)
	}
}

func TestOCSPLightweightNoncePolicy(t *testing.T) {
	first := bytes.Repeat([]byte{1}, minimumOCSPRequestNonceBytes)
	second := bytes.Repeat([]byte{2}, minimumOCSPRequestNonceBytes)
	for _, tc := range []struct {
		name     string
		profile  OCSPProfile
		expected []byte
		actual   []byte
		require  bool
		want     error
	}{
		{name: "unsolicited nonce", profile: OCSPRFC9919, actual: first},
		{name: "matching nonce", profile: OCSPRFC9919, expected: first, actual: first, require: true},
		{name: "time fallback", profile: OCSPRFC9919, expected: first},
		{name: "known nonce support", profile: OCSPRFC9919, expected: first, require: true, want: ErrEvidence},
		{name: "nonce mismatch", profile: OCSPRFC9919, expected: first, actual: second, want: ErrEvidence},
		{name: "missing required nonce configuration", profile: OCSPRFC9919, require: true, want: ErrPolicy},
		{name: "general nonce match remains required", profile: OCSPRFC6960, expected: first, want: ErrEvidence},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := checkOCSPProfileNonce(tc.profile, tc.expected, tc.actual, tc.require); !errors.Is(got, tc.want) {
				t.Fatalf("checkOCSPProfileNonce = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestOCSPLightweightFreshness(t *testing.T) {
	// The RFC 9919 Appendix B.5 example was signed a day before thisUpdate.
	this := time.Date(2024, time.April, 3, 12, 37, 47, 0, time.UTC)
	next := this.Add(7 * 24 * time.Hour)
	produced := this.Add(-24 * time.Hour)
	for _, tc := range []struct {
		name   string
		at     time.Time
		next   time.Time
		skew   time.Duration
		maxAge time.Duration
		want   error
	}{
		{name: "inclusive start", at: this, next: next},
		{name: "inclusive expiry", at: next, next: next},
		{name: "not yet fresh", at: this.Add(-time.Second), next: next, skew: time.Minute, want: ErrUnavailable},
		{name: "missing nextUpdate", at: this, want: ErrUnavailable},
		{name: "invalid interval", at: this, next: this.Add(-time.Second), want: ErrUnavailable},
		{name: "expired", at: next.Add(time.Nanosecond), next: next, want: ErrOCSPExpired},
		{name: "within tolerance", at: next.Add(time.Minute), next: next, skew: time.Minute},
		{name: "beyond tolerance", at: next.Add(time.Minute + time.Nanosecond), next: next, skew: time.Minute, want: ErrOCSPExpired},
		{name: "explicit shorter lifetime", at: this.Add(2 * time.Hour), next: next, maxAge: time.Hour, want: ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := singleResponse{this: this, next: tc.next, status: OCSPGood}
			options := OCSPBatchVerifyOptions{Profile: OCSPRFC9919, OCSPOptions: OCSPOptions{ClockSkew: tc.skew, MaxAge: tc.maxAge}}
			err := validateOCSPProfileEntry(produced, tc.at, &entry, options)
			if !errors.Is(err, tc.want) || errors.Is(err, ErrOCSPExpired) != errors.Is(tc.want, ErrOCSPExpired) {
				t.Fatalf("validateOCSPProfileEntry = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestOCSPPublishedLightweightResponse(t *testing.T) {
	decode := func(encoded string) []byte {
		t.Helper()
		value, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}

	targets := []OCSPTarget{{CertificateDER: decode(rfc9919Certificate), IssuerDER: decode(rfc9919Issuer)}}
	requestDER := decode(rfc9919Request)
	created, err := CreateOCSPRequestMessage(t.Context(), targets, OCSPRequestOptions{})
	if err != nil || !bytes.Equal(created, requestDER) {
		t.Fatalf("generated request differs from RFC 9919 Appendix B.4: %x, %v", created, err)
	}

	request, err := ParseOCSPRequestMessage(requestDER)
	if err != nil {
		t.Fatal(err)
	}

	producedAt := time.Date(2024, time.April, 2, 12, 37, 47, 0, time.UTC)
	thisUpdate := producedAt.Add(24 * time.Hour)
	nextUpdate := thisUpdate.Add(7 * 24 * time.Hour)
	opts := OCSPBatchVerifyOptions{Profile: OCSPRFC9919}
	results, err := VerifyOCSPBatch(t.Context(), request, decode(rfc9919Response), targets, nextUpdate, opts)
	if fips140.Enabled() {
		if len(results) != 0 || !errors.Is(err, ErrPolicy) {
			t.Fatalf("RFC 9919 Appendix B.5 byKey under FIPS: %d results, %v", len(results), err)
		}
		return
	}
	if err != nil || len(results) != 1 {
		t.Fatalf("verify RFC 9919 Appendix B.5: %d results, %v", len(results), err)
	}

	report := results[0].Report()
	if report.Signature != Valid || report.Authorization != OCSPAuthorityDelegated || report.Status != OCSPGood ||
		!report.ProducedAt.Equal(producedAt) || !report.ThisUpdate.Equal(thisUpdate) || !report.NextUpdate.Equal(nextUpdate) {
		t.Fatalf("RFC 9919 Appendix B.5 report: %+v", report)
	}
}

// Published certificate, request and response vectors from RFC 9919 Appendix B.
const rfc9919Issuer = `MIICKDCCAYqgAwIBAgIBATAKBggqhkjOPQQDBDA4MQswCQYDVQQGEwJYWDEUMBIG
A1UECgwLQ2VydHMgJ3IgVXMxEzARBgNVBAMMCklzc3VpbmcgQ0EwHhcNMjQwNDAy
MTIzNzQ3WhcNMjUwNDAyMTIzNzQ3WjA4MQswCQYDVQQGEwJYWDEUMBIGA1UECgwL
Q2VydHMgJ3IgVXMxEzARBgNVBAMMCklzc3VpbmcgQ0EwgZswEAYHKoZIzj0CAQYF
K4EEACMDgYYABAHQ/XJXqEx0f1YldcBzhdvr8vUr6lgIPbgv3RUx2KrjzIdf8C/3
+i2iYNjrYtbS9dZJJ44yFzagYoy7swMItuYY2wD2KtIExkYDWbyBiriWG/Dw/A7F
quikKBc85W8A3psVfB5cgsZPVi/K3vxKTCj200LPPvYW/ILTO3KFySHyvzb92KNC
MEAwHQYDVR0OBBYEFI7CFAlgduqQOOk5rhttUsQXfZ++MA8GA1UdEwEB/wQFMAMB
Af8wDgYDVR0PAQH/BAQDAgIEMAoGCCqGSM49BAMEA4GLADCBhwJBbr/1SJiHCgXG
EJ7R+3er1LdWqrdZHgtCwyT7+wFBIJmVswEiom2LGh/oMuu5mD+u/+o1m07vmmZj
/+ipGp8TIwkCQgCoZ4bHte6XkFm7hUXascLN7vkv7qKwXyTsCvIDpEDTRCX8dUFe
73jGebitkumRHjVhlBJLo7n3FMJrFHNoeblMbw==`

const rfc9919Certificate = `MIIB2zCCATygAwIBAgIEAarwDTAKBggqhkjOPQQDBDA4MQswCQYDVQQGEwJYWDEU
MBIGA1UECgwLQ2VydHMgJ3IgVXMxEzARBgNVBAMMCklzc3VpbmcgQ0EwHhcNMjQw
NDAyMTIzNzQ3WhcNMjUwNDAyMTIzNzQ3WjAcMRowGAYDVQQDDBF4bi0tMThqNGQu
ZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABEIlSPiPt4L/teyjdERS
xyoeVY+9b3O+XkjpMjLMRcWxbEzRDEy41bihcTnpSILImSVymTQl9BQZq36QpCpJ
QnKjUDBOMB0GA1UdDgQWBBRbcKeYF/ef9jfS9+PcRGwhCde71DAfBgNVHSMEGDAW
gBSOwhQJYHbqkDjpOa4bbVLEF32fvjAMBgNVHRMBAf8EAjAAMAoGCCqGSM49BAME
A4GMADCBiAJCAIot8SYNFkScrcsY5T81HSmNzhP/0GC87N3WI849CN0qmNa0nMXW
8HnDKGR5nv/D9x+T8uLMBlpFUWmHQmXAJPN8AkIBW8A0XsiyPJyZfaZieODmtnoI
obZP+eTLNWkGUFL6uCtLtQmYtrXpLAJfvkE6WYVqCUl495Kx9l6M9TBLK5X6V3w=`

const rfc9919Request = `MGEwXzBdMFswWTANBglghkgBZQMEAgEFAAQgOplGd1aAc6cHv95QGGNF5M1hNNsI
Xrqh0QQl8DtvCOoEIEdKbKMB8j3J9/cHhwThx/X8lucWdfbtiC56tlw/WEVDAgQB
qvAN`

const rfc9919Response = `MIIDnwoBAKCCA5gwggOUBgkrBgEFBQcwAQEEggOFMIIDgTCBsKIWBBQK46D+ndQl
dpi163Lrygznvz318RgPMjAyNDA0MDIxMjM3NDdaMIGEMIGBMFkwDQYJYIZIAWUD
BAIBBQAEIDqZRndWgHOnB7/eUBhjReTNYTTbCF66odEEJfA7bwjqBCBHSmyjAfI9
yff3B4cE4cf1/JbnFnX27YguerZcP1hFQwIEAarwDYAAGA8yMDI0MDQwMzEyMzc0
N1qgERgPMjAyNDA0MTAxMjM3NDdaMAoGCCqGSM49BAMDA2kAMGYCMQDRmVmiIb4D
m9yEXiv2XtoeQi6ftpjLmlBqqRIi+3htfF/OyjdHnFuh38cQKYqqrWYCMQDKiPct
Vu7SQs587d2ZBEHQH20j5AFiGGsbI1b3+C9ZK6NIzgD6DnWlDwpSfilEarOgggJT
MIICTzCCAkswggGuoAMCAQICAQEwCgYIKoZIzj0EAwQwODELMAkGA1UEBhMCWFgx
FDASBgNVBAoMC0NlcnRzICdyIFVzMRMwEQYDVQQDDApJc3N1aW5nIENBMB4XDTI0
MDQwMjEyMzc0N1oXDTI1MDQwMjEyMzc0N1owPDELMAkGA1UEBhMCWFgxFDASBgNV
BAoMC0NlcnRzICdyIFVzMRcwFQYDVQQDDA5PQ1NQIFJlc3BvbmRlcjB2MBAGByqG
SM49AgEGBSuBBAAiA2IABFsJAbiFIyluuRnVD/oanLN0vE1AlYYoK/7KEbHZWtu1
RzSvVwv4K3IozyJrz0wl3bz+Oxo605Qw7/dj4daNLhUdkXILd5W1jaazRjlhOo+5
tajaSMZ0cRf5kZ6EJPN+yKOBhzCBhDAdBgNVHQ4EFgQUCuOg/p3UJXaYtety68oM
57899fEwHwYDVR0jBBgwFoAUjsIUCWB26pA46TmuG21SxBd9n74wDAYDVR0TAQH/
BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwkwDwYJKwYB
BQUHMAEFBAIFADAKBggqhkjOPQQDBAOBigAwgYYCQRQqjNYKbGXHdGXfEVvB//i+
DiG02hraU9kGNKXeiQcPdZRajQsY/hdZPVyaykkAFVQGv29yWmTrEax+r4oZTtzG
AkFJCwtJpi7m00Qx9r/ugNWsnCFSiKUdxuvj7mg9lJtz0hexRJZKFODWJG5dUh//
Bc2w8vywgYYoduXu4QLcoP17CA==`

func TestOCSPOutOfBandResponderCertificate(t *testing.T) {
	chain := testcert.New(t)
	at := testcert.Now()
	targets := []OCSPTarget{{CertificateDER: chain.Leaf.Raw, IssuerDER: chain.Root.Raw}}
	raw, err := CreateOCSPRequestMessage(t.Context(), targets, OCSPRequestOptions{})
	if err != nil {
		t.Fatal(err)
	}

	request, err := ParseOCSPRequestMessage(raw)
	if err != nil {
		t.Fatal(err)
	}

	entry, err := encodeOCSPResponseEntry(request.ids[0], OCSPResponseTemplate{
		Status: OCSPGood, ProducedAt: at, ThisUpdate: at.Add(-time.Minute), NextUpdate: at.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name        string
		certificate *x509.Certificate
		signer      crypto.Signer
		profile     OCSPProfile
		want        error
	}{
		{"general with authorized signer", chain.Responder, chain.ResponderKey, OCSPRFC6960, nil},
		{"general with unauthorized signer", chain.Leaf, chain.LeafKey, OCSPRFC6960, ErrEvidence},
		{"lightweight requires embedding", chain.Responder, chain.ResponderKey, OCSPRFC9919, ErrEvidence},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.profile == OCSPRFC9919 && fips140.Enabled() {
				t.Skip("RFC 9919 byKey uses an RFC 6960 SHA-1 identifier")
			}

			parts, err := signOCSPResponse(t.Context(), [][]byte{entry}, nil, test.certificate, test.signer, false,
				OCSPBatchResponseOptions{Profile: test.profile, ProducedAt: at})
			if err != nil {
				t.Fatal(err)
			}

			results, err := VerifyOCSPBatch(t.Context(), request, bytes.Join(parts, nil), targets, at,
				OCSPBatchVerifyOptions{Profile: test.profile, ExpectedResponderCertificateDER: test.certificate.Raw})
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}

			if test.want == nil && (len(results) != 1 || results[0].Report().Authorization != OCSPAuthorityDelegated) ||
				test.want != nil && results != nil {
				t.Fatalf("authorization result: %v, %v", results, err)
			}
		})
	}
}
