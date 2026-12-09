package pki_test

import (
	"bytes"
	"crypto"
	"crypto/fips140"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
)

func TestOCSPBatchAuthenticationAndMatching(t *testing.T) {
	chain := testcert.New(t)
	at := testcert.Now()
	targets := []pki.OCSPTarget{
		{CertificateDER: chain.Leaf.Raw, IssuerDER: chain.Root.Raw},
		{CertificateDER: chain.TSA.Raw, IssuerDER: chain.Root.Raw},
	}
	nonce := bytes.Repeat([]byte{0x5a}, 32)
	options := pki.OCSPRequestOptions{Hash: crypto.SHA256, Nonce: nonce, Signer: chain.LeafKey, SignerCertificateDER: chain.Leaf.Raw}
	request := newOCSPBatchRequest(t, targets, options)
	if err := request.VerifySignature(t.Context(), chain.Leaf.Raw); err != nil {
		t.Fatal(err)
	}

	entries := []pki.OCSPResponseEntry{
		{Target: targets[0], Status: pki.OCSPGood, ThisUpdate: at.Add(-time.Minute), NextUpdate: at.Add(time.Hour)},
		{Target: targets[1], Status: pki.OCSPRevoked, ThisUpdate: at.Add(-time.Minute), NextUpdate: at.Add(time.Hour), RevokedAt: at.Add(-time.Hour), RevocationReason: 1},
	}
	issuance := pki.OCSPBatchResponseOptions{ProducedAt: at}
	var encoded bytes.Buffer
	size, err := pki.WriteOCSPBatchResponse(t.Context(), &encoded, request, entries, chain.Responder.Raw, chain.ResponderKey, issuance)
	if err != nil || size != int64(encoded.Len()) {
		t.Fatalf("write returned %d bytes, buffer has %d, error %v", size, encoded.Len(), err)
	}

	results, err := pki.VerifyOCSPBatch(t.Context(), request, encoded.Bytes(), targets, at, pki.OCSPBatchVerifyOptions{})
	if err != nil || len(results) != len(entries) {
		t.Fatalf("verify returned %d results, error %v", len(results), err)
	}

	for i, result := range results {
		report := result.Report()
		if report.Signature != pki.Valid || report.Status != entries[i].Status || report.Authorization != pki.OCSPAuthorityDelegated ||
			!report.RevokedAt.Equal(entries[i].RevokedAt) || report.RevocationReason != entries[i].RevocationReason ||
			len(result.Evidence()) == 0 || !bytes.Equal(result.ResponderDER(), chain.Responder.Raw) {
			t.Fatalf("result %d: %+v", i, report)
		}
		ownedDER := result.DER()
		ownedDER[0] = 0
		if !bytes.Equal(result.DER(), encoded.Bytes()) {
			t.Fatal("returned response aliases authenticated evidence")
		}
	}

	expected := pki.OCSPBatchVerifyOptions{ExpectedResponderCertificateDER: chain.Responder.Raw}
	if results, err := pki.VerifyOCSPBatch(t.Context(), request, encoded.Bytes(), targets, at, expected); err != nil || len(results) != len(targets) {
		t.Fatalf("intended responder: %v, %v", results, err)
	}

	expected.ExpectedResponderCertificateDER = chain.Root.Raw
	if results, err := pki.VerifyOCSPBatch(t.Context(), request, encoded.Bytes(), targets, at, expected); results != nil || !errors.Is(err, pki.ErrEvidence) {
		t.Fatalf("different authorized signer matched the intended identity: %v, %v", results, err)
	}

	wrongNonce := newOCSPBatchRequest(t, targets, pki.OCSPRequestOptions{Nonce: bytes.Repeat([]byte{0xaa}, 32)})
	wrongHash := newOCSPBatchRequest(t, targets, pki.OCSPRequestOptions{Hash: crypto.SHA384, Nonce: nonce})
	extra := append([]pki.OCSPTarget(nil), targets...)
	extra = append(extra, pki.OCSPTarget{CertificateDER: chain.Responder.Raw, IssuerDER: chain.Root.Raw})
	missing := newOCSPBatchRequest(t, extra, pki.OCSPRequestOptions{Nonce: nonce})
	for _, test := range []struct {
		name    string
		request *pki.OCSPRequestMessage
		targets []pki.OCSPTarget
		want    error
	}{
		{"wrong nonce", wrongNonce, targets, pki.ErrEvidence},
		{"wrong CertID digest", wrongHash, targets, pki.ErrEvidence},
		{"missing CertID", missing, extra, pki.ErrEvidence},
		{"reordered target", request, []pki.OCSPTarget{targets[1], targets[0]}, pki.ErrCertificate},
	} {
		t.Run(test.name, func(t *testing.T) {
			results, err := pki.VerifyOCSPBatch(t.Context(), test.request, encoded.Bytes(), test.targets, at, pki.OCSPBatchVerifyOptions{})
			if results != nil || !errors.Is(err, test.want) {
				t.Fatalf("got %v, %v, want no results and %v", results, err, test.want)
			}
		})
	}

	if result, _, err := pki.VerifyOCSP(t.Context(), encoded.Bytes(), targets[1].CertificateDER, targets[1].IssuerDER, at, pki.OCSPOptions{}); result != nil || !errors.Is(err, pki.ErrRevoked) {
		t.Fatalf("single certificate verdict changed: result %v, error %v", result, err)
	}

	var rejected bytes.Buffer
	if n, err := pki.WriteOCSPBatchResponse(t.Context(), &rejected, request, entries, chain.Leaf.Raw, chain.LeafKey, issuance); n != 0 || rejected.Len() != 0 || !errors.Is(err, pki.ErrEvidence) {
		t.Fatalf("unauthorized responder wrote %d bytes, error %v", n, err)
	}

	if n, err := pki.WriteOCSPBatchResponse(t.Context(), io.Discard, request, entries[:1], chain.Root.Raw, chain.RootKey, issuance); n != 0 || !errors.Is(err, pki.ErrPolicy) {
		t.Fatalf("incomplete issuance wrote %d bytes, error %v", n, err)
	}
}

func TestOCSPBatchLightweightTimeAndNonce(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("RFC 9919 byKey uses an RFC 6960 SHA-1 identifier")
	}

	chain := testcert.New(t)
	at := testcert.Now()
	target := pki.OCSPTarget{CertificateDER: chain.Leaf.Raw, IssuerDER: chain.Root.Raw}
	nonce := bytes.Repeat([]byte{0x7f}, 32)
	request := newOCSPBatchRequest(t, []pki.OCSPTarget{target}, pki.OCSPRequestOptions{Nonce: nonce})
	entry := pki.OCSPResponseEntry{Target: target, Status: pki.OCSPUnknown, ThisUpdate: at, NextUpdate: at.Add(48 * time.Hour)}
	issuance := pki.OCSPBatchResponseOptions{Profile: pki.OCSPRFC9919, ProducedAt: at.Add(-time.Hour), OmitNonce: true}

	raw, err := pki.CreateOCSPBatchResponse(t.Context(), request, []pki.OCSPResponseEntry{entry}, chain.Root.Raw, chain.RootKey, issuance)
	if err != nil {
		t.Fatal(err)
	}

	options := pki.OCSPBatchVerifyOptions{Profile: pki.OCSPRFC9919}
	results, err := pki.VerifyOCSPBatch(t.Context(), request, raw, []pki.OCSPTarget{target}, entry.NextUpdate, options)
	if err != nil || len(results) != 1 || results[0].Report().Status != pki.OCSPUnknown {
		t.Fatalf("authenticated unknown at nextUpdate: %v, %v", results, err)
	}

	if got, err := pki.VerifyOCSPBatch(t.Context(), request, raw, []pki.OCSPTarget{target}, entry.NextUpdate.Add(time.Nanosecond), options); got != nil || !errors.Is(err, pki.ErrOCSPExpired) {
		t.Fatalf("expired response: got %v, %v", got, err)
	}

	options.RequireNonce = true
	if got, err := pki.VerifyOCSPBatch(t.Context(), request, raw, []pki.OCSPTarget{target}, at, options); got != nil || !errors.Is(err, pki.ErrEvidence) {
		t.Fatalf("missing required nonce: got %v, %v", got, err)
	}

	entry.NextUpdate = time.Time{}
	if raw, err := pki.CreateOCSPBatchResponse(t.Context(), request, []pki.OCSPResponseEntry{entry}, chain.Root.Raw, chain.RootKey, issuance); raw != nil || !errors.Is(err, pki.ErrPolicy) {
		t.Fatalf("missing nextUpdate: got %x, %v", raw, err)
	}
}

func TestOCSPUnsignedProtocolError(t *testing.T) {
	chain := testcert.New(t)
	target := pki.OCSPTarget{CertificateDER: chain.Leaf.Raw, IssuerDER: chain.Root.Raw}
	request := newOCSPBatchRequest(t, []pki.OCSPTarget{target}, pki.OCSPRequestOptions{})

	for _, status := range []pki.OCSPResponseError{pki.OCSPMalformedRequest, pki.OCSPInternalError, pki.OCSPTryLater, pki.OCSPSigRequired, pki.OCSPUnauthorized} {
		raw, err := pki.MarshalOCSPError(status)
		if err != nil || len(raw) != 5 || raw[4] != byte(status) {
			t.Fatalf("encode status %d: %x, %v", uint8(status), raw, err)
		}

		results, err := pki.VerifyOCSPBatch(t.Context(), request, raw, []pki.OCSPTarget{target}, testcert.Now(), pki.OCSPBatchVerifyOptions{})
		var returned pki.OCSPResponseError
		if results != nil || !errors.As(err, &returned) || returned != status || !errors.Is(err, pki.ErrUnavailable) {
			t.Fatalf("round-trip status %d: %v, %v", uint8(status), results, err)
		}
	}

	for _, invalid := range []pki.OCSPResponseError{0, 4, 7} {
		if raw, err := pki.MarshalOCSPError(invalid); raw != nil || !errors.Is(err, pki.ErrPolicy) {
			t.Fatalf("invalid status %d: %x, %v", uint8(invalid), raw, err)
		}
	}
}

func newOCSPBatchRequest(t *testing.T, targets []pki.OCSPTarget, options pki.OCSPRequestOptions) *pki.OCSPRequestMessage {
	t.Helper()

	raw, err := pki.CreateOCSPRequestMessage(t.Context(), targets, options)
	if err != nil {
		t.Fatal(err)
	}

	request, err := pki.ParseOCSPRequestMessage(raw)
	if err != nil {
		t.Fatal(err)
	}

	return request
}
