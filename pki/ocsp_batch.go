package pki

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"io"
	"time"

	"github.com/skarm/xmlsec/evidence"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/signature"
)

// OCSPResponseError is an unsigned OCSPResponseStatus defined by RFC 6960.
// It describes a protocol failure, never an authenticated certificate status.
type OCSPResponseError uint8

const (
	OCSPMalformedRequest OCSPResponseError = 1
	OCSPInternalError    OCSPResponseError = 2
	OCSPTryLater         OCSPResponseError = 3
	OCSPSigRequired      OCSPResponseError = 5
	OCSPUnauthorized     OCSPResponseError = 6
)

// Error returns the protocol status.
func (s OCSPResponseError) Error() string { return fmt.Sprintf("OCSP response status %d", uint8(s)) }

// Is classifies unsigned protocol failures as unavailable evidence.
func (s OCSPResponseError) Is(target error) bool {
	return target == ErrUnavailable && validOCSPResponseError(s)
}

func validOCSPResponseError(s OCSPResponseError) bool {
	return s >= OCSPMalformedRequest && s <= OCSPUnauthorized && s != 4
}

// MarshalOCSPError encodes a failure status without responseBytes.
func MarshalOCSPError(status OCSPResponseError) ([]byte, error) {
	if !validOCSPResponseError(status) {
		return nil, ErrPolicy
	}

	encoded, err := asn1.Marshal(asn1.Enumerated(status))
	if err != nil {
		return nil, err
	}

	return der.Seq(encoded), nil
}

// ValidateOCSPRequestProfile checks a parsed request for the selected responder
// profile. The application's request authorization policy is a separate step.
func ValidateOCSPRequestProfile(profile OCSPProfile, request *OCSPRequestMessage) error {
	return validateOCSPProfileRequest(profile, request, true)
}

// ValidateOCSPClientRequestProfile checks a request before a client sends it
// using the selected OCSP profile. It does not authenticate the requestor.
func ValidateOCSPClientRequestProfile(profile OCSPProfile, request *OCSPRequestMessage) error {
	return validateOCSPProfileRequest(profile, request, false)
}

// ValidateOCSPClientTargets binds every target and issuer to the corresponding
// request entry before transport. Callers establish issuer trust separately.
func ValidateOCSPClientTargets(ctx context.Context, request *OCSPRequestMessage, targets []OCSPTarget) error {
	if ctx == nil || request == nil || len(targets) == 0 || len(targets) != len(request.ids) {
		return ErrPolicy
	}

	if err := checkOCSPTargetSizes(len(targets), func(i int) OCSPTarget { return targets[i] }); err != nil {
		return err
	}

	for i, target := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}

		if _, _, err := matchOCSPTarget(ctx, request.ids[i], target); err != nil {
			return err
		}
	}

	return ctx.Err()
}

// OCSPResponseEntry is the explicitly supplied certificate status and validity
// interval for one CertID in the original OCSPRequestMessage.
type OCSPResponseEntry struct {
	// InvalidityDate is the optional CRL entry date for a revoked certificate.
	InvalidityDate time.Time `json:"invalidity_date,omitzero"`
	// ArchiveCutoff is the optional retention boundary for this certificate.
	ArchiveCutoff    time.Time `json:"archive_cutoff,omitzero"`
	CRLReference     *OCSPCRLReference
	Target           OCSPTarget
	Status           OCSPStatus
	ThisUpdate       time.Time
	NextUpdate       time.Time
	RevokedAt        time.Time
	RevocationReason int
}

// OCSPBatchResponseOptions selects the response profile, signature and issuance
// time. The zero profile selects RFC 6960. Hash defaults to SHA-256.
type OCSPBatchResponseOptions struct {
	ProducedAt time.Time
	// ResponderCRLs supplies offline revocation evidence for a delegated
	// signing certificate without id-pkix-ocsp-nocheck.
	ResponderCRLs   [][]byte
	Hash            crypto.Hash
	ExtendedRevoked bool
	Profile         OCSPProfile
	RSAPSS          bool
	// OmitNonce selects a responder that does not use a request nonce.
	OmitNonce bool
}

// CreateOCSPBatchResponse encodes matched entries in request order. The caller
// supplies fresh authoritative status data and authorizes any signed request
// before invoking this operation.
func CreateOCSPBatchResponse(ctx context.Context, request *OCSPRequestMessage, entries []OCSPResponseEntry, responderDER []byte, signer crypto.Signer, options OCSPBatchResponseOptions) ([]byte, error) {
	var output bytes.Buffer
	if _, err := WriteOCSPBatchResponse(ctx, &output, request, entries, responderDER, signer, options); err != nil {
		return nil, err
	}

	return output.Bytes(), nil
}

// WriteOCSPBatchResponse verifies the responder's authorization for every
// issuer and signs the entire response before writing to dst.
func WriteOCSPBatchResponse(ctx context.Context, dst io.Writer, request *OCSPRequestMessage, entries []OCSPResponseEntry, responderDER []byte, signer crypto.Signer, options OCSPBatchResponseOptions) (int64, error) {
	if ctx == nil || nilcheck.IsNil(dst) {
		return 0, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return 0, err
	}

	if err := validateOCSPProfileRequest(options.Profile, request, true); err != nil {
		return 0, err
	}

	if len(entries) == 0 || len(entries) != len(request.ids) || options.ProducedAt.IsZero() {
		return 0, ErrPolicy
	}

	if err := checkOCSPTargetSizes(len(entries), func(i int) OCSPTarget { return entries[i].Target }); err != nil {
		return 0, err
	}

	checks, err := normalizeOCSP(OCSPOptions{ResponderCRLs: options.ResponderCRLs})
	if err != nil {
		return 0, err
	}

	responder, err := parseCertificate(responderDER)
	if err != nil {
		return 0, err
	}

	if err := signature.MatchCertificate(signer, responder); err != nil {
		return 0, err
	}

	revocation := &ocspResponderEvidence{raw: checks.ResponderCRLs}
	authorizedIssuers := make(map[[sha256.Size]byte]bool)
	encoded := make([][]byte, 0, len(entries))
	embedResponder := false

	for i, entry := range entries {
		_, issuer, err := matchOCSPTarget(ctx, request.ids[i], entry.Target)
		if err != nil {
			return 0, err
		}

		issuerID := sha256.Sum256(issuer.Raw)
		if !authorizedIssuers[issuerID] {
			if _, err := authorizeResponder(ctx, responder, issuer, options.ProducedAt, options.ProducedAt, revocation); err != nil {
				return 0, err
			}

			authorizedIssuers[issuerID] = true
			embedResponder = embedResponder || !bytes.Equal(responder.Raw, issuer.Raw)
		}

		if !ocspIssuanceTimesValid(options.ProducedAt, entry.ThisUpdate, entry.NextUpdate, options.Profile) {
			return 0, ErrPolicy
		}

		value, err := encodeOCSPResponseEntry(request.ids[i], OCSPResponseTemplate{
			InvalidityDate: entry.InvalidityDate, ArchiveCutoff: entry.ArchiveCutoff, CRLReference: entry.CRLReference, ExtendedRevoked: options.ExtendedRevoked, Status: entry.Status, ProducedAt: options.ProducedAt, ThisUpdate: entry.ThisUpdate,
			NextUpdate: entry.NextUpdate, RevokedAt: entry.RevokedAt, RevocationReason: entry.RevocationReason,
		})
		if err != nil {
			return 0, err
		}

		encoded = append(encoded, value)
	}

	nonce := request.nonce
	if options.OmitNonce {
		nonce = nil
	}

	request.negotiation.selectSignature(responder, &options)

	parts, err := signOCSPResponse(ctx, encoded, nonce, responder, signer, embedResponder, options)
	if err != nil {
		return 0, err
	}

	size, err := ocspResponseSize(parts)
	if err != nil {
		return 0, err
	}

	return writeOCSPResponse(ctx, dst, parts, size)
}

func ocspIssuanceTimesValid(produced, this, next time.Time, profile OCSPProfile) bool {
	if produced.IsZero() || this.IsZero() {
		return false
	}

	if profile == OCSPRFC9919 {
		return next.After(this) && !produced.After(next)
	}

	return !produced.Before(this) && (next.IsZero() || next.After(this) && !produced.After(next))
}

// OCSPBatchVerifyOptions binds verification to the original request and profile.
// In RFC 9919 mode, RequireNonce selects a responder known to support nonces.
// The request supplies the expected nonce. A separately specified ExpectedNonce
// must match it.
type OCSPBatchVerifyOptions struct {
	Profile      OCSPProfile
	RequireNonce bool
	// ExpectedResponderCertificateDER restricts the signer to this exact
	// certificate when the requester has an intended responder identity.
	// This restriction grants no authority by itself.
	ExpectedResponderCertificateDER []byte
	OCSPOptions
}

// ValidateOCSPBatchVerifyOptions checks local verification policy before an
// OCSP client sends a request. Per-request constraints are checked separately.
func ValidateOCSPBatchVerifyOptions(options OCSPBatchVerifyOptions) error {
	_, _, err := normalizeOCSPBatchOptions(options)
	return err
}

// VerifyOCSPBatch authenticates and checks the freshness of every requested
// status. Targets are supplied in the request's order with already trusted
// issuers. Callers must inspect each result's status before accepting its
// certificate. A failure returns no results, including when a requested CertID
// is missing or ambiguous.
func VerifyOCSPBatch(ctx context.Context, request *OCSPRequestMessage, response []byte, targets []OCSPTarget, at time.Time, options OCSPBatchVerifyOptions) ([]*OCSPResult, error) {
	if ctx == nil || at.IsZero() {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := validateOCSPProfileRequest(options.Profile, request, false); err != nil {
		return nil, err
	}

	if len(targets) != len(request.ids) || len(options.ExpectedNonce) > 0 && !bytes.Equal(options.ExpectedNonce, request.nonce) {
		return nil, ErrPolicy
	}

	batch, err := prepareOCSPBatchVerification(ctx, request, response, targets, at, options)
	if err != nil {
		return nil, err
	}

	results := make([]*OCSPResult, 0, len(targets))
	for i, target := range targets {
		result, err := batch.verifyTarget(ctx, request.ids[i], target)
		if err != nil {
			return nil, err
		}

		results = append(results, result)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return results, nil
}

type batchOCSPVerification struct {
	at            time.Time
	options       OCSPBatchVerifyOptions
	normalized    OCSPOptions
	response      []byte
	parsed        parsedOCSP
	source        *ocspSource
	authorization *ocspResponderEvidence
	expected      *x509.Certificate
	responders    map[[sha256.Size]byte]authenticatedOCSPResponder
}

type authenticatedOCSPResponder struct {
	certificate  *x509.Certificate
	der          []byte
	dependencies []*VerifiedEvidence
	report       OCSPReport
}

func normalizeOCSPBatchOptions(options OCSPBatchVerifyOptions) (OCSPOptions, *x509.Certificate, error) {
	if options.Profile != OCSPRFC6960 && options.Profile != OCSPRFC9919 {
		return OCSPOptions{}, nil, ErrPolicy
	}

	normalized, err := normalizeOCSP(options.OCSPOptions)
	if err != nil {
		return OCSPOptions{}, nil, err
	}

	if len(options.ExpectedResponderCertificateDER) == 0 {
		return normalized, nil, nil
	}

	expected, err := parseCertificate(options.ExpectedResponderCertificateDER)
	if err != nil {
		return OCSPOptions{}, nil, fmt.Errorf("%w: intended OCSP responder: %w", ErrPolicy, err)
	}

	return normalized, expected, nil
}

func prepareOCSPBatchVerification(ctx context.Context, request *OCSPRequestMessage, response []byte, targets []OCSPTarget, at time.Time, options OCSPBatchVerifyOptions) (*batchOCSPVerification, error) {
	normalized, expected, err := normalizeOCSPBatchOptions(options)
	if err != nil {
		return nil, err
	}

	if len(response) > normalized.MaxBytes {
		return nil, ErrEvidence
	}

	response = bytes.Clone(response)

	parsed, err := parseOCSP(response, normalized.MaxBytes)
	if err != nil {
		return nil, err
	}

	if err := checkOCSPProfileNonce(options.Profile, request.nonce, parsed.nonce, options.RequireNonce); err != nil {
		return nil, err
	}

	source, authorization, err := batchOCSPEvidence(ctx, targets, response, normalized)
	if err != nil {
		return nil, err
	}

	return &batchOCSPVerification{
		at: at, options: options, normalized: normalized, response: response, parsed: parsed, source: source,
		authorization: authorization, expected: expected, responders: make(map[[sha256.Size]byte]authenticatedOCSPResponder),
	}, nil
}

func (b *batchOCSPVerification) verifyTarget(ctx context.Context, requested certID, target OCSPTarget) (*OCSPResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	certificate, issuer, err := matchOCSPTarget(ctx, requested, target)
	if err != nil {
		return nil, err
	}

	entry, err := matchingRequestedOCSPEntry(b.parsed.entries, requested)
	if err != nil {
		return nil, err
	}

	verification := ocspVerification{
		authorization: b.authorization, source: b.source, response: b.response, parsed: b.parsed,
		certificate: certificate, issuer: issuer, expectedResponder: b.expected,
	}

	responder, err := b.findResponder(ctx, &verification)
	if err != nil {
		return nil, err
	}

	verification.responder = responder.certificate
	verification.dependencies = responder.dependencies

	if err := b.validateEntry(entry); err != nil {
		return nil, err
	}

	report := responder.report
	recordAuthenticatedOCSPEntry(&report, &verification, entry, b.at)

	return &OCSPResult{response: b.response, responder: responder.der, report: report}, nil
}

func (b *batchOCSPVerification) findResponder(ctx context.Context, verification *ocspVerification) (authenticatedOCSPResponder, error) {
	issuerID := sha256.Sum256(verification.issuer.Raw)
	if responder, cached := b.responders[issuerID]; cached {
		return responder, nil
	}

	report, err := authenticateOCSPResponder(ctx, verification, b.at, b.normalized)
	if err != nil {
		return authenticatedOCSPResponder{}, err
	}

	if b.options.Profile == OCSPRFC9919 && report.Delegated && !containsOCSPCertificate(b.parsed.certs, verification.responder) {
		return authenticatedOCSPResponder{}, fmt.Errorf("%w: delegated OCSP signer was not included", ErrEvidence)
	}

	responder := authenticatedOCSPResponder{
		certificate:  verification.responder,
		der:          bytes.Clone(verification.responder.Raw),
		dependencies: verification.dependencies,
		report:       report,
	}
	b.responders[issuerID] = responder

	return responder, nil
}

func (b *batchOCSPVerification) validateEntry(entry *singleResponse) error {
	if entry.status == OCSPRevoked && entry.revoked.After(b.parsed.produced.Add(b.normalized.ClockSkew)) {
		return ErrEvidence
	}

	if b.options.Profile == OCSPRFC9919 {
		return validateOCSPProfileEntry(b.parsed.produced, b.at, entry, b.options)
	}

	return validateOCSPFreshness(b.parsed.produced, b.at, entry, b.normalized)
}

func matchOCSPTarget(ctx context.Context, id certID, target OCSPTarget) (*x509.Certificate, *x509.Certificate, error) {
	certificate, err := parseBorrowedCertificate(target.CertificateDER)
	if err != nil {
		return nil, nil, err
	}

	issuer, err := parseBorrowedCertificate(target.IssuerDER)
	if err != nil {
		return nil, nil, err
	}

	if err := allowedPublicKey(issuer.PublicKey); err != nil {
		return nil, nil, err
	}

	hash, err := signature.Hash(id.alg, true)
	if err != nil {
		return nil, nil, err
	}

	actual, err := makeCertID(ctx, certificate, issuer, hash)
	if err != nil {
		return nil, nil, err
	}

	if !sameCertID(id, actual) {
		return nil, nil, fmt.Errorf("%w: OCSP target differs from requested CertID", ErrCertificate)
	}

	return certificate, issuer, nil
}

func matchingRequestedOCSPEntry(entries []singleResponse, requested certID) (*singleResponse, error) {
	var match *singleResponse

	for i := range entries {
		if !sameCertID(entries[i].id, requested) {
			continue
		}

		if match != nil {
			return nil, fmt.Errorf("%w: duplicate requested CertID in OCSP response", ErrEvidence)
		}

		match = &entries[i]
	}

	if match == nil {
		return nil, fmt.Errorf("%w: requested CertID missing from OCSP response", ErrEvidence)
	}

	return match, nil
}

func batchOCSPEvidence(ctx context.Context, targets []OCSPTarget, response []byte, o OCSPOptions) (*ocspSource, *ocspResponderEvidence, error) {
	input := Evidence{CRLs: o.ResponderCRLs, OCSPResponses: [][]byte{response}, Sources: o.Sources}

	if err := checkOCSPTargetSizes(len(targets), func(i int) OCSPTarget { return targets[i] }); err != nil {
		return nil, nil, err
	}

	for _, target := range targets {
		input.Intermediates = append(input.Intermediates, target.CertificateDER, target.IssuerDER)
	}

	verifier := Verifier{maxBytes: defaultMaxEvidenceBytes, ocspOptions: o}

	sources, err := verifier.validatedSources(ctx, targets[0].CertificateDER, input)
	if err != nil {
		return nil, nil, err
	}

	return &ocspSource{owned: response, sources: sources[evidenceBinding{kind: evidence.OCSP, hash: sha256.Sum256(response)}]},
		&ocspResponderEvidence{raw: o.ResponderCRLs, sources: sources}, nil
}

func containsOCSPCertificate(certs []*x509.Certificate, want *x509.Certificate) bool {
	for _, candidate := range certs {
		if bytes.Equal(candidate.Raw, want.Raw) {
			return true
		}
	}

	return false
}

func checkOCSPTargetSizes(count int, target func(int) OCSPTarget) error {
	remaining := defaultMaxEvidenceBytes

	for i := range count {
		value := target(i)
		for _, raw := range [][]byte{value.CertificateDER, value.IssuerDER} {
			if len(raw) > certificateDERBytes {
				return ErrEvidence
			}

			if len(raw) > remaining {
				return ErrLimit
			}

			remaining -= len(raw)
		}
	}

	return nil
}
