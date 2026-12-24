package timestamp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/x509cert"
	"github.com/skarm/xmlsec/internal/x509name"
)

// TSAConfig supplies the signing credential, trusted time and durable serial
// allocation for an RFC 3161 service. Hooks and the signer must support
// concurrent use and honor the context when they perform blocking operations.
type TSAConfig struct {
	Signer crypto.Signer
	// Clock provides trusted generation time. Returning an error or invalid
	// time causes timeNotAvailable. There is no system-clock fallback.
	Clock func(context.Context) (time.Time, error)
	// AuthorityClock selects a pinned, independently signed time source
	// instead of Clock. It requires a positive Accuracy up to ten minutes.
	AuthorityClock *AuthorityClock
	// NextSerial durably reserves and returns an owned, positive serial of at
	// most 160 bits, unique for the TSA across processes, restarts and key
	// rotation. A reservation is consumed even if no token is sent.
	NextSerial func(context.Context) (*big.Int, error)
	// Accuracy optionally reports the maximum clock uncertainty in whole
	// microseconds, at most 24 hours.
	Accuracy *time.Duration
	// OnError optionally observes operational clock, allocator and signing
	// errors. Backend details are never included in the DER response.
	OnError func(context.Context, error)
	// CertificateDER must contain digitalSignature key usage and a critical,
	// timeStamping-only extended key usage.
	CertificateDER []byte
	// DefaultPolicy applies when the request lacks a policy. AdditionalPolicies
	// are accepted only when the request specifies their exact OID.
	DefaultPolicy      asn1.ObjectIdentifier
	AdditionalPolicies []asn1.ObjectIdentifier
	// AllowedImprintHashes limits request hashes. Empty allows SHA-256,
	// SHA-384 and SHA-512. Hash and RSAPSS select the CMS signing algorithm.
	AllowedImprintHashes []crypto.Hash
	// ExtraCertificates supplies additional path candidates when certReq is set.
	ExtraCertificates [][]byte
	Hash              crypto.Hash
	// MaxRequestBytes and MaxResponseBytes default to their hard ceilings
	// of 64 KiB and 16 MiB, respectively.
	MaxRequestBytes  int
	MaxResponseBytes int
	// DedicatedSigningKey attests that the key was generated and is used only
	// for time-stamping. The application must keep this property across deployments.
	DedicatedSigningKey bool
	RSAPSS              bool
}

// TSA issues RFC 3161 responses. It is also an HTTP handler for an
// application-owned route and server. Construct it with [NewTSA].
type TSA struct {
	signer           crypto.Signer
	cert             *x509.Certificate
	clock            func(context.Context, *big.Int, *Request) (time.Time, error)
	nextSerial       func(context.Context) (*big.Int, error)
	onError          func(context.Context, error)
	issueOptions     IssueOptions
	policies         map[string]struct{}
	imprintHashes    map[crypto.Hash]struct{}
	maxRequestBytes  int
	maxResponseBytes int
}

// NewTSA validates and snapshots the configuration. It does not read the
// clock, allocate a serial number or use the private key.
func NewTSA(c TSAConfig) (*TSA, error) {
	if nilcheck.IsNil(c.Signer) || !c.DedicatedSigningKey || (c.Clock == nil) == (c.AuthorityClock == nil) || c.NextSerial == nil {
		return nil, ErrPolicy
	}

	if c.MaxRequestBytes == 0 {
		c.MaxRequestBytes = maximumRequestBytes
	}

	if c.MaxResponseBytes == 0 {
		c.MaxResponseBytes = maximumResponseBytes
	}

	if c.MaxRequestBytes < 1 || c.MaxRequestBytes > maximumRequestBytes ||
		c.MaxResponseBytes < len(encodeTSARejection(failureSystem)) || c.MaxResponseBytes > maximumResponseBytes {
		return nil, ErrPolicy
	}

	policies, err := tsaPolicies(c.DefaultPolicy, c.AdditionalPolicies)
	if err != nil {
		return nil, err
	}

	hashes, err := tsaImprintHashes(c.AllowedImprintHashes)
	if err != nil {
		return nil, err
	}

	options, cert, err := tsaSignOptions(c)
	if err != nil {
		return nil, err
	}

	localClock := c.Clock
	clock := func(ctx context.Context, _ *big.Int, _ *Request) (time.Time, error) { return localClock(ctx) }

	if c.AuthorityClock != nil {
		if !c.AuthorityClock.valid(options.Accuracy) || c.AuthorityClock.CertificateSHA256 == sha256.Sum256(cert.Raw) {
			return nil, ErrPolicy
		}

		source := *c.AuthorityClock
		clock = func(ctx context.Context, serial *big.Int, q *Request) (time.Time, error) {
			return source.sample(ctx, serial, q, *options.Accuracy)
		}
	}

	return &TSA{
		signer: c.Signer, cert: cert, clock: clock, nextSerial: c.NextSerial, onError: c.OnError,
		issueOptions: options, policies: policies, imprintHashes: hashes,
		maxRequestBytes: c.MaxRequestBytes, maxResponseBytes: c.MaxResponseBytes,
	}, nil
}

func tsaSignOptions(c TSAConfig) (IssueOptions, *x509.Certificate, error) {
	if len(c.CertificateDER) > maximumCertificateBytes {
		return IssueOptions{}, nil, ErrPolicy
	}

	cert, err := x509cert.ParseDefault(bytes.Clone(c.CertificateDER))
	if err != nil {
		return IssueOptions{}, nil, errors.Join(ErrTrust, err)
	}

	if !validTimestampSerial(cert.SerialNumber) {
		return IssueOptions{}, nil, ErrTrust
	}

	// The CMS signer uses IssuerAndSerialNumber. The PKIX verifier also needs
	// a subject name it can compare, even when TSTInfo omits the name hint.
	for _, name := range []struct {
		field string
		raw   []byte
	}{{"issuer", cert.RawIssuer}, {"subject", cert.RawSubject}} {
		if match, err := x509name.EqualOrExact(context.Background(), name.raw, name.raw); err != nil || !match {
			return IssueOptions{}, nil, errors.Join(fmt.Errorf("%w: TSA certificate %s name", ErrTrust, name.field), err)
		}
	}

	if err := checkTSACertificate(cert, cert.NotBefore); err != nil {
		return IssueOptions{}, nil, err
	}

	if err := signature.MatchCertificate(c.Signer, cert); err != nil {
		return IssueOptions{}, nil, errors.Join(ErrTrust, err)
	}

	if c.Hash == 0 {
		c.Hash = crypto.SHA256
	}

	_, isRSA := cert.PublicKey.(*rsa.PublicKey)
	if !supportedImprintHash(c.Hash) || !c.Hash.Available() || c.RSAPSS && !isRSA {
		return IssueOptions{}, nil, ErrPolicy
	}

	if _, err := signature.Select(cert.PublicKey, c.Hash, c.RSAPSS); err != nil {
		return IssueOptions{}, nil, errors.Join(ErrPolicy, err)
	}

	if c.Accuracy != nil {
		accuracy := *c.Accuracy
		if _, err := encodeAccuracy(accuracy); err != nil {
			return IssueOptions{}, nil, err
		}

		c.Accuracy = &accuracy
	}

	extra, err := copyTSAExtraCertificates(c.ExtraCertificates, len(cert.Raw))
	if err != nil {
		return IssueOptions{}, nil, err
	}

	return IssueOptions{
		Policy: append(asn1.ObjectIdentifier(nil), c.DefaultPolicy...),
		Hash:   c.Hash, RSAPSS: c.RSAPSS, Accuracy: c.Accuracy, ExtraCertificates: extra,
	}, cert, nil
}

func copyTSAExtraCertificates(raw [][]byte, signerBytes int) ([][]byte, error) {
	limits := cms.DefaultLimits()
	if len(raw) >= limits.MaxCertificates {
		return nil, ErrPolicy
	}

	certificates := make([][]byte, len(raw))
	remaining := min(limits.MaxBytes, maximumResponseBytes) - signerBytes

	for i, certificate := range raw {
		if len(certificate) > maximumCertificateBytes || len(certificate) > remaining {
			return nil, ErrPolicy
		}

		certificates[i] = bytes.Clone(certificate)
		if _, err := x509cert.ParseDefault(certificates[i]); err != nil {
			return nil, errors.Join(ErrTrust, err)
		}

		remaining -= len(certificate)
	}

	return certificates, nil
}

func tsaPolicies(defaultPolicy asn1.ObjectIdentifier, additional []asn1.ObjectIdentifier) (map[string]struct{}, error) {
	policies := make(map[string]struct{}, len(additional)+1)

	for _, list := range [][]asn1.ObjectIdentifier{{defaultPolicy}, additional} {
		for _, policy := range list {
			if len(policy) >= maximumRequestBytes {
				return nil, ErrPolicy
			}

			encoded := der.OID(policy)

			var roundTrip asn1.ObjectIdentifier
			if _, err := asn1.Unmarshal(encoded, &roundTrip); err != nil || len(encoded) >= maximumRequestBytes || !policy.Equal(roundTrip) {
				return nil, ErrPolicy
			}

			id := policy.String()
			if _, exists := policies[id]; exists {
				return nil, ErrPolicy
			}

			policies[id] = struct{}{}
		}
	}

	return policies, nil
}

func tsaImprintHashes(allowed []crypto.Hash) (map[crypto.Hash]struct{}, error) {
	if len(allowed) == 0 {
		allowed = []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}
	}

	hashes := make(map[crypto.Hash]struct{}, len(allowed))

	for _, h := range allowed {
		_, duplicate := hashes[h]
		if duplicate || !supportedImprintHash(h) || !h.Available() {
			return nil, ErrPolicy
		}

		hashes[h] = struct{}{}
	}

	return hashes, nil
}

// Respond processes one complete DER request. Both granted responses and
// protocol rejections return DER and a nil Go error. A Go error means no reply
// was emitted, such as when the caller cancels the context.
func (s *TSA) Respond(ctx context.Context, requestDER []byte) ([]byte, error) {
	if s == nil || s.cert == nil || ctx == nil {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if len(requestDER) > s.maxRequestBytes {
		return rejectTSARequest(ctx, failureBadDataFormat)
	}

	request, err := ParseRequest(requestDER)
	if err != nil {
		return rejectTSARequest(ctx, requestFailureBit(err))
	}

	if _, allowed := s.imprintHashes[request.imprint.Hash]; !allowed {
		return rejectTSARequest(ctx, failureBadAlgorithm)
	}

	options := s.issueOptions
	if len(request.policy) != 0 {
		if _, allowed := s.policies[request.policy.String()]; !allowed {
			return rejectTSARequest(ctx, failureUnacceptedPolicy)
		}

		options.Policy = request.policy
	}

	reply, failureBit, err := s.issue(ctx, request, options)
	if canceled := ctx.Err(); canceled != nil {
		return nil, canceled
	}

	if err != nil {
		if s.onError != nil {
			s.onError(ctx, err)
		}

		return rejectTSARequest(ctx, failureBit)
	}

	return reply, nil
}

func (s *TSA) issue(ctx context.Context, request *Request, options IssueOptions) ([]byte, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, failureSystem, err
	}

	serial, err := s.nextSerial(ctx)
	if err != nil {
		return nil, failureSystem, fmt.Errorf("timestamp serial allocation: %w", err)
	}

	if !validTimestampSerial(serial) {
		return nil, failureSystem, fmt.Errorf("timestamp serial allocation: %w", ErrPolicy)
	}

	if err := ctx.Err(); err != nil {
		return nil, failureSystem, err
	}

	at, err := s.clock(ctx, serial, request)
	if err != nil {
		return nil, failureTimeNotAvailable, fmt.Errorf("timestamp clock: %w", err)
	}

	at = at.UTC()
	if at.IsZero() || at.Year() < 1 || at.Year() > maximumTimeYear {
		return nil, failureTimeNotAvailable, fmt.Errorf("timestamp clock: %w", ErrPolicy)
	}

	options.GenTime = at
	options.SerialNumber = serial

	var reply bytes.Buffer

	writer := &streamio.Writer{Context: ctx, Target: &reply, Limit: int64(s.maxResponseBytes), LimitError: ErrPolicy}
	if _, err := writeParsedResponse(ctx, writer, request, s.signer, s.cert, options); err != nil {
		return nil, failureSystem, fmt.Errorf("timestamp issuance: %w", err)
	}

	return reply.Bytes(), 0, nil
}

func rejectTSARequest(ctx context.Context, bit int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return encodeTSARejection(bit), nil
}

func requestFailureBit(err error) int {
	switch {
	case errors.Is(err, errRequestVersion):
		return failureBadRequest
	case errors.Is(err, errRequestExtension):
		return failureUnacceptedExtension
	case errors.Is(err, ErrPolicy):
		return failureBadAlgorithm
	default:
		return failureBadDataFormat
	}
}

func encodeTSARejection(bit int) []byte {
	const bitsPerOctet = 8

	bitmap := asn1.BitString{Bytes: make([]byte, bit/bitsPerOctet+1), BitLength: bit + 1}
	bitmap.Bytes[bit/bitsPerOctet] = 1 << (bitsPerOctet - 1 - bit%bitsPerOctet)
	failInfo, _ := asn1.Marshal(bitmap)

	return der.Seq(der.Seq(der.Int(statusRejection), failInfo))
}
