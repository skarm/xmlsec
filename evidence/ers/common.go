// Package ers verifies and renews evidence records that bind exact data
// encodings to a sequence of archive timestamps. Trust and revocation material
// are provided by the caller. The package performs no implicit I/O.
package ers

import (
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

var (
	// ErrFormat reports malformed evidence record syntax.
	ErrFormat = errors.New("invalid evidence record")
	// ErrPolicy reports unsupported evidence record options or algorithms.
	ErrPolicy = errors.New("evidence record policy violation")
	// ErrBinding reports an incorrect data object, hash tree or renewal binding.
	ErrBinding = errors.New("evidence record data or renewal binding failed")
	// ErrLimit reports an exhausted record or verification resource budget.
	ErrLimit = errors.New("evidence record resource limit exceeded")
	// ErrTrust reports failed archive timestamp authentication or temporal policy.
	ErrTrust = errors.New("evidence record timestamp validation failed")
)

// TokenIssuer returns a complete RFC 3161 TimeStampToken ContentInfo (DER)
// or the configured alternative timestamp for
// the supplied imprint. The caller implements any TSA transport and must honor
// context cancellation. The record operation independently verifies the token.
type TokenIssuer interface {
	Issue(context.Context, timestamp.Imprint) ([]byte, error)
}

// TokenIssuerFunc adapts an application timestamp issuance function.
type TokenIssuerFunc func(context.Context, timestamp.Imprint) ([]byte, error)

// Issue calls the configured issuance function.
func (f TokenIssuerFunc) Issue(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
	return f(ctx, imprint)
}

// VerifyOptions selects TSA trust and an explicit present validation time.
type VerifyOptions struct {
	History pki.HistoricalOptions
	Now     time.Time
	// Alternative explicitly replaces RFC 3161 for the entire record. Leave
	// Verifier, Evidence, History and MissingAccuracy unset in that mode.
	Alternative *AlternativeTimestamp
	Verifier    *timestamp.Verifier
	// MissingAccuracy supplies the TSA's known uncertainty when its token omits
	// Accuracy. Nil requires signed accuracy to derive a proof upper bound.
	MissingAccuracy *time.Duration
	// Encryption pins the required metadata and selects plaintext input
	// unless CiphertextOnly is set. Nil requires absent encryption metadata.
	Encryption *Encryption
	protection *historical.ArchiveProtection
	selection  *pki.Evidence
	Evidence   pki.Evidence
	// CMSFirstSignerID pins the exact DER SignerIdentifier of the first
	// signature for IssueCMS, VerifyCMS and RenewCMS. Obtain it from trusted
	// signing history. A non-nil value must match exactly one SignerInfo.
	// Nil permits only single-signer SignedData or EnvelopedData.
	CMSFirstSignerID []byte
	// MaxTimestamps limits timestamp authentication work. Zero uses the record
	// format's maximum. A positive value must be at most 64.
	MaxTimestamps int
	// DERHashRenewalOrder selects the digest pair order for RFC 4998 hash-tree
	// renewal. Zero uses data before the previous sequence, per §5.2 step 4.
	// This setting has no effect on XMLERS.
	DERHashRenewalOrder DERHashRenewalOrder
	// UseSignedDataRevocation admits CRLs and RFC 5940 OCSP responses from
	// each RFC 3161 token as untrusted candidates for historical validation.
	UseSignedDataRevocation bool
	cmsSelection            bool
	ciphertext              bool
	selectLastOnly          bool
}

// WithArchiveProtection selects the independently verified covering record and
// exact evidence identified by an internal signature-format adapter.
func (o VerifyOptions) WithArchiveProtection(protection historical.ArchiveProtection) VerifyOptions {
	o.protection = &protection

	return o
}

// Result records the authenticated times of a successfully verified record.
// A zero value has no authenticated times.
type Result struct {
	first        time.Time
	proof        time.Time
	last         time.Time
	lastHash     crypto.Hash
	initialToken [sha256.Size]byte
	tokens       [][sha256.Size]byte
}

// FirstTime returns the initial timestamp's authenticated generation time.
func (r *Result) FirstTime() time.Time {
	if r == nil {
		return time.Time{}
	}

	return r.first
}

// ProofTime returns the upper bound on the initial timestamp's generation time,
// including the selected TSA accuracy. This is the data's proof-of-existence time.
func (r *Result) ProofTime() time.Time {
	if r == nil {
		return time.Time{}
	}

	return r.proof
}

// LastTime returns the last renewal's authenticated generation time.
func (r *Result) LastTime() time.Time {
	if r == nil {
		return time.Time{}
	}

	return r.last
}

// LastHash returns the authenticated message imprint algorithm of the last
// archive timestamp, or zero for an empty result.
func (r *Result) LastHash() crypto.Hash {
	if r == nil {
		return 0
	}

	return r.lastHash
}

// InitialTokenSHA256 identifies the authenticated initial token (DER or canonical XML).
func (r *Result) InitialTokenSHA256() [sha256.Size]byte {
	if r == nil {
		return [sha256.Size]byte{}
	}

	return r.initialToken
}

// TokensSHA256 returns the exact authenticated token identities in record order.
func (r *Result) TokensSHA256() [][sha256.Size]byte {
	if r == nil {
		return nil
	}

	return slices.Clone(r.tokens)
}

type archiveBinding struct {
	alternative     *alternativeProof
	token           *timestamp.Token
	imprint         timestamp.Imprint
	evidence        pki.Evidence
	chainStart      bool
	protectEvidence bool
}

func verifyArchiveTimestamps(ctx context.Context, stamps []archiveBinding, options VerifyOptions) (*Result, error) {
	if ctx == nil || (options.Verifier == nil && options.Alternative == nil) || options.Now.IsZero() || options.MaxTimestamps < 0 || options.MaxTimestamps > maximumDERStamps {
		return nil, ErrPolicy
	}

	if options.MaxTimestamps != 0 && len(stamps) > options.MaxTimestamps {
		return nil, ErrLimit
	}

	if options.Alternative != nil {
		return verifyAlternatives(stamps)
	}

	candidates := make([]historical.ArchiveToken, len(stamps))
	for i, stamp := range stamps {
		if options.UseSignedDataRevocation {
			if err := stamp.readSignedData(ctx); err != nil {
				return nil, err
			}
		}

		candidates[i] = historical.ArchiveToken{
			Token: stamp.token, Imprint: stamp.imprint, ChainStart: stamp.chainStart,
			Evidence: stamp.evidence, ProtectEvidence: stamp.protectEvidence,
		}
		if !options.selectLastOnly || i == len(stamps)-1 {
			candidates[i].Selection = options.selection
		}
	}

	first, last, err := historical.VerifyArchiveTokens(ctx, options.Verifier, options.Now, options.Evidence, options.History, options.MissingAccuracy, candidates, options.protection)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		if errors.Is(err, historical.ErrLimit) || errors.Is(err, pki.ErrLimit) {
			return nil, errors.Join(ErrLimit, err)
		}

		if errors.Is(err, historical.ErrInput) || errors.Is(err, pki.ErrPolicy) {
			return nil, errors.Join(ErrPolicy, err)
		}

		return nil, errors.Join(ErrTrust, err)
	}

	tokens := make([][sha256.Size]byte, 0, len(stamps))
	for _, stamp := range stamps {
		tokens = append(tokens, sha256.Sum256(stamp.token.DER()))
	}

	return &Result{first: first.Generation, proof: first.Upper, last: last.Generation, lastHash: stamps[len(stamps)-1].imprint.Hash, initialToken: first.Token, tokens: tokens}, nil
}
