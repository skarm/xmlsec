package historical

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skarm/xmlsec/internal/historicalproof"
	"github.com/skarm/xmlsec/internal/pkipast"
	"github.com/skarm/xmlsec/internal/x509cert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

// ArchiveToken is an exact imprint binding established by a trusted format
// adapter. The next token covers the whole current RFC 3161 token. At a chain
// boundary, the next token also covers the previous archive encodings.
type ArchiveToken struct {
	// Selection optionally accumulates the authenticated path (excluding its
	// trust anchor) and status objects. Discard it on any validation error.
	Selection       *pki.Evidence
	Token           *timestamp.Token
	Imprint         timestamp.Imprint
	Evidence        pki.Evidence
	ChainStart      bool
	ProtectEvidence bool
}

// ArchiveProtection represents a separately authenticated covering archive.
// Format adapters supply it only after checking coverage of the exact prior
// record and Evidence bytes, which must be present in the covering input.
type ArchiveProtection struct {
	source     [sha256.Size]byte
	generation time.Time
	upper      time.Time
	evidence   pki.Evidence
}

// NewArchiveProtection binds exact covered material to an independently
// validated timestamp. Only an internal format adapter can create this proof.
func NewArchiveProtection(source Stamp, material pki.Evidence) ArchiveProtection {
	return ArchiveProtection{source: source.Token, generation: source.Generation, upper: source.Upper, evidence: material}
}

// VerifyArchiveTokens validates a format-checked archive sequence. The newest
// token needs present trust. Each predecessor must be valid at the time of its
// independently validated successor.
func VerifyArchiveTokens(ctx context.Context, verifier *timestamp.Verifier, now time.Time, evidence pki.Evidence, history pki.HistoricalOptions, missing *time.Duration, tokens []ArchiveToken, protection *ArchiveProtection) (Stamp, Stamp, error) {
	if ctx == nil || verifier == nil || now.IsZero() || len(tokens) == 0 || !tokens[0].ChainStart {
		return Stamp{}, Stamp{}, ErrInput
	}

	if len(tokens) > maximumTimestamps || len(history.CryptoConstraints) > maximumCryptoConstraints || len(history.TrustAnchorSunsets) > maximumTrustAnchorSunsets {
		return Stamp{}, Stamp{}, ErrLimit
	}

	if missing != nil && (*missing < 0 || *missing > maximumMissingAccuracy) {
		return Stamp{}, Stamp{}, ErrInput
	}

	history = cloneOptions(history)

	if protection != nil {
		if protection.source == ([sha256.Size]byte{}) || protection.generation.IsZero() || protection.upper.Before(protection.generation) || protection.upper.After(now) {
			return Stamp{}, Stamp{}, ErrInput
		}

		evidence = mergeArchiveEvidence(cloneArchiveEvidence(evidence), protection.evidence, nil)
	}

	stamps, candidates, err := prepareArchiveTokens(ctx, verifier, now, evidence, missing, tokens)
	if err != nil {
		return Stamp{}, Stamp{}, err
	}

	session, err := verifier.NewHistoricalSession(ctx, history, now, candidates)
	if err != nil {
		return Stamp{}, Stamp{}, err
	}

	return validateArchiveTokens(ctx, history, now, session, candidates, stamps, tokens, protection)
}

func prepareArchiveTokens(ctx context.Context, verifier *timestamp.Verifier, now time.Time, evidence pki.Evidence, missing *time.Duration, tokens []ArchiveToken) ([]preparedStamp, pki.Evidence, error) {
	if err := verifier.CheckEvidenceLimits(ctx, evidence); err != nil {
		return nil, pki.Evidence{}, err
	}

	stamps := make([]preparedStamp, 0, len(tokens))
	seen := make(map[[sha256.Size]byte]bool, len(tokens))
	evidence = cloneArchiveEvidence(evidence)
	externalSigners := slices.Clone(evidence.Intermediates)

	for i, token := range tokens {
		if err := verifier.CheckEvidenceLimits(ctx, token.Evidence); err != nil {
			return nil, pki.Evidence{}, err
		}

		candidates := slices.Clone(externalSigners)
		for _, raw := range token.Evidence.Intermediates {
			candidates = uniqueDER(candidates, raw)
		}

		stamp, err := prepareArchiveToken(ctx, verifier, now, missing, token, candidates)
		if err != nil {
			return nil, pki.Evidence{}, fmt.Errorf("archive timestamp %d: %w", i+1, err)
		}

		id := stamp.assertion.TokenSHA256()
		if seen[id] || i != 0 && !archiveFollows(stamps[i-1], stamp, token.ChainStart) {
			return nil, pki.Evidence{}, fmt.Errorf("%w: archive timestamp %d out of order or duplicated", ErrValidation, i+1)
		}

		seen[id] = true

		stamps = append(stamps, stamp)
		evidence = mergeArchiveEvidence(evidence, token.Evidence, stamp.assertion.Token().Certificates())

		if err := verifier.CheckEvidenceLimits(ctx, evidence); err != nil {
			return nil, pki.Evidence{}, err
		}
	}

	// Timestamp observations can refer to these exact tokens. They confer
	// no trust and are not passed to certificate/revocation verification.
	input := Input{Timestamps: make([]Candidate, 0, len(tokens))}
	for _, token := range tokens {
		input.Timestamps = append(input.Timestamps, Candidate{Token: token.Token})
	}

	candidates, _, err := removeTimestampSources(input, evidence, pki.Evidence{})

	return stamps, candidates, err
}

func prepareArchiveToken(ctx context.Context, verifier *timestamp.Verifier, now time.Time, missing *time.Duration, token ArchiveToken, candidates [][]byte) (preparedStamp, error) {
	assertion, err := verifier.AuthenticateWithCertificates(ctx, token.Token, timestamp.Expectation{Imprint: token.Imprint}, now, candidates)
	if err != nil {
		return preparedStamp{}, err
	}

	cert, err := x509cert.ParseDefault(assertion.CertificateDER())
	if err != nil {
		return preparedStamp{}, err
	}

	info := assertion.Info()

	accuracy, exists := info.Accuracy()
	if !exists {
		if missing == nil {
			return preparedStamp{}, fmt.Errorf("%w: archive timestamp accuracy", ErrValidation)
		}

		accuracy = *missing
	}

	upper := info.GenTime().Add(accuracy)
	if upper.After(now) {
		return preparedStamp{}, fmt.Errorf("%w: archive timestamp uncertainty extends beyond validation time", ErrValidation)
	}

	return preparedStamp{candidate: Candidate{Archive: true}, assertion: assertion, upper: upper, certificate: cert}, nil
}

func archiveFollows(previous, next preparedStamp, chainStart bool) bool {
	oldInfo, newInfo := previous.assertion.Info(), next.assertion.Info()

	return !newInfo.GenTime().Before(oldInfo.GenTime()) && (chainStart || oldInfo.Imprint().Hash == newInfo.Imprint().Hash)
}

func cloneArchiveEvidence(evidence pki.Evidence) pki.Evidence {
	evidence.Intermediates = slices.Clone(evidence.Intermediates)
	evidence.CRLs = slices.Clone(evidence.CRLs)
	evidence.OCSPResponses = slices.Clone(evidence.OCSPResponses)

	return evidence
}

func mergeArchiveEvidence(evidence, additional pki.Evidence, certs [][]byte) pki.Evidence {
	for _, certificate := range certs {
		evidence.Intermediates = uniqueDER(evidence.Intermediates, certificate)
	}

	for _, certificate := range additional.Intermediates {
		evidence.Intermediates = uniqueDER(evidence.Intermediates, certificate)
	}

	for _, crl := range additional.CRLs {
		evidence.CRLs = uniqueDER(evidence.CRLs, crl)
	}

	for _, response := range additional.OCSPResponses {
		evidence.OCSPResponses = uniqueDER(evidence.OCSPResponses, response)
	}

	return evidence
}

func validateArchiveTokens(ctx context.Context, history pki.HistoricalOptions, now time.Time, session *pki.HistoricalSession, evidence pki.Evidence, stamps []preparedStamp, tokens []ArchiveToken, protection *ArchiveProtection) (Stamp, Stamp, error) {
	last := len(stamps) - 1

	newest := stamps[last]
	facts := archiveEvidenceFacts(nil, evidence, now, [sha256.Size]byte{})

	lastStamp, facts, err := validateArchiveLast(ctx, history, now, session, newest, tokens[last], facts, protection)
	if err != nil {
		return Stamp{}, Stamp{}, fmt.Errorf("archive timestamp %d: %w", last+1, err)
	}

	first := lastStamp

	for i := last - 1; i >= 0; i-- {
		stamp := stamps[i]
		next := stamps[i+1]

		facts = append(facts, historicalproof.Fact{Digest: stamp.assertion.TokenSHA256(), Kind: historicalproof.Timestamp, At: now})
		facts = protectArchivePredecessor(facts, stamp, next, tokens[i])

		proofs, err := historicalproof.New(ctx, now, facts)
		if err != nil {
			return Stamp{}, Stamp{}, err
		}

		validated, err := validatePrecedingArchiveToken(ctx, history, session, stamp, next.upper, proofs, !tokens[i].ProtectEvidence)
		if err != nil {
			return Stamp{}, Stamp{}, fmt.Errorf("archive timestamp %d: %w", i+1, err)
		}

		if dst := tokens[i].Selection; dst != nil {
			collectArchiveSelection(dst, validated.Past.Path().ChainDER(), validated.Past.Evidence())
		}

		first = validated
	}

	return first, lastStamp, nil
}

func validateArchiveLast(ctx context.Context, history pki.HistoricalOptions, now time.Time, session *pki.HistoricalSession, stamp preparedStamp, token ArchiveToken, facts []historicalproof.Fact, protection *ArchiveProtection) (Stamp, []historicalproof.Fact, error) {
	current := Stamp{Token: stamp.assertion.TokenSHA256(), Generation: stamp.assertion.Info().GenTime(), Upper: stamp.upper}
	if protection == nil {
		return current, facts, validateFinalArchiveToken(ctx, history, now, session, stamp, token.Selection)
	}

	if protection.source == current.Token || current.Generation.After(protection.generation) {
		return Stamp{}, nil, fmt.Errorf("%w: archive protection chronology", ErrValidation)
	}

	// The independently verified enclosing record protects the entire prior
	// record. It also protects exact validation objects in the enclosing input.
	facts = appendArchiveFact(facts, stamp.assertion.Token().DER(), historicalproof.Timestamp, protection.upper, protection.source)
	for _, certificate := range stamp.assertion.Token().Certificates() {
		facts = appendArchiveFact(facts, certificate, historicalproof.Certificate, protection.upper, protection.source)
	}

	facts = archiveEvidenceFacts(facts, token.Evidence, protection.upper, protection.source)
	facts = archiveEvidenceFacts(facts, protection.evidence, protection.upper, protection.source)

	proofs, err := historicalproof.New(ctx, now, facts)
	if err != nil {
		return Stamp{}, nil, err
	}

	// Other supplied validation data may participate while their signatures
	// remain reliable. They receive no historical existence fact.
	verified, err := validatePrecedingArchiveToken(ctx, history, session, stamp, protection.upper, proofs, true)

	return verified, facts, err
}

func validatePrecedingArchiveToken(ctx context.Context, history pki.HistoricalOptions, session *pki.HistoricalSession, stamp preparedStamp, at time.Time, proofs *historicalproof.Set, allowExternalEvidence bool) (Stamp, error) {
	if err := checkArchiveAlgorithms(history, stamp, at); err != nil {
		return Stamp{}, err
	}

	assertion := stamp.assertion

	result, _, err := pkipast.ValidateArchiveRenewal(ctx, session, assertion.CertificateDER(), proofs, at, allowExternalEvidence)
	if err != nil {
		return Stamp{}, errors.Join(ErrValidation, err)
	}

	if !result.ValidationTime().Equal(at) {
		return Stamp{}, ErrValidation
	}

	return Stamp{Past: result, Token: assertion.TokenSHA256(), Generation: assertion.Info().GenTime(), Upper: stamp.upper}, nil
}

func validateFinalArchiveToken(ctx context.Context, history pki.HistoricalOptions, now time.Time, session *pki.HistoricalSession, stamp preparedStamp, selection *pki.Evidence) error {
	assertion := stamp.assertion

	trusted, _, err := session.VerifyCurrent(ctx, assertion.CertificateDER())
	if err != nil {
		return errors.Join(ErrValidation, err)
	}

	if _, err := session.CheckCurrentPolicy(ctx, trusted); err != nil {
		return errors.Join(ErrValidation, err)
	}

	if err := checkArchiveAlgorithms(history, stamp, now); err != nil {
		return err
	}

	if selection != nil {
		collectArchiveSelection(selection, trusted.ChainDER(), trusted.Evidence())
	}

	return nil
}

func checkArchiveAlgorithms(history pki.HistoricalOptions, stamp preparedStamp, at time.Time) error {
	assertion := stamp.assertion
	hash := assertion.SignatureHash()
	algorithm := cmsAlgorithm(assertion.SignatureAlgorithmOID(), hash)

	material := signedMaterial{algorithm: algorithm, hashes: []crypto.Hash{hash, assertion.Info().Imprint().Hash}}
	if algorithm == x509.UnknownSignatureAlgorithm || !materialReliable(material, stamp.certificate, at, history.CryptoConstraints) {
		return fmt.Errorf("%w: archive timestamp algorithm reliability at %s", ErrValidation, at.Format(time.RFC3339Nano))
	}

	return nil
}

func protectArchivePredecessor(facts []historicalproof.Fact, prior, next preparedStamp, token ArchiveToken) []historicalproof.Fact {
	source := next.assertion.TokenSHA256()
	facts = append(facts, historicalproof.Fact{Digest: prior.assertion.TokenSHA256(), Kind: historicalproof.Timestamp, Source: source, At: next.upper})

	for _, certificate := range prior.assertion.Token().Certificates() {
		facts = appendArchiveFact(facts, certificate, historicalproof.Certificate, next.upper, source)
	}

	if token.ProtectEvidence {
		facts = archiveEvidenceFacts(facts, token.Evidence, next.upper, source)
	}

	return facts
}

func archiveEvidenceFacts(facts []historicalproof.Fact, evidence pki.Evidence, at time.Time, source [sha256.Size]byte) []historicalproof.Fact {
	for _, group := range []struct {
		kind historicalproof.Kind
		data [][]byte
	}{
		{historicalproof.Certificate, evidence.Intermediates},
		{historicalproof.CRL, evidence.CRLs},
		{historicalproof.OCSP, evidence.OCSPResponses},
	} {
		for _, raw := range group.data {
			facts = appendArchiveFact(facts, raw, group.kind, at, source)
		}
	}

	return facts
}

func appendArchiveFact(facts []historicalproof.Fact, raw []byte, kind historicalproof.Kind, at time.Time, source [sha256.Size]byte) []historicalproof.Fact {
	return append(facts, historicalproof.Fact{Digest: sha256.Sum256(raw), Kind: kind, At: at, Source: source})
}

func collectArchiveSelection(dst *pki.Evidence, path [][]byte, evidence []*pki.VerifiedEvidence) {
	for i, cert := range path {
		if i+1 < len(path) {
			dst.Intermediates = uniqueDER(dst.Intermediates, cert)
		}
	}

	for _, item := range evidence {
		switch item.Kind() {
		case pki.EvidenceCRL:
			dst.CRLs = uniqueDER(dst.CRLs, item.DER())
		case pki.EvidenceOCSP:
			dst.OCSPResponses = uniqueDER(dst.OCSPResponses, item.DER())
		}
	}
}
