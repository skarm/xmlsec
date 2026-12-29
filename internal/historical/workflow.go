package historical

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/evidence"
	"github.com/skarm/xmlsec/internal/historicalproof"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/x509cert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

const (
	// Zero-valued workflow limits select these defaults. Byte counts cover exact
	// object encodings; edges count containment and protected hash references.
	defaultMaxBytes      = 16 << 20
	defaultMaxEdges      = 4096
	defaultMaxObjects    = 512
	defaultMaxTimestamps = 16
	// Non-default limits cannot exceed these hard caps. Durations separately bound
	// assumed missing TSA accuracy and the allowed recovery/delay interval.
	maximumBytes              = 64 << 20
	maximumCryptoConstraints  = 128
	maximumEdges              = 8192
	maximumInputHashes        = 128
	maximumMissingAccuracy    = 24 * time.Hour
	maximumObjects            = 2048
	maximumRecoveryInterval   = 365 * 24 * time.Hour
	maximumSourceObservations = 1024
	maximumTimestamps         = 64
	maximumTrustAnchorSunsets = 64
	// Clause/action pairs identify decisions in the immutable workflow report.
	clause5623                 = "5.6.2.3"
	clause563410               = "5.6.3.4(10)"
	stageExtractExactObjectPoe = "extract-exact-object-poe"
	stageReturnPassed          = "return-passed"
)

// Timestamp and signature rejection classes are report vocabulary shared by
// preparation, policy enforcement and the returned per-stamp diagnostics.
const (
	codeHashFailure                 = "HASH_FAILURE"
	codeTimestampConstraintsFailure = "TIMESTAMP_CONSTRAINTS_FAILURE"
)

const (
	objectData                  = historicalproof.Data
	objectOCSP                  = historicalproof.OCSP
	signatureConstraintsFailure = "SIG_CONSTRAINTS_FAILURE"
	timestampOrderFailure       = "TIMESTAMP_ORDER_FAILURE"
)

// Normalize snapshots policy and checks non-PKIX workflow limits. The PKI
// session factories validate their own immutable historical options.
func Normalize(c Config) (Config, error) {
	if c.Scope > WithTime || c.Signer == nil || c.TSA == nil || c.Signer.RevocationMode() == pki.NoRevocation || c.TSA.RevocationMode() == pki.NoRevocation {
		return c, ErrInput
	}

	if c.MaxObjects == 0 {
		c.MaxObjects = defaultMaxObjects
	}

	if c.MaxEdges == 0 {
		c.MaxEdges = defaultMaxEdges
	}

	if c.MaxBytes == 0 {
		c.MaxBytes = defaultMaxBytes
	}

	if c.MaxTimestamps == 0 {
		c.MaxTimestamps = defaultMaxTimestamps
	}

	if c.MaxObjects < 1 || c.MaxObjects > maximumObjects || c.MaxEdges < c.MaxObjects || c.MaxEdges > maximumEdges || c.MaxBytes < 1 || c.MaxBytes > maximumBytes || c.MaxTimestamps < 1 || c.MaxTimestamps > maximumTimestamps {
		return c, ErrLimit
	}

	for _, pointer := range []**time.Duration{&c.MissingAccuracy, &c.TimestampDelay} {
		if *pointer == nil {
			continue
		}

		value := **pointer
		if value < 0 || value > maximumRecoveryInterval {
			return c, ErrInput
		}

		*pointer = &value
	}

	if c.MissingAccuracy != nil && *c.MissingAccuracy > maximumMissingAccuracy {
		return c, ErrInput
	}

	for _, options := range []pki.HistoricalOptions{c.SignerHistory, c.TSAHistory} {
		if len(options.CryptoConstraints) > maximumCryptoConstraints || len(options.TrustAnchorSunsets) > maximumTrustAnchorSunsets {
			return c, ErrLimit
		}
	}

	if err := c.checkTSAIssuerAssurances(); err != nil {
		return c, err
	}

	c.TSAIssuerAssurances = maps.Clone(c.TSAIssuerAssurances)
	c.SignerHistory = cloneOptions(c.SignerHistory)
	c.TSAHistory = cloneOptions(c.TSAHistory)

	return c, nil
}

func (c Config) checkTSAIssuerAssurances() error {
	if len(c.TSAIssuerAssurances) > maximumTimestamps {
		return ErrLimit
	}

	for token, cert := range c.TSAIssuerAssurances {
		if token == ([sha256.Size]byte{}) || cert == ([sha256.Size]byte{}) {
			return ErrInput
		}
	}

	return nil
}

func cloneOptions(options pki.HistoricalOptions) pki.HistoricalOptions {
	options.CryptoConstraints = slices.Clone(options.CryptoConstraints)

	options.TrustAnchorSunsets = maps.Clone(options.TrustAnchorSunsets)
	if options.RevocationFreshness != nil {
		value := *options.RevocationFreshness
		options.RevocationFreshness = &value
	}

	return options
}

type preparedStamp struct {
	candidate   Candidate
	assertion   *timestamp.AuthenticatedToken
	upper       time.Time
	certificate *x509.Certificate
}

type validationWorkflow struct {
	ctx            context.Context
	config         Config
	input          Input
	now            time.Time
	report         *Report
	certificate    *x509.Certificate
	signerEvidence pki.Evidence
	tsaEvidence    pki.Evidence
	prepared       []preparedStamp
	signerSession  *pki.HistoricalSession
	tsaSession     *pki.HistoricalSession
	graph          *graph
	material       signedMaterial
	// Object positions are append-only; Bytes stay unchanged during the workflow.
	// The memo holds FIRST positions within the scanned admittedPrefix objects.
	admitted       map[[sha256.Size]byte]int
	admittedPrefix int
}

func (w *validationWorkflow) initialize() error {
	if w.ctx == nil || w.now.IsZero() {
		return ErrInput
	}

	if err := w.ctx.Err(); err != nil {
		return err
	}

	config, err := Normalize(w.config)
	if err != nil {
		return err
	}

	w.config = config

	if err := w.checkScope(); err != nil {
		return err
	}

	certificate, err := x509cert.ParseDefault(w.input.Certificate)
	if err != nil || w.input.SignatureMethod == x509.UnknownSignatureAlgorithm {
		return ErrInput
	}

	w.certificate = certificate
	if len(w.input.Hashes) > maximumInputHashes {
		return ErrLimit
	}

	for _, hash := range w.input.Hashes {
		if hash == 0 || !hash.Available() {
			return ErrInput
		}
	}

	return w.checkEvidenceLimits()
}

func (w *validationWorkflow) checkEvidenceLimits() error {
	if len(w.input.Timestamps) > w.config.MaxTimestamps {
		return ErrLimit
	}

	if err := w.config.Signer.CheckEvidenceLimits(w.ctx, w.signerEvidence); err != nil {
		return err
	}

	return w.config.TSA.CheckEvidenceLimits(w.ctx, w.tsaEvidence)
}

// admit records an exact object at the explicit present time. Neither source
// provenance times nor SigningTime establish its earlier existence.
func (w *validationWorkflow) admit(raw []byte, kind historicalproof.Kind) {
	digest := sha256.Sum256(raw)

	if w.admitted == nil {
		w.admitted = make(map[[sha256.Size]byte]int)
	}

	index, found := w.admitted[digest]
	// An early hit must not hash the unvisited tail of the initial objects.
	for !found && w.admittedPrefix < len(w.input.Objects) {
		position := w.admittedPrefix
		key := sha256.Sum256(w.input.Objects[position].Bytes)
		w.admittedPrefix++

		if _, exists := w.admitted[key]; !exists {
			w.admitted[key] = position
		}

		if key == digest {
			index, found = position, true
		}
	}

	if found {
		if w.input.Objects[index].Kind == objectData {
			w.input.Objects[index].Kind = kind
		}

		return
	}

	w.admitted[digest] = len(w.input.Objects)
	w.input.Objects = append(w.input.Objects, Object{Bytes: raw, Kind: kind})
	w.admittedPrefix++
}

func (w *validationWorkflow) containCertificates(parent [sha256.Size]byte, certificates [][]byte) {
	for _, raw := range certificates {
		w.admit(raw, historicalproof.Certificate)
	}

	for index, object := range w.input.Objects {
		if sha256.Sum256(object.Bytes) != parent {
			continue
		}

		for _, raw := range certificates {
			child := sha256.Sum256(raw)
			if !slices.Contains(w.input.Objects[index].Contains, child) {
				w.input.Objects[index].Contains = append(slices.Clone(w.input.Objects[index].Contains), child)
			}
		}

		break
	}
}

func (w *validationWorkflow) admitEvidence() error {
	w.input.Objects = slices.Clone(w.input.Objects)
	w.admit(w.input.Certificate, historicalproof.Certificate)

	for _, ev := range []pki.Evidence{w.signerEvidence, w.tsaEvidence} {
		for index, group := range [][][]byte{ev.Intermediates, ev.CRLs, ev.OCSPResponses} {
			kind := []historicalproof.Kind{historicalproof.Certificate, historicalproof.CRL, objectOCSP}[index]
			for _, raw := range group {
				w.admit(raw, kind)

				if kind != objectOCSP {
					continue
				}

				certificates, err := pki.InspectOCSPCertificates(w.ctx, raw)
				if err != nil {
					return err
				}

				w.containCertificates(sha256.Sum256(raw), certificates)
			}
		}
	}

	var err error

	w.signerEvidence, w.tsaEvidence, err = removeTimestampSources(w.input, w.signerEvidence, w.tsaEvidence)

	return err
}

func (w *validationWorkflow) prepareTimestamps() error {
	w.prepared = make([]preparedStamp, 0, len(w.input.Timestamps))
	w.tsaEvidence.Intermediates = slices.Clone(w.tsaEvidence.Intermediates)
	coverageEdges := 0

	for _, candidate := range w.input.Timestamps {
		if err := w.ctx.Err(); err != nil {
			return err
		}

		if candidate.Token == nil || len(candidate.Covered) > w.config.MaxEdges-coverageEdges {
			return ErrLimit
		}

		coverageEdges += len(candidate.Covered)
		w.admit(candidate.Token.DER(), historicalproof.Timestamp)
		w.containCertificates(sha256.Sum256(candidate.Token.DER()), candidate.Token.Certificates())

		stamp, err := w.prepareTimestamp(candidate)
		if err != nil {
			return err
		}

		if stamp != nil {
			w.prepared = append(w.prepared, *stamp)
		}
	}

	return nil
}

func (w *validationWorkflow) prepareTimestamp(candidate Candidate) (*preparedStamp, error) {
	assertion, err := w.config.TSA.Authenticate(w.ctx, candidate.Token, timestamp.Expectation{Imprint: candidate.Imprint}, w.now)
	if err != nil {
		return nil, w.rejectTimestampAuthentication(candidate, err)
	}

	w.admit(assertion.CertificateDER(), historicalproof.Certificate)

	for _, raw := range candidate.Token.Certificates() {
		w.admit(raw, historicalproof.Certificate)
		w.tsaEvidence.Intermediates = uniqueDER(w.tsaEvidence.Intermediates, raw)
	}

	cert, err := x509cert.ParseDefault(assertion.CertificateDER())
	if err != nil {
		return nil, err
	}

	accuracy, exists := assertion.Info().Accuracy()
	if !exists {
		if w.config.MissingAccuracy == nil {
			outcome := Stamp{Token: assertion.TokenSHA256(), Generation: assertion.Info().GenTime(), Archive: candidate.Archive, Content: candidate.Content, SubIndication: codeTimestampConstraintsFailure}

			return nil, w.rejectTimestampConstraint(outcome)
		}

		accuracy = *w.config.MissingAccuracy
	}

	upper := assertion.Info().GenTime().Add(accuracy)
	if upper.After(w.now) {
		outcome := Stamp{Token: assertion.TokenSHA256(), Generation: assertion.Info().GenTime(), Upper: upper, Archive: candidate.Archive, Content: candidate.Content, SubIndication: codeTimestampConstraintsFailure}

		return nil, w.rejectTimestampConstraint(outcome)
	}

	return &preparedStamp{candidate: candidate, assertion: assertion, upper: upper, certificate: cert}, nil
}

func (w *validationWorkflow) rejectTimestampAuthentication(candidate Candidate, err error) error {
	indication, sub := Indeterminate, signatureConstraintsFailure
	if errors.Is(err, cms.ErrSignature) {
		indication, sub = Failed, lexicon.HistoricalCodeSigCryptoFailure
	}

	if errors.Is(err, timestamp.ErrBinding) {
		indication, sub = Failed, codeHashFailure
	}

	w.report.Stamps = append(w.report.Stamps, Stamp{Token: sha256.Sum256(candidate.Token.DER()), Archive: candidate.Archive, Content: candidate.Content, Indication: indication, SubIndication: sub})
	if w.ctx.Err() != nil || errors.Is(err, pki.ErrLimit) {
		return err
	}

	if w.config.RequireAllTimestamps {
		w.report.Indication, w.report.SubIndication = indication, sub

		return errors.Join(ErrValidation, err)
	}

	return nil
}

func (w *validationWorkflow) rejectTimestampConstraint(outcome Stamp) error {
	w.report.Stamps = append(w.report.Stamps, outcome)
	if w.config.RequireAllTimestamps {
		w.report.SubIndication = signatureConstraintsFailure

		return ErrValidation
	}

	return nil
}

func (w *validationWorkflow) preparePaths() error {
	var err error

	w.signerSession, err = w.config.Signer.NewHistoricalSession(w.ctx, w.config.SignerHistory, w.now, w.signerEvidence)
	if err != nil {
		return err
	}

	w.tsaSession, err = w.config.TSA.NewHistoricalSession(w.ctx, w.config.TSAHistory, w.now, w.tsaEvidence)
	if err != nil {
		return err
	}

	// Prospective chains remain bounded by session policy. Their exact bytes are
	// observed now; only actual embedded coverage proves earlier existence.
	if err := w.admitPaths(w.signerSession, w.input.Certificate); err != nil {
		return err
	}

	for _, stamp := range w.prepared {
		if err := w.admitPaths(w.tsaSession, stamp.assertion.CertificateDER()); err != nil {
			return err
		}
	}

	return nil
}

func (w *validationWorkflow) admitPaths(session *pki.HistoricalSession, raw []byte) error {
	paths, err := session.Paths(w.ctx, raw)
	if err != nil && (w.ctx.Err() != nil || errors.Is(err, pki.ErrLimit)) {
		return err
	}

	for _, path := range paths {
		for _, certificate := range path.ChainDER() {
			w.admit(certificate, historicalproof.Certificate)
		}
	}

	return nil
}

func (w *validationWorkflow) prepareGraph() error {
	g, err := newGraph(w.ctx, w.config, w.input, w.now)
	if err != nil {
		return err
	}

	if len(w.input.Uses) > w.config.MaxEdges {
		return ErrLimit
	}

	for _, use := range w.input.Uses {
		if _, ok := g.objects[use.Object]; !ok || use.Hash == 0 || !use.Hash.Available() {
			return ErrInput
		}
	}

	w.graph = g

	w.prepared, err = orderStamps(w.ctx, g, w.prepared)
	if err != nil {
		return err
	}

	return w.admitArchiveProofs()
}

func (w *validationWorkflow) admitArchiveProofs() error {
	sources := make(map[[sha256.Size]byte]bool)

	for _, proof := range w.input.ArchiveProofs {
		if len(proof.Tokens) == 0 || len(proof.Covered) == 0 || proof.Upper.IsZero() || proof.Upper.After(w.now) {
			return ErrInput
		}

		source := proof.Tokens[0]
		if source == ([sha256.Size]byte{}) || sources[source] {
			return ErrInput
		}

		sources[source] = true
		candidate := Candidate{Covered: proof.Covered}

		covered, err := w.graph.covered(w.ctx, candidate)
		if err != nil {
			return err
		}

		for _, stamp := range w.prepared {
			if _, present := covered[stamp.assertion.TokenSHA256()]; present {
				generation := stamp.assertion.Info().GenTime()
				if generation.Add(-stamp.upper.Sub(generation)).After(proof.Upper) {
					return fmt.Errorf("%w: evidence record predates protected token", ErrValidation)
				}
			}
		}

		if err := w.graph.extract(w.ctx, candidate, source, proof.Upper); err != nil {
			return err
		}
	}

	return nil
}

func (w *validationWorkflow) updateProofs() error {
	proofs, err := w.graph.set(w.ctx)
	if err != nil {
		return err
	}

	w.report.Proofs = proofs
	if w.config.Scope != CurrentOnly {
		w.report.Best, _ = proofs.Earliest(w.input.Signature)
	}

	return nil
}

func (w *validationWorkflow) processTimestamps() error {
	var accepted []preparedStamp

	for _, stamp := range w.prepared {
		if err := w.updateProofs(); err != nil {
			return err
		}

		passed, err := w.processTimestamp(stamp, accepted)
		if err != nil {
			return err
		}

		if passed {
			accepted = append(accepted, stamp)
		}
	}

	return w.updateProofs()
}

func (w *validationWorkflow) processTimestamp(stamp preparedStamp, accepted []preparedStamp) (bool, error) {
	outcome, err := validateStamp(w.ctx, w.config, stamp, w.now, w.tsaSession, w.report)
	w.report.Stamps = append(w.report.Stamps, outcome)

	if err != nil {
		if w.ctx.Err() != nil || errors.Is(err, pki.ErrLimit) || errors.Is(err, ErrLimit) {
			return false, err
		}

		if w.config.RequireAllTimestamps {
			w.report.Indication, w.report.SubIndication = outcome.Indication, outcome.SubIndication

			return false, err
		}

		return false, nil
	}

	return w.applyTimestampProof(stamp, accepted)
}

func (w *validationWorkflow) applyTimestampProof(stamp preparedStamp, accepted []preparedStamp) (bool, error) {
	if err := checkProtectedChronology(w.ctx, w.graph, stamp, accepted); err != nil {
		if !errors.Is(err, ErrValidation) {
			return false, err
		}

		w.rejectTimestampChronology()

		if w.config.RequireAllTimestamps {
			w.report.SubIndication = timestampOrderFailure

			return false, err
		}

		return false, nil
	}

	if err := checkContentChronology(stamp, accepted); err != nil {
		w.rejectTimestampChronology()
		w.report.SubIndication = timestampOrderFailure

		return false, err
	}

	if err := w.graph.extract(w.ctx, stamp.candidate, stamp.assertion.TokenSHA256(), stamp.upper); err != nil {
		return false, err
	}

	w.report.Steps = append(w.report.Steps, Step{Clause: clause5623, Action: stageExtractExactObjectPoe, Source: stamp.assertion.TokenSHA256(), Before: w.now, After: stamp.upper})

	return true, nil
}

func (w *validationWorkflow) rejectTimestampChronology() {
	w.report.Stamps[len(w.report.Stamps)-1].Indication = Indeterminate
	w.report.Stamps[len(w.report.Stamps)-1].SubIndication = timestampOrderFailure
}

func (w *validationWorkflow) verifySigner() error {
	if w.report.Best.Before(w.certificate.NotBefore) {
		w.report.Indication, w.report.SubIndication = Failed, codeNotYetValid

		return ErrValidation
	}

	if w.config.Scope != Complete {
		return w.verifyScopedSigner()
	}

	current, assessment, currentErr := w.signerSession.ValidateCurrentCertificate(w.ctx, w.input.Certificate)

	w.report.Certificate = assessment
	if currentErr != nil && (w.ctx.Err() != nil || errors.Is(currentErr, pki.ErrLimit)) {
		return currentErr
	}

	w.material = signedMaterial{digest: w.input.Signature, certificate: w.input.Certificate, algorithm: w.input.SignatureMethod, hashes: w.input.Hashes, uses: w.input.Uses}
	sub := assessment.SubIndication

	if w.config.RecheckSignerFreshness && sub == tryLater && assessment.StaleEvidence != nil && w.report.Best.Before(w.now) && materialReliable(w.material, w.certificate, w.now, w.config.SignerHistory.CryptoConstraints) {
		retry, detail, err := w.signerSession.ValidateCertificateFreshnessAt(w.ctx, w.input.Certificate, w.report.Best)
		if w.ctx.Err() != nil || errors.Is(err, pki.ErrLimit) {
			return errors.Join(w.ctx.Err(), err)
		}

		if err == nil && detail.Path.FingerprintSHA256() == assessment.Path.FingerprintSHA256() {
			w.report.Initial, w.report.Certificate = assessment, detail
			w.report.Steps = append(w.report.Steps, Step{Clause: "5.5.4", Action: "recheck-signer-freshness", Object: w.input.Signature, Before: w.now, After: w.report.Best})
			w.report.Current, w.report.Validation = retry, w.now

			return nil
		}
	}

	if currentErr == nil {
		if materialReliable(w.material, w.certificate, w.now, w.config.SignerHistory.CryptoConstraints) {
			w.report.Current, w.report.Validation = current, w.now
			return nil
		}

		sub = cryptoFailure
	}

	if err := w.rejectLateContent(sub); err != nil {
		return err
	}

	assessment.SubIndication = sub
	past := pastSignature(w.ctx, w.signerSession, w.material, assessment, w.report.Proofs, w.config.SignerHistory)
	w.report.recordPast(w.material, sub, past)

	if past.indication != Passed {
		w.report.Indication, w.report.SubIndication = past.indication, past.sub

		return errors.Join(ErrValidation, past.err)
	}

	w.report.Past, w.report.Path, w.report.Validation = past.result, past.result.Path(), past.result.ValidationTime()

	return nil
}

func (w *validationWorkflow) verifyDelay() error {
	hasSignatureTimestamp := false

	for _, candidate := range w.input.Timestamps {
		if !candidate.Archive && !candidate.Content {
			hasSignatureTimestamp = true
		}
	}

	if w.config.TimestampDelay == nil || !hasSignatureTimestamp {
		return nil
	}

	satisfied := false

	if w.input.ClaimedTimeAfter != nil {
		var err error

		satisfied, err = w.input.ClaimedTimeAfter(w.report.Best.Add(-*w.config.TimestampDelay))
		if err != nil {
			return err
		}
	} else if !w.input.ClaimedTime.IsZero() {
		satisfied = w.input.ClaimedTime.Add(*w.config.TimestampDelay).After(w.report.Best)
	}

	if !satisfied {
		w.report.SubIndication = signatureConstraintsFailure

		return ErrValidation
	}

	return nil
}

func (w *validationWorkflow) finish() error {
	if !historicalMaterialReliable(w.material, w.certificate, w.report.Proofs, w.config.SignerHistory.CryptoConstraints) {
		w.report.SubIndication = cryptoFailure

		return ErrValidation
	}

	if err := w.ctx.Err(); err != nil {
		return err
	}

	w.report.Indication = Passed
	w.report.Steps = append(w.report.Steps, Step{Clause: w.returnClause(), Action: stageReturnPassed, Object: w.input.Signature, Before: w.now, After: w.report.Validation})

	return nil
}

func validate(ctx context.Context, c Config, input Input, now time.Time, signerEvidence, tsaEvidence pki.Evidence) (_ *Report, resultError error) {
	report := &Report{At: now, Best: now}

	defer func() {
		if resultError != nil {
			report.Cause = resultError
		}
	}()

	workflow := validationWorkflow{
		ctx: ctx, config: c, input: input, now: now, report: report,
		signerEvidence: signerEvidence, tsaEvidence: tsaEvidence,
	}
	if err := workflow.initialize(); err != nil {
		return report, err
	}

	if err := workflow.proveObjects(); err != nil {
		return report, err
	}

	if err := workflow.verifySigner(); err != nil {
		return report, err
	}

	if err := workflow.verifyDelay(); err != nil {
		return report, err
	}

	if err := workflow.finish(); err != nil {
		return report, err
	}

	return report, nil
}

func (w *validationWorkflow) proveObjects() error {
	for _, step := range []func() error{w.admitEvidence, w.prepareTimestamps, w.preparePaths, w.prepareGraph, w.processTimestamps} {
		if err := step(); err != nil {
			return err
		}
	}

	return nil
}

func validateStamp(ctx context.Context, c Config, stamp preparedStamp, now time.Time, session *pki.HistoricalSession, report *Report) (Stamp, error) {
	proofs := report.Proofs
	assertion := stamp.assertion
	info := assertion.Info()
	out := Stamp{Token: assertion.TokenSHA256(), Certificate: sha256.Sum256(assertion.CertificateDER()), Generation: info.GenTime(), Upper: stamp.upper, Archive: stamp.candidate.Archive, Content: stamp.candidate.Content, Ordering: info.Ordering()}
	out.Best, _ = proofs.Earliest(out.Token)

	material := signedMaterial{digest: out.Token, certificate: assertion.CertificateDER(), algorithm: cmsAlgorithm(assertion.SignatureAlgorithmOID(), assertion.SignatureHash()), hashes: []crypto.Hash{assertion.SignatureHash(), info.Imprint().Hash}}
	if material.algorithm == x509.UnknownSignatureAlgorithm {
		out.SubIndication = lexicon.HistoricalCodeSigCryptoFailure
		return out, ErrValidation
	}

	assessment, err := checkTSACertificate(ctx, c, session, stamp, now)
	out.Assessment = &assessment

	if err != nil && (ctx.Err() != nil || errors.Is(err, pki.ErrLimit)) {
		return out, err
	}

	if assessment.SubIndication == outOfBounds && now.After(stamp.certificate.NotAfter) &&
		withinCertificate(out.Generation, stamp.certificate) && c.TSAIssuerAssurances[out.Token] == out.Certificate &&
		hasCurrentTSAStatus(assessment, out.Certificate) {
		assessment.SubIndication = outNotRevoked
		out.IssuerAssured = true
	}

	if err == nil && materialReliable(material, stamp.certificate, now, c.TSAHistory.CryptoConstraints) {
		out.Validation = now
	} else {
		sub := assessment.SubIndication
		if err == nil {
			sub = cryptoFailure
		}

		if c.Scope != Complete {
			out.SubIndication = sub

			return out, errors.Join(ErrValidation, err)
		}

		pastInput := assessment
		pastInput.SubIndication = sub
		past := pastSignature(ctx, session, material, pastInput, proofs, c.TSAHistory)
		report.recordPast(material, sub, past)

		if past.indication != Passed {
			out.Indication, out.SubIndication = past.indication, past.sub
			return out, errors.Join(ErrValidation, past.err)
		}

		out.Past = past.result
		out.Path, out.Validation = past.result.Path(), past.result.ValidationTime()
	}
	// §5.6.3.4(5b/c): the imprint hash must still be reliable at a separately
	// proven time of the token. GenTime itself cannot prove its own token existed.
	if !hashReliable(info.Imprint().Hash, out.Best, c.TSAHistory.CryptoConstraints) {
		out.SubIndication = cryptoFailure
		return out, ErrValidation
	}

	imprint := info.Imprint()
	out.ImprintHash = imprint.Hash
	out.ImprintHex = hex.EncodeToString(imprint.Digest)
	out.Indication = Passed

	return out, nil
}

// An issuer assurance supplements authenticated status. It never replaces
// a missing, stale, revoked or unretained response.
func hasCurrentTSAStatus(a pki.CertificateAssessment, target [sha256.Size]byte) bool {
	if a.Path == nil || a.StaleEvidence != nil {
		return false
	}

	for _, fact := range a.Evidence {
		if decodeDigest(fact.TargetCertificateSHA256()) == target && fact.AuthenticationStatus() == pki.Valid &&
			(fact.AssertedStatus() == string(pki.OCSPGood) || fact.AssertedStatus() == "not-listed") {
			return true
		}
	}

	return false
}

// A rejected delegated responder has its own historical proof obligations.
// Preserve the current OCSP verifier's target-level failure in that case.
// A responder is not a CA in the timestamp certificate chain.
func checkTSACertificate(ctx context.Context, c Config, session *pki.HistoricalSession, stamp preparedStamp, now time.Time) (pki.CertificateAssessment, error) {
	// An expired TSA fails ordinary PKIX before OCSP is considered. Let
	// the historical session authenticate status and apply archiveCutoff
	// before classifying expiry, as for a CRL-backed TSA.
	if c.TSA.RevocationMode() == pki.RequireOCSP && !now.After(stamp.certificate.NotAfter) {
		_, detail, err := session.VerifyCurrent(ctx, stamp.certificate.Raw)
		if err != nil {
			return pki.CertificateAssessment{At: now, SubIndication: currentSubIndication(err, detail, stamp.certificate, now), Evidence: detail.Evidence()}, err
		}
	}

	_, assessment, err := session.ValidateCurrentCertificate(ctx, stamp.certificate.Raw)

	return assessment, err
}

func currentSubIndication(err error, report pki.Report, certificate *x509.Certificate, now time.Time) string {
	if certificate != nil && (now.Before(certificate.NotBefore) || now.After(certificate.NotAfter)) {
		return outOfBounds
	}

	if errors.Is(err, pki.ErrRevoked) {
		if certificate != nil && suspended(certificate.Raw, report.Evidence()) {
			return tryLater
		}

		if certificate != nil {
			target := sha256.Sum256(certificate.Raw)
			for _, assertion := range report.Evidence() {
				if assertion.AssertedStatus() == assertedRevoked && decodeDigest(assertion.TargetCertificateSHA256()) != target {
					return revokedCA
				}
			}
		}

		return revoked
	}

	if errors.Is(err, pki.ErrUnavailable) {
		return tryLater
	}

	if errors.Is(err, pki.ErrCertificate) || errors.Is(err, timestamp.ErrTrust) {
		return noChain
	}

	return lexicon.HistoricalCodeChainConstraintsFailure
}

func removeTimestampSources(input Input, groups ...pki.Evidence) (pki.Evidence, pki.Evidence, error) {
	for _, group := range groups {
		if len(group.Sources) > maximumSourceObservations {
			return pki.Evidence{}, pki.Evidence{}, ErrLimit
		}
	}

	allowed := make(map[[sha256.Size]byte]struct{}, len(input.Timestamps))
	for _, candidate := range input.Timestamps {
		if candidate.Token != nil {
			allowed[sha256.Sum256(candidate.Token.DER())] = struct{}{}
		}
	}

	for _, proof := range input.ArchiveProofs {
		for _, token := range proof.Tokens {
			allowed[token] = struct{}{}
		}
	}

	for index := range groups {
		var sources []*evidence.Observation

		for _, source := range groups[index].Sources {
			if source == nil || !source.Valid() {
				return pki.Evidence{}, pki.Evidence{}, ErrInput
			}

			if source.Kind() == evidence.Timestamp {
				if _, exists := allowed[source.DigestSHA256()]; !exists {
					return pki.Evidence{}, pki.Evidence{}, ErrInput
				}
			} else {
				sources = append(sources, source)
			}
		}

		groups[index].Sources = sources
	}

	return groups[0], groups[1], nil
}

func uniqueDER(existing [][]byte, raw []byte) [][]byte {
	for _, previous := range existing {
		if bytes.Equal(previous, raw) {
			return existing
		}
	}

	return append(existing, raw)
}
