package xades

import (
	"context"
	"crypto"
	"fmt"
	"io"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xmldsig"
)

// AddArchiveOptions selects the timestamp request and canonicalization for an archive
// timestamp.
type AddArchiveOptions struct {
	// Request selects the archive timestamp request's imprint, policy, nonce and
	// certificate options.
	Request timestamp.RequestOptions
	// Canonicalization defaults to Exclusive C14N.
	Canonicalization string
}

// AddArchiveTimestamp preserves existing evidence/archives in a new snapshot.
// All old and new timestamps must verify with the already embedded material.
// Changing TSA to one requiring new evidence needs a separate augmentation
// profile; this operation does not append unauthenticated fallback evidence.
func (v *Validator) AddArchiveTimestamp(ctx context.Context, doc *document.Document, selected document.Element, certificate []byte, at time.Time, transport timestamp.Transport, o AddArchiveOptions) (*document.Document, *ValidationResult, error) {
	if v == nil || ctx == nil {
		return nil, nil, ErrProfile
	}

	base := *v
	base.minimum = LevelLT

	verified, e := base.ValidateEnveloped(ctx, doc, selected, certificate, at, ValidationEvidence{})
	if e != nil {
		return nil, nil, e
	}

	if len(verified.archives) >= v.maxArchives {
		return nil, nil, ErrLevel
	}

	material, e := parsePreservation(ctx, selected, v.maxArchives)
	if e != nil {
		return nil, nil, e
	}

	method := o.Canonicalization
	if method == "" {
		method = c14n.Exclusive
	}

	imprint, e := archiveImprint(ctx, verified.basic, material.unsigned, document.Element{}, method, v.maxArchiveBytes, o.Request.Hash)
	if e != nil {
		return nil, nil, e
	}

	request, e := timestamp.CreateImprintRequest(imprint, o.Request)
	if e != nil {
		return nil, nil, e
	}

	tsa, e := v.tsa.WithEvidenceCertificates(appendUnique(append([][]byte(nil), verified.material.Certificates...), certificate))
	if e != nil {
		return nil, nil, e
	}

	token, e := tsa.Fetch(ctx, transport, request, at, verified.material.evidence())
	if e != nil {
		return nil, nil, e
	}

	return v.appendArchive(ctx, doc, selected, certificate, at, method, token.Token())
}

// AttachArchiveTimestamp authenticates a previously obtained token against the
// archive input. With no original request, it makes no nonce-correlation claim.
func (v *Validator) AttachArchiveTimestamp(ctx context.Context, doc *document.Document, selected document.Element, certificate []byte, at time.Time, tokenDER []byte, method string) (*document.Document, *ValidationResult, error) {
	return v.AttachArchiveTimestamps(ctx, doc, selected, certificate, at, [][]byte{tokenDER}, method)
}

// AttachArchiveTimestamps verifies all supplied RFC 3161 tokens against one
// non-distributed archive input and appends a single v1.4.1 ArchiveTimeStamp.
// Distinct TSA signing certificates are required for parallel tokens. The
// configured archive count limits tokens across all containers. No request
// nonce correlation or legal independence of the authorities is inferred.
func (v *Validator) AttachArchiveTimestamps(ctx context.Context, doc *document.Document, selected document.Element, certificate []byte, at time.Time, tokensDER [][]byte, method string) (*document.Document, *ValidationResult, error) {
	if v == nil || ctx == nil || len(tokensDER) == 0 {
		return nil, nil, ErrProfile
	}

	if len(tokensDER) > v.maxArchives {
		return nil, nil, ErrLevel
	}

	if method == "" {
		method = c14n.Exclusive
	}

	if !timestampCanonicalization(method) {
		return nil, nil, ErrTimestamp
	}

	base := *v
	base.minimum = LevelLT

	verified, err := base.ValidateEnveloped(ctx, doc, selected, certificate, at, ValidationEvidence{})
	if err != nil {
		return nil, nil, err
	}

	if len(verified.archives) > v.maxArchives-len(tokensDER) {
		return nil, nil, ErrLevel
	}

	tokens := make([]*timestamp.Token, 0, len(tokensDER))
	for _, raw := range tokensDER {
		if len(raw) > v.maxTokenBytes {
			return nil, nil, ErrTimestamp
		}

		token, err := timestamp.ParseToken(ctx, raw)
		if err != nil {
			return nil, nil, err
		}

		tokens = append(tokens, token)
	}
	// The new snapshot must pass full validation before it can escape.
	return v.appendArchive(ctx, doc, selected, certificate, at, method, tokens...)
}

func (v *Validator) validatePreserved(ctx context.Context, doc *document.Document, sig document.Element, certificate []byte, at time.Time) (*ValidationResult, error) {
	if v.tsa == nil || v.signer.RevocationMode() == pki.NoRevocation || v.tsa.RevocationMode() == pki.NoRevocation {
		return nil, ErrLevel
	}

	basic, e := verifyBasicEnveloped(ctx, doc, sig, certificate, v.basic, true)
	if e != nil {
		return nil, e
	}

	material, e := parsePreservation(ctx, sig, v.maxArchives)
	if e != nil {
		return nil, e
	}

	signerTrust, e := v.signer.WithIntermediateCertificates(material.signer.Certificates)
	if e != nil {
		return nil, e
	}

	trust, _, e := signerTrust.Verify(ctx, certificate, at, material.signer.evidence())
	if e != nil {
		return nil, e
	}

	if trust.RevocationStatus() != pki.Valid {
		return nil, ErrLevel
	}
	// The embedded signer chain (including a certificate-form trust anchor)
	// must be complete; the trust ANCHOR decision remains out-of-band.
	available := append(append([][]byte(nil), material.signer.Certificates...), certificate)
	for _, cert := range trust.ChainDER() {
		if len(subtractDER([][]byte{cert}, available...)) != 0 {
			return nil, fmt.Errorf("%w: incomplete embedded signer chain", ErrLevel)
		}
	}

	certs := appendUnique(append([][]byte(nil), available...), material.tsa.Certificates...)

	tsa, e := v.tsa.WithEvidenceCertificates(certs)
	if e != nil {
		return nil, e
	}

	tsaProof := material.tsa.evidence()
	// Sharing revocation material is permitted; each response/CRL is still
	// checked against its actual issuer and target by the verifier.
	tsaProof.CRLs = appendUnique(tsaProof.CRLs, material.signer.CRLs...)
	tsaProof.OCSPResponses = appendUnique(tsaProof.OCSPResponses, material.signer.OCSPResponses...)

	timed, e := normalizeTimed(TimedOptions{Basic: v.basic, TSA: tsa, At: at, Evidence: tsaProof, MaxTimestamps: v.maxTimestamps, MaxTokenBytes: v.maxTokenBytes})
	if e != nil {
		return nil, e
	}

	stamps, e := verifySignatureTimestampsMode(ctx, sig, timed, false, true)
	if e != nil {
		return nil, e
	}

	for _, r := range stamps {
		if e := completeTSAChain(ctx, r, certs); e != nil {
			return nil, e
		}

		if r.Trust().RevocationStatus() != pki.Valid {
			return nil, ErrLevel
		}
	}

	result := &ValidationResult{basic: basic, trust: trust, timestamps: stamps, level: LevelLT, at: at, material: material.signer}
	result.material.Certificates = appendUnique(result.material.Certificates, material.tsa.Certificates...)
	result.material.CRLs = appendUnique(result.material.CRLs, material.tsa.CRLs...)
	result.material.OCSPResponses = appendUnique(result.material.OCSPResponses, material.tsa.OCSPResponses...)

	previous := time.Time{}
	for _, stamp := range stamps {
		if stamp.Info().GenTime().After(previous) {
			if e := completeTSAChain(ctx, stamp, certs); e != nil {
				return nil, e
			}

			previous = stamp.Info().GenTime()
		}
	}

	if err := validatePreservedArchives(ctx, &material, &timed, basic, v, tsa, &at, &tsaProof, &previous, certs, result); err != nil {
		return nil, err
	}

	if len(result.archives) > 0 {
		result.level = LevelLTA
	} else if v.minimum == LevelLTA {
		return nil, ErrLevel
	}

	return result, nil
}

func (v *Validator) appendArchive(ctx context.Context, doc *document.Document, selected document.Element, certificate []byte, at time.Time, method string, tokens ...*timestamp.Token) (*document.Document, *ValidationResult, error) {
	limit := v.maxTokenBytes
	if limit == 0 {
		limit = defaultTimestampTokenBytes
	}

	draft, un, e := unsignedDraft(ctx, doc, selected)
	if e != nil {
		return nil, nil, e
	}

	archive := node141(nameArchiveTimeStamp)
	archive.NS = append(archive.NS, tree.Namespace{Prefix: lexicon.PrefixDSig, URI: xmldsig.Namespace}, tree.Namespace{Prefix: prefixXAdES, URI: Namespace})
	cm := dsnode(lexicon.DSigElementCanonicalizationMethod)
	attr(cm, lexicon.SecurityAttrAlgorithm, method)
	add(archive, cm)

	for _, token := range tokens {
		if token.Size() > limit {
			return nil, nil, ErrTimestamp
		}

		enc := xnode(nameEncapsulatedTimeStamp)
		attr(enc, lexicon.SecurityAttrEncoding, encodingDER)

		encoded, e := encodeBase64(ctx, token.Size(), token.WriterTo(ctx))
		if e != nil {
			return nil, nil, e
		}

		text(enc, encoded)
		add(archive, enc)
	}

	add(un, archive)

	parsed, e := publishDraft(ctx, draft)
	if e != nil {
		return nil, nil, e
	}

	full := *v
	full.minimum = LevelLTA

	r, e := full.ValidateEnveloped(ctx, parsed, xmldsig.Signatures(parsed)[0], certificate, at, ValidationEvidence{})
	if e != nil {
		return nil, nil, e
	}

	return parsed, r, nil
}

func completeTSAChain(ctx context.Context, stamp *timestamp.Result, certificates [][]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	present := append(append([][]byte(nil), certificates...), stamp.Token().Certificates()...)
	for _, c := range stamp.Trust().ChainDER() {
		if len(subtractDER([][]byte{c}, present...)) != 0 {
			return fmt.Errorf("%w: incomplete embedded TSA chain", ErrLevel)
		}
	}

	return nil
}

func validatePreservedArchives(ctx context.Context, material *preservation, timed *TimedOptions, basic *BasicResult, v *Validator, tsa *timestamp.Verifier, at *time.Time, tsaProof *pki.Evidence, previous *time.Time, certs [][]byte, result *ValidationResult) error {
	for _, archive := range material.archives {
		method, tokens, e := parseTimeStamp(ctx, archive, timed.MaxTokenBytes)
		if e != nil {
			return e
		}

		if len(tokens) > v.maxArchives-len(result.archives) {
			return ErrLevel
		}

		latest := *previous

		var authorities [][]byte

		for _, raw := range tokens {
			stamp, e := v.verifyArchiveToken(ctx, basic, material.unsigned, archive, method, raw, tsa, at, tsaProof, previous, certs)
			if e != nil {
				return e
			}

			if containsDER(authorities, stamp.TSACertificateDER()) {
				return fmt.Errorf("%w: repeated archive TSA", ErrProfile)
			}

			authorities = append(authorities, stamp.TSACertificateDER())
			if stamp.Info().GenTime().After(latest) {
				latest = stamp.Info().GenTime()
			}

			result.archives = append(result.archives, stamp)
		}

		*previous = latest
	}

	return nil
}

func (v *Validator) verifyArchiveToken(ctx context.Context, basic *BasicResult, unsigned, archive document.Element, method string, raw []byte, tsa *timestamp.Verifier, at *time.Time, tsaProof *pki.Evidence, previous *time.Time, certs [][]byte) (*timestamp.Result, error) {
	token, e := timestamp.ParseToken(ctx, raw)
	if e != nil {
		return nil, e
	}

	imprint, e := archiveImprint(ctx, basic, unsigned, archive, method, v.maxArchiveBytes, token.UnverifiedInfo().Imprint().Hash)
	if e != nil {
		return nil, e
	}

	stamp, e := tsa.Verify(ctx, token, timestamp.Expectation{Imprint: imprint}, *at, *tsaProof)
	if e != nil {
		return nil, timestampFailure(raw, token, imprint, true, e)
	}

	if stamp.Trust().RevocationStatus() != pki.Valid || stamp.Info().GenTime().Before(*previous) {
		return nil, fmt.Errorf("%w: archive trust/chronology", ErrTimestamp)
	}

	if e := completeTSAChain(ctx, stamp, certs); e != nil {
		return nil, e
	}

	return stamp, nil
}

// writeArchiveInput implements EN 319 132-1 5.5.2.3's non-distributed input for this
// closed profile: processed References; SignedInfo; SignatureValue; KeyInfo;
// preceding unsigned properties; other Objects (none in this
// profile). It never merely timestamps the SignatureValue a second time.
func writeArchiveInput(ctx context.Context, dst io.Writer, basic *BasicResult, unsigned, before document.Element, method string, maximum int) error {
	if ctx == nil || basic == nil || !unsigned.Valid() || !timestampCanonicalization(method) || maximum < 1 {
		return ErrProfile
	}

	b := &streamio.Writer{Context: ctx, Target: dst, Limit: int64(maximum), LimitError: fmt.Errorf("%w: archive input budget", ErrProfile)}

	if err := archiveInputReferences(ctx, basic, b); err != nil {
		return err
	}

	sig := basic.Signature().Signature()
	for _, local := range []string{lexicon.DSigElementSignedInfo, lexicon.DSigElementSignatureValue, lexicon.DSigElementKeyInfo} {
		n, e := childNamed(sig, ds(local))
		if e != nil {
			return e
		}

		options := c14n.Options{Algorithm: method, MaxOutputBytes: maximum}

		if e = c14n.WriteElement(ctx, b, n, options); e != nil {
			return e
		}
	}

	stopped := !before.Valid()
	for _, n := range unsigned.Children() {
		if before.Valid() && n.Same(before) {
			stopped = true
			break
		}

		if e := c14n.WriteElement(ctx, b, n, c14n.Options{Algorithm: method, MaxOutputBytes: maximum}); e != nil {
			return e
		}
	}

	if !stopped {
		return ErrProfile
	}
	// verifyBasicEnveloped already enforces one Object containing QualifyingProperties.
	// Other Objects, Manifest/external and distributed Include mechanisms are
	// not silently interpreted by the restricted archive implementation.
	return nil
}

func archiveImprint(ctx context.Context, basic *BasicResult, unsigned, before document.Element, method string, maximum int, h crypto.Hash) (timestamp.Imprint, error) {
	return timestampImprint(h, func(dst io.Writer) error {
		return writeArchiveInput(ctx, dst, basic, unsigned, before, method, maximum)
	})
}

func archiveInputReferences(ctx context.Context, basic *BasicResult, b io.Writer) error {
	for _, ref := range basic.Signature().References() {
		if e := ctx.Err(); e != nil {
			return e
		}

		if _, e := ref.WriteDigestInput(ctx, b); e != nil {
			return e
		}
	}

	return nil
}
