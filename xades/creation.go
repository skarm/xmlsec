package xades

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/pki"
)

// ErrConsent means the application did not authorize signing the presented data.
var ErrConsent = errors.New("xades: signature not authorized")

// CreationReview contains the two exclusive canonical XML inputs selected for
// this enveloped Basic signature. Present these exact inputs, including the
// selected attributes and the implications of signing, to the decision maker.
type CreationReview struct {
	Data             string
	SignedProperties string
	CertificateDER   []byte
	SignatureMethod  string
	Implications     string
}

// BasicCreation configures a single consent-gated signing operation. The
// application supplies the presentation and authentication mechanisms.
// Authenticate must activate only the device associated with the given
// certificate. Neither callback is retried.
type BasicCreation struct {
	Signer         crypto.Signer
	CertificateDER []byte
	Trust          *pki.Verifier
	Evidence       pki.Evidence
	Options        SignOptions
	Implications   string
	Review         func(context.Context, CreationReview) (bool, error)
	Authenticate   func(context.Context, []byte) error
	// Now is the application's clock, defaulting to time.Now. The process
	// supplies the claimed time itself and checks trust again before signing.
	Now func() time.Time
}

// CreationOutcome returns the composed signature only after self-verification.
// Status is OK on success and FAILED on any error.
type CreationOutcome struct {
	Status   string
	Document *document.Document
	Result   *BasicResult
}

type basicApproval struct {
	request BasicCreation
	digests [2][sha256.Size]byte
}

// Create validates the signing certificate including revocation, obtains
// consent and device authentication, signs, then verifies the returned
// document. Documents containing existing signatures are outside this profile.
func (c BasicCreation) Create(ctx context.Context, doc *document.Document) (CreationOutcome, error) {
	failed := CreationOutcome{Status: "FAILED"}
	if ctx == nil || c.Trust == nil || c.Trust.RevocationMode() == pki.NoRevocation || c.Review == nil || c.Authenticate == nil || strings.TrimSpace(c.Implications) == "" {
		return failed, ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return failed, err
	}

	if c.Now == nil {
		c.Now = time.Now
	}

	options := c.Options
	options.ClaimedSigningTime = c.Now().UTC()
	options.Policy.AllowedSignatureMethods = slices.Clone(options.Policy.AllowedSignatureMethods)
	options.Policy.AllowedDigestMethods = slices.Clone(options.Policy.AllowedDigestMethods)
	options.AdditionalCertificateDigests = slices.Clone(options.AdditionalCertificateDigests)

	if source := options.SignaturePolicy; source != nil {
		if len(source.Document) > maximumPolicyDocumentBytes {
			return failed, ErrProfile
		}

		options.SignaturePolicy = &BasicSignaturePolicy{ID: source.ID, Document: bytes.Clone(source.Document)}
	}

	approval := &basicApproval{request: c}

	signed, result, err := signBasicEnveloped(ctx, doc, c.Signer, c.CertificateDER, options, approval)
	if err != nil {
		return failed, err
	}

	refs := result.Signature().References()
	if len(refs) != len(approval.digests) {
		return failed, ErrConsent
	}

	for i, ref := range refs {
		if !bytes.Equal(ref.Digest(), approval.digests[i][:]) {
			return failed, ErrConsent
		}
	}

	return CreationOutcome{Status: "OK", Document: signed, Result: result}, nil
}

func (c BasicCreation) checkTrust(ctx context.Context, der []byte, at time.Time) error {
	if at.IsZero() {
		return ErrProfile
	}

	result, _, err := c.Trust.Verify(ctx, der, at, c.Evidence)
	if err != nil {
		return err
	}

	if result.RevocationStatus() != pki.Valid {
		return ErrCertificate
	}

	return ctx.Err()
}

func (a *basicApproval) authorize(ctx context.Context, data, props document.Element, der []byte, o SignOptions) error {
	if a == nil {
		return nil
	}

	if err := a.request.checkTrust(ctx, der, o.ClaimedSigningTime); err != nil {
		return err
	}

	var inputs [2]string

	for i, element := range []document.Element{data, props} {
		var raw bytes.Buffer
		if err := c14n.WriteElement(ctx, &raw, element, c14n.Options{Algorithm: c14n.Exclusive, MaxOutputBytes: o.Policy.MaxCanonicalBytes}); err != nil {
			return err
		}

		a.digests[i] = sha256.Sum256(raw.Bytes())
		inputs[i] = raw.String()
	}

	accepted, err := a.request.Review(ctx, CreationReview{Data: inputs[0], SignedProperties: inputs[1], CertificateDER: bytes.Clone(der), SignatureMethod: o.SignatureMethod, Implications: a.request.Implications})
	if err != nil || !accepted {
		return errors.Join(ErrConsent, err)
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := a.request.Authenticate(ctx, bytes.Clone(der)); err != nil {
		return err
	}

	return a.request.checkTrust(ctx, der, a.request.Now().UTC())
}
