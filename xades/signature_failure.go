package xades

import (
	"context"
	"errors"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/resource"
	"github.com/skarm/xmlsec/xmldsig"
)

const (
	codeTryLater        = "TRY_LATER"
	subHashFailure      = "HASH_FAILURE"
	subSignatureFailure = lexicon.HistoricalCodeSigCryptoFailure
)

// A reference digest mismatch and a rejected SignatureValue are distinct
// outcomes. A permitted reference that cannot be read proves neither.
func signatureSubIndication(err error) string {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded), errors.Is(err, reference.ErrLimit), errors.Is(err, reference.ErrPolicy), errors.Is(err, xmldsig.ErrPolicy):
		return ""
	case errors.Is(err, ErrNoSigningCertificate):
		return "NO_SIGNING_CERTIFICATE_FOUND"
	case errors.Is(err, errBaseFormat):
		return codeFormatFailure
	case errors.Is(err, ErrPolicyUnavailable):
		return "SIGNATURE_POLICY_NOT_AVAILABLE"
	case errors.Is(err, ErrPolicyProcessing):
		return "POLICY_PROCESSING_ERROR"
	case errors.Is(err, xmldsig.ErrDigest):
		return subHashFailure
	case errors.Is(err, xmldsig.ErrSignature):
		return subSignatureFailure
	case errors.Is(err, ErrClaimedSigningTime), errors.Is(err, ErrDataObjectFormat), errors.Is(err, ErrProductionPlace):
		return codeSignatureConstraintsFailure
	}

	if ref, ok := errors.AsType[*xmldsig.ReferenceError](err); ok && (ref.Stage == "resolve" && errors.Is(err, reference.ErrUnresolvedID) || errors.Is(err, resource.ErrResource)) {
		return "SIGNED_DATA_NOT_FOUND"
	}

	return ""
}

func (r *HistoricalReport) signatureFailure(err error) {
	r.state.Cause = err

	r.state.SubIndication = signatureSubIndication(err)
	switch r.state.SubIndication {
	case subHashFailure, subSignatureFailure, codeFormatFailure:
		r.state.Indication = historical.Failed
	case "":
		r.state.SubIndication = codeFormatFailure
	}
}

var errBaseFormat = errors.New("xades: malformed base signature")

func checkBaseFormat(ctx context.Context, doc *document.Document, selected document.Element) error {
	err := xmldsig.CheckSignatureFormat(ctx, doc, selected)
	if errors.Is(err, xmldsig.ErrStructure) {
		return errors.Join(errBaseFormat, ErrProfile, err)
	}

	if err != nil {
		return errors.Join(ErrProfile, err)
	}

	return nil
}
