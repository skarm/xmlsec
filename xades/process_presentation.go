package xades

import (
	"errors"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xmldsig"
)

// ValidationPresentation groups the validation report and a view of accepted
// data. Use ReferenceResult.WriteDigestInput to present the exact transformed
// bytes. Discard its output on any error. Never present the entire input
// document as authenticated merely because a reference resolved inside it.
type ValidationPresentation struct {
	Report           ProcessReport
	Total            string
	PolicyID         string
	VerificationTime time.Time
	// SignerTime is the instant used to establish the signer's status.
	SignerTime time.Time
	SignerDER  []byte
	// SignerChainDER holds the validated path, from the signing certificate
	// to the selected trust anchor. SignerStatus contains the exact status
	// assertions the accepted check used. Both slices are caller-owned.
	SignerChainDER     [][]byte
	SignerStatus       []*pki.VerifiedEvidence
	References         []xmldsig.ReferenceResult
	Manifests          []xmldsig.ManifestResult
	SignedAttributes   []document.Element
	UnsignedAttributes []document.Element
	// Failure is populated for TOTAL-FAILED. Recovery identifies the
	// relevant check for an indeterminate outcome.
	Failure  error
	Recovery string
}

func (r *ProcessResult) signerTrust(mode ValidationProcess) (*pki.Result, *pki.PastCertificateResult) {
	switch mode {
	case ProcessCurrent:
		return r.Current.SignerTrust(), nil
	case ProcessWithTime:
		return r.WithTime.SignerTrust(), nil
	default:
		return r.Historical.CurrentSignerTrust(), r.Historical.PastSignerTrust()
	}
}

func (r *ProcessResult) acceptedBasic(mode ValidationProcess) *BasicResult {
	switch mode {
	case ProcessCurrent:
		return r.Current.Basic()
	case ProcessWithTime:
		return r.WithTime.Basic()
	default:
		return r.Historical.Baseline().Basic()
	}
}

// Presentation returns diagnostics for any outcome. Only successful
// verification supplies a signer, referenced data and signature attributes.
// Unsigned attributes are shown separately even when protected by a timestamp.
func (r ProcessReport) Presentation() ValidationPresentation {
	out := ValidationPresentation{Report: r, PolicyID: r.policyID, Total: r.TotalIndication(), VerificationTime: r.VerificationTime}
	switch r.Indication {
	case Failed:
		out.Failure = r.Cause
	case Passed:
		if r.accepted != nil {
			out.populate(r)
		}
	default:
		out.Recovery = r.recovery()
	}

	return out
}

func (v *ValidationPresentation) populate(r ProcessReport) {
	v.SignerTime = r.VerificationTime
	if r.Historical != nil {
		v.SignerTime = r.Historical.ValidationTime()
	} else if r.WithTime != nil {
		v.SignerTime = r.WithTime.ProofTime()
	}

	if r.signer != nil {
		v.SignerChainDER = r.signer.ChainDER()
		v.SignerStatus = r.signer.Evidence()
	} else if r.past != nil {
		v.SignerChainDER = r.past.Path().ChainDER()
		v.SignerStatus = r.past.Evidence()
	}

	v.SignerDER = r.accepted.CertificateDER()
	signature := r.accepted.Signature()
	v.References = signature.References()
	v.Manifests = signature.Manifests()

	for _, group := range r.accepted.SignedProperties().Children() {
		v.SignedAttributes = append(v.SignedAttributes, group.Children()...)
	}

	qualifying, err := findBaselineQualifying(signature.Signature())
	if err != nil {
		return
	}

	for _, properties := range qualifying.Children() {
		if properties.Name() != name(nameUnsignedProperties) {
			continue
		}

		for _, group := range properties.Children() {
			v.UnsignedAttributes = append(v.UnsignedAttributes, group.Children()...)
		}
	}
}

func (r ProcessReport) recovery() string {
	switch r.SubIndication {
	case "SIGNED_DATA_NOT_FOUND":
		return "Supply the referenced signed data and verify the referenced URI."
	case "NO_SIGNING_CERTIFICATE_FOUND":
		return "Supply the signing certificate matching the signed identifier."
	case "SIGNATURE_POLICY_NOT_AVAILABLE", "POLICY_PROCESSING_ERROR":
		return "Check the local validation policy mapping and its offline document."
	case codeSignatureConstraintsFailure:
		return "Inspect the reported signature constraint and its required evidence."
	case codeTryLater, "REVOCATION_OUT_OF_BOUNDS_NO_POE":
		return "Obtain authenticated revocation data for the required control time."
	case "NO_CERTIFICATE_CHAIN_FOUND", "CHAIN_CONSTRAINTS_FAILURE", "CERTIFICATE_CHAIN_GENERAL_FAILURE":
		return "Check the issuer certificates, configured trust anchors and certificate policy."
	case "OUT_OF_BOUNDS_NOT_REVOKED", "NO_CERTIFICATE_CHAIN_FOUND_NO_POE", "OUT_OF_BOUNDS_NO_POE", "REVOKED_NO_POE", "REVOKED_CA_NO_POE", "CRYPTO_CONSTRAINTS_FAILURE_NO_POE":
		return "Supply authenticated proof of existence from before the reported cutoff."
	}

	if errors.Is(r.Cause, pki.ErrLimit) {
		return "Review the evidence budget and the supplied certificate or status data."
	}

	return "Inspect the reported cause and the failed validation step before retrying."
}
