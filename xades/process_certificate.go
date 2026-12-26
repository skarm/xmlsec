package xades

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/xmldsig"
)

// ErrNoSigningCertificate means no available signing certificate matched the
// signature's identifier. It is not a cryptographic signature failure.
var ErrNoSigningCertificate = errors.New("xades: no signing certificate found")

// SigningCertificateCandidate is an untrusted input for subsequent validation.
// Reference is one-based. Zero means the candidate came from a signed KeyInfo.
// IssuerSerialWarning reports an optional IssuerSerialV2 differing from the
// candidate's exact DER issuer name and serial number.
type SigningCertificateCandidate struct {
	DER                 []byte
	Reference           int
	IssuerSerialWarning bool
}

// IdentifySigningCertificate checks a caller-supplied certificate against
// SigningCertificateV2 in document order. With nil supplied it looks for
// candidates in the selected signature's direct KeyInfo. If no identifier is
// present a single certificate in a signed KeyInfo is required. No URI is
// fetched. The returned bytes do not establish trust or profile acceptance.
func IdentifySigningCertificate(ctx context.Context, doc *document.Document, selected document.Element, supplied []byte) (*SigningCertificateCandidate, error) {
	return identifySigningCertificate(ctx, doc, selected, supplied, nil)
}

func identifySigningCertificate(ctx context.Context, doc *document.Document, selected document.Element, supplied []byte, indirect *IndirectProperties) (*SigningCertificateCandidate, error) {
	if err := checkBaseFormat(ctx, doc, selected); err != nil {
		return nil, err
	}

	refs, err := signingReferences(ctx, selected, indirect)
	if err != nil {
		return nil, err
	}

	if len(refs) == 0 {
		return signedKeyInfoCandidate(ctx, doc, selected, supplied)
	}

	candidates := [][]byte{supplied}
	if supplied == nil {
		candidates, err = embeddedSigningCandidates(ctx, selected)
		if err != nil {
			return nil, err
		}
	}

	for i, entry := range refs {
		ref, err := parseBaselineCertificate(ctx, entry, candidates, BaselineVerifyOptions{})
		if errors.Is(err, ErrCertificate) {
			continue
		}

		if err != nil {
			return nil, err
		}

		out := &SigningCertificateCandidate{DER: ref.certificate, Reference: i + 1}
		if len(ref.issuerSerial) > 0 {
			certificate, err := cert(ref.certificate)
			if err != nil {
				return nil, err
			}

			expected, err := baselineIssuerSerial(certificate)
			if err != nil {
				return nil, err
			}

			out.IssuerSerialWarning = !bytes.Equal(expected, ref.issuerSerial)
		}

		return out, nil
	}

	return nil, ErrNoSigningCertificate
}

func signingReferences(ctx context.Context, selected document.Element, indirect *IndirectProperties) ([]document.Element, error) {
	if indirect == nil {
		qualifying, err := findBaselineQualifying(selected)
		if err != nil || !qualifying.Valid() {
			return nil, err
		}
	}

	layout, err := indirect.layout(ctx, selected, BaselineVerifyOptions{})
	if err != nil {
		return nil, err
	}

	var refs []document.Element

	for _, field := range layout.signature.Children() {
		if field.Name() != name(nameSigningCertificateV2) {
			continue
		}

		if refs != nil || attrs(field) != nil {
			return nil, ErrProfile
		}

		refs, err = baselineContent(field)
		if err != nil || len(refs) == 0 || len(refs) > maximumSigningCertificateIDs {
			return nil, ErrProfile
		}
	}

	return refs, nil
}

func embeddedSigningCandidates(ctx context.Context, selected document.Element) ([][]byte, error) {
	keyInfo, err := childNamed(selected, ds(lexicon.DSigElementKeyInfo))
	if err != nil {
		return nil, ErrNoSigningCertificate
	}

	var candidates [][]byte

	for _, data := range keyInfo.Children() {
		if data.Name() != ds(lexicon.DSigElementX509Data) {
			continue
		}

		for _, value := range data.Children() {
			if value.Name() != ds(lexicon.DSigElementX509Certificate) {
				continue
			}

			if len(candidates) >= maximumCertificateValues {
				return nil, ErrProfile
			}

			raw, err := decodeElementBase64(ctx, value, maximumRoleCertificateLexicalBytes, maximumCertificateBytes)
			if err != nil {
				return nil, errors.Join(ErrNoSigningCertificate, err)
			}

			candidates = append(candidates, raw)
		}
	}

	if len(candidates) == 0 {
		return nil, ErrNoSigningCertificate
	}

	return candidates, nil
}

func signedKeyInfoCandidate(ctx context.Context, doc *document.Document, selected document.Element, supplied []byte) (*SigningCertificateCandidate, error) {
	candidates, err := embeddedSigningCandidates(ctx, selected)
	if err != nil {
		return nil, err
	}

	if len(candidates) != 1 || supplied != nil && !bytes.Equal(supplied, candidates[0]) {
		return nil, ErrNoSigningCertificate
	}

	certificate, err := cert(candidates[0])
	if err != nil {
		return nil, errors.Join(ErrNoSigningCertificate, err)
	}

	keyInfo, err := childNamed(selected, ds(lexicon.DSigElementKeyInfo))
	if err != nil {
		return nil, err
	}

	if _, err := xmldsig.VerifySignature(ctx, doc, selected, certificate.PublicKey, xmldsig.SignatureOptions{RequiredElements: []document.Element{keyInfo}}); err != nil {
		return nil, errors.Join(ErrNoSigningCertificate, err)
	}

	return &SigningCertificateCandidate{DER: certificate.Raw}, nil
}

// ValidateIdentified selects the configured process and identifies its
// certificate before normal validation. A non-nil supplied certificate pins
// the candidate. A nil certificate opts into untrusted KeyInfo discovery.
// All original trust, coverage, profile and evidence checks still apply.
func (p ValidationProcesses) ValidateIdentified(ctx context.Context, maximum ValidationProcess, doc *document.Document, selected document.Element, supplied []byte, at time.Time, input ValidationEvidence) (*ProcessResult, ProcessReport, error) {
	mode, err := p.selectProcess(maximum)

	report := ProcessReport{Selected: mode, VerificationTime: at, policyID: p.PolicyID}
	if err != nil || at.IsZero() {
		report.Cause = ErrProfile

		return nil, report, report.Cause
	}

	var indirect *IndirectProperties
	if mode == ProcessHistorical {
		indirect = p.Historical.baseline.Indirect
	}

	candidate, err := identifySigningCertificate(ctx, doc, selected, supplied, indirect)
	if err != nil {
		report.Cause = err

		report.SubIndication = signatureSubIndication(err)
		if report.SubIndication == codeFormatFailure {
			report.Indication = Failed
		}

		return nil, report, err
	}

	result, report, err := p.Validate(ctx, mode, doc, selected, candidate.DER, at, input)
	report.IssuerSerialWarning = candidate.IssuerSerialWarning

	return result, report, err
}
