package xades

import (
	"bytes"
	"fmt"
)

func (v *HistoricalValidator) checkCertificatePathReferences(baseline *BaselineResult, report *HistoricalReport) error {
	const (
		clause = "5.2.8.4.2.1"
		action = "signing-certificate-references"
	)

	refs := baseline.CertificateReferences()
	if !v.requireCertificatePathReferences && len(refs) <= 1 {
		// VerifyBaseline already bound the first digest to the selected signer.
		return nil
	}

	var chain [][]byte
	if report.state.Past != nil {
		chain = report.state.Past.Path().ChainDER()
	} else if report.state.Current != nil {
		chain = report.state.Current.ChainDER()
	}

	if len(chain) == 0 || len(refs) == 0 {
		return report.constraintFailure(clause, action, ErrCertificate)
	}

	matched := make([]bool, len(chain))

	for index, ref := range refs {
		found := false

		for i, der := range chain {
			if bytes.Equal(ref.certificate, der) {
				matched[i] = true
				found = true

				break
			}
		}

		if !found {
			return report.constraintFailure(clause, action, fmt.Errorf("%w: signed certificate reference %d outside validated path", ErrCertificate, index))
		}
	}

	if v.requireCertificatePathReferences {
		for i, ok := range matched {
			if !ok {
				return report.constraintFailure(clause, action, fmt.Errorf("%w: missing signed reference for path certificate %d", ErrCertificate, i))
			}
		}
	}

	report.recordConstraint(clause, action, "")

	return nil
}
