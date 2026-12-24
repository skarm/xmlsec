package xades_test

import (
	"errors"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func schedule(t *testing.T, bits int, end time.Time) *xades.AlgorithmSchedule {
	t.Helper()
	rules := []xades.AlgorithmRule{{URI: xmldsig.ECDSASHA256, KeyBits: bits, Until: end}, {URI: xmldsig.SHA256, Until: end}}
	s, err := xades.NewAlgorithmSchedule(rules)
	if err != nil {
		t.Fatal(err)
	}
	clear(rules)
	return s
}

func TestBaselineAlgorithmSchedule(t *testing.T) {
	path := makeBaselinePath(t)
	src := input(t)
	now := testcert.Now()
	opts := path.options("")
	var calls int
	signer := baselineRecordingSigner{Signer: path.signer, calls: &calls}
	for _, check := range []*xades.AlgorithmCheck{{Schedule: schedule(t, 384, time.Time{}), At: now}, {Schedule: schedule(t, 256, now), At: now}} {
		opts.Validation.Algorithms = check
		var problem *xades.AlgorithmError
		if _, _, err := xades.SignBaseline(t.Context(), src, src.Root(), signer, path.leaf.Raw, opts); !errors.As(err, &problem) || calls != 0 {
			t.Fatal(err, calls)
		}
	}
	opts.Validation.Algorithms = &xades.AlgorithmCheck{Schedule: schedule(t, 256, now), At: now.Add(-time.Nanosecond)}
	doc, r, err := xades.SignBaseline(t.Context(), src, src.Root(), signer, path.leaf.Raw, opts)
	if err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	opts.Validation.Algorithms.At = now
	var problem *xades.AlgorithmError
	if _, err = xades.VerifyBaseline(t.Context(), doc, r.Basic().Signature().Signature(), path.leaf.Raw, opts.Validation); !errors.As(err, &problem) || len(problem.Failures) != 2 {
		t.Fatal(err)
	}
	if _, err := xades.NewAlgorithmSchedule([]xades.AlgorithmRule{{URI: xmldsig.ECDSASHA256, KeyBits: 256}, {URI: "http://www.w3.org/2001/04/xmldsig-more#md5"}}); err == nil {
		t.Fatal("MD5 enabled")
	}
}

func TestProcessConstraints(t *testing.T) {
	chain, doc, _, _ := preparedLT(t)
	p := validationProcesses(t, chain)
	now := testcert.Now()
	sig := xmldsig.Signatures(doc)[0]
	for _, mode := range []xades.ValidationProcess{xades.ProcessCurrent, xades.ProcessWithTime, xades.ProcessHistorical} {
		policy := xades.SignatureConstraints{Algorithms: schedule(t, 256, now.Add(time.Hour)), Required: []document.Name{{Space: xades.Namespace, Local: "SigningTime"}}, MinSignatureTimestamps: 1}
		verify := func() (*xades.ProcessResult, xades.ProcessReport, error) {
			return policy.Validate(t.Context(), p, mode, doc, sig, chain.Leaf.Raw, now, xades.ValidationEvidence{})
		}
		if _, report, err := verify(); err != nil {
			t.Fatalf("%s %s %v", mode, report.SubIndication, err)
		}
		policy.MinArchiveTimestamps = 1
		policy.Required = append(policy.Required, document.Name{Space: xades.Namespace, Local: "CertificateValues"})
		result, report, err := verify()
		var missing *xades.ConstraintError
		if result != nil || !errors.As(err, &missing) || missing.ArchiveTimestampShortfall != 1 || len(missing.Missing) != 1 || report.SubIndication != "SIG_CONSTRAINTS_FAILURE" || report.Indication != xades.Indeterminate || len(report.Presentation().SignerDER) != 0 {
			t.Fatal(mode, report, err)
		}
		policy.Algorithms = schedule(t, 384, now.Add(-time.Hour))
		result, report, err = verify()
		var failure *xades.AlgorithmError
		if result != nil || !errors.As(err, &failure) || !errors.As(err, &missing) || len(failure.Failures) != 2 || report.SubIndication != "CRYPTO_CONSTRAINTS_FAILURE_NO_POE" {
			t.Fatal(mode, report, err)
		}
		if mode == xades.ProcessWithTime && !failure.At.Equal(now.Add(-time.Second)) {
			t.Fatal(failure.At)
		}
		if mode == xades.ProcessHistorical && !failure.At.Equal(report.Historical.ValidationTime()) {
			t.Fatal(failure.At)
		}
	}
}
