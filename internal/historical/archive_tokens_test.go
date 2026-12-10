package historical //nolint:testpackage // Checks trust across exact archive renewal bindings.

import (
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
)

func TestArchivePredecessorTrustUsesImmediateSuccessorTime(t *testing.T) {
	t.Parallel()

	issuer := newTimestampIssuer(t)
	now := testcert.Now()
	accuracy := time.Millisecond
	initial := issuer.issueStamp(t, 1, now.Add(-4*time.Minute), &accuracy, false, []byte("archived object"))
	renewal := issuer.issueStamp(t, 2, now.Add(-2*time.Minute), &accuracy, false, initial.candidate.Token.DER())
	current := issuer.issueStamp(t, 3, now.Add(-30*time.Second), &accuracy, false, renewal.candidate.Token.DER())
	tokens := []ArchiveToken{
		{Token: initial.candidate.Token, Imprint: initial.candidate.Imprint, ChainStart: true},
		{Token: renewal.candidate.Token, Imprint: renewal.candidate.Imprint},
		{Token: current.candidate.Token, Imprint: current.candidate.Imprint},
	}

	freshCRL := issueArchiveTestCRL(t, issuer, 2, now.Add(-time.Minute), now.Add(time.Hour))
	evidence := pki.Evidence{CRLs: [][]byte{freshCRL}}
	first, last, err := VerifyArchiveTokens(t.Context(), issuer.verifier, now, evidence, pki.HistoricalOptions{}, nil, tokens, nil)
	if !errors.Is(err, pki.ErrUnavailable) || !first.Generation.IsZero() || !last.Generation.IsZero() {
		t.Fatalf("renewal predating the available CRL = %v, %v, %v", first, last, err)
	}

	olderCRL := issueArchiveTestCRL(t, issuer, 1, now.Add(-5*time.Minute), now.Add(-time.Minute))
	evidence.CRLs = append(evidence.CRLs, olderCRL)
	first, last, err = VerifyArchiveTokens(t.Context(), issuer.verifier, now, evidence, pki.HistoricalOptions{}, nil, tokens, nil)
	if err != nil || !first.Generation.Equal(initial.assertion.Info().GenTime()) || !last.Generation.Equal(current.assertion.Info().GenTime()) {
		t.Fatalf("renewal with evidence for each validation time = %v, %v, %v", first, last, err)
	}
}

func issueArchiveTestCRL(t *testing.T, issuer timestampIssuer, number int64, issued, next time.Time) []byte {
	t.Helper()

	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(number), ThisUpdate: issued, NextUpdate: next,
	}, issuer.chain.Root, issuer.chain.RootKey)
	if err != nil {
		t.Fatal(err)
	}

	return crl
}
