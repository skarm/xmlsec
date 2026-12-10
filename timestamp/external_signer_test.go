package timestamp_test

import (
	"crypto"
	"encoding/asn1"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

func TestAuthenticateWithCertificatesUntrustedSignerCandidates(t *testing.T) {
	t.Parallel()

	ctx, now := t.Context(), testcert.Now()
	chain := testcert.New(t)
	verify, err := timestamp.NewVerifier(timestamp.Config{
		PKI: pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireCRL}, AllowedPolicies: []asn1.ObjectIdentifier{policy()},
	})
	if err != nil {
		t.Fatal(err)
	}

	imprint, err := timestamp.ImprintFor(ctx, []byte("external signer certificate"), crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}

	query, err := timestamp.CreateImprintRequest(imprint, timestamp.RequestOptions{OmitCertificates: true})
	if err != nil {
		t.Fatal(err)
	}

	raw, err := timestamp.IssueResponse(ctx, query.DER(), chain.TSAKey, chain.TSA.Raw, timestamp.IssueOptions{
		GenTime: now.Add(-time.Second), SerialNumber: big.NewInt(75), Policy: policy(),
	})
	if err != nil {
		t.Fatal(err)
	}

	response, err := timestamp.ParseResponse(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}

	token, err := timestamp.ParseToken(ctx, response.TokenDER())
	if err != nil || len(token.Certificates()) != 0 {
		t.Fatalf("certReq=false token = %v, %v", token, err)
	}

	want := timestamp.Expectation{Imprint: imprint}
	if got, err := verify.Authenticate(ctx, token, want, now); got != nil || !errors.Is(err, timestamp.ErrTrust) {
		t.Fatalf("absent signer = %v, %v", got, err)
	}

	for _, options := range []struct {
		name       string
		candidates [][]byte
		want       error
	}{
		{"wrong signer", [][]byte{chain.Leaf.Raw}, timestamp.ErrTrust},
		{"oversized input", make([][]byte, 65), pki.ErrLimit},
		{"matched signer", [][]byte{chain.Leaf.Raw, chain.TSA.Raw, chain.TSA.Raw}, nil},
		{"PKI-sized set", append(slices.Repeat([][]byte{chain.Leaf.Raw}, 32), chain.TSA.Raw), nil},
	} {
		t.Run(options.name, func(t *testing.T) {
			t.Parallel()

			got, err := verify.AuthenticateWithCertificates(ctx, token, want, now, options.candidates)
			if !errors.Is(err, options.want) || (got != nil) != (options.want == nil) {
				t.Fatalf("external signer candidate selection = %v, %v; want %v", got, err, options.want)
			}
		})
	}
}
