package xades

import (
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"slices"

	"github.com/skarm/xmlsec/document"
)

// ErrCommitmentPolicy indicates that the policy document, identifier or
// selected commitment is outside the configured local policy.
var ErrCommitmentPolicy = errors.New("xades: commitment not permitted by creation policy")

// CommitmentPolicy represents the application's interpretation of an explicit
// creation policy. The pin identifies the exact original offline document.
// Allowed is an exact list of commitment type URIs. An empty list permits
// no commitment. A policy without commitment restrictions can use SignBaseline.
type CommitmentPolicy struct {
	ID             CreationPolicyID
	DocumentSHA256 [sha256.Size]byte
	Allowed        []string
}

// SignBaseline checks the selected commitments and the offline policy binding
// before invoking the signing key. It uses the ordinary XAdES Baseline builder.
func (p CommitmentPolicy) SignBaseline(ctx context.Context, doc *document.Document, parent document.Element, signer crypto.Signer, certificateDER []byte, options BaselineSignOptions) (*document.Document, *BaselineResult, error) {
	if ctx == nil {
		return nil, nil, ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	policy := options.Properties.Policy
	if p.ID.Identifier == "" || policy == nil || policy.Implied || policy.Identifier.Identifier != p.ID.Identifier || policy.Identifier.Qualifier != p.ID.Qualifier {
		return nil, nil, ErrCommitmentPolicy
	}

	raw := options.Validation.PolicyDocument
	if raw == nil || len(raw) > maximumPolicyDocumentBytes || sha256.Sum256(raw) != p.DocumentSHA256 {
		return nil, nil, ErrCommitmentPolicy
	}

	if len(options.Properties.Commitments) > maximumCommitments || len(p.Allowed) > maximumCommitments {
		return nil, nil, ErrProfile
	}

	for _, commitment := range options.Properties.Commitments {
		if !slices.Contains(p.Allowed, commitment.Identifier.Identifier) {
			return nil, nil, ErrCommitmentPolicy
		}
	}

	return SignBaseline(ctx, doc, parent, signer, certificateDER, options)
}
