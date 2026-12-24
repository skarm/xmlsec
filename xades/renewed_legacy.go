package xades

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

// CheckLegacyRenewedDigests verifies the deprecated EN 319 132-1 V1.1.1
// section 5.5.3 Order binding. It is never used to generate new signatures
// or as a fallback for failed V2 verification. It requires the caller's
// original serialized signature layout and recursively verified manifests.
func CheckLegacyRenewedDigests(ctx context.Context, base *BaselineResult, property document.Element, policy DigestRenewal) error {
	if ctx == nil || base == nil || base.Basic() == nil || property.Name() != name141("RenewedDigests") || optionalID(property) != nil || !slices.ContainsFunc(base.UnsignedSignatureProperties(), property.Same) {
		return ErrProfile
	}

	children, err := baselineContent(property)
	if err != nil || len(children) < 2 || !renewalAlgorithm(children[0], lexicon.DSigElementDigestMethod, policy.DigestMethod) {
		return ErrProfile
	}

	sig := base.Basic().Signature()

	pairs, err := policy.compute(ctx, sig)
	if err != nil {
		return err
	}

	if len(pairs) != len(children)-1 {
		return ErrProfile
	}

	pending, err := legacyOrders(ctx, sig.Signature(), pairs)
	if err != nil {
		return err
	}

	var issues []error

	for i, item := range children[1:] {
		if err := ctx.Err(); err != nil {
			return err
		}

		if err := matchLegacyRenewal(ctx, item, pending); err != nil {
			issues = append(issues, fmt.Errorf("legacy renewal %d: %w", i, err))
		}
	}

	return errors.Join(issues...)
}

func legacyOrders(ctx context.Context, signature document.Element, pairs []renewalPair) (map[int]renewalPair, error) {
	selected := make(map[*tree.Node]renewalPair)

	for _, pair := range pairs {
		_, n := tree.Unwrap(pair.reference)
		selected[n] = pair
	}

	_, root := tree.Unwrap(signature)
	pending := make(map[int]renewalPair)
	counter := 0

	var visit func(*tree.Node) error

	visit = func(node *tree.Node) error {
		if err := ctx.Err(); err != nil {
			return err
		}

		if node.Name == ds(lexicon.DSigElementReference) && (counter > 0 || node.Parent.Name == ds(lexicon.DSigElementSignedInfo)) {
			counter++
			if pair, ok := selected[node]; ok {
				pending[counter] = pair
			}
		}

		for _, child := range node.Children {
			if err := visit(child); err != nil {
				return err
			}
		}

		return nil
	}
	if err := visit(root); err != nil {
		return nil, err
	}

	if len(pending) != len(pairs) {
		return nil, ErrProfile
	}

	return pending, nil
}

func matchLegacyRenewal(ctx context.Context, item document.Element, pending map[int]renewalPair) error {
	if item.Name() != name141(recomputed) || attrs(item, "Order") != nil {
		return ErrProfile
	}

	index, err := strconv.Atoi(strings.Trim(localAttribute(item, "Order"), lexicon.XMLWhitespace))

	pair, ok := pending[index]
	if err != nil || !ok {
		return ErrProfile
	}

	delete(pending, index)

	if pair.err != nil {
		return pair.err
	}

	value, err := decodeElementBase64(ctx, item, 1024, 64)
	if err != nil {
		return err
	}

	if !bytes.Equal(value, pair.object) {
		return fmt.Errorf("%w: legacy detached digest mismatch", ErrProfile)
	}

	return nil
}
