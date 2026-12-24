package xades

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/xmldsig"
)

const (
	renewedV2   = "RenewedDigestsV2"
	recomputed  = "RecomputedDigestValue"
	newSDO      = "NewSDODigestValue"
	originalRef = "OriginalRefDigest"
)

// DigestRenewal selects a replacement algorithm and the original Manifest
// digest algorithms affected by the caller's suitability policy. The caller
// decides when renewal is required and which replacement is stronger.
type DigestRenewal struct {
	// DigestMethod must be a different SHA-256, SHA-384 or SHA-512 method.
	DigestMethod string
	// OriginalMethods selects all detached references using these methods.
	// Empty selects all recursively verified detached Manifest references.
	OriginalMethods []string
	// Canonicalization defaults to Exclusive C14N for each original Reference.
	Canonicalization string
	// MaxInputBytes bounds aggregate reference XML and processed data bytes.
	// Zero selects 16 MiB. Maximum is 64 MiB.
	MaxInputBytes int
}

type renewalPair struct {
	reference        document.Element
	original, object []byte
	err              error
}

// AddRenewedDigests appends an unsigned RenewedDigestsV2 to one verified
// baseline signature, revalidating it with recursive Manifest processing.
// Repeated calls support later renewal. The caller must protect the returned
// document with a subsequent archive timestamp and recheck other signatures.
func AddRenewedDigests(ctx context.Context, base *BaselineResult, verify BaselineVerifyOptions, policy DigestRenewal) (*document.Document, *BaselineResult, error) {
	if ctx == nil || base == nil || base.Basic() == nil {
		return nil, nil, ErrProfile
	}

	sig := base.Basic().Signature()
	if sig == nil {
		return nil, nil, ErrProfile
	}

	pairs, err := policy.compute(ctx, sig)
	if err != nil {
		return nil, nil, err
	}

	node := node141(renewedV2)
	node.NS = append(node.NS, tree.Namespace{Prefix: lexicon.PrefixDSig, URI: xmldsig.Namespace})

	for _, alg := range []struct{ name, value string }{{lexicon.DSigElementCanonicalizationMethod, policy.method()}, {lexicon.DSigElementDigestMethod, policy.DigestMethod}} {
		item := dsnode(alg.name)
		attr(item, lexicon.SecurityAttrAlgorithm, alg.value)
		add(node, item)
	}

	for _, pair := range pairs {
		if pair.err != nil {
			return nil, nil, pair.err
		}

		item := node141(recomputed)
		value := node141(newSDO)
		text(value, base64.StdEncoding.EncodeToString(pair.object))
		add(item, value)

		original := node141(originalRef)
		text(original, base64.StdEncoding.EncodeToString(pair.original))
		add(item, original)
		add(node, item)
	}

	return policy.append(ctx, base, verify, node)
}

func (policy DigestRenewal) append(ctx context.Context, base *BaselineResult, verify BaselineVerifyOptions, node *tree.Node) (*document.Document, *BaselineResult, error) {
	next, result, err := augmentBaseline(ctx, base, verify, func(parent *tree.Node) error { add(parent, node); return nil })
	if err != nil {
		return nil, nil, err
	}

	props := result.UnsignedSignatureProperties()
	if len(props) == 0 {
		return nil, nil, ErrProfile
	}

	if err := CheckRenewedDigests(ctx, result, props[len(props)-1], policy); err != nil {
		return nil, nil, err
	}

	return next, result, nil
}

func (policy DigestRenewal) method() string {
	if policy.Canonicalization == "" {
		return c14n.Exclusive
	}

	return policy.Canonicalization
}

func (policy DigestRenewal) compute(ctx context.Context, sig *xmldsig.SignatureResult) ([]renewalPair, error) {
	h, err := baselineHash(policy.DigestMethod, BaselineVerifyOptions{})
	if err != nil || !timestampCanonicalization(policy.method()) || len(policy.OriginalMethods) > maximumTimestampObjectReferences {
		return nil, ErrProfile
	}

	limits, err := normalizeDataTimestampLimits(DataTimestampLimits{MaxInputBytes: policy.MaxInputBytes})
	if err != nil {
		return nil, err
	}

	writer := streamio.Writer{Context: ctx, Limit: int64(limits.MaxInputBytes), LimitError: ErrProfile}

	var pairs []renewalPair

	seen := make(map[string]bool)

	for _, manifest := range sig.Manifests() {
		entries, err := baselineContent(manifest.Target())

		refs := manifest.References()
		if err != nil || len(entries) != len(refs) {
			return nil, ErrProfile
		}

		for i, ref := range refs {
			if err := ctx.Err(); err != nil {
				return nil, err
			}

			if !policy.applies(sig.Signature(), ref) {
				continue
			}

			if ref.DigestMethod() == policy.DigestMethod || len(pairs) >= maximumTimestampObjectReferences {
				return nil, ErrProfile
			}

			digest := h.New()

			writer.Target = digest
			if err := c14n.WriteElement(ctx, &writer, entries[i], c14n.Options{Algorithm: policy.method(), MaxOutputBytes: limits.MaxInputBytes}); err != nil {
				return nil, err
			}

			pair := renewalPair{reference: entries[i], original: digest.Sum(nil)}
			if seen[string(pair.original)] {
				return nil, ErrProfile
			}

			seen[string(pair.original)] = true

			digest.Reset()

			if _, err := ref.WriteDigestInput(ctx, &writer); err != nil {
				pair.err = fmt.Errorf("manifest reference %d: %w", i, err)
			}

			pair.object = digest.Sum(nil)
			pairs = append(pairs, pair)
		}
	}

	if len(pairs) == 0 {
		return nil, ErrProfile
	}

	return pairs, ctx.Err()
}

func (policy DigestRenewal) applies(sig document.Element, ref xmldsig.ReferenceResult) bool {
	if len(policy.OriginalMethods) > 0 && !slices.Contains(policy.OriginalMethods, ref.DigestMethod()) {
		return false
	}

	target := ref.Target()

	return ref.ResourceURI() != "" || target.Valid() && !includeWithin(target, sig) && !includeWithin(sig, target)
}

// CheckRenewedDigests matches every pair in the selected unsigned property
// against the caller's complete selection of authenticated Manifest references.
// It reports mismatches per entry, without granting evidence of existence.
func CheckRenewedDigests(ctx context.Context, base *BaselineResult, property document.Element, policy DigestRenewal) error {
	if ctx == nil || base == nil || base.Basic() == nil || property.Name() != name141(renewedV2) || optionalID(property) != nil || !slices.ContainsFunc(base.UnsignedSignatureProperties(), property.Same) {
		return ErrProfile
	}

	children, err := baselineContent(property)
	if err != nil || len(children) < 3 || !renewalAlgorithm(children[0], lexicon.DSigElementCanonicalizationMethod, policy.method()) || !renewalAlgorithm(children[1], lexicon.DSigElementDigestMethod, policy.DigestMethod) {
		return ErrProfile
	}

	pairs, err := policy.compute(ctx, base.Basic().Signature())
	if err != nil {
		return err
	}

	if len(pairs) != len(children)-2 {
		return ErrProfile
	}

	pending := make(map[string]renewalPair)
	for _, pair := range pairs {
		pending[string(pair.original)] = pair
	}

	var issues []error

	for i, item := range children[2:] {
		if err := ctx.Err(); err != nil {
			return err
		}

		if err := matchRenewal(ctx, item, pending); err != nil {
			issues = append(issues, fmt.Errorf("recomputed digest %d: %w", i, err))
		}
	}

	return errors.Join(issues...)
}

func renewalAlgorithm(element document.Element, local, algorithm string) bool {
	return element.Name() == ds(local) && attrs(element, lexicon.SecurityAttrAlgorithm) == nil && localAttribute(element, lexicon.SecurityAttrAlgorithm) == algorithm && len(element.Children()) == 0 && xmlSpace(element.Text())
}

func matchRenewal(ctx context.Context, item document.Element, pending map[string]renewalPair) error {
	fields, err := baselineContent(item)
	if err != nil || item.Name() != name141(recomputed) || attrs(item) != nil || len(fields) != 2 || fields[0].Name() != name141(newSDO) || fields[1].Name() != name141(originalRef) || attrs(fields[0]) != nil || attrs(fields[1]) != nil {
		return ErrProfile
	}

	original, err := decodeElementBase64(ctx, fields[1], 1024, 64)
	if err != nil {
		return err
	}

	pair, ok := pending[string(original)]
	if !ok {
		return fmt.Errorf("%w: missing or repeated Manifest reference", ErrProfile)
	}

	delete(pending, string(original))

	if pair.err != nil {
		return pair.err
	}

	value, err := decodeElementBase64(ctx, fields[0], 1024, 64)
	if err != nil {
		return err
	}

	if !bytes.Equal(value, pair.object) {
		return fmt.Errorf("%w: detached data digest mismatch", ErrProfile)
	}

	return nil
}

func augmentBaseline(ctx context.Context, base *BaselineResult, verify BaselineVerifyOptions, appendNodes func(*tree.Node) error) (*document.Document, *BaselineResult, error) {
	selected := base.Basic().Signature().Signature()
	doc, _ := tree.Unwrap(selected)

	draft, parent, err := sealingUnsignedDraft(ctx, doc, selected)
	if err != nil {
		return nil, nil, err
	}

	if err := appendNodes(parent); err != nil {
		return nil, nil, err
	}

	next, err := publishDraft(ctx, draft)
	if err != nil {
		return nil, nil, err
	}

	signature, err := remapBaselineElement(doc, next, selected)
	if err != nil {
		return nil, nil, err
	}

	verify.Signature, err = remapBaselineSignatureOptions(doc, next, verify.Signature)
	if err != nil {
		return nil, nil, err
	}

	result, err := VerifyBaseline(ctx, next, signature, base.Basic().CertificateDER(), verify)
	if err != nil {
		return nil, nil, err
	}

	return next, result, nil
}
