package protocol

import (
	"context"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/internal/xmlsig"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
	"github.com/skarm/xmlsec/xmldsig"
)

// OneTimeUse reports the signed condition. The SP consumes every assertion
// ID atomically. Direct protocol callers must manage replay themselves.
func (r *VerifiedAssertion) OneTimeUse() bool { return r != nil && r.oneTime }

// Advice returns the assertion's optional informational container.
// Embedded statements confer no independent trust or authorization.
func (r *VerifiedAssertion) Advice() document.Element {
	if r == nil {
		return document.Element{}
	}

	return r.advice
}

func appendWebAdvice(parent *tree.Node, doc *document.Document, bindings []ChannelBinding) error {
	if doc == nil {
		return appendChannelContainer(parent, xmlNameAdvice, bindings, true)
	}

	if err := validateAdvice(doc.Root()); err != nil {
		return err
	}

	for _, child := range doc.Root().Children() {
		if child.Name().Space == ChannelBindingNamespace {
			return ErrProfile
		}
	}

	if err := ValidateChannelBindings(bindings, true); err != nil {
		return err
	}

	_, n := tree.Unwrap(doc.Root())

	container := tree.ImportSubtree(n)
	for _, b := range bindings {
		xmlutil.Add(container, channelNode(b))
	}

	xmlutil.Add(parent, container)

	return nil
}

// Account for every signature after verifying the outer login targets.
// Only one level of nested assertions is considered. A signature elsewhere,
// including in a foreign extension, cannot satisfy this count.
func checkWebSignatures(ctx context.Context, d *document.Document, assertion document.Element, expected int, o ResponseOptions) error {
	total := len(xmldsig.Signatures(d))
	if total == expected {
		return nil
	}

	if o.AdviceKeys == nil || total > xmlsig.MaxMessageSignatures || total < expected {
		return ErrProfile
	}

	advice, err := xmlutil.Direct(assertion, xmlutil.Name(AssertionNamespace, xmlNameAdvice))
	if err != nil || validateAdvice(advice) != nil {
		return ErrProfile
	}

	for _, child := range advice.Children() {
		if child.Name() != xmlutil.Name(AssertionNamespace, nameAssertion) {
			continue
		}

		for _, element := range child.Children() {
			if element.Name() != xmlutil.Name(xmlutil.DS, lexicon.DSigElementSignature) {
				continue
			}

			if err := ctx.Err(); err != nil {
				return err
			}

			keys, err := o.AdviceKeys(ctx, child)
			if err != nil {
				return err
			}

			if err := targetSignature(ctx, d, child, keys, o.Policy); err != nil {
				return err
			}

			expected++

			break
		}
	}

	if total != expected {
		return ErrProfile
	}

	return nil
}
