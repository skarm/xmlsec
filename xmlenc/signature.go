package xmlenc

import (
	"context"
	"crypto/subtle"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

// CheckHMACKeyInfo checks a single direct XML Encryption EncryptedKey or
// DerivedKey in ds:KeyInfo against an independently provisioned 256-bit HMAC
// secret. Only explicit key graph bindings are used. The result does not
// authenticate the signature or establish trust in a key from the document.
// Verify the signature separately with the same trusted secret. Never expose
// diagnostic errors or use an attacker-selected expected key.
func CheckHMACKeyInfo(ctx context.Context, info document.Element, expected []byte, options KeyGraphOptions) error {
	if len(expected) != 32 || len(options.KeyURIs) != 0 || options.Data.AllowLegacy {
		return ErrPolicy
	}

	doc, n := tree.Unwrap(info)
	if n == nil || n.Name != elementName(lexicon.NamespaceDSig, lexicon.DSigElementKeyInfo) || !graphAttributes(info, lexicon.SecurityAttrID) {
		return ErrFormat
	}

	var child *tree.Node

	for _, c := range n.Children {
		switch c.Kind {
		case tree.ElementNode:
			if child != nil {
				return ErrFormat
			}

			child = c
		case tree.TextNode:
			if !tree.IsXMLSpace(c.Data) {
				return ErrFormat
			}
		case tree.PINode, tree.CommentNode:
		default:
			return ErrFormat
		}
	}

	if child == nil {
		return ErrFormat
	}

	g, principal, err := newKeyGraph(ctx, doc, options)
	if err != nil {
		return err
	}
	defer g.close()

	plan, err := g.keyPlan(graphNode{principal, child}, lexicon.HMACSHA256, len(expected), 0)
	if err != nil {
		return err
	}

	if err := g.prepareKey(plan, make(map[*graphKeyPlan]struct{})); err != nil {
		return err
	}

	actual, err := g.runKey(plan)

	if ctx.Err() != nil {
		return ctx.Err()
	}

	if err != nil || subtle.ConstantTimeCompare(actual, expected) != 1 {
		return ErrDecrypt
	}

	return nil
}
