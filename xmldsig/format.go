package xmldsig

import (
	"context"
	"fmt"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

// CheckSignatureFormat checks the XMLDSig envelope and cryptographic fields of
// the selected signature. It never dereferences a URI, authenticates content,
// evaluates algorithm policy or interprets a qualifying property. A nil error
// only means that the base structure can be passed to verification.
func CheckSignatureFormat(ctx context.Context, doc *document.Document, selected document.Element) error {
	owner, sig := tree.Unwrap(selected)
	if ctx == nil || doc == nil || owner != doc || sig == nil || !isDS(sig, lexicon.DSigElementSignature) {
		return ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	si, sv, err := signatureParts(sig)
	if err != nil {
		return err
	}

	signed, err := structure(si, lexicon.DSigElementSignedInfo, lexicon.SecurityAttrID)
	if err != nil {
		return err
	}

	if len(signed) < signedInfoMinimumChildren {
		return fmt.Errorf("%w: incomplete SignedInfo", ErrStructure)
	}

	if len(signed)-signedInfoHeaderChildren > maximumReferences {
		return ErrPolicy
	}

	if err := formatAlgorithm(signed[0], lexicon.DSigElementCanonicalizationMethod); err != nil {
		return err
	}

	if err := formatAlgorithm(signed[1], lexicon.DSigElementSignatureMethod); err != nil {
		return err
	}

	if _, err := base64Value(ctx, sv, lexicon.DSigElementSignatureValue, maximumSignatureBytes, lexicon.SecurityAttrID); err != nil {
		return err
	}

	for i, node := range signed[signedInfoHeaderChildren:] {
		if err := formatReference(ctx, node); err != nil {
			uri, _ := getAttr(node, document.Name{Local: lexicon.SecurityAttrURI})
			return &ReferenceError{i, uri, stageStructure, err}
		}
	}

	return nil
}

func formatAlgorithm(node *tree.Node, local string) error {
	if !isDS(node, local) {
		return fmt.Errorf("%w: expected %s", ErrStructure, local)
	}

	if err := attributes(node, lexicon.SecurityAttrAlgorithm); err != nil {
		return err
	}

	_, err := requiredAttribute(node, lexicon.SecurityAttrAlgorithm)

	return err
}

func formatReference(ctx context.Context, node *tree.Node) error {
	children, err := structure(node, lexicon.DSigElementReference, lexicon.SecurityAttrURI, lexicon.SecurityAttrID, lexicon.SecurityAttrType)
	if err != nil {
		return err
	}

	if len(children) > 0 && isDS(children[0], lexicon.DSigElementTransforms) {
		transforms, err := structure(children[0], lexicon.DSigElementTransforms)
		if err != nil {
			return err
		}

		if len(transforms) == 0 {
			return fmt.Errorf("%w: empty Transforms", ErrStructure)
		}

		for _, tr := range transforms {
			if err := ctx.Err(); err != nil {
				return err
			}

			if err := formatAlgorithm(tr, lexicon.DSigElementTransform); err != nil {
				return err
			}
		}

		children = children[1:]
	}

	if len(children) != 2 {
		return fmt.Errorf("%w: incomplete Reference", ErrStructure)
	}

	if err := formatAlgorithm(children[0], lexicon.DSigElementDigestMethod); err != nil {
		return err
	}

	// Enforce a base64 budget without applying method-specific digest rules.
	_, err = base64Value(ctx, children[1], lexicon.DSigElementDigestValue, maximumSignatureBytes)

	return err
}
