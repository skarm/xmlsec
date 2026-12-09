package xmldsig

import (
	"fmt"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
)

const decryptionPrefix = "dcrpt"

func decryptionExceptionName() document.Name {
	return document.Name{Space: reference.DecryptionNamespace, Local: "Except"}
}

func parseDecryptionTransform(n *tree.Node, algorithm string) (reference.Transform, error) {
	children, err := structure(n, lexicon.DSigElementTransform, lexicon.SecurityAttrAlgorithm)
	if err != nil {
		return reference.Transform{}, err
	}

	t := reference.Transform{Algorithm: algorithm}

	for _, child := range children {
		uri, err := parseDecryptionException(child)
		if err != nil {
			return reference.Transform{}, err
		}

		t.ExceptURIs = append(t.ExceptURIs, uri)
	}

	return t, transformXMLError(reference.ValidateTransformParameters(t))
}

func parseDecryptionException(n *tree.Node) (string, error) {
	if n.Name != decryptionExceptionName() {
		return "", fmt.Errorf("%w: expected decryption Except", ErrStructure)
	}

	if err := attributes(n, lexicon.SecurityAttrURI, lexicon.SecurityAttrID); err != nil {
		return "", err
	}

	if id, exists := getAttr(n, document.Name{Local: lexicon.SecurityAttrID}); exists && !tree.NCName(id) {
		return "", fmt.Errorf("%w: invalid decryption Except Id", ErrStructure)
	}

	for _, child := range n.Children {
		if child.Kind != tree.TextNode || !tree.IsXMLSpace(child.Data) {
			return "", fmt.Errorf("%w: decryption Except must be empty", ErrStructure)
		}
	}

	return requiredAttribute(n, lexicon.SecurityAttrURI)
}

func appendDecryptionParameters(n *tree.Node, exceptions []string) {
	for _, uri := range exceptions {
		child := &tree.Node{
			Kind: tree.ElementNode, Name: decryptionExceptionName(), Prefix: decryptionPrefix,
			NS: []tree.Namespace{{Prefix: decryptionPrefix, URI: reference.DecryptionNamespace}},
		}
		setAttr(child, lexicon.SecurityAttrURI, uri)
		add(n, child)
	}
}
