package xmldsig

import (
	"fmt"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

// SignatureProperties preserves property order and the optional container ID.
type SignatureProperties struct {
	ID         string
	Properties []SignatureProperty
}

// SignatureProperty retains the original mixed content. Target is a URI
// reference, including the possible empty reference. It is never fetched.
type SignatureProperty struct {
	ID, Target string
	Element    document.Element
}

// ParseSignatureProperties checks the XMLDSig property grammar and local ID
// uniqueness. Callers must separately authenticate the container, establish
// document-wide ID uniqueness, check Target and interpret extension elements.
func ParseSignatureProperties(e document.Element) (SignatureProperties, error) {
	d, n := tree.Unwrap(e)

	var result SignatureProperties
	if !isDS(n, nameSignatureProperties) {
		return result, ErrStructure
	}

	seen := map[string]bool{}

	id := func(n *tree.Node) (string, error) {
		s, ok := getAttr(n, document.Name{Local: lexicon.SecurityAttrID})
		if ok && (!tree.NCName(s) || seen[s]) {
			return "", fmt.Errorf("%w: invalid or repeated property ID", ErrStructure)
		}

		if ok {
			seen[s] = true
		}

		return s, nil
	}
	if err := attributes(n, lexicon.SecurityAttrID); err != nil {
		return result, err
	}

	var err error

	result.ID, err = id(n)
	if err != nil {
		return SignatureProperties{}, err
	}

	for _, p := range n.Children {
		if p.Kind == tree.CommentNode || p.Kind == tree.PINode || p.Kind == tree.TextNode && tree.IsXMLSpace(p.Data) {
			continue
		}

		if !isDS(p, nameSignatureProperty) {
			return SignatureProperties{}, ErrStructure
		}

		if err := attributes(p, lexicon.SecurityAttrID, lexicon.SecurityAttrTarget); err != nil {
			return SignatureProperties{}, err
		}

		target, ok := getAttr(p, document.Name{Local: lexicon.SecurityAttrTarget})
		if !ok {
			return SignatureProperties{}, fmt.Errorf("%w: missing SignatureProperty Target", ErrStructure)
		}

		pid, err := id(p)
		if err != nil {
			return SignatureProperties{}, err
		}

		if err := propertyContent(p); err != nil {
			return SignatureProperties{}, err
		}

		result.Properties = append(result.Properties, SignatureProperty{ID: pid, Target: target, Element: tree.Wrap(d, p)})
	}

	if len(result.Properties) == 0 {
		return SignatureProperties{}, fmt.Errorf("%w: empty SignatureProperties", ErrStructure)
	}

	return result, nil
}

func propertyContent(p *tree.Node) error {
	found := false

	for _, c := range p.Children {
		if c.Kind != tree.ElementNode {
			continue
		}

		if c.Name.Space == "" || c.Name.Space == Namespace {
			return fmt.Errorf("%w: expected foreign property content", ErrStructure)
		}

		found = true
	}

	if !found {
		return fmt.Errorf("%w: missing property content", ErrStructure)
	}

	return nil
}
