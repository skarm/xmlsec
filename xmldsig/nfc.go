package xmldsig

import (
	"fmt"

	"golang.org/x/text/unicode/norm"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
)

// CheckNFC checks names, bindings and character data in the parsed XML
// snapshot against the stream-safe NFC form used by x/text. Applications
// can require this before signing and after parsing a signed document.
// It never rewrites authenticated content or processes external resources.
func CheckNFC(doc *document.Document) error {
	if tree.Root(doc) == nil {
		return ErrStructure
	}

	if !normalNodes(tree.Children(doc)) {
		return fmt.Errorf("%w: document is not stream-safe NFC", ErrPolicy)
	}

	return nil
}

func normalNodes(nodes []*tree.Node) bool {
	normal := norm.NFC.IsNormalString
	for _, n := range nodes {
		if !normal(n.Prefix) || !normal(n.Name.Local) || !normal(n.Name.Space) || !normal(n.Data) {
			return false
		}

		for _, a := range n.Attrs {
			if !normal(a.Prefix) || !normal(a.Name.Local) || !normal(a.Name.Space) || !normal(a.Value) {
				return false
			}
		}

		for _, b := range n.NS {
			if !normal(b.Prefix) || !normal(b.URI) {
				return false
			}
		}

		if !normalNodes(n.Children) {
			return false
		}
	}

	return true
}
