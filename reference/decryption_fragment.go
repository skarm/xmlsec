package reference

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"strings"
	"unicode/utf8"

	"github.com/skarm/xmlsec/internal/lexicon"

	"github.com/skarm/xmlsec/document"
	norm "github.com/skarm/xmlsec/internal/normalization"
	"github.com/skarm/xmlsec/internal/tree"
)

const (
	decryptionWrapperName = "xmlsec-decryption-context"
	maximumXMLDepth       = 512
)

func parseDecryptionFragment(ctx context.Context, raw []byte, parent *tree.Node, orphan bool, typ string, limits document.Limits, contextBytes int) (*document.Document, error) {
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%w: decrypted XML encoding", ErrInput)
	}

	normal, err := norm.IsNormal(ctx, norm.NFC, raw)
	if err != nil {
		return nil, err
	}

	if !normal {
		return nil, fmt.Errorf("%w: decrypted XML is not NFC", ErrInput)
	}

	wrapper := &tree.Node{Kind: tree.ElementNode, Name: document.Name{Local: decryptionWrapperName}}
	if parent != nil {
		wrapper.NS = tree.ImportSubtree(parent).NS
		if orphan {
			wrapper.Attrs = copyDecryptionXMLAttributes(parent)
		}
	}

	doc := tree.FromNodes([]*tree.Node{wrapper}, limits)

	var prefix bytes.Buffer
	defer func() { clear(prefix.Bytes()) }()

	if _, err := doc.WriteXML(ctx, &prefix, max(limits.MaxBytes, contextBytes)); err != nil {
		return nil, mapDecryptionLimit(err)
	}

	const closing = "</" + decryptionWrapperName + ">"
	if prefix.Len() < len(closing) || prefix.Len() > math.MaxInt-len(raw) {
		return nil, fmt.Errorf("%w: decrypted XML wrapper", ErrLimit)
	}

	parseLimits := limits
	parseLimits.MaxBytes = prefix.Len() + len(raw)
	prefix.Truncate(prefix.Len() - len(closing))

	if parseLimits.MaxDepth < maximumXMLDepth {
		parseLimits.MaxDepth++
	}

	if parseLimits.MaxNodes < math.MaxInt {
		parseLimits.MaxNodes++
	}

	parseLimits.MaxAttributesPerElement = max(parseLimits.MaxAttributesPerElement, len(wrapper.NS)+len(wrapper.Attrs))

	inScope := limits.MaxInScopeNamespaces
	if inScope == 0 {
		inScope = document.DefaultLimits().MaxInScopeNamespaces
	}

	// Do not reject an inherited binding merely because an apex may clear it.
	parseLimits.MaxInScopeNamespaces = max(inScope, len(wrapper.NS)+1)
	input := io.MultiReader(bytes.NewReader(prefix.Bytes()), bytes.NewReader(raw), strings.NewReader(closing))

	parsed, err := document.ParseReader(ctx, input, parseLimits)
	if err != nil {
		return nil, invalidDecryptedXML(ctx, err)
	}

	root := tree.Root(parsed)
	if typ == lexicon.XMLEncElementType && (len(root.Children) != 1 || root.Children[0].Kind != tree.ElementNode) {
		return nil, fmt.Errorf("%w: decrypted Element must contain exactly one element", ErrInput)
	}

	// Each scoped snapshot retains the synthetic input size. The raw
	// plaintext was already bounded before adding the context wrapper.
	scopedLimits := limits
	scopedLimits.MaxBytes = parseLimits.MaxBytes

	for _, element := range parsed.Root().Children() {
		scoped, err := tree.ScopeDocument(parsed, element)
		if err != nil {
			return nil, invalidDecryptedXML(ctx, err)
		}

		if err := tree.CheckSnapshotLimits(ctx, scoped, scopedLimits); err != nil {
			return nil, invalidDecryptedXML(ctx, err)
		}
	}

	return parsed, nil
}

func copyDecryptionXMLAttributes(parent *tree.Node) []tree.Attribute {
	var inherited []tree.Attribute

	seen := make(map[document.Name]bool)

	for n := parent; n != nil; n = n.Parent {
		for _, attribute := range n.Attrs {
			if attribute.Name.Space == tree.XMLNamespace && !seen[attribute.Name] {
				seen[attribute.Name] = true
				inherited = append(inherited, attribute)
			}
		}
	}

	return inherited
}
