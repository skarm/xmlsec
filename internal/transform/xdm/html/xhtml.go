// Derived in part from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt.

package html

import (
	"context"
	"fmt"
	"io"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/tree"
)

// XHTMLIsElement recognizes XHTML elements and the HTML5 null-namespace form.
func XHTMLIsElement(uri, local string, html5 bool) bool {
	return uri == lexicon.NamespaceXHTML || html5 && uri == "" && html5ElementName(LowerASCII(local))
}

// Use the same lexical form for legacy XHTML attributes whether or not
// their values go through the specialized URI writer.
func legacyXHTMLReference(c byte) string {
	switch c {
	case '"':
		return "&#34;"
	case '>':
		return lexicon.EscapeGreaterThan
	}

	return ""
}

// ConfigureXHTML applies name-aware rules before markup generation. URI values
// bypass maps and requested normalization; they always use NFC URI escaping.
func ConfigureXHTML(options *tree.XMLWriteOptions, html5, escapeURI bool, serializationVersion int) {
	mode := xmlAttributeMode
	options.AttributeEscape = nil
	options.IndentMixedContent = nil

	if !html5 {
		if options.IndentString == "" {
			options.IndentString = "   "
		}

		options.IndentMixedContent = func(name tree.Name) bool {
			return name.Space == lexicon.NamespaceXHTML && lookupElement(LowerASCII(name.Local)) != nil
		}

		mode = legacyXHTMLAttributeMode
		options.AttributeEscape = legacyXHTMLReference
	}

	options.EmptyElement = func(name tree.Name) tree.EmptyElementMode {
		if XHTMLIsElement(name.Space, name.Local, html5) && xhtmlEmpty(name.Local, html5, serializationVersion) {
			return tree.EmptyElementSpaced
		}

		return tree.EmptyElementExpanded
	}

	if escapeURI {
		options.AttributeWriter = func(ctx context.Context, out io.Writer, element tree.Name, attribute tree.Attribute) (bool, error) {
			if attribute.Name.Space != "" || !XHTMLIsElement(element.Space, element.Local, html5) || !isURIAttr(LowerASCII(attribute.Name.Local), LowerASCII(element.Local), serializationVersion) {
				return false, nil
			}

			return true, writeURIAttribute(ctx, out, attribute.Value, mode)
		}
	}

	options.InlineElement = func(name tree.Name) bool {
		return XHTMLIsElement(name.Space, name.Local, html5) && xhtmlInline(LowerASCII(name.Local))
	}
	options.PreserveContent = func(name tree.Name) bool {
		if !XHTMLIsElement(name.Space, name.Local, html5) {
			return false
		}

		local := LowerASCII(name.Local)

		return xhtmlInline(local) || local == elemPre || local == nameScript || local == nameStyle || local == elemTitle || local == elemTextarea
	}
}

// PrepareXHTML mutates only an owned serialization copy. Metadata replacement
// visits every recognized head, including a selected head or a nested one.
func PrepareXHTML(ctx context.Context, doc *xdm.Document, html5 bool, contentType string) (err error) {
	if html5 {
		err = normalizeXHTML5Prefixes(ctx, doc)
	} else {
		err = normalizeXHTMLNamespace(ctx, doc)
	}

	if err != nil {
		return err
	}

	if contentType == "" {
		return ctx.Err()
	}

	var heads []*xdm.Element

	if err := xdm.Walk(doc, xdm.NodeWalkerFunc(func(node xdm.Node) error {
		if err := ctx.Err(); err != nil {
			return err
		}

		if element, ok := node.(*xdm.Element); ok && XHTMLIsElement(element.URI(), element.LocalName(), html5) && EqualFoldASCII(element.LocalName(), elemHead) {
			heads = append(heads, element)
		}

		return nil
	})); err != nil {
		return err
	}

	for _, head := range heads {
		if err := ctx.Err(); err != nil {
			return err
		}

		if err := replaceXHTMLMetadata(doc, head, html5, contentType); err != nil {
			return err
		}
	}

	return ctx.Err()
}

func html5ElementName(local string) bool {
	if lookupElement(local) != nil {
		return true
	}

	switch local {
	case elemArticle, elemAside, elemAudio, elemBdi, elemCanvas, elemCommand, elemData, elemDatalist, elemDetails, elemDialog, elemEmbed, elemFigcaption, elemFigure, elemFooter, elemHeader, elemHgroup, elemKeygen, elemMain, elemMark, elemMath, elemMenuitem, elemMeter, elemNav, elemOutput, elemPicture, elemProgress, elemRb, elemRp, elemRt, elemRtc, elemRuby, elemSection, elemSlot, elemSource, elemSummary, elemSVG, elemTemplate, elemTime, elemTrack, elemVideo, elemWbr:
		return true
	}

	return false
}

func xhtmlInline(local string) bool {
	if descriptor := lookupElement(local); descriptor != nil && descriptor.inline != blockLayout {
		return true
	}

	switch local {
	case elemAudio, elemBdi, elemCanvas, elemData, elemDatalist, elemEmbed, elemKeygen, elemMark, elemMath, elemMeter, elemOutput, elemPicture, elemProgress, elemRb, elemRp, elemRt, elemRtc, elemRuby, elemSVG, elemTemplate, elemTime, elemVideo, elemWbr:
		return true
	}

	return false
}

func xhtmlEmpty(local string, html5 bool, edition int) bool {
	// XHTML's EMPTY/void lists contain case-sensitive XML names. The separate
	// HTML5 null-namespace recognition rule does not rename BR or Br to br.
	if local != LowerASCII(local) {
		return false
	}

	// XHTML5's expected-empty rule does not include the three optional legacy
	// HTML void elements. XHTML's XML well-formedness therefore keeps both tags.
	if html5 && (local == elemBasefont || local == elemFrame || local == elemIsindex) {
		return false
	}

	return SerializationVoidElement(local, html5, edition)
}

func replaceXHTMLMetadata(doc *xdm.Document, head *xdm.Element, html5 bool, contentType string) error {
	var children []xdm.Node

	for child := head.FirstChild(); child != nil; {
		next := child.NextSibling()

		mutable, ok := child.(xdm.MutableNode)
		if !ok {
			return fmt.Errorf("unsupported XHTML serialization child %T", child)
		}

		xdm.UnlinkNode(mutable)

		meta, ok := child.(*xdm.Element)
		if !ok || !XHTMLIsElement(meta.URI(), meta.LocalName(), html5) || !EqualFoldASCII(meta.LocalName(), elemMeta) || !isContentTypeMeta(meta) {
			children = append(children, child)
		}

		child = next
	}

	meta, err := doc.CreateElementNS(elemMeta, xdm.NewNamespace(head.Prefix(), head.URI()))
	if err != nil {
		return err
	}

	if err = meta.SetAttribute(attrHTTPEquiv, lexicon.HeaderContentType); err != nil {
		return err
	}

	if err = meta.SetAttribute(attrContent, contentType); err != nil {
		return err
	}

	if err = head.AddChild(meta); err != nil {
		return err
	}

	for _, child := range children {
		if err = head.AddChild(child); err != nil {
			return err
		}
	}

	return nil
}

// normalizeXHTMLNamespace walks the document and converts prefixed XHTML
// namespace elements to use the default namespace (unprefixed), as required
// by the XHTML output method. The default namespace declaration is added
// only to the root element; descendants inherit it.
func normalizeXHTMLNamespace(ctx context.Context, doc *xdm.Document) error {
	normalizer := xhtmlNamespaceNormalizer{}

	return xdm.Walk(doc, xdm.NodeWalkerFunc(func(n xdm.Node) error {
		if err := ctx.Err(); err != nil {
			return err
		}

		return normalizer.visit(n)
	}))
}

// Serialization 3.1 section 6 removes bindings for all three namespaces from
// every element, except prefixes used by attributes on that element or an
// ancestor. Element names in these namespaces use a new default binding.
func normalizeXHTML5Prefixes(ctx context.Context, doc *xdm.Document) error {
	return xdm.Walk(doc, xdm.NodeWalkerFunc(func(n xdm.Node) error {
		if err := ctx.Err(); err != nil {
			return err
		}

		elem, ok := n.(*xdm.Element)
		if !ok {
			return nil
		}

		for _, ns := range elem.Namespaces() {
			if xhtml5Namespace(ns.URI()) && !ancestorAttributeUsesPrefix(elem, ns.Prefix()) {
				elem.RemoveNamespaceByPrefix(ns.Prefix())
			}
		}

		if uri := elem.URI(); xhtml5Namespace(uri) {
			_ = elem.DeclareNamespace("", uri)
			_ = elem.SetActiveNamespace("", uri)
		}

		return nil
	}))
}

func xhtml5Namespace(uri string) bool {
	return uri == lexicon.NamespaceXHTML || uri == lexicon.NamespaceSVG || uri == lexicon.NamespaceMathML
}

func ancestorAttributeUsesPrefix(elem *xdm.Element, prefix string) bool {
	if prefix == "" {
		return false
	}

	for node := xdm.Node(elem); node != nil; node = node.Parent() {
		if parent, ok := node.(*xdm.Element); ok {
			for _, attr := range parent.Attributes() {
				if attr.Prefix() == prefix {
					return true
				}
			}
		}
	}

	return false
}

type xhtmlNamespaceNormalizer struct {
	sharedNS *xdm.Namespace
	rootDone bool
}

func (c *xhtmlNamespaceNormalizer) visit(n xdm.Node) error {
	elem, ok := n.(*xdm.Element)
	if !ok {
		return nil
	}

	if elem.URI() != lexicon.NamespaceXHTML {
		return nil
	}

	if elem.Prefix() == "" {
		// Already using default namespace. Capture the NS node if we
		// haven't seen one yet.
		if c.sharedNS == nil {
			for _, ns := range elem.Namespaces() {
				if ns.Prefix() == "" && ns.URI() == lexicon.NamespaceXHTML {
					c.sharedNS = ns
					break
				}
			}
		}

		return nil
	}

	oldPrefix := elem.Prefix()
	elem.RemoveNamespaceByPrefix(oldPrefix)

	if !c.rootDone {
		// First prefixed element: declare default XHTML namespace here
		_ = elem.DeclareNamespace("", lexicon.NamespaceXHTML)
		for _, ns := range elem.Namespaces() {
			if ns.Prefix() == "" && ns.URI() == lexicon.NamespaceXHTML {
				c.sharedNS = ns
				break
			}
		}

		c.rootDone = true
	}

	if c.sharedNS != nil {
		elem.SetNamespace(c.sharedNS)
	}

	return nil
}
