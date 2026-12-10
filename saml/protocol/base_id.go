package protocol

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/xmlchar"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
)

const (
	xmlNameBaseID        = "BaseID"
	maximumBaseIDTypes   = 32
	maximumBaseIDDepth   = 16
	maximumBaseIDNodes   = 128
	maximumBaseIDAttrs   = 32
	maximumBaseIDNS      = 32
	maximumBaseIDTypeLen = 256
)

// BaseIDType registers one concrete type from an application schema derived
// from SAML's BaseIDAbstractType. Validate checks the payload of a bounded,
// standalone BaseID element. It must honor cancellation and support repeated
// or concurrent calls. The element contains no comments or processing
// instructions. The qualifier flags select which qualifier attributes the
// schema defines. When present, their values must be the configured issuer
// and audience, respectively.
type BaseIDType struct {
	Type                 document.Name
	Validate             func(context.Context, document.Element) error
	AllowNameQualifier   bool
	AllowSPNameQualifier bool
}

// BaseIDPolicy is an immutable allowlist of locally configured BaseID types.
// A nil policy leaves the existing NameID-only subject profile enabled.
type BaseIDPolicy struct {
	types map[document.Name]BaseIDType
}

// NewBaseIDPolicy snapshots a bounded allowlist of concrete extension types.
// The application supplies validators and their trusted schema definitions.
func NewBaseIDPolicy(types []BaseIDType) (*BaseIDPolicy, error) {
	if len(types) == 0 || len(types) > maximumBaseIDTypes {
		return nil, ErrProfile
	}

	p := &BaseIDPolicy{types: make(map[document.Name]BaseIDType, len(types))}
	for _, definition := range types {
		if !baseIDTypeName(definition.Type) || definition.Validate == nil {
			return nil, ErrProfile
		}

		if _, duplicate := p.types[definition.Type]; duplicate {
			return nil, ErrProfile
		}

		p.types[definition.Type] = definition
	}

	return p, nil
}

// BaseIdentifier retains the recognized concrete type and isolated subject
// XML. A successful VerifiedAssertion returns an authenticated BaseIdentifier.
// NameID-specific accessors remain empty for this identifier kind.
type BaseIdentifier struct {
	element document.Element
	name    document.Name
}

// Element returns an immutable standalone BaseID element.
func (b *BaseIdentifier) Element() document.Element {
	if b == nil {
		return document.Element{}
	}

	return b.element
}

// Type returns the expanded, registered concrete xsi:type name.
func (b *BaseIdentifier) Type() document.Name {
	if b == nil {
		return document.Name{}
	}

	return b.name
}

func isBaseID(e document.Element) bool {
	return e.Name() == xmlutil.Name(AssertionNamespace, xmlNameBaseID)
}

func baseIDTypeName(name document.Name) bool {
	if !profile.URI(name.Space) || len(name.Local) > maximumBaseIDTypeLen || !xmlchar.IsValidNCName(name.Local) {
		return false
	}

	switch name.Space {
	case AssertionNamespace, ProtocolNamespace, lexicon.NamespaceXSI, "http://www.w3.org/2001/XMLSchema", tree.XMLNamespace, tree.XMLNSNamespace:
		return false
	default:
		return true
	}
}

// baseIDConcreteType recognizes only a type binding explicitly declared on the
// identifier, so wrapping or decrypting a BaseID cannot supply its type.
func baseIDConcreteType(element document.Element) (document.Name, error) {
	lexical, ok := element.Attribute(document.Name{Space: lexicon.NamespaceXSI, Local: lexicon.AttrType})
	if !ok || len(lexical) > maximumBaseIDTypeLen {
		return document.Name{}, ErrProfile
	}

	lexical = strings.Trim(lexical, lexicon.XMLWhitespace)

	prefix, local, qualified := strings.Cut(lexical, ":")
	if qualified {
		if !xmlchar.IsValidNCName(prefix) {
			return document.Name{}, ErrProfile
		}
	} else {
		prefix, local = "", prefix
	}

	_, node := tree.Unwrap(element)
	for _, declaration := range node.NS {
		if declaration.Prefix == prefix {
			name := document.Name{Space: declaration.URI, Local: local}
			if baseIDTypeName(name) {
				return name, nil
			}

			break
		}
	}

	return document.Name{}, ErrProfile
}

func (p *BaseIDPolicy) selectIdentifier(ctx context.Context, element document.Element, issue, audience string, limit int) (*BaseIdentifier, error) {
	if ctx == nil || p == nil || !isBaseID(element) {
		return nil, ErrProfile
	}

	name, err := baseIDConcreteType(element)
	if err != nil {
		return nil, err
	}

	definition, ok := p.types[name]
	if !ok || !baseIDQualifiers(element, definition, issue, audience) {
		return nil, ErrProfile
	}

	isolated, err := standaloneBaseID(ctx, element, limit)
	if err != nil {
		return nil, err
	}

	return &BaseIdentifier{element: isolated, name: name}, nil
}

func (p *BaseIDPolicy) validateIdentifier(ctx context.Context, id *BaseIdentifier) error {
	if id == nil {
		return nil
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := p.types[id.name].Validate(ctx, id.element); err != nil {
		return fmt.Errorf("%w: custom BaseID validation: %w", ErrProfile, err)
	}

	return ctx.Err()
}

func baseIDQualifiers(element document.Element, definition BaseIDType, issue, audience string) bool {
	for _, a := range element.Attributes() {
		switch a.Name {
		case (document.Name{Local: nameNameQualifier}):
			if !definition.AllowNameQualifier || a.Value != issue {
				return false
			}
		case (document.Name{Local: nameSPNameQualifier}):
			if !definition.AllowSPNameQualifier || a.Value != audience {
				return false
			}
		case (document.Name{Local: nameFormat}), (document.Name{Local: nameSPProvidedID}):
			return false
		default:
			if a.Name.Space == lexicon.NamespaceXSI && a.Name.Local != lexicon.AttrType {
				return false
			}
		}
	}

	return true
}

// standaloneBaseID deliberately does not inherit in-scope namespaces or XML
// attributes from an outer assertion. Custom validators see only the exact
// content of the admitted identifier. Names used in markup must therefore bind
// within it; the parser rejects a fragment that needs an enclosing declaration.
func standaloneBaseID(ctx context.Context, element document.Element, limit int) (document.Element, error) {
	_, node := tree.Unwrap(element)
	local := *node
	local.Parent = nil
	limits := document.DefaultLimits()
	limits.MaxBytes = limit
	limits.MaxDepth = maximumBaseIDDepth
	limits.MaxNodes = maximumBaseIDNodes
	limits.MaxAttributesPerElement = maximumBaseIDAttrs
	limits.MaxInScopeNamespaces = maximumBaseIDNS

	var serialized bytes.Buffer
	if _, err := tree.FromNodes([]*tree.Node{&local}, limits).WriteXML(ctx, &serialized, limit); err != nil {
		return document.Element{}, fmt.Errorf("%w: BaseID subtree: %w", ErrProfile, err)
	}

	parsed, err := document.Parse(ctx, serialized.Bytes(), limits)
	if err != nil {
		return document.Element{}, fmt.Errorf("%w: BaseID subtree: %w", ErrProfile, err)
	}

	if !baseIDContent(tree.Root(parsed)) {
		return document.Element{}, ErrProfile
	}

	return parsed.Root(), nil
}

func baseIDContent(node *tree.Node) bool {
	for _, child := range node.Children {
		if child.Kind != tree.TextNode && (child.Kind != tree.ElementNode || !baseIDContent(child)) {
			return false
		}
	}

	return true
}

// baseIDNamespaceSignature is evaluated only against already verified SAML
// Reference signatures. Exclusive C14N must include every explicit BaseID
// namespace prefix and the default binding. This protects xsi:type and any
// type-specific QName-valued content even when a prefix is not visibly used.
func baseIDNamespaceSignature(target, base document.Element) bool {
	signature, err := xmlutil.Direct(target, xmlutil.Name(xmlutil.DS, lexicon.DSigElementSignature))
	if err != nil {
		return false
	}

	method := xmlsigReferenceCanonicalization(signature)
	switch xmlutil.Attr(method, lexicon.SecurityAttrAlgorithm) {
	case c14n.Canonical10:
		return true
	case c14n.Exclusive:
		return baseIDPrefixList(method, base)
	default:
		return false
	}
}

func xmlsigReferenceCanonicalization(signature document.Element) document.Element {
	info, _ := xmlutil.Direct(signature, xmlutil.Name(xmlutil.DS, lexicon.DSigElementSignedInfo))
	reference, _ := xmlutil.Direct(info, xmlutil.Name(xmlutil.DS, lexicon.DSigElementReference))
	transforms, _ := xmlutil.Direct(reference, xmlutil.Name(xmlutil.DS, lexicon.DSigElementTransforms))

	steps := transforms.Children()
	if len(steps) != 2 {
		return document.Element{}
	}

	return steps[1]
}

func baseIDPrefixList(method, base document.Element) bool {
	parameters, err := xmlutil.Direct(method, xmlutil.Name(c14n.Exclusive, lexicon.C14NElementInclusiveNamespaces))
	if err != nil {
		return false
	}

	included := strings.Fields(xmlutil.Attr(parameters, lexicon.C14NAttrPrefixList))
	if !allowed(lexicon.C14NDefaultPrefixToken, included) {
		return false
	}

	_, root := tree.Unwrap(base)

	pending := []*tree.Node{root}

	remaining := maximumBaseIDNodes - 1

	for len(pending) != 0 {
		node := pending[len(pending)-1]
		pending = pending[:len(pending)-1]

		for _, namespace := range node.NS {
			if namespace.Prefix != "" && namespace.Prefix != lexicon.PrefixXML && !allowed(namespace.Prefix, included) {
				return false
			}
		}

		if len(node.Children) > remaining {
			return false
		}

		remaining -= len(node.Children)
		pending = append(pending, node.Children...)
	}

	return true
}

func parseSubjectIdentifier(ctx context.Context, element document.Element, options ResponseOptions, limits Limits, result *VerifiedAssertion) error {
	if isBaseID(element) {
		var err error

		result.baseID, err = options.BaseIDs.selectIdentifier(ctx, element, options.Issuer, options.Audience, limits.MaxValueBytes)

		return err
	}

	if element.Name() != xmlutil.Name(AssertionNamespace, xmlNameNameID) {
		return ErrProfile
	}

	return parseSubjectNameID(element, options, limits, result)
}

func requireBaseIDNamespaceCoverage(assertion document.Element, assertionSigned bool, response document.Element, responseSigned bool) error {
	subject, err := xmlutil.Direct(assertion, xmlutil.Name(AssertionNamespace, xmlNameSubject))
	if err != nil {
		return ErrProfile
	}

	children := subject.Children()
	if len(children) == 0 || !isBaseID(children[0]) {
		return nil
	}

	identifier := children[0]
	if assertionSigned && baseIDNamespaceSignature(assertion, identifier) || responseSigned && baseIDNamespaceSignature(response, identifier) {
		return nil
	}

	return fmt.Errorf("%w: custom BaseID namespace coverage", ErrSignature)
}

func assertionIdentifierNode(ctx context.Context, response Response, limit int) (*tree.Node, error) {
	a := response.Assertion
	if !a.BaseID.Valid() {
		return assertionNameIDNode(a, limit)
	}

	if a.NameID != "" || a.NameIDFormat != "" || a.NameQualifier != "" || a.SPNameQualifier != "" || a.SPProvidedID != "" {
		return nil, ErrProfile
	}

	id, err := response.BaseIDs.selectIdentifier(ctx, a.BaseID, response.Issuer, response.Audience, limit)
	if err != nil {
		return nil, err
	}

	_, node := tree.Unwrap(id.Element())

	return tree.ImportSubtree(node), nil
}

func assertionNameIDNode(a AssertionData, limit int) (*tree.Node, error) {
	if a.NameID == "" || len(a.NameID) > limit {
		return nil, ErrProfile
	}

	if a.NameIDFormat == "" {
		a.NameIDFormat = NameIDUnspecified
	}

	if !profile.URI(a.NameIDFormat) {
		return nil, ErrProfile
	}

	if err := (NameIdentifier{Value: a.NameID, Format: a.NameIDFormat, NameQualifier: a.NameQualifier, SPNameQualifier: a.SPNameQualifier, SPProvidedID: a.SPProvidedID}).Validate(); err != nil {
		return nil, err
	}

	name := xmlutil.Node(prefixAssertion, AssertionNamespace, xmlNameNameID)
	xmlutil.Set(name, nameFormat, a.NameIDFormat)
	appendNameQualifiers(name, a)
	xmlutil.Text(name, a.NameID)

	return name, nil
}
