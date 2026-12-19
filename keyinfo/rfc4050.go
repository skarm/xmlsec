package keyinfo

import (
	"context"
	"encoding/hex"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

const (
	rfc4050NS            = "http://www.w3.org/2001/04/xmldsig-more#"
	charTwoFieldElemType = "CharTwoFieldElemType"
)

// RFC4050KeyValue describes a legacy ECDSAKeyValue. Omitted domain
// parameters leave both NamedCurve and Explicit empty.
type RFC4050KeyValue struct {
	NamedCurve string
	Explicit   *RFC4050Domain
	PublicKey  RFC4050Point
}

// RFC4050Point retains typed decimal or hex coordinate strings. An empty
// point is the RFC's point at infinity, never a verification candidate.
type RFC4050Point struct {
	Type string
	X, Y string
}

// RFC4050Domain retains the explicit field, curve and base parameters.
// Prime fields use P, binary fields M and K, and odd extensions M and W.
type RFC4050Domain struct {
	FieldType       string
	P, M, W         string
	K               []string
	A, B            string
	Seed            []byte
	Base            RFC4050Point
	Order, Cofactor string
}

// ParseRFC4050KeyValue inspects RFC 4050 §3.4 XML. It resolves xsi:type in
// context and checks the description syntax without constructing a public key.
func ParseRFC4050KeyValue(ctx context.Context, selected document.Element, limits Limits) (*RFC4050KeyValue, error) {
	if ctx == nil || !selected.Valid() {
		return nil, ErrInput
	}

	l, err := normalizeLimits(limits)
	if err != nil {
		return nil, err
	}

	p := parser{ctx: ctx, limits: l}
	_, n := tree.Unwrap(selected)

	if err := p.tick(); err != nil {
		return nil, err
	}

	children, err := structure(n, rfc4050NS, "ECDSAKeyValue")
	if err != nil || len(children) < 1 || len(children) > 2 {
		return nil, ErrInput
	}

	var (
		out      RFC4050KeyValue
		expected string
	)
	if len(children) == 2 {
		expected, err = p.rfc4050Domain(children[0], &out)
		if err != nil {
			return nil, err
		}
	}

	out.PublicKey, err = p.rfc4050Point(children[len(children)-1], "PublicKey", expected)
	if err != nil {
		return nil, err
	}

	return &out, nil
}

func (p *parser) rfc4050Domain(n *tree.Node, out *RFC4050KeyValue) (string, error) {
	if err := p.tick(); err != nil {
		return "", err
	}

	v, err := structure(n, rfc4050NS, "DomainParameters")
	if err != nil || len(v) != 1 {
		return "", ErrInput
	}

	if err = p.tick(); err != nil {
		return "", err
	}

	if is(v[0], rfc4050NS, "NamedCurve") {
		c, err := structure(v[0], rfc4050NS, "NamedCurve", "URN")

		uri, ok := attr(v[0], "URN")
		if err != nil || len(c) != 0 || !ok || !validExternalURI(uri) || !strings.HasPrefix(strings.ToLower(uri), "urn:") {
			return "", ErrInput
		}

		out.NamedCurve = uri

		return "", p.charge(len(uri))
	}

	parts, err := structure(v[0], rfc4050NS, "ExplicitParams")
	if err != nil || len(parts) != 3 {
		return "", ErrInput
	}

	d := new(RFC4050Domain)

	expected, err := p.rfc4050Field(parts[0], d)
	if err != nil {
		return "", err
	}

	if err := p.rfc4050Curve(parts[1], d, expected); err != nil {
		return "", err
	}

	if err := p.tick(); err != nil {
		return "", err
	}

	base, err := structure(parts[2], rfc4050NS, "BasePointParams")
	if err != nil || len(base) < 2 || len(base) > 3 || !is(base[1], rfc4050NS, "Order") {
		return "", ErrInput
	}

	d.Base, err = p.rfc4050Point(base[0], "BasePoint", expected)
	if err != nil {
		return "", err
	}

	d.Order, err = p.positiveDecimal(base[1])
	if err != nil {
		return "", err
	}

	if len(base) == 3 {
		if !is(base[2], rfc4050NS, "Cofactor") {
			return "", ErrInput
		}

		d.Cofactor, err = p.positiveDecimal(base[2])
		if err != nil {
			return "", err
		}
	}

	out.Explicit = d

	return expected, nil
}

// Extract only the required schema instance type, leaving ordinary
// attributes on a private view for the shared strict structure check.
func (p *parser) rfc4050Typed(n *tree.Node, local string, allowed ...string) (string, []*tree.Node, error) {
	if err := p.tick(); err != nil {
		return "", nil, err
	}

	var kind string

	view := *n

	view.Attrs = nil
	for _, a := range n.Attrs {
		if a.Name.Space != lexicon.NamespaceXSI || a.Name.Local != "type" {
			view.Attrs = append(view.Attrs, a)
			continue
		}

		if err := p.charge(len(a.Value)); err != nil {
			return "", nil, err
		}

		raw := strings.Trim(a.Value, lexicon.XMLWhitespace)

		prefix, name, ok := strings.Cut(raw, ":")
		if !ok {
			prefix, name = "", raw
		} else if !tree.NCName(prefix) {
			return "", nil, ErrInput
		}

		uri, bound := tree.ResolvePrefix(n, prefix)
		if !bound || uri != rfc4050NS || !tree.NCName(name) {
			return "", nil, ErrInput
		}

		kind = name
	}

	if kind == "" {
		return "", nil, ErrInput
	}

	c, err := structure(&view, rfc4050NS, local, allowed...)

	return kind, c, err
}

func (p *parser) rfc4050Field(n *tree.Node, d *RFC4050Domain) (string, error) {
	kind, c, err := p.rfc4050Typed(n, "FieldParams")
	if err != nil {
		return "", err
	}

	d.FieldType = kind

	var (
		names []string
		elem  string
	)

	switch kind {
	case "PrimeFieldParamsType":
		names, elem = []string{"P"}, "PrimeFieldElemType"
	case "TnBFieldParamsType":
		names, elem = []string{"M", "K"}, charTwoFieldElemType
	case "PnBFieldParamsType":
		names, elem = []string{"M", "K1", "K2", "K3"}, charTwoFieldElemType
	case "OddCharExtensionFieldParamsType":
		names, elem = []string{"M", "W"}, "OddCharExtensionFieldElemType"
	default:
		return "", ErrInput
	}

	if len(c) != len(names) {
		return "", ErrInput
	}

	for i, local := range names {
		if !is(c[i], rfc4050NS, local) {
			return "", ErrInput
		}

		value, err := p.positiveDecimal(c[i])
		if err != nil {
			return "", err
		}

		switch local {
		case "P":
			d.P = value
		case "M":
			d.M = value
		case "W":
			d.W = value
		default:
			d.K = append(d.K, value)
		}
	}

	return elem, nil
}

func (p *parser) rfc4050Curve(n *tree.Node, d *RFC4050Domain, expected string) error {
	if err := p.tick(); err != nil {
		return err
	}

	c, err := structure(n, rfc4050NS, "CurveParams")
	if err != nil || len(c) < 2 || len(c) > 3 {
		return ErrInput
	}

	d.A, _, err = p.rfc4050Value(c[0], "A", expected)
	if err != nil {
		return err
	}

	d.B, _, err = p.rfc4050Value(c[1], "B", expected)
	if err != nil {
		return err
	}

	if len(c) == 3 {
		if !is(c[2], rfc4050NS, "Seed") {
			return ErrInput
		}

		seed, err := p.stringValue(c[2])
		if err != nil {
			return err
		}

		d.Seed, err = hex.DecodeString(strings.Trim(seed, lexicon.XMLWhitespace))
		if err != nil {
			return ErrInput
		}
	}

	return nil
}

func (p *parser) rfc4050Point(n *tree.Node, local, expected string) (RFC4050Point, error) {
	var point RFC4050Point
	if err := p.tick(); err != nil {
		return point, err
	}

	c, err := structure(n, rfc4050NS, local)
	if err != nil || len(c) == 0 {
		return point, err
	}

	if len(c) != 2 {
		return point, ErrInput
	}

	point.X, point.Type, err = p.rfc4050Value(c[0], "X", expected)
	if err != nil {
		return point, err
	}

	point.Y, _, err = p.rfc4050Value(c[1], "Y", point.Type)

	return point, err
}

func (p *parser) rfc4050Value(n *tree.Node, local, expected string) (string, string, error) {
	kind, c, err := p.rfc4050Typed(n, local, "Value")
	if err != nil {
		return "", "", err
	}

	raw, ok := attr(n, "Value")
	if len(c) != 0 || !ok || expected != "" && expected != kind {
		return "", "", ErrInput
	}

	if err := p.charge(len(raw)); err != nil {
		return "", "", err
	}

	value := strings.Trim(raw, lexicon.XMLWhitespace)

	switch kind {
	case "PrimeFieldElemType", "OddCharExtensionFieldElemType":
		value = strings.TrimPrefix(value, "+")
		if value == "" {
			return "", "", ErrInput
		}

		for _, ch := range value {
			if ch < '0' || ch > '9' {
				return "", "", ErrInput
			}
		}
	case charTwoFieldElemType:
		if _, err := hex.DecodeString(value); err != nil || value == "" {
			return "", "", ErrInput
		}
	default:
		return "", "", ErrInput
	}

	return value, kind, nil
}
