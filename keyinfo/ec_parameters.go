package keyinfo

import (
	"context"
	"strconv"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

// ECParameters is an untrusted XMLDSig 1.1 explicit domain description.
// All binary fields contain decoded octets. CoFactor is a normalized decimal
// integer, empty when absent. HashAlgorithm and Seed are optional together.
// No arithmetic, key construction or domain validation is performed.
type ECParameters struct {
	Field             ECField
	A, B, Base, Order []byte
	CoFactor          string
	HashAlgorithm     string
	Seed              []byte
}

// ECField describes a Prime modulus P or a characteristic-two field of
// degree M. K contains zero (GnB), one (TnB), or three (PnB) exponents.
type ECField struct {
	Kind string
	P    []byte
	M    uint32
	K    []uint32
}

// ParseECParameters reads a selected dsig11:ECParameters element. This
// explicit inspection API never enables these descriptions for verification.
func ParseECParameters(ctx context.Context, selected document.Element, limits Limits) (*ECParameters, error) {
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

	v, err := structure(n, Namespace11, "ECParameters")
	if err != nil || len(v) < 4 || len(v) > 6 || !is(v[2], Namespace11, "Base") || !is(v[3], Namespace11, "Order") {
		return nil, ErrInput
	}

	var params ECParameters

	params.Field, err = p.ecField(v[0])
	if err != nil {
		return nil, err
	}

	if err = p.tick(); err != nil {
		return nil, err
	}

	curve, err := structure(v[1], Namespace11, "Curve")
	if err != nil || len(curve) != 2 || !is(curve[0], Namespace11, "A") || !is(curve[1], Namespace11, "B") {
		return nil, ErrInput
	}

	for _, field := range []struct {
		node *tree.Node
		dst  *[]byte
	}{{curve[0], &params.A}, {curve[1], &params.B}, {v[2], &params.Base}, {v[3], &params.Order}} {
		*field.dst, err = p.binary(field.node)
		if err != nil {
			return nil, err
		}
	}

	if params.Order[0] == 0 || len(params.Base) < 3 || params.Base[0] != 4 || len(params.Base)%2 == 0 {
		return nil, ErrInput
	}

	if err := p.ecOptional(v[4:], &params); err != nil {
		return nil, err
	}

	return &params, nil
}

func (p *parser) ecOptional(v []*tree.Node, params *ECParameters) error {
	if len(v) > 0 && is(v[0], Namespace11, "CoFactor") {
		value, err := p.positiveDecimal(v[0])
		if err != nil {
			return err
		}

		params.CoFactor = value
		v = v[1:]
	}

	if len(v) == 0 {
		return nil
	}

	if err := p.tick(); err != nil {
		return err
	}

	const algorithm = "hashAlgorithm"

	children, err := structure(v[0], Namespace11, "ValidationData", algorithm)
	if err != nil || len(v) != 1 || len(children) != 1 || !is(children[0], Namespace11, "seed") {
		return ErrInput
	}

	uri, ok := attr(v[0], algorithm)
	if !ok || !validExternalURI(uri) {
		return ErrInput
	}

	if err := p.charge(len(uri)); err != nil {
		return err
	}

	params.HashAlgorithm = uri
	params.Seed, err = p.binary(children[0])

	return err
}

func (p *parser) positiveDecimal(n *tree.Node) (string, error) {
	value, err := p.stringValue(n)
	if err != nil {
		return "", err
	}

	value = strings.TrimLeft(strings.TrimPrefix(strings.Trim(value, lexicon.XMLWhitespace), "+"), "0")
	if value == "" {
		return "", ErrInput
	}

	for _, c := range value {
		if c < '0' || c > '9' {
			return "", ErrInput
		}
	}

	return value, nil
}

func (p *parser) ecField(n *tree.Node) (ECField, error) {
	var f ECField
	if err := p.tick(); err != nil {
		return f, err
	}

	v, err := structure(n, Namespace11, "FieldID")
	if err != nil || len(v) != 1 || v[0].Name.Space != Namespace11 {
		return f, ErrInput
	}

	f.Kind = v[0].Name.Local
	if err := p.tick(); err != nil {
		return f, err
	}

	children, err := structure(v[0], Namespace11, f.Kind)
	if err != nil {
		return f, err
	}

	if f.Kind == "Prime" {
		if len(children) != 1 || !is(children[0], Namespace11, "P") {
			return f, ErrInput
		}

		f.P, err = p.binary(children[0])
		if err != nil {
			return f, err
		}

		if f.P[0] == 0 {
			return f, ErrInput
		}

		return f, nil
	}

	names, ok := map[string][]string{"GnB": {"M"}, "TnB": {"M", "K"}, "PnB": {"M", "K1", "K2", "K3"}}[f.Kind]
	if !ok || len(children) != len(names) {
		return f, ErrInput
	}

	for i, c := range children {
		if !is(c, Namespace11, names[i]) {
			return f, ErrInput
		}

		s, err := p.positiveDecimal(c)
		if err != nil {
			return f, err
		}

		k, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return f, ErrLimit
		}

		if i == 0 {
			f.M = uint32(k)
			continue
		}

		if uint32(k) >= f.M || i > 1 && uint32(k) <= f.K[i-2] {
			return f, ErrInput
		}

		f.K = append(f.K, uint32(k))
	}

	return f, nil
}
