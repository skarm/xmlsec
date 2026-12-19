package xmlenc

import (
	"bytes"
	"context"
	"encoding/base64"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

const (
	nameDHKeyValue  = "DHKeyValue"
	nameDHNonce     = "KA-Nonce"
	nameDHPrime     = "P"
	nameDHOrder     = "Q"
	nameDHGenerator = "Generator"
	nameDHPublic    = "Public"
)

func encodeDHAgreement(ctx context.Context, originator, recipient *DHPublicKey, p dhAgreementParameters) (*tree.Node, error) {
	info := newElement(SignatureNamespace, lexicon.PrefixDSig, lexicon.DSigElementKeyInfo)
	method := encryptedElement(nameAgreementMethod)
	setAttribute(method, lexicon.SecurityAttrAlgorithm, p.algorithm)
	appendChild(info, method)

	if p.algorithm == DHLegacy {
		if len(p.legacy.Nonce) != 0 {
			appendChild(method, dhBinary(nameDHNonce, p.legacy.Nonce))
		}

		uri, _ := oaepURIs(p.legacy.Hash)
		digest := newElement(SignatureNamespace, lexicon.PrefixDSig, lexicon.DSigElementDigestMethod)
		setAttribute(digest, lexicon.SecurityAttrAlgorithm, uri)
		appendChild(method, digest)
	} else if p.pbkdf2 != nil {
		kdf, err := encodePBKDF2Parameters(ctx, *p.pbkdf2)
		if err != nil {
			return nil, err
		}

		appendChild(method, kdf)
	} else {
		kdf, err := encodeConcatKDFParameters(ctx, p.kdf)
		if err != nil {
			return nil, err
		}

		appendChild(method, kdf)
	}

	sender := encryptedElement(nameOriginatorKeyInfo)
	appendChild(sender, encodeDHKeyValue(originator, true))
	appendChild(method, sender)

	receiver := encryptedElement(nameRecipientKeyInfo)

	if p.keyName != "" {
		name := newElement(SignatureNamespace, lexicon.PrefixDSig, lexicon.DSigElementKeyName)
		appendChild(name, &tree.Node{Kind: tree.TextNode, Data: p.keyName})
		appendChild(receiver, name)
	}

	appendChild(receiver, encodeDHKeyValue(recipient, false))
	appendChild(method, receiver)

	return info, ctx.Err()
}

func dhBinary(name string, value []byte) *tree.Node {
	node := encryptedElement(name)
	appendChild(node, &tree.Node{Kind: tree.TextNode, Data: base64.StdEncoding.EncodeToString(value)})

	return node
}

func encodeDHKeyValue(public *DHPublicKey, includeGroup bool) *tree.Node {
	value := newElement(SignatureNamespace, lexicon.PrefixDSig, lexicon.DSigElementKeyValue)
	dh := encryptedElement(nameDHKeyValue)

	if includeGroup {
		parameters := public.group.parameters()
		appendChild(dh, dhBinary(nameDHPrime, parameters.prime))
		appendChild(dh, dhBinary(nameDHOrder, parameters.order))
		appendChild(dh, dhBinary(nameDHGenerator, parameters.generator))
	}

	appendChild(dh, dhBinary(nameDHPublic, public.value))
	appendChild(value, dh)

	return value
}

func decodeDHAgreement(ctx context.Context, info document.Element, recipient *DHPublicKey, p dhAgreementParameters) (*DHPublicKey, error) {
	methods, err := childElements(info, elementName(Namespace, nameAgreementMethod))
	if err != nil || info.Name() != elementName(SignatureNamespace, lexicon.DSigElementKeyInfo) || !exactAttributes(info) || !matchesMethod(methods[0], p.algorithm, false) {
		return nil, ErrFormat
	}

	method := methods[0]
	children := method.Children()

	var names []document.Name

	if p.algorithm == DHLegacy {
		if len(children) != 0 && children[0].Name() == elementName(Namespace, nameDHNonce) {
			names = append(names, elementName(Namespace, nameDHNonce))
		}

		names = append(names, elementName(SignatureNamespace, lexicon.DSigElementDigestMethod))
	} else {
		names = append(names, elementName(Namespace11, nameKeyDerivationMethod))
	}

	keyIndex := len(names)
	names = append(names, elementName(Namespace, nameOriginatorKeyInfo))

	hasRecipient := len(children) == len(names)+1
	if hasRecipient {
		names = append(names, elementName(Namespace, nameRecipientKeyInfo))
	}

	children, err = childElements(method, names...)
	if err != nil {
		return nil, err
	}

	if err := checkDHKDF(ctx, children[:keyIndex], p); err != nil {
		return nil, err
	}

	originator, _, err := decodeDHKeyInfo(ctx, children[keyIndex], recipient.group)
	if err != nil {
		return nil, err
	}

	if originator == nil {
		return nil, ErrFormat
	}

	if !hasRecipient {
		if p.keyName != "" {
			return nil, ErrFormat
		}

		return originator, ctx.Err()
	}

	actual, name, err := decodeDHKeyInfo(ctx, children[keyIndex+1], recipient.group)
	if err != nil {
		return nil, err
	}

	if name != p.keyName || actual != nil && !bytes.Equal(actual.value, recipient.value) || actual == nil && name == "" {
		return nil, ErrFormat
	}

	return originator, ctx.Err()
}

func checkDHKDF(ctx context.Context, fields []document.Element, p dhAgreementParameters) error {
	if p.pbkdf2 != nil {
		actual, err := decodePBKDF2Parameters(ctx, fields[0])
		if err != nil {
			return err
		}

		if !samePBKDF2Parameters(actual, *p.pbkdf2) {
			return ErrFormat
		}

		return nil
	}

	if p.algorithm == DHES {
		actual, err := decodeConcatKDFParameters(ctx, fields[0])
		if err != nil {
			return err
		}

		if !sameConcatKDFParameters(actual, p.kdf) {
			return ErrFormat
		}

		return nil
	}

	var nonce []byte

	if len(fields) == 2 {
		raw, err := decodeDHBinary(ctx, fields[0], maximumDHNonceBytes)
		if err != nil {
			return err
		}

		nonce = raw
	}

	uri, _ := oaepURIs(p.legacy.Hash)

	digest := fields[len(fields)-1]
	if !bytes.Equal(nonce, p.legacy.Nonce) || !matchesMethod(digest, uri, true) {
		return ErrFormat
	}

	return ctx.Err()
}

func decodeDHKeyInfo(ctx context.Context, info document.Element, group DHGroup) (*DHPublicKey, string, error) {
	if !exactAttributes(info) {
		return nil, "", ErrFormat
	}

	children := info.Children()
	if len(children) < 1 || len(children) > 2 {
		return nil, "", ErrFormat
	}

	names := make([]document.Name, len(children))
	for i, child := range children {
		names[i] = child.Name()
	}

	if _, err := childElements(info, names...); err != nil {
		return nil, "", err
	}

	var (
		public *DHPublicKey
		name   string
	)

	nameSeen := false

	for _, child := range children {
		switch child.Name() {
		case elementName(SignatureNamespace, lexicon.DSigElementKeyName):
			if nameSeen || !exactAttributes(child) || len(child.Children()) != 0 || !agreementKeyName(child.Text()) || child.Text() == "" {
				return nil, "", ErrFormat
			}

			name, nameSeen = child.Text(), true
		case elementName(SignatureNamespace, lexicon.DSigElementKeyValue):
			if public != nil {
				return nil, "", ErrFormat
			}

			var err error

			public, err = decodeDHKeyValue(ctx, child, group)
			if err != nil {
				return nil, "", err
			}
		default:
			return nil, "", ErrFormat
		}
	}

	return public, name, ctx.Err()
}

func decodeDHKeyValue(ctx context.Context, value document.Element, group DHGroup) (*DHPublicKey, error) {
	const groupFieldCount = 3

	dh, err := childElements(value, elementName(Namespace, nameDHKeyValue))
	if err != nil || !exactAttributes(value) || !exactAttributes(dh[0]) {
		return nil, ErrFormat
	}

	p := group.parameters()
	names := []document.Name{elementName(Namespace, nameDHPublic)}

	// Generation hints never select a domain. A complete bounded pair is
	// accepted only as metadata alongside the application-pinned group.
	count := len(dh[0].Children())
	explicit := count == groupFieldCount+1 || count == groupFieldCount+3
	hints := count == 3 || count == groupFieldCount+3

	if explicit {
		names = []document.Name{
			elementName(Namespace, nameDHPrime), elementName(Namespace, nameDHOrder),
			elementName(Namespace, nameDHGenerator), elementName(Namespace, nameDHPublic),
		}
	}

	publicIndex := len(names) - 1
	if hints {
		names = append(names, elementName(Namespace, "seed"), elementName(Namespace, "pgenCounter"))
	}

	fields, err := childElements(dh[0], names...)
	if err != nil {
		return nil, err
	}

	if hints {
		for _, hint := range fields[publicIndex+1:] {
			value, e := decodeDHBinary(ctx, hint, p.modulus.Size())
			if e != nil {
				return nil, e
			}

			if len(value) == 0 || len(value) > 1 && value[0] == 0 {
				return nil, ErrFormat
			}
		}
	}

	if explicit {
		for i, expected := range [][]byte{p.prime, p.order, p.generator} {
			value, err := decodeDHBinary(ctx, fields[i], len(expected))
			if err != nil {
				return nil, err
			}

			if !bytes.Equal(value, expected) {
				return nil, ErrFormat
			}
		}
	}

	raw, err := decodeDHBinary(ctx, fields[publicIndex], p.modulus.Size())
	if err != nil {
		return nil, err
	}

	public, err := NewDHPublicKey(group, raw)
	if err != nil {
		return nil, ErrFormat
	}

	return public, ctx.Err()
}

func decodeDHBinary(ctx context.Context, value document.Element, limit int) ([]byte, error) {
	if !exactAttributes(value) || len(value.Children()) != 0 {
		return nil, ErrFormat
	}

	return decodeBase64Text(ctx, value, limit)
}
