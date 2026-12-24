package metadata

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/x509cert"
	"github.com/skarm/xmlsec/keyinfo"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
)

func (k KeyDescriptor) appendTo(ctx context.Context, parent *tree.Node) error {
	if len(k.CertificateDER) > maximumCertificateBytes || k.KeyValue == nil && len(k.CertificateDER) == 0 {
		return ErrMetadata
	}

	kd := md(xmlNameKeyDescriptor)
	if k.Use != "" {
		xmlutil.Set(kd, lexicon.AttrUse, k.Use)
	}

	ki := xmlutil.Node(lexicon.PrefixDSig, xmlutil.DS, lexicon.DSigElementKeyInfo)

	if k.KeyValue != nil {
		d, err := keyinfo.Build(ctx, keyinfo.Template{Keys: []keyinfo.PublicKeyValue{{Key: k.KeyValue}}})
		if err != nil {
			return errors.Join(ErrMetadata, err)
		}

		ki = tree.ImportSubtree(tree.Root(d))
	}

	if len(k.CertificateDER) > 0 {
		encoded, err := tree.EncodeBase64(ctx, k.CertificateDER)
		if err != nil {
			return err
		}

		xd := xmlutil.Node(lexicon.PrefixDSig, xmlutil.DS, lexicon.DSigElementX509Data)
		xc := xmlutil.Node(lexicon.PrefixDSig, xmlutil.DS, lexicon.DSigElementX509Certificate)
		xmlutil.Text(xc, encoded)
		xmlutil.Add(xd, xc)
		xmlutil.Add(ki, xd)
	}

	xmlutil.Add(kd, ki)
	xmlutil.Add(parent, kd)

	return nil
}

// One descriptor grants one key. Never process references, chains or hints
// as independent sources of authority.
func descriptorKey(ctx context.Context, info document.Element) (key, error) {
	// KeyInfo has mixed content. Only direct child elements describe keys.
	children := info.Children()

	var (
		err      error
		k        key
		explicit []byte
	)

	for _, child := range children {
		switch child.Name() {
		case xmlutil.Name(xmlutil.DS, lexicon.DSigElementKeyValue):
			if explicit != nil {
				return key{}, ErrMetadata
			}

			explicit, err = readKeyValue(ctx, child)
		case xmlutil.Name(xmlutil.DS, lexicon.DSigElementX509Data):
			if k.der != nil {
				return key{}, ErrMetadata
			}

			k, err = readKeyCertificate(ctx, child)
		case xmlutil.Name(xmlutil.DS, lexicon.DSigElementKeyName):
			_, err = xmlutil.SimpleText(child, maximumCertificateBytes)
		default:
			return key{}, ErrMetadata
		}

		if err != nil {
			return key{}, errors.Join(ErrMetadata, err)
		}
	}

	if len(k.spki) == 0 {
		k.spki = explicit
	}

	if len(k.spki) == 0 || len(explicit) > 0 && !bytes.Equal(k.spki, explicit) {
		return key{}, ErrMetadata
	}

	return k, nil
}

func readKeyCertificate(ctx context.Context, data document.Element) (key, error) {
	const maximumEncodedCertificateBytes = 48 << 10

	children, err := xmlutil.Children(data)
	if err != nil || len(children) != 1 || children[0].Name() != xmlutil.Name(xmlutil.DS, lexicon.DSigElementX509Certificate) || len(children[0].Attributes()) != 0 {
		return key{}, ErrMetadata
	}

	_, node := tree.Unwrap(children[0])

	der, err := tree.DecodeBase64(ctx, node, maximumEncodedCertificateBytes, maximumCertificateBytes)
	if err != nil {
		return key{}, err
	}

	cert, err := x509cert.ParseWithMaxBytes(der, len(der))
	if err != nil {
		return key{}, err
	}

	pub, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return key{}, err
	}

	return key{der: der, spki: pub}, nil
}

func readKeyValue(ctx context.Context, value document.Element) ([]byte, error) {
	_, node := tree.Unwrap(value)
	info := xmlutil.Node(lexicon.PrefixDSig, xmlutil.DS, lexicon.DSigElementKeyInfo)
	info.NS = []tree.Namespace{{Prefix: lexicon.PrefixDSig, URI: xmlutil.DS}}
	xmlutil.Add(info, tree.ImportSubtree(node))

	d, err := xmlutil.Document(ctx, info)
	if err != nil {
		return nil, err
	}

	result, err := keyinfo.Parse(ctx, d, d.Root(), keyinfo.Options{})
	if err != nil {
		return nil, err
	}

	candidates := result.Candidates()
	if len(candidates) != 1 {
		return nil, ErrMetadata
	}

	return candidates[0].SPKI(), nil
}

// MatchesTLSKey tests whether a peer certificate carries a key advertised
// for TLS by this role. Call only with the peer leaf from an authenticated
// handshake and a current trusted role. This checks the key pin alone.
func (r *Role) MatchesTLSKey(leafDER []byte) bool {
	if r == nil || len(leafDER) == 0 || len(leafDER) > maximumCertificateBytes {
		return false
	}

	cert, err := x509cert.ParseWithMaxBytes(leafDER, len(leafDER))
	if err != nil {
		return false
	}

	der, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return false
	}

	for _, candidate := range r.keys {
		if (candidate.use == "" || candidate.use == keyUseSigning) && bytes.Equal(candidate.spki, der) {
			return true
		}
	}

	return false
}
