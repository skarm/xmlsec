package xmlenc

import (
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/tree"
)

func (g *keyGraph) graphAgreementOptions(binding KeyGraphKey) (ECDHOptions, error) {
	options := ECDHOptions{}
	if binding.ECDH != nil {
		options = *binding.ECDH
	}

	if options.Data != (CipherOptions{}) {
		return ECDHOptions{}, ErrPolicy
	}

	options.Data = g.profile.options
	if options.KeyAlgorithm != "" && options.KeyAlgorithm != binding.Algorithm {
		return ECDHOptions{}, ErrPolicy
	}

	options.KeyAlgorithm = binding.Algorithm
	if options.RecipientKeyName != "" && options.RecipientKeyName != binding.Name {
		return ECDHOptions{}, ErrPolicy
	}

	options.RecipientKeyName = binding.Name

	return options, nil
}

func (g *keyGraph) validateAgreementBinding(binding KeyGraphKey) error {
	if nilcheck.IsNil(binding.ECDHRecipient) || binding.Decrypter != nil || binding.PublicKey != nil || len(binding.Secret) != 0 || graphWrappingKeyBytes(binding.Algorithm) == 0 || binding.Algorithm == TripleDESKeyWrap {
		return ErrPolicy
	}

	options, err := g.graphAgreementOptions(binding)
	if err != nil {
		return err
	}

	_, err = ecdhDecryptKeyTransport(g.ctx, binding.ECDHRecipient, options, g.profile.keyBytes)

	return err
}

func (g *keyGraph) agreementEncryptedPlan(node graphNode, fields graphEncryptedFields, algorithm string, size int) (*graphKeyPlan, error) {
	transport, err := g.graphAgreementTransport(fields.keyInfo, algorithm, size, false)
	if err != nil {
		return nil, err
	}

	if fields.method.Valid() {
		if err := checkEncryptionMethod(g.ctx, fields.method, algorithm, transport.keyBits, false); err != nil {
			return nil, err
		}
	}

	cipher, err := g.cipherPlan(node.document, fields.cipherData, transport.wrappedBytes)
	if err != nil {
		return nil, err
	}

	return &graphKeyPlan{algorithm: algorithm, keyBytes: size, cipher: cipher, unwrap: transport.unwrap}, nil
}

func (g *keyGraph) graphAgreementTransport(info document.Element, algorithm string, size int, direct bool) (keyTransport, error) {
	name, method, err := graphAgreementMetadata(info)
	if err != nil {
		return keyTransport{}, err
	}

	binding, exists := g.bindings[graphBinding{name, algorithm}]
	if !exists {
		return keyTransport{}, ErrPolicy
	}

	var transport keyTransport

	switch method {
	case ECDHES:
		if direct || nilcheck.IsNil(binding.ECDHRecipient) {
			return keyTransport{}, ErrPolicy
		}

		options, err := g.graphAgreementOptions(binding)
		if err != nil {
			return keyTransport{}, err
		}

		transport, err = ecdhDecryptKeyTransport(g.ctx, binding.ECDHRecipient, options, size)
		if err != nil {
			return keyTransport{}, err
		}
	case DHES, DHLegacy:
		options, err := graphDHOptions(binding, g.profile.options, direct)
		if err != nil {
			return keyTransport{}, err
		}

		transport, err = dhDecryptTransport(g.ctx, g.profile, binding.DHRecipient, options, size)
		if err != nil {
			return keyTransport{}, err
		}
	default:
		return keyTransport{}, ErrPolicy
	}

	if transport.algorithm != algorithm {
		return keyTransport{}, ErrPolicy
	}

	structural, err := graphAgreementInfo(info)
	if err != nil {
		return keyTransport{}, err
	}

	if err := transport.checkKeyInfo(g.ctx, structural); err != nil {
		return keyTransport{}, err
	}

	if err := g.chargePBKDF2(transport.pbkdf2Work); err != nil {
		return keyTransport{}, err
	}

	return transport, nil
}

func graphAgreementMetadata(info document.Element) (name, algorithm string, err error) {
	if !graphAttributes(info, lexicon.SecurityAttrID) || !graphStructuralText(info) {
		return "", "", ErrFormat
	}

	methods, err := childElements(info, elementName(Namespace, nameAgreementMethod))
	if err != nil {
		return "", "", err
	}

	algorithm = attributeValue(methods[0], lexicon.SecurityAttrAlgorithm)

	for _, child := range methods[0].Children() {
		if child.Name() != elementName(Namespace, nameRecipientKeyInfo) {
			continue
		}

		for _, hint := range child.Children() {
			if hint.Name() == elementName(SignatureNamespace, lexicon.DSigElementKeyName) {
				name, err := graphNameText(hint)

				return name, algorithm, err
			}
		}
	}

	return "", algorithm, nil
}

func graphHasAgreement(info document.Element) bool {
	for _, child := range info.Children() {
		if child.Name() == elementName(Namespace, nameAgreementMethod) {
			return true
		}
	}

	return false
}

// Graph ID indexing has already validated the original Id attributes. The
// strict leaf decoder receives a private structural view with only those
// supported schema attributes removed; caller nodes and namespaces are retained.
func graphAgreementInfo(info document.Element) (document.Element, error) {
	owner, node := tree.Unwrap(info)
	if !graphAttributes(info, lexicon.SecurityAttrID) || len(info.Children()) != 1 {
		return document.Element{}, ErrFormat
	}

	root := *node
	root.Attrs = nil

	root.Children = append([]*tree.Node(nil), node.Children...)
	for i, method := range root.Children {
		if method.Kind != tree.ElementNode {
			continue
		}

		cloned := *method

		cloned.Children = append([]*tree.Node(nil), method.Children...)
		for j, child := range cloned.Children {
			if child.Name != elementName(Namespace, nameOriginatorKeyInfo) && child.Name != elementName(Namespace, nameRecipientKeyInfo) {
				continue
			}

			if !graphAttributes(tree.Wrap(owner, child), lexicon.SecurityAttrID) {
				return document.Element{}, ErrFormat
			}

			header := *child
			header.Attrs = nil
			cloned.Children[j] = &header
		}

		root.Children[i] = &cloned
	}

	return tree.Wrap(owner, &root), nil
}
