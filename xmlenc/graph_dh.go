package xmlenc

import (
	"bytes"
	"context"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/tree"
)

func cloneDHOptions(options DHOptions) DHOptions {
	if options.KDF != nil {
		parameters := cloneGraphKDF(*options.KDF)
		options.KDF = &parameters
	}

	if options.LegacyKDF != nil {
		legacy := *options.LegacyKDF
		legacy.Nonce = bytes.Clone(legacy.Nonce)
		options.LegacyKDF = &legacy
	}

	if options.PBKDF2 != nil {
		pbkdf2 := *options.PBKDF2
		pbkdf2.Salt = bytes.Clone(pbkdf2.Salt)
		options.PBKDF2 = &pbkdf2
	}

	return options
}

func graphDHOptions(binding KeyGraphKey, data CipherOptions, direct bool) (DHOptions, error) {
	options := DHOptions{}
	if binding.DH != nil {
		options = *binding.DH
	}

	if options.Data != (CipherOptions{}) || options.Direct != direct ||
		options.RecipientKeyName != "" && options.RecipientKeyName != binding.Name {
		return DHOptions{}, ErrPolicy
	}

	options.Data, options.RecipientKeyName = data, binding.Name
	if direct {
		if options.KeyAlgorithm != "" || binding.Algorithm != data.DataAlgorithm {
			return DHOptions{}, ErrPolicy
		}
	} else {
		if options.KeyAlgorithm != "" && options.KeyAlgorithm != binding.Algorithm || graphWrappingKeyBytes(binding.Algorithm) == 0 || binding.Algorithm == TripleDESKeyWrap {
			return DHOptions{}, ErrPolicy
		}

		options.KeyAlgorithm = binding.Algorithm
	}

	return options, nil
}

func (g *keyGraph) validateDHBinding(binding KeyGraphKey) error {
	if nilcheck.IsNil(binding.DHRecipient) || binding.Decrypter != nil || binding.PublicKey != nil || binding.ECDH != nil ||
		binding.ECDHRecipient != nil || len(binding.Secret) != 0 {
		return ErrPolicy
	}

	direct := binding.DH != nil && binding.DH.Direct

	options, err := graphDHOptions(binding, g.profile.options, direct)
	if err != nil {
		return err
	}

	_, err = dhDecryptTransport(g.ctx, g.profile, binding.DHRecipient, options, g.profile.keyBytes)

	return err
}

func graphGenerateDHKey(ctx context.Context, binding KeyGraphKey, raw []byte, options EncryptedKeyOptions) ([]byte, *tree.Node, error) {
	if binding.DHPublicKey == nil || binding.DHRecipient != nil || binding.PublicKey != nil || binding.ECDHPublicKey != nil ||
		binding.ECDH != nil || binding.ECDHRecipient != nil || len(binding.Secret) != 0 || options.OAEP != nil {
		return nil, nil, ErrPolicy
	}

	agreement, err := graphDHOptions(binding, CipherOptions{}, false)
	if err != nil {
		return nil, nil, err
	}

	p, err := dhEncryptProfile(ctx, binding.DHPublicKey, agreement)
	if err != nil {
		return nil, nil, err
	}

	wrapped, err := p.transport.wrap(raw)

	return wrapped, p.transport.keyInfo, err
}

func (b *graphSources) directDH(info document.Element) error {
	if b.target.node.Name != elementName(Namespace, lexicon.XMLEncElementEncryptedData) {
		return ErrFormat
	}

	g := b.graph

	identity := graphPlanID{b.target.document, b.target.node, b.algorithm, b.size}
	if plan := g.plans[identity]; plan != nil {
		return b.add(plan, nil)
	}

	transport, err := g.graphAgreementTransport(info, b.algorithm, b.size, true)
	if err != nil {
		return err
	}

	plan := &graphKeyPlan{algorithm: b.algorithm, keyBytes: b.size, unwrap: transport.unwrap}
	g.plans[identity] = plan

	return b.add(plan, nil)
}
