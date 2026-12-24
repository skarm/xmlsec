package xades

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/url"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

const (
	namePolicyStore  = "SignaturePolicyStore"
	nameLocalPolicy  = "SigPolDocLocalURI"
	nameStoredPolicy = "SignaturePolicyDocument"
)

// PolicyStore describes an unsigned offline copy of the explicitly hashed
// policy. Only the digest in the signed policy identifies the expected content.
type PolicyStore struct {
	// Specification identifies the policy document format.
	Specification ObjectIdentifier
	// LocalURI selects a caller-bound local file instead of embedding
	// BaselineVerifyOptions.PolicyDocument. No file is opened by this package.
	LocalURI string
}

func localPolicyURI(value string) bool {
	u, err := url.Parse(value)
	return err == nil && baselineURI(value) && (u.Scheme == "" || u.Scheme == "file") && u.Host == "" && u.User == nil && u.Path != "" && u.Opaque == "" && u.Fragment == "" && u.RawQuery == "" && !u.ForceQuery && !strings.HasPrefix(u.Path, "//") && !strings.ContainsAny(u.Path, "\\\x00")
}

func (s *PolicyStore) check(policy *SignaturePolicy) error {
	if policy == nil || policy.Implied || s.Specification.Qualifier == qualifierOIDAsURI {
		return ErrProfile
	}

	specs, err := baselinePolicySpecifications(policy.Qualifiers)
	if err != nil {
		return err
	}

	if len(specs) == 0 {
		return nil
	}

	for _, v := range specs {
		if v.Identifier == s.Specification.Identifier && v.Qualifier == s.Specification.Qualifier {
			return nil
		}
	}

	return ErrProfile
}

func (s *PolicyStore) build(policy *SignaturePolicy, opt BaselineVerifyOptions) (*tree.Node, error) {
	if err := s.check(policy); err != nil {
		return nil, err
	}

	if len(opt.PolicyDocument) == 0 {
		return nil, ErrProfile
	}

	spec, err := buildObjectIdentifier(nameSPDocSpecification, s.Specification)
	if err != nil {
		return nil, err
	}

	spec.Name = name141(nameSPDocSpecification)
	spec.Prefix = prefixXAdES141
	node := node141(namePolicyStore)
	add(node, spec)

	if s.LocalURI != "" {
		if !localPolicyURI(s.LocalURI) || s.LocalURI != opt.LocalPolicyURI {
			return nil, ErrProfile
		}

		local := node141(nameLocalPolicy)
		text(local, s.LocalURI)
		add(node, local)
	} else {
		data := node141(nameStoredPolicy)
		text(data, base64.StdEncoding.EncodeToString(opt.PolicyDocument))
		add(node, data)
	}

	return node, nil
}

func readPolicyStore(ctx context.Context, layout baselineLayout, opt *BaselineVerifyOptions) (*PolicyStore, error) {
	var found *PolicyStore

	r := BaselineResult{unsigned: layout.unsigned}
	for _, node := range r.UnsignedSignatureProperties() {
		if node.Name() != name141(namePolicyStore) {
			continue
		}

		if found != nil || baselineAttrs(node, nil, lexicon.SecurityAttrID) != nil {
			return nil, ErrProfile
		}

		values, err := baselineContent(node)
		if err != nil || len(values) != 2 || values[0].Name() != name141(nameSPDocSpecification) || attrs(values[1]) != nil {
			return nil, ErrProfile
		}

		spec, err := parseObjectIdentifier(values[0])
		if err != nil {
			return nil, err
		}

		found = &PolicyStore{Specification: spec}

		switch values[1].Name() {
		case name141(nameLocalPolicy):
			uri, err := simple(values[1])
			if err != nil || !localPolicyURI(uri) || uri != opt.LocalPolicyURI || len(opt.PolicyDocument) == 0 {
				return nil, ErrProfile
			}

			found.LocalURI = uri
		case name141(nameStoredPolicy):
			raw, err := decodeElementBase64(ctx, values[1], 2*maximumPolicyDocumentBytes, maximumPolicyDocumentBytes)
			if err != nil {
				return nil, err
			}

			if len(raw) == 0 || (!bytes.Equal(raw, opt.PolicyDocument) && !(opt.UseEmbeddedPolicy && opt.PolicyDocument == nil)) {
				return nil, ErrProfile
			}

			opt.PolicyDocument = raw
		default:
			return nil, ErrProfile
		}
	}

	return found, nil
}
