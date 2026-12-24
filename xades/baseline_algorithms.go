package xades

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/xmldsig"
)

// AlgorithmRule selects a fixed SHA-2 signature URI or digest URI. KeyBits
// is the minimum RSA modulus or EC field size, zero for digests. Until is
// the exclusive local policy cutoff. A zero cutoff means no scheduled end.
type AlgorithmRule struct {
	URI     string
	KeyBits int
	Until   time.Time
}

// AlgorithmSchedule is a local allowlist for XML signatures and digests.
// It narrows XMLDSig policy and never grants permission to use a method.
type AlgorithmSchedule struct{ rules map[string]AlgorithmRule }

// NewAlgorithmSchedule snapshots one rule per method. Supply the deadlines
// and sizes from the applicable policy edition, independently of SigningTime.
func NewAlgorithmSchedule(rules []AlgorithmRule) (*AlgorithmSchedule, error) {
	const maxRules = 32
	if len(rules) == 0 || len(rules) > maxRules {
		return nil, ErrProfile
	}

	s := &AlgorithmSchedule{rules: make(map[string]AlgorithmRule, len(rules))}

	var signature, digest bool

	for _, r := range rules {
		if _, ok := s.rules[r.URI]; ok {
			return nil, ErrProfile
		}

		switch r.URI {
		case xmldsig.SHA256, xmldsig.SHA384, xmldsig.SHA512:
			if r.KeyBits != 0 {
				return nil, ErrProfile
			}

			digest = true
		case xmldsig.ECDSASHA256, xmldsig.ECDSASHA384, xmldsig.ECDSASHA512:
			if r.KeyBits < 256 {
				return nil, ErrProfile
			}

			signature = true
		case xmldsig.RSASHA256, xmldsig.RSASHA384, xmldsig.RSASHA512, xmldsig.RSAPSSSHA256, xmldsig.RSAPSSSHA384, xmldsig.RSAPSSSHA512:
			if r.KeyBits < 2048 {
				return nil, ErrProfile
			}

			signature = true
		default:
			return nil, ErrProfile
		}

		s.rules[r.URI] = r
	}

	if !signature || !digest {
		return nil, ErrProfile
	}

	return s, nil
}

// AlgorithmCheck selects an explicit operation time for baseline production
// or verification. A claimed signature time is not a trusted operation time.
type AlgorithmCheck struct {
	Schedule *AlgorithmSchedule
	At       time.Time
}

// AlgorithmFailure describes a disallowed method, undersized key or elapsed
// deadline. Zero Until means no applicable deadline was configured.
type AlgorithmFailure struct {
	URI     string
	KeyBits int
	Until   time.Time
}

// AlgorithmError reports all distinct failing methods in encounter order.
type AlgorithmError struct {
	At       time.Time
	Failures []AlgorithmFailure
}

func (e *AlgorithmError) Error() string { return "XAdES algorithm constraints not satisfied" }
func (e *AlgorithmError) Unwrap() error { return ErrProfile }

func (a *AlgorithmCheck) check(ctx context.Context, sig document.Element, cert *x509.Certificate, verified *xmldsig.SignatureResult) error {
	if a == nil {
		return nil
	}

	if a.Schedule == nil || a.At.IsZero() || len(a.Schedule.rules) == 0 {
		return ErrProfile
	}

	var bits int

	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		bits = key.N.BitLen()
	case *ecdsa.PublicKey:
		bits = key.Params().BitSize
	default:
		return ErrProfile
	}

	si, err := childNamed(sig, ds(lexicon.DSigElementSignedInfo))
	if err != nil {
		return err
	}

	method, err := childNamed(si, ds(lexicon.DSigElementSignatureMethod))
	if err != nil {
		return err
	}

	failure := &AlgorithmError{At: a.At}
	seen := map[string]bool{}
	check := func(uri string, keyBits int) {
		if seen[uri] {
			return
		}

		seen[uri] = true

		rule, ok := a.Schedule.rules[uri]
		if !ok || (rule.KeyBits == 0) != (keyBits == 0) || rule.KeyBits > keyBits || !rule.Until.IsZero() && !a.At.Before(rule.Until) {
			failure.Failures = append(failure.Failures, AlgorithmFailure{URI: uri, KeyBits: keyBits, Until: rule.Until})
		}
	}
	check(localAttribute(method, lexicon.SecurityAttrAlgorithm), bits)
	// Include external manifests found by the verified reference graph.
	if verified != nil {
		for _, manifest := range verified.Manifests() {
			for _, ref := range manifest.References() {
				check(ref.DigestMethod(), 0)
			}
		}
	}
	// Cover references, manifests and certificate and policy digests. Unsigned
	// evidence and countersignatures have their own process and control time.
	stack := []document.Element{sig}
	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}

		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if n.Name() == ds(lexicon.DSigElementDigestMethod) {
			check(localAttribute(n, lexicon.SecurityAttrAlgorithm), 0)
		}

		for _, c := range n.Children() {
			if c.Name() != name(nameUnsignedProperties) && c.Name() != ds(lexicon.DSigElementSignature) {
				stack = append(stack, c)
			}
		}
	}

	if len(failure.Failures) > 0 {
		return failure
	}

	return nil
}
