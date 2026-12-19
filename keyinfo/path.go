package keyinfo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"fmt"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/x509cert"
	"github.com/skarm/xmlsec/pki"
)

// CheckX509Data checks XMLDSig 1.1 §4.5.4 grouping against already verified
// certificate paths for the selected candidate. Call it in a trusted selector
// after applying identity and role policy. It does not authorize keys, verify
// signatures or use CRLs as evidence. Supply one path per signing certificate
// (up to 32 paths). Selector groups must uniquely identify a verified leaf,
// using exact FormatDistinguishedName text and SHA-256/384/512 digests.
func (r *Result) CheckX509Data(ctx context.Context, selected int, paths ...*pki.Result) error {
	if ctx == nil || len(paths) == 0 {
		return ErrInput
	}

	if len(paths) > defaultMaxCandidates {
		return ErrLimit
	}

	if err := r.CheckKeyDeclarations(selected); err != nil {
		return err
	}

	chosen := r.candidates[selected]
	allowed := make(map[string]bool)
	leaves := make(map[string]*signingCertificate)
	total := 0

	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return err
		}

		chain := path.ChainDER()
		if len(chain) == 0 {
			return ErrKey
		}

		for _, raw := range chain {
			if len(raw) > maximumTotalBytes-total {
				return ErrLimit
			}

			total += len(raw)
			allowed[string(raw)] = true
		}

		leaf, err := newSigningCertificate(chain[0], chosen.spki)
		if err != nil {
			return err
		}

		leaves[string(chain[0])] = leaf
	}

	if len(chosen.certificate) > 0 && leaves[string(chosen.certificate)] == nil {
		return fmt.Errorf("%w: selected certificate is not a verified leaf", ErrKey)
	}

	groups := make(map[*signingCertificate]int)
	for i, g := range r.groups {
		if err := ctx.Err(); err != nil {
			return err
		}

		if err := g.checkPath(i, allowed, leaves, groups); err != nil {
			return fmt.Errorf("X509Data %d: %w", i, err)
		}
	}

	return ctx.Err()
}

type signingCertificate struct {
	subject string
	issuer  IssuerSerial
	ski     []byte
	digests map[string][]byte
}

func newSigningCertificate(raw, spki []byte) (*signingCertificate, error) {
	c, err := x509cert.ParseWithMaxBytes(raw, maximumBlobBytes)
	if err != nil {
		return nil, err
	}

	encoded, err := signature.MarshalPublicKey(c.PublicKey)
	if err != nil || !bytes.Equal(encoded, spki) {
		return nil, fmt.Errorf("%w: path does not terminate at selected key", ErrKey)
	}

	return certificateSelectors(c)
}

func certificateSelectors(c *x509.Certificate) (*signingCertificate, error) {
	subject, err := FormatDistinguishedName(c.RawSubject)
	if err != nil {
		return nil, err
	}

	issuer, err := FormatDistinguishedName(c.RawIssuer)
	if err != nil {
		return nil, err
	}

	a, b, d := sha256.Sum256(c.Raw), sha512.Sum384(c.Raw), sha512.Sum512(c.Raw)

	return &signingCertificate{subject: subject, issuer: IssuerSerial{Issuer: issuer, Serial: c.SerialNumber.String()}, ski: c.SubjectKeyId, digests: map[string][]byte{lexicon.DigestSHA256: a[:], lexicon.DigestSHA384: b[:], lexicon.DigestSHA512: d[:]}}, nil
}

func (g X509Group) checkPath(index int, allowed map[string]bool, leaves map[string]*signingCertificate, groups map[*signingCertificate]int) error {
	var target *signingCertificate

	for _, raw := range g.certs {
		if !allowed[string(raw)] {
			return fmt.Errorf("%w: unrelated certificate", ErrKey)
		}

		if leaf := leaves[string(raw)]; leaf != nil {
			if target != nil && target != leaf {
				return fmt.Errorf("%w: multiple signing certificates in one group", ErrKey)
			}

			target = leaf
		}
	}

	if len(g.certs) > 1 && target == nil {
		return fmt.Errorf("%w: certificate group lacks a signing certificate", ErrKey)
	}

	if len(g.subjects)+len(g.skis)+len(g.issuers)+len(g.digests) > 0 {
		if target == nil {
			target = g.uniqueMatch(leaves)
		}

		if target == nil || !g.matches(target) {
			return fmt.Errorf("%w: unmatched certificate selectors", ErrKey)
		}
	}

	if target != nil {
		if previous, ok := groups[target]; ok && previous != index {
			return fmt.Errorf("%w: split signing certificate descriptions", ErrKey)
		}

		groups[target] = index
	}

	return nil
}

func (g X509Group) uniqueMatch(leaves map[string]*signingCertificate) *signingCertificate {
	var match *signingCertificate

	for _, leaf := range leaves {
		if !g.matches(leaf) {
			continue
		}

		if match != nil {
			return nil
		}

		match = leaf
	}

	return match
}

func (g X509Group) matches(leaf *signingCertificate) bool {
	for _, s := range g.subjects {
		if s != leaf.subject {
			return false
		}
	}

	for _, ski := range g.skis {
		if !bytes.Equal(ski, leaf.ski) {
			return false
		}
	}

	for _, issuer := range g.issuers {
		if issuer != leaf.issuer {
			return false
		}
	}

	for _, d := range g.digests {
		if !bytes.Equal(d.Value, leaf.digests[d.Algorithm]) {
			return false
		}
	}

	return true
}
