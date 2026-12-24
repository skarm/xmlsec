package xades

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xmldsig"
)

const maxBasicAdditionalReferences = 16

// ErrCertificateReferences means a signed certificate reference is not
// on the selected path or that a required path reference is missing.
var ErrCertificateReferences = errors.New("xades: signed certificate references do not match signer path")

func basicReferences(leaf *x509.Certificate, extra [][sha256.Size]byte) ([][sha256.Size]byte, error) {
	if len(extra) > maxBasicAdditionalReferences {
		return nil, ErrProfile
	}

	refs := [][sha256.Size]byte{sha256.Sum256(leaf.Raw)}
	for _, hash := range extra {
		if slices.Contains(refs, hash) {
			return nil, ErrProfile
		}

		refs = append(refs, hash)
	}

	return refs, nil
}

func addBasicReferences(ssp *tree.Node, leaf *x509.Certificate, extra [][sha256.Size]byte) error {
	refs, err := basicReferences(leaf, extra)
	if err != nil {
		return err
	}

	sc := xnode(nameSigningCertificateV2)
	for _, sum := range refs {
		ce := xnode(nameCert)
		cd := xnode(nameCertDigest)
		dm := dsnode(lexicon.DSigElementDigestMethod)
		attr(dm, lexicon.SecurityAttrAlgorithm, xmldsig.SHA256)

		dv := dsnode(lexicon.DSigElementDigestValue)
		text(dv, base64.StdEncoding.EncodeToString(sum[:]))
		add(cd, dm)
		add(cd, dv)
		add(ce, cd)
		add(sc, ce)
	}

	add(ssp, sc)

	return nil
}

func verifySigningCertificate(ctx context.Context, property document.Element, leaf *x509.Certificate, extra [][sha256.Size]byte) error {
	refs, err := basicReferences(leaf, extra)
	if err != nil {
		return err
	}

	names := slices.Repeat([]document.Name{name(nameCert)}, len(refs))

	cv, err := children(property, names...)
	if err != nil || attrs(property) != nil {
		return ErrProfile
	}

	for i, ref := range refs {
		if err := verifyBasicReference(ctx, cv[i], ref); err != nil {
			return err
		}
	}

	return nil
}

func (o VerifyOptions) checkPath(trust *pki.Result, complete bool) error {
	extra := o.AdditionalCertificateDigests
	if !complete && len(extra) == 0 {
		return nil
	}

	chain := trust.ChainDER()
	if len(chain) == 0 {
		return ErrCertificateReferences
	}

	remaining := slices.Clone(extra)

	for index, der := range chain[1:] {
		hash := sha256.Sum256(der)

		pos := slices.Index(remaining, hash)
		if pos >= 0 {
			remaining = slices.Delete(remaining, pos, pos+1)
		} else if complete {
			return fmt.Errorf("%w: missing certificate %d", ErrCertificateReferences, index+1)
		}
	}

	if len(remaining) != 0 {
		return fmt.Errorf("%w: %d off-path references", ErrCertificateReferences, len(remaining))
	}

	return nil
}
