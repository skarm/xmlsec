package xades

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"net/url"
	"strings"

	"github.com/skarm/xmlsec/internal/x509crl"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
)

const nameAnyValidationData = "AnyValidationData"

// ValidationDataOptions controls timestamp associations. No URI is fetched.
type ValidationDataOptions struct {
	// ExternalProperties binds fragment-free resources to authorized
	// QualifyingProperties elements for the same signature in indirect mode.
	ExternalProperties map[string]document.Element
	// Indirect permits non-adjacent unsigned timestamp validation data.
	Indirect bool
	// Generating enforces placement and URI rules for new properties.
	// When false an invalid URI hint is ignored, never used to assign trust.
	Generating bool
}

// ValidationData contains untrusted validation candidates and their optional
// timestamp association. Timestamp is invalid for AnyValidationData and
// ignored or unavailable hints. Check each certificate and status separately.
type ValidationData struct {
	// QualifyingProperties identifies the enclosing untrusted properties.
	QualifyingProperties document.Element
	Material             ValidationMaterial
	Timestamp            document.Element
}

// BuildValidationData builds one untrusted validation property. Set forTimestamp
// to produce TimeStampValidationData, otherwise URI must be absent. Call
// ReadValidationData with Generating after insertion to check the final position.
func BuildValidationData(ctx context.Context, material ValidationMaterial, forTimestamp bool, uri string) (*document.Document, error) {
	if ctx == nil || len(material.Certificates)+len(material.CRLs)+len(material.OCSPResponses) == 0 {
		return nil, ErrProfile
	}

	if err := checkRawMaterial(ctx, material); err != nil {
		return nil, err
	}

	if err := checkDeltaBases(ctx, material.CRLs); err != nil {
		return nil, err
	}

	local := nameAnyValidationData
	if forTimestamp {
		local = nameTimeStampValidationData
	}

	node := node141(local)

	if uri != "" {
		u, err := url.Parse(uri)
		if !forTimestamp || err != nil || !baselineURI(uri) || !tree.NCName(u.Fragment) {
			return nil, ErrProfile
		}

		attr(node, lexicon.SecurityAttrURI, uri)
	}

	if err := appendValidationMaterial(ctx, node, material); err != nil {
		return nil, err
	}

	return publishDraft(ctx, tree.FromNodes([]*tree.Node{node}, document.DefaultLimits()))
}

// ReadValidationData checks a placed validation container. Under §5.5.1.2
// an immediately preceding unsigned timestamp overrides conflicting URI hints.
// For signed content timestamps a new property must be first and carry a URI.
func ReadValidationData(ctx context.Context, property document.Element, opt ValidationDataOptions) (ValidationData, error) {
	var out ValidationData
	if ctx == nil || elementContent(property) != nil || len(property.Children()) < 1 || len(property.Children()) > 2 {
		return out, ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return out, err
	}

	doc, node := tree.Unwrap(property)

	parent := node.Parent
	if parent == nil || parent.Name != name(nameUnsignedSignatureProperties) || parent.Parent == nil || parent.Parent.Name != name(nameUnsignedProperties) || parent.Parent.Parent == nil || parent.Parent.Parent.Name != name(nameQualifyingProperties) {
		return out, ErrProfile
	}

	switch property.Name() {
	case name141(nameAnyValidationData):
		if baselineAttrs(property, nil, lexicon.SecurityAttrID) != nil {
			return out, ErrProfile
		}
	case name141(nameTimeStampValidationData):
		if baselineAttrs(property, nil, lexicon.SecurityAttrID, lexicon.SecurityAttrURI) != nil {
			return out, ErrProfile
		}

		var previous document.Element

		for _, entry := range tree.Wrap(doc, parent).Children() {
			if entry.Same(property) {
				break
			}

			previous = entry
		}

		stamp, err := validationTimestamp(ctx, property, previous, tree.Wrap(doc, parent.Parent.Parent), opt)
		if err != nil {
			return out, err
		}

		out.Timestamp = stamp
	default:
		return out, ErrProfile
	}

	material, err := parseValidationValues(ctx, property)
	if err != nil {
		return ValidationData{}, err
	}

	if err := checkDeltaBases(ctx, material.CRLs); err != nil {
		return ValidationData{}, err
	}

	out.QualifyingProperties = tree.Wrap(doc, parent.Parent.Parent)
	out.Material = material

	return out, nil
}

func unsignedTimestamp(n document.Name) bool {
	return n == name(nameSignatureTimeStamp) || n == name141(nameArchiveTimeStamp) || n == name141("RefsOnlyTimeStampV2") || n == name141("SigAndRefsTimeStampV2")
}

func validationTimestamp(ctx context.Context, property, previous, qp document.Element, opt ValidationDataOptions) (document.Element, error) {
	var none document.Element

	adjacent := unsignedTimestamp(previous.Name())
	if adjacent && !opt.Generating {
		return previous, nil
	}

	uri, hasURI := property.Attribute(document.Name{Local: lexicon.SecurityAttrURI})
	if adjacent && !hasURI {
		return previous, nil
	}

	target, err := validationHint(ctx, uri, qp, opt)
	if err != nil {
		return none, err
	}

	if !opt.Generating {
		return target, nil
	}

	if !target.Valid() || adjacent && !target.Same(previous) {
		return none, ErrProfile
	}

	if unsignedTimestamp(target.Name()) {
		if !adjacent && !opt.Indirect {
			return none, ErrProfile
		}
	} else if previous.Valid() {
		return none, ErrProfile
	}

	return target, nil
}

func validationHint(ctx context.Context, value string, qp document.Element, opt ValidationDataOptions) (document.Element, error) {
	var none document.Element

	uri, err := url.Parse(value)
	if err != nil || !baselineURI(value) || !tree.NCName(uri.Fragment) {
		// Invalid hints do not select a timestamp. Preserve cancellation.
		return none, ctx.Err()
	}

	base, _, _ := strings.Cut(value, "#")
	if base != "" {
		if !opt.Indirect {
			return none, nil
		}

		qp = opt.ExternalProperties[base]
		if qp.Name() != name(nameQualifyingProperties) {
			return none, nil
		}
	}

	doc, scope := tree.Unwrap(qp)

	index, err := reference.NewSameDocumentResolver(ctx, doc, document.Name{Local: lexicon.SecurityAttrID})
	if err != nil {
		return none, err
	}

	target, _, err := index.Target(ctx, "#"+uri.Fragment)
	if err != nil {
		return none, ctx.Err()
	}

	_, n := tree.Unwrap(target)
	if n == nil || n.Parent == nil || n.Parent.Parent == nil || n.Parent.Parent.Parent != scope {
		return none, nil
	}

	if unsignedTimestamp(target.Name()) && n.Parent.Name == name(nameUnsignedSignatureProperties) && n.Parent.Parent.Name == name(nameUnsignedProperties) {
		return target, nil
	}

	if (target.Name() == name(nameAllDataObjectsTimeStamp) || target.Name() == name(nameIndividualDataObjectsTimeStamp)) && n.Parent.Name == name(nameSignedDataObjectProperties) && n.Parent.Parent.Name == name(nameSignedProperties) {
		return target, nil
	}

	return none, nil
}

// checkDeltaBases enforces co-presence, not revocation status or trust.
// Require matching issuer, distribution point, and the number interval from
// RFC 5280 §5.2.4. The relying party still verifies both signatures.
func checkDeltaBases(ctx context.Context, raw [][]byte) error {
	type list struct {
		crl   *x509.RevocationList
		scope []byte
		base  *big.Int
	}

	lists := make([]list, len(raw))
	for i, value := range raw {
		if err := ctx.Err(); err != nil {
			return err
		}

		parsed, err := x509crl.ParseEvidence(value, len(value))
		if err != nil {
			return err
		}

		lists[i].crl = parsed.CRL
		for _, ext := range parsed.CRL.Extensions {
			switch {
			case ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 27}):
				rest, err := asn1.Unmarshal(ext.Value, &lists[i].base)
				if err != nil || len(rest) != 0 || !ext.Critical || lists[i].base.Sign() < 0 || parsed.CRL.Number == nil {
					return ErrProfile
				}
			case ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 28}):
				lists[i].scope = ext.Value
			}
		}
	}

	for _, delta := range lists {
		if delta.base == nil {
			continue
		}

		found := false

		for _, full := range lists {
			if full.base != nil || full.crl.Number == nil || !bytes.Equal(delta.crl.RawIssuer, full.crl.RawIssuer) || !bytes.Equal(delta.scope, full.scope) {
				continue
			}

			if full.crl.Number.Cmp(delta.base) >= 0 && full.crl.Number.Cmp(delta.crl.Number) < 0 {
				found = true
				break
			}
		}

		if !found {
			return ErrProfile
		}
	}

	return nil
}
