package xades

import (
	"bytes"
	"context"
	"io"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xmldsig"
)

// PropertyLocation selects indirect incorporation of a single property document.
// URIs are literal offline identifiers. SignatureURI has no fragment and
// PropertiesURI includes the Id of the QualifyingProperties root.
type PropertyLocation struct {
	SignatureURI  string
	PropertiesURI string
}

// IndirectProperties pins an ordered set of QualifyingProperties documents.
// Only SignedProperties is authenticated by the XML signature.
type IndirectProperties struct {
	PropertyLocation
	Document *document.Document
	// Evidence holds additional unsigned-only documents in reference order.
	// An empty PropertiesURI and nil Document select direct SignedProperties.
	Evidence []EvidenceDocument
}

// IndirectProperties returns the property snapshot and its exact URI binding.
// A direct signature without external evidence documents returns nil.
func (r *BaselineResult) IndirectProperties() *IndirectProperties {
	if r == nil || r.indirect == nil {
		return nil
	}

	return r.indirect.clone()
}

func (p PropertyLocation) split() (string, string, error) {
	base, id, ok := strings.Cut(p.PropertiesURI, "#")
	if !ok || !tree.NCName(id) || base == "" || base == p.SignatureURI || p.SignatureURI == "" ||
		strings.Contains(p.SignatureURI, "#") || !baselineURI(p.SignatureURI) || !baselineURI(p.PropertiesURI) {
		return "", "", ErrProfile
	}

	return base, id, nil
}

// An explicit external policy always takes precedence. Otherwise expose only
// the pinned canonical subtree and never attempt resource retrieval.
func (l baselineLayout) bindSignature(ctx context.Context, opt *xmldsig.SignatureOptions, maximum int) error {
	if l.signedURI == "" {
		opt.AdditionalIDRules = append(opt.AdditionalIDRules, reference.IDAttributeRule{Attribute: document.Name{Local: lexicon.SecurityAttrID}, Elements: []document.Name{name(nameSignedProperties)}})
		opt.RequiredElements = append(opt.RequiredElements, l.signed)

		return nil
	}

	if opt.External != nil {
		return nil
	}

	return l.pinProperties(ctx, opt, maximum)
}

func (l baselineLayout) pinProperties(ctx context.Context, opt *xmldsig.SignatureOptions, maximum int) error {
	external := xmldsig.ExternalReferences{AllowedURIs: []string{l.signedURI}}
	if opt.External != nil {
		external = *opt.External
		if external.BaseURI != "" || nilcheck.IsNil(external.Resolver) || !slices.Contains(external.AllowedURIs, l.signedURI) {
			return ErrProfile
		}
	}

	var buf bytes.Buffer
	if err := c14n.WriteElement(ctx, &buf, l.signed, c14n.Options{Algorithm: c14n.Exclusive, MaxOutputBytes: maximum}); err != nil {
		return err
	}

	fallback := external.Resolver
	external.Resolver = xmldsig.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
		if uri != l.signedURI {
			if fallback != nil {
				return fallback.Resolve(ctx, uri)
			}

			return nil, ErrProfile
		}

		return io.NopCloser(bytes.NewReader(buf.Bytes())), ctx.Err()
	})
	opt.External = &external

	return nil
}

func (p *IndirectProperties) check(ctx context.Context, verified *xmldsig.SignatureResult, layout baselineLayout, maximum int) error {
	if p == nil {
		return checkBaselineCoverage(layout, verified)
	}

	docs, err := p.locations()
	if err != nil {
		return err
	}

	roots := map[string]document.Element{}
	resources := map[string]bool{}

	for _, d := range docs {
		roots[d.PropertiesURI] = d.Document.Root()
		resources[baselineReferenceResource(d.PropertiesURI)] = true
	}

	set, err := resolveQualifyingProperties(ctx, IncludeOptions{
		Signature: verified, SignatureURI: p.SignatureURI, MaxInputBytes: maximum,
		IDRules:    []reference.IDAttributeRule{{Attribute: document.Name{Local: lexicon.SecurityAttrID}}},
		Properties: roots,
	}, true)
	if err != nil {
		return err
	}

	if len(set.Properties) != 1+len(p.Evidence) || !set.Signed.Same(layout.signed) {
		return ErrProfile
	}

	if p.Document == nil {
		if err := checkBaselineCoverage(layout, verified); err != nil {
			return err
		}
	}
	// Do not allow another reference to reinterpret the property document
	// (including its unsigned part) as an application data object.
	for _, ref := range verified.References() {
		if ref.Type() == SignedPropertiesType {
			if layout.signedURI != "" && ref.ResourceURI() != layout.signedURI {
				return ErrProfile
			}

			continue
		}

		if resources[baselineReferenceResource(ref.ResourceURI())] {
			return ErrProfile
		}
	}

	for _, manifest := range verified.Manifests() {
		for _, ref := range manifest.References() {
			if resources[baselineReferenceResource(ref.ResourceURI())] || ref.Type() == SignedPropertiesType {
				return ErrProfile
			}
		}
	}

	return nil
}

func (p PropertyLocation) qualify(properties BaselineProperties) BaselineProperties {
	qualify := func(in []string) []string {
		out := slices.Clone(in)
		for i, uri := range out {
			if strings.HasPrefix(uri, "#") {
				out[i] = p.SignatureURI + uri
			}
		}

		return out
	}

	properties.DataObjects = slices.Clone(properties.DataObjects)
	for i, format := range properties.DataObjects {
		if strings.HasPrefix(format.ObjectReference, "#") {
			properties.DataObjects[i].ObjectReference = p.SignatureURI + format.ObjectReference
		}
	}

	properties.Commitments = slices.Clone(properties.Commitments)
	for i, commitment := range properties.Commitments {
		properties.Commitments[i].ObjectReferences = qualify(commitment.ObjectReferences)
	}

	properties.DataTimestamps = slices.Clone(properties.DataTimestamps)
	for i, stamp := range properties.DataTimestamps {
		properties.DataTimestamps[i].ObjectReferences = qualify(stamp.ObjectReferences)
	}

	return properties
}
