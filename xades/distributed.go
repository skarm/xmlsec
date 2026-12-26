package xades

import (
	"context"
	"slices"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

// EvidenceDocument pins an unsigned-only QualifyingProperties root. Reserved
// slots must be empty and follow all populated documents. Retain the updated
// bindings after issuance so an older (empty) snapshot cannot be substituted.
type EvidenceDocument struct {
	PropertiesURI string
	Document      *document.Document
	Reserved      bool
}

func (p *IndirectProperties) clone() *IndirectProperties {
	if p == nil {
		return nil
	}

	out := *p
	out.Evidence = slices.Clone(p.Evidence)

	return &out
}

func (p *IndirectProperties) locations() ([]EvidenceDocument, error) {
	if len(p.Evidence) >= maximumTimestampObjectReferences {
		return nil, ErrProfile
	}

	var docs []EvidenceDocument
	if p.PropertiesURI != "" {
		docs = append(docs, EvidenceDocument{PropertiesURI: p.PropertiesURI, Document: p.Document})
	} else if p.Document != nil || len(p.Evidence) == 0 {
		return nil, ErrProfile
	}

	docs = append(docs, p.Evidence...)
	seen := map[string]bool{}
	reserved := false

	for _, d := range docs {
		base, id, err := (PropertyLocation{SignatureURI: p.SignatureURI, PropertiesURI: d.PropertiesURI}).split()
		if err != nil || d.Document == nil || seen[base] || reserved && !d.Reserved {
			return nil, ErrProfile
		}

		root := d.Document.Root()
		if root.Name() != name(nameQualifyingProperties) || localAttribute(root, lexicon.SecurityAttrID) != id {
			return nil, ErrProfile
		}

		seen[base] = true
		reserved = d.Reserved
	}

	return docs, nil
}

// Check the precise object layout before delegating to any resolver or signer.
func (p *IndirectProperties) containers(selected document.Element, docs []EvidenceDocument) (document.Element, error) {
	var object, primary document.Element

	n := 0

	for _, o := range selected.Children() {
		if o.Name() != ds(lexicon.DSigElementObject) {
			continue
		}

		for _, child := range o.Children() {
			if child.Name() != name(nameQualifyingProperties) && child.Name() != name(nameQualifyingPropertiesReference) {
				continue
			}

			if object.Valid() && !object.Same(o) {
				return primary, ErrProfile
			}

			object = o

			if child.Name() == name(nameQualifyingProperties) {
				if n != 0 || p.PropertiesURI != "" || primary.Valid() {
					return primary, ErrProfile
				}

				primary = child

				continue
			}

			if n >= len(docs) || localAttribute(child, lexicon.SecurityAttrURI) != docs[n].PropertiesURI || baselineAttrs(child, []string{lexicon.SecurityAttrURI}, lexicon.SecurityAttrID) != nil {
				return primary, ErrProfile
			}

			if _, err := children(child); err != nil {
				return primary, err
			}

			n++
		}
	}

	if n != len(docs) {
		return primary, ErrProfile
	}

	if p.Document != nil {
		primary = p.Document.Root()
	}

	return primary, nil
}

func (p *IndirectProperties) layout(ctx context.Context, selected document.Element, options BaselineVerifyOptions) (baselineLayout, error) {
	if p == nil {
		return baselineLayoutFor(selected)
	}

	var empty baselineLayout

	docs, err := p.locations()
	if err != nil {
		return empty, err
	}

	primary, err := p.containers(selected, docs)
	if err != nil {
		return empty, err
	}

	sigID := localAttribute(selected, lexicon.SecurityAttrID)
	if !tree.NCName(sigID) {
		return empty, ErrProfile
	}

	target := "#" + sigID

	externalTarget := p.SignatureURI + target
	if p.Document != nil {
		target = externalTarget
	}

	layout, err := parseBaselineLayout(primary, target)
	if err != nil {
		return empty, err
	}

	if p.Document != nil {
		base, _, _ := p.split()
		layout.signedURI = base + "#" + localAttribute(layout.signed, lexicon.SecurityAttrID)
	}

	if options.Schemas != nil {
		for _, d := range docs {
			if _, err := options.Schemas.Validate(ctx, d.Document); err != nil {
				return empty, err
			}
		}
	}

	for _, d := range p.Evidence {
		qp := d.Document.Root()
		if baselineAttrs(qp, []string{lexicon.SecurityAttrTarget, lexicon.SecurityAttrID}) != nil || localAttribute(qp, lexicon.SecurityAttrTarget) != externalTarget {
			return empty, ErrProfile
		}

		items, err := baselineContent(qp)
		if err != nil {
			return empty, err
		}

		if d.Reserved && len(items) == 0 {
			continue
		}

		if d.Reserved || len(items) != 1 || items[0].Name() != name(nameUnsignedProperties) || baselineAttrs(items[0], nil, lexicon.SecurityAttrID) != nil || checkBaselineUnsigned(items[0]) != nil {
			return empty, ErrProfile
		}

		layout.additional = append(layout.additional, items[0])
	}

	return layout, nil
}

func (l baselineLayout) unsignedEntries() []document.Element {
	return (&BaselineResult{unsigned: l.unsigned, additional: l.additional}).UnsignedSignatureProperties()
}

// BuildTemplate imports one subtree per Object. Extend that same Object with
// the ordered links before signing, leaving the caller's template untouched.
func reserveEvidence(ctx context.Context, draft *document.Document, selected document.Element, locations []PropertyLocation, opt *BaselineVerifyOptions) (*document.Document, document.Element, error) {
	var empty document.Element
	if len(locations) >= maximumTimestampObjectReferences {
		return nil, empty, ErrProfile
	}

	p := opt.Indirect
	if p == nil {
		p = &IndirectProperties{PropertyLocation: PropertyLocation{SignatureURI: locations[0].SignatureURI}}
	}

	sigID := localAttribute(selected, lexicon.SecurityAttrID)

	var object *tree.Node

	for _, o := range selected.Children() {
		if o.Name() == ds(lexicon.DSigElementObject) {
			_, object = tree.Unwrap(o)
		}
	}

	if object == nil {
		return nil, empty, ErrProfile
	}

	owned := *object
	owned.Children = slices.Clone(object.Children)

	for _, loc := range locations {
		base, id, err := loc.split()
		if err != nil || loc.SignatureURI != p.SignatureURI {
			return nil, empty, ErrProfile
		}

		for _, ref := range selected.Children() {
			if ref.Name() != ds(historicalSignedInfoElement) {
				continue
			}

			for _, r := range ref.Children() {
				if r.Name() == ds("Reference") && baselineReferenceResource(localAttribute(r, lexicon.SecurityAttrURI)) == base {
					return nil, empty, ErrProfile
				}
			}
		}

		qp := xnode(nameQualifyingProperties)
		qp.NS = []tree.Namespace{{Prefix: prefixXAdES, URI: Namespace}}
		attr(qp, lexicon.SecurityAttrID, id)
		attr(qp, lexicon.SecurityAttrTarget, p.SignatureURI+"#"+sigID)

		snapshot, err := publishDraft(ctx, tree.FromNodes([]*tree.Node{qp}, document.DefaultLimits()))
		if err != nil {
			return nil, empty, err
		}

		p.Evidence = append(p.Evidence, EvidenceDocument{PropertiesURI: loc.PropertiesURI, Document: snapshot, Reserved: true})
		link := xnode(nameQualifyingPropertiesReference)
		link.NS = slices.Clone(qp.NS)
		attr(link, lexicon.SecurityAttrURI, loc.PropertiesURI)
		add(&owned, link)
	}

	opt.Indirect = p

	changed, err := tree.ReplaceDraft(ctx, draft, object, &owned)
	if err != nil {
		return nil, empty, err
	}

	next, err := publishDraft(ctx, changed)
	if err != nil {
		return nil, empty, err
	}

	sig, err := signatureByID(next, sigID)

	return next, sig, err
}

func (p *IndirectProperties) evidenceIndex(parallel bool) int {
	for i, d := range p.Evidence {
		if d.Reserved {
			if parallel {
				return i - 1
			}

			return i
		}
	}

	return len(p.Evidence) - 1
}
