package metadata

import (
	"context"
	"crypto"
	"slices"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/saml/internal/profile"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
)

const (
	affiliationElement = "AffiliationDescriptor"
	affiliationOwner   = "affiliationOwnerID"
	affiliationMember  = "AffiliateMember"
)

// AffiliationDescriptor publishes membership and shared key material instead
// of SP or IdP roles. The owner is a member only when explicitly listed.
type AffiliationDescriptor struct {
	ID            string
	OwnerID       string
	Members       []string
	Keys          []KeyDescriptor
	ValidUntil    time.Time
	CacheDuration time.Duration
}

// Affiliation is an immutable membership list scoped to its enclosing entity.
// Shared keys do not become keys of any individual member role.
type Affiliation struct {
	owner   string
	members []string
	shared  Role
}

// Affiliation selects the affiliation while it and its parent are current.
func (e *Entity) Affiliation(at time.Time) (*Affiliation, error) {
	if e == nil || e.affiliation == nil {
		return nil, ErrMetadata
	}

	if at.IsZero() || !at.Before(e.affiliation.shared.expires) {
		return nil, ErrExpired
	}

	return e.affiliation, nil
}

// OwnerID identifies the entity that owns this affiliation.
func (a *Affiliation) OwnerID() string { return a.owner }

// Members returns a copy in document order.
func (a *Affiliation) Members() []string { return slices.Clone(a.members) }

// Contains reports explicit membership, including for the owner.
func (a *Affiliation) Contains(entityID string) bool { return slices.Contains(a.members, entityID) }

// ExpiresAt returns the exclusive effective expiry.
func (a *Affiliation) ExpiresAt() time.Time { return a.shared.expires }

// SigningKeys returns public keys for the affiliation's signing operations.
func (a *Affiliation) SigningKeys() []crypto.PublicKey { return a.shared.SigningKeys() }

// EncryptionKeys returns public keys for encryption to the affiliation.
func (a *Affiliation) EncryptionKeys() []crypto.PublicKey { return a.shared.EncryptionKeys() }

func (a *AffiliationDescriptor) appendTo(ctx context.Context, parent *tree.Node, o Options) error {
	if !validEntityID(a.OwnerID) || len(a.Members) == 0 || len(a.Members) > o.MaxEntities || len(a.Keys) > o.MaxKeysPerRole {
		return ErrMetadata
	}

	n := md(affiliationElement)
	xmlutil.Set(n, affiliationOwner, a.OwnerID)

	if a.ID != "" {
		if !profile.ID(a.ID) {
			return ErrMetadata
		}

		xmlutil.Set(n, lexicon.SAMLAttrID, a.ID)
	}

	if !a.ValidUntil.IsZero() {
		xmlutil.Set(n, nameValidUntil, profile.Time(a.ValidUntil))
	}

	if err := appendCacheDuration(a.CacheDuration, n); err != nil {
		return err
	}

	for _, member := range a.Members {
		if !validEntityID(member) {
			return ErrMetadata
		}

		child := md(affiliationMember)
		xmlutil.Text(child, member)
		xmlutil.Add(n, child)
	}

	for _, k := range a.Keys {
		if err := k.appendTo(ctx, n); err != nil {
			return err
		}
	}

	xmlutil.Add(parent, n)

	return nil
}

func (p *metadataParser) readAffiliation(e document.Element, parent time.Time) (*Affiliation, error) {
	if xmlutil.Attrs(e, []string{affiliationOwner}, []string{lexicon.SAMLAttrID, nameValidUntil, nameCacheDuration}) != nil {
		return nil, ErrMetadata
	}

	a := &Affiliation{owner: xmlutil.Attr(e, affiliationOwner)}
	if !validEntityID(a.owner) {
		return nil, ErrMetadata
	}

	if id, present := e.Attribute(document.Name{Local: lexicon.SAMLAttrID}); present && !profile.ID(id) {
		return nil, ErrMetadata
	}

	expires, err := expiry(e, p.at, parent)
	if err != nil {
		return nil, err
	}

	a.shared.expires = expires

	children, err := xmlutil.Children(e)
	if err != nil {
		return nil, err
	}

	extensions := false
	seen := map[string]bool{}

	for i, child := range children {
		if err := p.ctx.Err(); err != nil {
			return nil, err
		}

		switch child.Name() {
		case xmlutil.Name(xmlutil.DS, lexicon.DSigElementSignature):
			if i != 0 {
				return nil, ErrMetadata
			}
		case xmlutil.Name(Namespace, xmlNameExtensions):
			if extensions || len(a.members) > 0 {
				return nil, ErrMetadata
			}

			extensions = true
		case xmlutil.Name(Namespace, affiliationMember):
			member, err := xmlutil.Simple(child, maxDetailBytes)
			if err != nil || !validEntityID(member) || len(a.members) >= p.options.MaxEntities || len(a.shared.keys) > 0 || seen[member] {
				return nil, ErrMetadata
			}

			seen[member] = true
			a.members = append(a.members, member)
		case xmlutil.Name(Namespace, xmlNameKeyDescriptor):
			if len(a.members) == 0 {
				return nil, ErrMetadata
			}

			if err := appendRoleKeys(p.ctx, &a.shared, child, p.options.MaxKeysPerRole); err != nil {
				return nil, err
			}
		default:
			return nil, ErrMetadata
		}
	}

	if len(a.members) == 0 {
		return nil, ErrMetadata
	}

	return a, nil
}
