package protocol

import (
	"bytes"
	"context"
	"crypto"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/keyinfo"
	"github.com/skarm/xmlsec/saml/internal/xmlutil"
)

// SenderVouches is an assertion confirmation method, not a Web SSO bearer method.
const SenderVouches = "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches"

// AuthorityConfirmation binds a verified authority assertion to a particular
// presentation. Supply the actual recipient, request ID and client IP from the
// trusted channel. Missing values cannot satisfy signed restrictions.
type AuthorityConfirmation struct {
	// Method selects exactly one of SenderVouches and HolderOfKey.
	Method string
	// At is the current confirmation time.
	At time.Time
	// Recipient is the presentation endpoint.
	Recipient string
	// InResponseTo is the original request ID.
	InResponseTo string
	// Address is the independently observed client address.
	Address string
	// Attester is required exactly when confirmation names a delegate.
	Attester *NameIdentifier
	// Vouch must authenticate the sender and authorize it to vouch for this
	// exact assertion in the current exchange. Nil rejects sender-vouches.
	Vouch func(context.Context, *VerifiedAuthorityAssertion) error
	// PresenterKey must come from an independently verified proof of possession
	// in the current exchange, such as a channel-bound TLS client certificate.
	PresenterKey crypto.PublicKey
	// NamedKeys binds signed KeyName values to explicitly configured keys.
	NamedKeys map[string]crypto.PublicKey
}

// ConfirmSubject checks a selected confirmation method and all its constraints.
// It does not redeem OneTimeUse or grant a login. Web SSO and ECP retain their
// own confirmation rules and never fall back to this authority profile.
func (a *VerifiedAuthorityAssertion) ConfirmSubject(ctx context.Context, o AuthorityConfirmation) error {
	if ctx == nil || a == nil || a.document == nil || !a.subject.Valid() || o.At.IsZero() {
		return ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if o.At.Before(a.validFrom) || !o.At.Before(a.validUntil) {
		return ErrConditions
	}

	switch o.Method {
	case SenderVouches:
		if o.Vouch == nil || o.PresenterKey != nil {
			return ErrConditions
		}
	case HolderOfKey:
		if o.Vouch != nil || signature.Key(o.PresenterKey) != nil {
			return ErrConditions
		}
	default:
		return ErrProfile
	}

	for _, c := range a.subject.Children() {
		if c.Name() != xmlutil.Name(AssertionNamespace, xmlNameSubjectConfirmation) || xmlutil.Attr(c, nameMethod) != o.Method {
			continue
		}

		data, ok := authorityPresentation(c, o)
		if !ok {
			continue
		}

		if o.Method == SenderVouches {
			if data.Valid() && !xmlutil.EmptyContent(data) {
				continue
			}

			if err := o.Vouch(ctx, a); err != nil {
				return err
			}

			return ctx.Err()
		}

		if err := a.checkPresentedKey(ctx, data, o); err == nil {
			return ctx.Err()
		} else if ctx.Err() != nil {
			return ctx.Err()
		}
	}

	return ErrConditions
}

func authorityPresentation(c document.Element, o AuthorityConfirmation) (document.Element, bool) {
	cs := c.Children()
	if o.Attester != nil {
		if len(cs) == 0 {
			return document.Element{}, false
		}

		id, err := readNameID(cs[0])
		if err != nil || id != *o.Attester {
			return document.Element{}, false
		}

		cs = cs[1:]
	}

	if len(cs) == 0 {
		return document.Element{}, o.Method == SenderVouches
	}

	data := cs[0]
	if len(cs) != 1 || data.Name() != xmlutil.Name(AssertionNamespace, xmlNameSubjectConfirmationData) || confirmationAttributes(data) != nil {
		return document.Element{}, false
	}

	if _, typed := data.Attribute(xmlutil.Name(xsiNamespace, lexicon.AttrType)); typed && o.Method != HolderOfKey {
		return document.Element{}, false
	}

	for _, item := range [][2]string{{nameRecipient, o.Recipient}, {nameInResponseTo, o.InResponseTo}} {
		if v, present := data.Attribute(document.Name{Local: item[0]}); present && (item[1] == "" || v != item[1]) {
			return document.Element{}, false
		}
	}

	err := confirmationTimes(data, ResponseOptions{At: o.At, ExpectedAddress: o.Address}, Limits{}, &VerifiedAssertion{})

	return data, err == nil
}

func (a *VerifiedAuthorityAssertion) checkPresentedKey(ctx context.Context, data document.Element, o AuthorityConfirmation) error {
	const maxInfos = 8

	infos, err := xmlutil.Children(data)
	if err != nil || len(infos) == 0 || len(infos) > maxInfos {
		return ErrProfile
	}

	expected, err := signature.MarshalPublicKey(o.PresenterKey)
	if err != nil {
		return err
	}

	found := false

	for _, info := range infos {
		spki, err := a.confirmationKey(ctx, info, o.NamedKeys)
		if err != nil {
			return err
		}

		if bytes.Equal(spki, expected) {
			found = true
		}
	}

	if !found {
		return ErrConditions
	}

	return nil
}

// One assertion key per KeyInfo. No retrieval or ambient name resolution.
func (a *VerifiedAuthorityAssertion) confirmationKey(ctx context.Context, info document.Element, names map[string]crypto.PublicKey) ([]byte, error) {
	if info.Name() != xmlutil.Name(xmlutil.DS, lexicon.DSigElementKeyInfo) || xmlutil.Attrs(info, nil, []string{lexicon.SecurityAttrID}) != nil {
		return nil, ErrProfile
	}

	fields, err := xmlutil.Children(info)
	if err != nil || len(fields) != 1 {
		return nil, ErrProfile
	}

	f := fields[0]
	switch f.Name() {
	case xmlutil.Name(xmlutil.DS, lexicon.DSigElementKeyName):
		name, err := xmlutil.Simple(f, maximumAttributeNameBytes)
		if err != nil || name == "" {
			return nil, ErrProfile
		}

		key, ok := names[name]
		if !ok {
			return nil, nil
		}

		if signature.Key(key) != nil {
			return nil, ErrProfile
		}

		return signature.MarshalPublicKey(key)
	case xmlutil.Name(xmlutil.DS, lexicon.DSigElementKeyValue), xmlutil.Name(xmlutil.DS, lexicon.DSigElementX509Data):
		result, err := keyinfo.Parse(ctx, a.document, info, keyinfo.Options{})
		if err != nil {
			return nil, err
		}

		keys := result.Candidates()
		if len(keys) != 1 {
			return nil, ErrProfile
		}

		return keys[0].SPKI(), nil
	default:
		return nil, ErrProfile
	}
}
