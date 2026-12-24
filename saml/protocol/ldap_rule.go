package protocol

import (
	"context"
	"encoding/base64"
	"strings"
	"unicode/utf8"

	"github.com/skarm/xmlsec/internal/xmlchar"
)

// LDAPRule binds an attribute type OID to its directory schema. The caller
// selects the syntax and matching rule, never the incoming wire value.
type LDAPRule struct {
	// Name is the attribute type URN, e.g. urn:oid:2.5.4.42.
	Name string
	// Type is LDAPString for UTF-8-only syntax or LDAPBinary otherwise.
	Type string
	// Equal implements the directory type's matching rule on LDAP value octets.
	Equal func(context.Context, []byte, []byte) (bool, error)
	// Limits controls the number and encoded length of each value.
	Limits Limits
}

// Encode accepts LDAP value octets without the ASN.1 OCTET STRING wrapper.
func (r LDAPRule) Encode(values ...[]byte) (Attribute, error) {
	l, err := normalize(r.Limits)
	if err != nil || len(r.Name) > maximumAttributeNameBytes || !validOIDName(r.Name) || len(values) == 0 || len(values) > l.MaxValuesPerAttribute {
		return Attribute{}, ErrProfile
	}

	a := Attribute{Name: r.Name, NameFormat: AttributeURI, LDAPType: r.Type}

	for _, value := range values {
		if len(value) > l.MaxValueBytes {
			return Attribute{}, ErrProfile
		}

		switch r.Type {
		case LDAPString:
			if !validLDAPText(string(value)) {
				return Attribute{}, ErrProfile
			}

			a.Values = append(a.Values, string(value))
		case LDAPBinary:
			if base64.StdEncoding.EncodedLen(len(value)) > l.MaxValueBytes {
				return Attribute{}, ErrProfile
			}

			a.Values = append(a.Values, base64.StdEncoding.EncodeToString(value))
		default:
			return Attribute{}, ErrProfile
		}
	}

	return a, nil
}

func validLDAPText(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}

	for _, r := range value {
		if !xmlchar.IsChar(r) {
			return false
		}
	}

	return true
}

// Match applies the configured directory equality rule to one verified
// SAML value and a local LDAP value. No fallback comparison is inferred.
func (r LDAPRule) Match(ctx context.Context, a Attribute, index int, want []byte) (bool, error) {
	if ctx == nil || r.Equal == nil || a.NameFormat != AttributeURI || !strings.EqualFold(a.Name, r.Name) || a.LDAPType != r.Type || index < 0 || index >= len(a.Values) {
		return false, ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return false, err
	}

	if _, err := r.Encode(want); err != nil {
		return false, err
	}

	l, err := normalize(r.Limits)
	if err != nil || len(a.Values) > l.MaxValuesPerAttribute || len(a.Values[index]) > l.MaxValueBytes {
		return false, ErrProfile
	}

	raw := a.Values[index]

	var got []byte

	if r.Type == LDAPBinary {
		text := strings.ReplaceAll(xmlchar.CollapseSpace(raw), " ", "")

		got, err = base64.StdEncoding.Strict().DecodeString(text)
		if err != nil {
			return false, ErrProfile
		}
	} else {
		if !validLDAPText(raw) {
			return false, ErrProfile
		}

		got = []byte(raw)
	}

	matched, err := r.Equal(ctx, got, want)
	if err != nil {
		return false, err
	}

	if err := ctx.Err(); err != nil {
		return false, err
	}

	return matched, nil
}
