package keyinfo

import (
	"encoding/asn1"
	"encoding/hex"
	"strings"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/x509name"
)

// FormatDistinguishedName renders an X.509 Name (RawSubject or RawIssuer)
// using RFC 4514 and XMLDSig 1.1 §4.5.4.1 control and trailing-space escapes.
// It preserves multi-valued RDNs. Unknown types use numeric OIDs and hex DER.
func FormatDistinguishedName(raw []byte) (string, error) {
	const maxBytes, maxDepth, maxNodes, maxRDNs = 64 << 10, 6, 5377, 256
	if len(raw) > maxBytes {
		return "", ErrLimit
	}

	root, err := der.ReadLimits(raw, maxBytes, maxDepth, maxNodes)
	if err != nil {
		return "", ErrInput
	}

	rdns, err := der.Sequence(root, 0, maxRDNs)
	if err != nil {
		return "", ErrInput
	}

	var out strings.Builder

	for i := len(rdns) - 1; i >= 0; i-- {
		if i < len(rdns)-1 {
			out.WriteByte(',')
		}

		rdn := rdns[i]
		if !der.Is(rdn, asn1.ClassUniversal, asn1.TagSet, true) || len(rdn.Bytes) == 0 {
			return "", ErrInput
		}

		first := true
		for ava := range der.ValidatedChildren(rdn) {
			if !first {
				out.WriteByte('+')
			}

			first = false

			if err := appendNameAttribute(&out, ava); err != nil {
				return "", err
			}
		}
	}

	return out.String(), nil
}

func appendNameAttribute(out *strings.Builder, ava asn1.RawValue) error {
	var fields [2]asn1.RawValue
	if _, err := der.ValidatedSequence(ava, len(fields), fields[:]); err != nil {
		return ErrInput
	}

	var oid asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(fields[0].FullBytes, &oid); err != nil {
		return ErrInput
	}

	identifier := oid.String()
	name := map[string]string{
		"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "STREET", "2.5.4.10": "O", "2.5.4.11": "OU",
		"0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID",
	}[identifier]
	value := fields[1]

	text, err := x509name.DirectoryString(value)
	if name == "DC" && der.Is(value, asn1.ClassUniversal, asn1.TagIA5String, false) {
		text, err = string(value.Bytes), nil
	}

	if name == "" || err != nil {
		// RFC 4514 §2.4 uses the complete encoded value when no LDAP
		// string representation is available.
		out.WriteString(identifier + "=#" + hex.EncodeToString(value.FullBytes))
		return nil //nolint:nilerr // Hex DER is the required fallback.
	}

	out.WriteString(name + "=")

	const digits = "0123456789ABCDEF"

	end := len(strings.TrimRight(text, " "))
	for i := range len(text) {
		c := text[i]
		switch {
		case c < 0x20 || i >= end:
			out.WriteByte('\\')
			out.WriteByte(digits[c>>4])
			out.WriteByte(digits[c&15])
		case i == 0 && (c == ' ' || c == '#') || strings.IndexByte(`"+,;<>\`, c) >= 0:
			out.WriteByte('\\')
			out.WriteByte(c)
		default:
			out.WriteByte(c)
		}
	}

	return nil
}
