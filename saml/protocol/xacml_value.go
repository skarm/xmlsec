package protocol

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm/lexical"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

// Non-schema data type identifiers in XACML 2.0 Appendix A.2.
const (
	XACMLDayTimeDuration   = "http://www.w3.org/TR/2002/WD-xquery-operators-20020816#dayTimeDuration"
	XACMLYearMonthDuration = "http://www.w3.org/TR/2002/WD-xquery-operators-20020816#yearMonthDuration"
	XACMLX500Name          = "urn:oasis:names:tc:xacml:1.0:data-type:x500Name"
	XACMLRFC822Name        = "urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name"
	XACMLIP                = "urn:oasis:names:tc:xacml:2.0:data-type:ipAddress"
	XACMLDNS               = "urn:oasis:names:tc:xacml:2.0:data-type:dnsName"
)

func validXACMLValue(typ, raw string) bool {
	switch typ {
	case XACMLDayTimeDuration:
		return lexical.ValidateBuiltin(xmlchar.CollapseSpace(raw), lexicon.TypeDayTimeDuration, lexical.Version10) == nil
	case XACMLYearMonthDuration:
		return lexical.ValidateBuiltin(xmlchar.CollapseSpace(raw), lexicon.TypeYearMonthDuration, lexical.Version10) == nil
	case XACMLX500Name:
		return distinguishedName.MatchString(raw)
	case XACMLRFC822Name:
		return validMailbox(raw)
	case XACMLIP:
		return validIPRange(raw)
	case XACMLDNS:
		host, ports, hasPorts := strings.Cut(raw, ":")
		return validHostname(strings.TrimPrefix(host, "*."), true) && (!hasPorts || validPortRange(ports))
	}

	return false
}

// RFC 2253 `3. Support escaped pairs, BER hexstrings and quoted LDAPv2
// strings. This checks the wire syntax only, without directory matching.
const (
	dnType   = `(?:[A-Za-z][A-Za-z0-9-]*|[0-9]+(?:\.[0-9]+)*)`
	dnPair   = `\\(?:[ ,=+<>#;"\\]|[0-9a-fA-F]{2})`
	dnText   = `(?:[^,=+<>#;"\\]|` + dnPair + `)*`
	dnQuoted = `"(?:[^"\\]|` + dnPair + `)*"`
	dnAVA    = dnType + `=(?:` + dnText + `|#(?:[0-9a-fA-F]{2})+|` + dnQuoted + `)`
)

var distinguishedName = regexp.MustCompile(`^(?:` + dnAVA + `(?:[+,] *` + dnAVA + `)*)?$`)

const mailboxAtom = `[a-zA-Z0-9!#$%&'*+/=?^_` + "`" + `{|}~-]+`

var mailboxLocal = regexp.MustCompile(`^(?:` + mailboxAtom + `(?:\.` + mailboxAtom + `)*|"(?:[\x20-\x21\x23-\x5b\x5d-\x7e]|\\[\x20-\x7e])*")$`)

func validMailbox(raw string) bool {
	const maximumLocal = 64

	at := strings.LastIndexByte(raw, '@')
	if at < 1 || at > maximumLocal || !mailboxLocal.MatchString(raw[:at]) {
		return false
	}

	domain := raw[at+1:]
	if !strings.HasPrefix(domain, "[") || !strings.HasSuffix(domain, "]") {
		return validHostname(domain, false)
	}

	host := domain[1 : len(domain)-1]
	if len(host) >= len("IPv6:") && strings.EqualFold(host[:len("IPv6:")], "IPv6:") {
		addr, err := netip.ParseAddr(host[len("IPv6:"):])
		return err == nil && addr.Is6() && addr.Zone() == ""
	}

	addr, err := netip.ParseAddr(host)

	return err == nil && addr.Is4()
}

func validHostname(host string, dns bool) bool {
	const maxHostname = 253

	const maxLabel = 63

	if dns {
		host = strings.TrimSuffix(host, ".")
	}

	if host == "" || len(host) > maxHostname {
		return false
	}

	var top string

	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > maxLabel || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}

		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}

		top = label
	}

	return !dns || top[0] < '0' || top[0] > '9'
}

// XACML uses address-valued masks, never CIDR prefix lengths. IPv6
// addresses and masks are both bracketed, independently of any port.
func validIPRange(s string) bool {
	v6 := strings.HasPrefix(s, "[")

	suffix, ok := splitAddress(s, v6)
	if !ok {
		return false
	}

	if mask, found := strings.CutPrefix(suffix, "/"); found {
		suffix, ok = splitAddress(mask, v6)
		if !ok {
			return false
		}
	}

	if suffix == "" || suffix == ":" {
		return true
	}

	ports, found := strings.CutPrefix(suffix, ":")

	return found && validPortRange(ports)
}

func splitAddress(s string, v6 bool) (string, bool) {
	if v6 {
		inner, ok := strings.CutPrefix(s, "[")
		host, rest, found := strings.Cut(inner, "]")
		addr, err := netip.ParseAddr(host)

		return rest, ok && found && err == nil && addr.Is6() && addr.Zone() == ""
	}

	i := strings.IndexAny(s, "/:")
	if i < 0 {
		i = len(s)
	}

	addr, err := netip.ParseAddr(s[:i])

	return s[i:], err == nil && addr.Is4()
}

func validPortRange(s string) bool {
	low, high, ranged := strings.Cut(s, "-")
	if low == "" && high == "" {
		return false
	}

	a, err := strconv.ParseUint(low, 10, 16)
	if low != "" && err != nil {
		return false
	}

	if !ranged || high == "" {
		return true
	}

	b, err := strconv.ParseUint(high, 10, 16)

	return err == nil && a <= b
}
