package uriref

import (
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

// Keep delimiters in components. An empty authority ("//") replaces the
// inherited one, and an empty query ("?") clears an inherited query.
type components struct {
	scheme, authority, path, query, fragment string
}

func (c components) String() string {
	return c.scheme + c.authority + c.path + c.query + c.fragment
}

// Split before decoding. In particular, encoded dots, slashes, @ and :
// cannot change the path hierarchy or authority boundaries.
func separate(raw string) components {
	var c components
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		c.fragment, raw = raw[i:], raw[:i]
	}

	if i := strings.IndexByte(raw, '?'); i >= 0 {
		c.query, raw = raw[i:], raw[:i]
	}

	if i := strings.IndexAny(raw, ":/"); i >= 0 && raw[i] == ':' {
		c.scheme, raw = raw[:i+1], raw[i+1:]
	}

	if strings.HasPrefix(raw, "//") {
		end := len(raw)
		if i := strings.IndexByte(raw[2:], '/'); i >= 0 {
			end = i + 2
		}

		c.authority, raw = raw[:end], raw[end:]
	}

	c.path = raw

	return c
}

func split(raw string) (components, error) {
	c := separate(raw)
	if (c.scheme != "" && !validScheme(strings.TrimSuffix(c.scheme, ":"))) ||
		(c.authority != "" && !validAuthority(strings.TrimPrefix(c.authority, "//"))) ||
		!validPart(c.path, ":@/", true) ||
		!validPart(strings.TrimPrefix(c.query, "?"), ":@/?", true) ||
		!validPart(strings.TrimPrefix(c.fragment, "#"), ":@/?", true) {
		return components{}, Err
	}

	return c, nil
}

func alpha(b byte) bool { return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' }
func digit(b byte) bool { return '0' <= b && b <= '9' }
func validScheme(s string) bool {
	if s == "" || !alpha(s[0]) {
		return false
	}

	for i := 1; i < len(s); i++ {
		if !alpha(s[i]) && !digit(s[i]) && !strings.ContainsRune("+.-", rune(s[i])) {
			return false
		}
	}

	return true
}

// The XML adapter also accepts literal UTF-8 data, excluding whitespace
// and controls. IP literals and structural delimiters remain ASCII.
func validPart(s, extra string, data bool) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		switch {
		case alpha(b), digit(b), strings.ContainsRune("-._~!$&'()*+,;=", rune(b)), strings.ContainsRune(extra, rune(b)):
		case data && b == '%':
			if len(s)-i < 3 || !xmlchar.IsHexDigit(s[i+1]) || !xmlchar.IsHexDigit(s[i+2]) {
				return false
			}

			i += 2
		case data && b >= utf8.RuneSelf:
			r, n := utf8.DecodeRuneInString(s[i:])
			if n == 1 || unicode.IsControl(r) || unicode.IsSpace(r) {
				return false
			}

			i += n - 1
		default:
			return false
		}
	}

	return true
}

func validAuthority(s string) bool {
	if user, rest, ok := strings.Cut(s, "@"); ok {
		if !validPart(user, ":", true) {
			return false
		}

		s = rest
	}

	var port string

	if strings.HasPrefix(s, "[") {
		addr, rest, ok := strings.Cut(s[1:], "]")
		if !ok || !validIPLiteral(addr) {
			return false
		}

		if rest == "" {
			return true
		}

		port, ok = strings.CutPrefix(rest, ":")
		if !ok {
			return false
		}
	} else {
		host, suffix, _ := strings.Cut(s, ":")
		// RFC 3986 §3.2.2 gives IPv4 first match. A dotted name
		// failing IPv4 syntax can still be a valid reg-name.
		if !isIPv4(host) && !validPart(host, "", true) {
			return false
		}

		port = suffix
	}

	for i := 0; i < len(port); i++ {
		if !digit(port[i]) {
			return false
		}
	}

	return true
}

func isIPv4(host string) bool {
	if host == "" || !digit(host[0]) {
		return false
	}

	ip, err := netip.ParseAddr(host)

	return err == nil && ip.Is4()
}

func validIPLiteral(s string) bool {
	if len(s) > 0 && (s[0] == 'v' || s[0] == 'V') {
		version, body, ok := strings.Cut(s[1:], ".")
		if !ok || version == "" || body == "" {
			return false
		}

		for i := 0; i < len(version); i++ {
			if !xmlchar.IsHexDigit(version[i]) {
				return false
			}
		}

		return validPart(body, ":", false)
	}

	addr, err := netip.ParseAddr(s)

	return err == nil && addr.Is6() && addr.Zone() == ""
}

// RFC 3986 §5.2.2. Only a supplied path undergoes dot-segment removal.
func (c components) resolve(base components) components {
	if c.scheme == "" {
		c.scheme = base.scheme
		if c.authority == "" {
			c.authority = base.authority
			if c.path == "" {
				c.path = base.path
				if c.query == "" {
					c.query = base.query
				}

				return c
			}

			if c.path[0] != '/' {
				if base.path == "" && base.authority != "" {
					c.path = "/" + c.path
				} else if i := strings.LastIndexByte(base.path, '/'); i >= 0 {
					c.path = base.path[:i+1] + c.path
				}
			}
		}
	}

	c.path = tree.RemoveURIDotSegments(c.path)

	return c
}
