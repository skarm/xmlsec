package pki

import (
	"net"
	"net/url"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
)

const (
	ftpDefaultPort   = "21"
	httpDefaultPort  = "80"
	httpsDefaultPort = "443"
	ldapDefaultPort  = "389"
)

const (
	crlSchemeFTP  = "ftp"
	crlSchemeLDAP = "ldap"
)

// crlURIKey performs RFC5280§7.4's local comparison preparation. The original
// signed URI remains untouched. Reserved escapes, query delimiters, path case
// and fragments are significant; only unreserved escapes are decoded.
func crlURIKey(raw string) string {
	raw = normalizeCRLPercent(raw)

	parsed, err := url.Parse(raw)
	if err != nil || !parsed.IsAbs() {
		return raw
	}

	scheme, tail, _ := strings.Cut(raw, ":")
	scheme = strings.ToLower(scheme)
	authority := ""

	if strings.HasPrefix(tail, "//") {
		tail = tail[2:]

		stop := strings.IndexAny(tail, "/?#")
		if stop < 0 {
			stop = len(tail)
		}

		authority, tail = tail[:stop], tail[stop:]

		prefix, host, found := strings.Cut(authority, "@")
		if !found {
			host = prefix
			prefix = ""
		} else {
			prefix += "@"
		}

		host = strings.ToLower(host)
		port := ""

		switch scheme {
		case lexicon.SchemeHTTP:
			port = httpDefaultPort
		case lexicon.SchemeHTTPS:
			port = httpsDefaultPort
		case crlSchemeFTP:
			port = ftpDefaultPort
		case crlSchemeLDAP:
			port = ldapDefaultPort
		}

		if port != "" {
			host = strings.TrimSuffix(host, ":"+port)
			host = strings.TrimSuffix(host, ":")
		}

		authority = "//" + prefix + host
	}

	stop := strings.IndexAny(tail, "?#")
	if stop < 0 {
		stop = len(tail)
	}

	path, suffix := removeCRLDotSegments(tail[:stop]), tail[stop:]
	if path == "" && authority != "" {
		switch scheme {
		case lexicon.SchemeHTTP, lexicon.SchemeHTTPS, crlSchemeFTP, crlSchemeLDAP:
			path = "/"
		}
	}

	return scheme + ":" + authority + path + suffix
}

func normalizeCRLPercent(value string) string {
	// Percent escapes encode a byte as two hexadecimal nibbles.
	const (
		hex          = "0123456789ABCDEF"
		hexDigitMask = 15
		hexRadix     = 16
		hexDigitBits = 4
	)

	out := make([]byte, 0, len(value))
	for index := 0; index < len(value); index++ {
		if value[index] != '%' || index+2 >= len(value) {
			out = append(out, value[index])
			continue
		}

		a, b := crlHex(value[index+1]), crlHex(value[index+2])
		if a < 0 || b < 0 {
			out = append(out, value[index])
			continue
		}

		c := byte(a&hexDigitMask)*hexRadix + byte(b&hexDigitMask)
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~", rune(c)) {
			out = append(out, c)
		} else {
			out = append(out, '%', hex[c>>hexDigitBits], hex[c&hexDigitMask])
		}

		index += 2
	}

	return string(out)
}

func crlHex(value byte) int {
	const firstHexLetterValue = 10 // a/A starts immediately after decimal digits

	switch {
	case value >= '0' && value <= '9':
		return int(value - '0')
	case value >= 'a' && value <= 'f':
		return int(value - 'a' + firstHexLetterValue)
	case value >= 'A' && value <= 'F':
		return int(value - 'A' + firstHexLetterValue)
	}

	return -1
}

func removeCRLDotSegments(input string) string {
	out := make([]byte, 0, len(input))
	for input != "" {
		switch {
		case strings.HasPrefix(input, "../"):
			input = input[3:]
		case strings.HasPrefix(input, "./"):
			input = input[2:]
		case strings.HasPrefix(input, "/./"):
			input = input[2:]
		case input == "/.":
			input = "/"
		case strings.HasPrefix(input, "/../") || input == "/..":
			input = strings.TrimPrefix(input, "/..")
			if input == "" {
				input = "/"
			}

			if index := strings.LastIndexByte(string(out), '/'); index >= 0 {
				out = out[:index]
			} else {
				out = out[:0]
			}
		case input == "." || input == "..":
			input = ""
		default:
			start := 0
			if input[0] == '/' {
				start = 1
			}

			index := strings.IndexByte(input[start:], '/')
			if index < 0 {
				out = append(out, input...)
				input = ""
			} else {
				index += start
				out = append(out, input[:index]...)
				input = input[index:]
			}
		}
	}

	return string(out)
}

func equalCRLMailbox(a, b string) bool {
	sepA, sepB := crlMailboxSeparator(a), crlMailboxSeparator(b)

	return sepA > 0 && sepB > 0 && sepA+1 < len(a) && sepB+1 < len(b) &&
		a[:sepA] == b[:sepB] && strings.EqualFold(a[sepA+1:], b[sepB+1:])
}

// RFC 5280 section 7.5 folds only the Domain. A quoted Local-part may
// contain both an at-sign and escaped quotes.
func crlMailboxSeparator(mailbox string) int {
	if !strings.HasPrefix(mailbox, `"`) {
		return strings.IndexByte(mailbox, '@')
	}

	for i := 1; i+1 < len(mailbox); i++ {
		switch mailbox[i] {
		case '\\':
			i++
		case '"':
			if mailbox[i+1] == '@' {
				return i + 1
			}

			return -1
		}
	}

	return -1
}

// A stored GeneralName URI uses RFC3986 ASCII syntax, not net/url's permissive
// browser-oriented parser. In particular, an absolute URI needs a nonempty
// scheme-specific part and an authority, when present, needs a host.
func validCRLURI(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || !parsed.IsAbs() {
		return false
	}

	_, tail, _ := strings.Cut(raw, ":")
	if tail == "" {
		return false
	}

	for index := 0; index < len(raw); index++ {
		c := raw[index]
		if c == '%' {
			if index+2 >= len(raw) || crlHex(raw[index+1]) < 0 || crlHex(raw[index+2]) < 0 {
				return false
			}

			index += 2

			continue
		}

		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~:/?#[]@!$&'()*+,;=", rune(c))) {
			return false
		}
	}

	authority := strings.HasPrefix(tail, "//")
	if authority {
		if parsed.Hostname() == "" {
			return false
		}

		tail = tail[2:]
		if end := strings.IndexAny(tail, "/?#"); end >= 0 {
			tail = tail[end:]
		} else {
			tail = ""
		}
	}

	if strings.ContainsAny(tail, "[]") || strings.Count(tail, "#") > 1 {
		return false
	}

	switch strings.ToLower(parsed.Scheme) {
	case lexicon.SchemeHTTP, lexicon.SchemeHTTPS, crlSchemeFTP, crlSchemeLDAP:
		return authority
	}

	return true
}

// RFC 5280 section 4.2.1.6 uses the preferred DNS syntax, including
// the RFC 1123 relaxation for an initial digit. Count encoded octets.
func validDNSName(name string, wildcard bool) bool {
	const (
		maxName  = 253
		maxLabel = 63
	)

	if len(name) > maxName {
		return false
	}

	if wildcard {
		name = strings.TrimPrefix(name, "*.")
	}

	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > maxLabel || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}

		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}

	return true
}

func validMailboxDomain(mailbox string) bool {
	sep := crlMailboxSeparator(mailbox)
	if sep <= 0 {
		return false
	}

	domain := mailbox[sep+1:]
	if strings.HasPrefix(domain, "[") && strings.HasSuffix(domain, "]") {
		literal := domain[1 : len(domain)-1]
		if len(literal) > 5 && strings.EqualFold(literal[:5], "IPv6:") {
			return strings.Contains(literal[5:], ":") && net.ParseIP(literal[5:]) != nil
		}

		return !strings.Contains(literal, ":") && net.ParseIP(literal) != nil
	}

	return validDNSName(domain, false)
}
