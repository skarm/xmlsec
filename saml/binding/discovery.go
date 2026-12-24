package binding

import (
	"encoding/base64"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/saml/internal/profile"
)

const (
	// DiscoveryProfile identifies the IdP discovery profile in erratum E32.
	DiscoveryProfile = "urn:oasis:names:tc:SAML:2.0:profiles:SSO:idp-discovery"
	// DiscoveryCookieName is the common-domain discovery cookie in Profiles 4.3.
	DiscoveryCookieName     = "_saml_idp"
	maxDiscoveryCookieBytes = 4096
	maxDiscoveryEntityChars = 1024
	maxDiscoveryDomainBytes = 253
	maxDiscoveryLabelBytes  = 63
)

func validDiscoveryEntity(id string) bool {
	return profile.URI(id) && utf8.ValidString(id) && utf8.RuneCountInString(id) <= maxDiscoveryEntityChars
}

// ReadDiscoveryCookie decodes untrusted IdP hints from a common-domain HTTPS
// request in oldest-to-newest order. A missing cookie returns nil, nil.
// Match an identifier against local trusted metadata before using it. Never
// redirect to an identifier or treat the cookie as evidence of a login.
func ReadDiscoveryCookie(r *http.Request) ([]string, error) {
	if r == nil || r.TLS == nil {
		return nil, ErrBinding
	}

	cookies := r.CookiesNamed(DiscoveryCookieName)
	if len(cookies) == 0 {
		return nil, nil
	}

	if len(cookies) != 1 || len(cookies[0].Value) > maxDiscoveryCookieBytes {
		return nil, ErrBinding
	}

	decoded, err := url.QueryUnescape(cookies[0].Value)
	if err != nil || strings.ContainsAny(decoded, "\r\n") {
		return nil, ErrBinding
	}

	var ids []string

	seen := map[string]bool{}

	for part := range strings.SplitSeq(decoded, " ") {
		raw, err := base64.StdEncoding.Strict().DecodeString(part)
		if err != nil || !validDiscoveryEntity(string(raw)) {
			return nil, ErrBinding
		}

		id := string(raw)
		if !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}

	return ids, nil
}

// WriteDiscoveryCookie appends the authenticated IdP's configured entity ID
// to the session cookie, moving an earlier occurrence to the end. Call only
// after successful authentication. domain must be a deployment-controlled
// common DNS domain, without the leading period, never taken from the client.
func WriteDiscoveryCookie(w http.ResponseWriter, r *http.Request, domain, idp string) error {
	if nilcheck.IsNil(w) || !validDiscoveryDomain(domain) || !validDiscoveryEntity(idp) {
		return ErrBinding
	}

	ids, err := ReadDiscoveryCookie(r)
	if err != nil {
		return err
	}

	host := r.Host
	if h, _, e := net.SplitHostPort(host); e == nil {
		host = h
	}

	if !strings.EqualFold(host, domain) && !strings.HasSuffix(strings.ToLower(host), "."+strings.ToLower(domain)) {
		return ErrBinding
	}

	parts := make([]string, 0, len(ids)+1)
	for _, id := range ids {
		if id != idp {
			parts = append(parts, base64.StdEncoding.EncodeToString([]byte(id)))
		}
	}

	parts = append(parts, base64.StdEncoding.EncodeToString([]byte(idp)))
	value := strings.ReplaceAll(url.QueryEscape(strings.Join(parts, " ")), "+", "%20")
	// net/http's cookie serializer removes the leading period required by 4.3.1.
	header := DiscoveryCookieName + "=" + value + "; Path=/; Domain=." + domain + "; Secure; HttpOnly"
	if len(header) > maxDiscoveryCookieBytes {
		return ErrBinding
	}

	w.Header().Add("Set-Cookie", header)

	return nil
}

func validDiscoveryDomain(domain string) bool {
	if len(domain) > maxDiscoveryDomainBytes || !strings.Contains(domain, ".") || net.ParseIP(domain) != nil {
		return false
	}

	for label := range strings.SplitSeq(domain, ".") {
		if label == "" || len(label) > maxDiscoveryLabelBytes || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}

		for _, r := range label {
			if r != '-' && !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
				return false
			}
		}
	}

	return true
}
