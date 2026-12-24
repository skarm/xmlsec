package metadata

import (
	"cmp"
	"context"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/skarm/xmlsec/saml/internal/profile"
)

// NAPTR contains decoded RFC 3403 record fields, after DNS presentation
// escaping is removed. An empty replacement may also be represented by ".".
type NAPTR struct {
	Order, Preference                   uint16
	Flags, Service, Regexp, Replacement string
}

// NAPTRSource queries absolute DNS names. The configured source must validate
// DNSSEC with its own trust anchors per RFC 4035 and enforce DNS TTLs. It must
// report authenticated only for a currently valid, authenticated RRset.
// Never forward an AD bit from an untrusted connection.
type NAPTRSource func(ctx context.Context, fqdn string) (records []NAPTR, authenticated bool, err error)

// NAPTRResolver locates metadata for one configured provider using SAML
// Metadata §4.2. Each lookup starts with a fresh DNS
// resolution. A signed DNS answer cannot authorize an arbitrary network target.
type NAPTRResolver struct {
	EntityID string
	// NameID optionally selects NID2U, using the domain of a configured
	// email name instead of the provider URL. EntityID still pins the provider.
	NameID string
	// Role selects an SSO or authority service. Empty requires general metadata.
	Role   RoleType
	Source NAPTRSource
	// Locations lists all permitted publication and redirect URLs.
	Locations []string
	Verifier  *Verifier
	Client    *http.Client
}

// Lookup resolves an authenticated NAPTR chain and verifies the returned
// entity or group with the configured XML signature trust anchors.
func (r NAPTRResolver) Lookup(ctx context.Context, id string, at time.Time) (*Entity, error) {
	if ctx == nil || id != r.EntityID || at.IsZero() || r.Source == nil || r.Verifier == nil || len(r.Verifier.keys) == 0 || len(r.Locations) == 0 {
		return nil, ErrMetadata
	}

	target, group, err := r.Location(ctx)
	if err != nil {
		return nil, err
	}

	transport := WellKnownResolver{EntityID: id, Redirects: r.Locations, Verifier: r.Verifier, Client: r.Client}

	e, err := transport.retrieve(ctx, target, at, group)
	if err != nil {
		return nil, err
	}

	if r.Role != "" {
		if _, err := e.Role(r.Role, at); err != nil {
			return nil, err
		}
	}

	return e, nil
}

// Location resolves the configured entity's current allowlisted HTTPS URL and
// whether it describes an entity group. The result is for immediate use.
func (r NAPTRResolver) Location(ctx context.Context) (string, bool, error) {
	return r.ServiceLocation(ctx, "", false)
}

// ServiceLocation selects an exact service, including si:name and
// si:name:endpoint. Empty selects the configured role. With uddi=true the
// result identifies a WSDL location, never a SAML metadata document.
// The caller owns WSDL/SOAP processing. All URLs must be explicitly permitted.
func (r NAPTRResolver) ServiceLocation(ctx context.Context, service string, uddi bool) (string, bool, error) {
	const (
		maxDelegations = 8
		maxRecords     = 128
	)

	if ctx == nil || r.Source == nil || len(r.Locations) == 0 {
		return "", false, ErrMetadata
	}

	query, err := r.naptrQuery(service, uddi)
	if err != nil {
		return "", false, err
	}

	name := query.domain

	seen := map[string]bool{}

	for range maxDelegations {
		if err := ctx.Err(); err != nil {
			return "", false, err
		}

		if seen[name] {
			return "", false, ErrMetadata
		}

		seen[name] = true

		records, authenticated, err := r.Source(ctx, name)
		if err != nil {
			return "", false, err
		}

		if !authenticated || len(records) == 0 || len(records) > maxRecords {
			return "", false, ErrMetadata
		}

		next, terminal, group, err := selectNAPTR(records, query)
		if err != nil {
			return "", false, err
		}

		if terminal {
			if !profile.Endpoint(next, false) || !slices.Contains(r.Locations, next) {
				return "", false, ErrMetadata
			}

			return next, group, nil
		}

		name, err = absoluteDomain(next)
		if err != nil {
			return "", false, err
		}
	}

	return "", false, ErrMetadata
}

// NAPTRDomain returns the absolute initial NAPTR name for a provider URL or
// a URN namespace (RFC 3404). It performs no network access.
func NAPTRDomain(id string) (string, error) {
	if !validEntityID(id) {
		return "", ErrMetadata
	}

	u, err := url.Parse(id)
	if err != nil {
		return "", ErrMetadata
	}

	if u.Scheme == "urn" {
		nid, nss, found := strings.Cut(u.Opaque, ":")
		if !found || len(nid) < 2 || len(nid) > 32 || strings.Contains(nid, ".") || nss == "" {
			return "", ErrMetadata
		}

		return absoluteDomain(nid + ".urn.arpa")
	}

	return absoluteDomain(u.Hostname())
}

func absoluteDomain(host string) (string, error) {
	const (
		maxName  = 253
		maxLabel = 63
	)

	host = strings.TrimSuffix(host, ".")
	if len(host) > maxName || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return "", ErrMetadata
	}

	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > maxLabel || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrMetadata
		}

		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return "", ErrMetadata
			}
		}
	}

	return strings.ToLower(host) + ".", nil
}

func selectNAPTR(records []NAPTR, q naptrQuery) (string, bool, bool, error) {
	ordered := slices.Clone(records)
	slices.SortStableFunc(ordered, func(a, b NAPTR) int {
		return cmp.Or(cmp.Compare(a.Order, b.Order), cmp.Compare(a.Preference, b.Preference))
	})

	for _, rr := range ordered {
		if len(rr.Service) > 255 || len(rr.Regexp) > 255 || len(rr.Replacement) > 255 {
			continue
		}

		terminal := rr.Flags == "U" || rr.Flags == "u"
		if !terminal && rr.Flags != "" {
			continue
		}

		group, ok := q.match(rr.Service)
		if !ok && (terminal || rr.Service != "") {
			continue
		}

		if rr.Regexp == "" {
			if !terminal && rr.Replacement != "" && rr.Replacement != "." {
				return rr.Replacement, false, false, nil
			}

			continue
		}

		if rr.Replacement != "" && rr.Replacement != "." {
			continue
		}

		next, ok := naptrRewrite(rr.Regexp, q.input)
		if ok {
			return next, terminal, group, nil
		}
	}

	return "", false, false, ErrMetadata
}

func naptrRewrite(expr, input string) (string, bool) {
	if len(expr) < 3 {
		return "", false
	}

	delim := expr[0]
	if delim < '!' || delim > '~' || delim == '\\' || (delim >= '0' && delim <= '9') || delim == 'i' {
		return "", false
	}

	pattern, rest, ok := naptrPart(expr[1:], delim)
	if !ok || pattern == "" {
		return "", false
	}

	replacement, flags, ok := naptrPart(rest, delim)
	if !ok || flags != "" && flags != "i" {
		return "", false
	}

	if flags == "i" {
		pattern = "(?i)" + pattern
	}

	re, err := regexp.Compile(pattern)
	if err != nil {
		return "", false
	}

	re.Longest()

	match := re.FindStringSubmatch(input)
	if match == nil {
		return "", false
	}

	var result strings.Builder

	for i := 0; i < len(replacement); i++ {
		if replacement[i] != '\\' {
			result.WriteByte(replacement[i])
			continue
		}

		i++
		if i >= len(replacement) {
			return "", false
		}

		if replacement[i] == '\\' {
			result.WriteByte('\\')
			continue
		}

		index := int(replacement[i] - '0')
		if index < 1 || index > 9 || index >= len(match) {
			return "", false
		}

		result.WriteString(match[index])
	}

	return result.String(), true
}

func naptrPart(value string, delim byte) (string, string, bool) {
	var out strings.Builder

	for i := 0; i < len(value); i++ {
		if value[i] == delim {
			return out.String(), value[i+1:], true
		}

		if value[i] == '\\' && i+1 < len(value) {
			i++
			if value[i] != delim {
				out.WriteByte('\\')
			}
		}

		out.WriteByte(value[i])
	}

	return "", "", false
}
