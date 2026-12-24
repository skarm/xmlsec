package metadata

import (
	"strings"

	"github.com/skarm/xmlsec/internal/xmlchar"
)

type naptrQuery struct {
	domain, input, prefix, service string
	role                           RoleType
}

func (r NAPTRResolver) naptrQuery(service string, uddi bool) (naptrQuery, error) {
	q := naptrQuery{role: r.Role, input: r.EntityID, prefix: "pid2u+https"}
	if len(service) > 255 || !validEntityID(r.EntityID) {
		return q, ErrMetadata
	}

	if service != "" {
		q.service = strings.ToLower(service)

		tokens := strings.Split(q.service, ":")
		if parsed, remaining, ok := nextService(tokens); !ok || len(remaining) != 0 || parsed != q.service {
			return q, ErrMetadata
		}
	}

	var err error
	if r.NameID == "" {
		q.domain, err = NAPTRDomain(r.EntityID)
	} else {
		const maxName = 1024
		if len(r.NameID) > maxName || strings.ContainsAny(r.NameID, " \t\r\n") {
			return q, ErrMetadata
		}

		user, domain, found := strings.Cut(r.NameID, "@")
		if !found || user == "" || strings.Contains(domain, "@") {
			return q, ErrMetadata
		}

		q.domain, err = absoluteDomain(domain)
		q.input = r.NameID
		q.prefix = "nid2u+https"
	}

	if uddi {
		q.prefix = strings.TrimSuffix(q.prefix, "https") + "uddi"
	}

	return q, err
}

func (q naptrQuery) match(raw string) (bool, bool) {
	fields := strings.Split(strings.ToLower(raw), ":")
	if fields[0] != q.prefix {
		return false, false
	}

	fields = fields[1:]

	group := len(fields) > 0 && fields[0] == "entitygroup"
	if group || len(fields) > 0 && fields[0] == "entity" {
		fields = fields[1:]
	}

	if len(fields) == 0 {
		return group, q.service == ""
	}

	matched := false

	for len(fields) > 0 {
		service, remaining, ok := nextService(fields)
		if !ok {
			return false, false
		}

		if q.service != "" && q.service == service || q.service == "" && matchesRole(service, q.role) {
			matched = true
		}

		fields = remaining
	}

	return group, matched
}

func matchesRole(service string, role RoleType) bool {
	switch service {
	case "spsso":
		return role == ServiceProvider
	case "idpsso", "authn", "idp":
		return role == IdentityProvider
	case "authnauth":
		return role == AuthenticationAuthority
	case "attrauth":
		return role == AttributeAuthority
	case "pdp":
		return role == PolicyDecisionPoint
	}

	return false
}

func nextService(fields []string) (string, []string, bool) {
	if !serviceToken(fields[0]) || fields[0] == "entity" || fields[0] == "entitygroup" {
		return "", nil, false
	}

	count := 1

	if fields[0] == "si" && len(fields) > 1 {
		if fields[1] != "endpoint" {
			if !serviceToken(fields[1]) {
				return "", nil, false
			}

			count++
		}

		if len(fields) > count && fields[count] == "endpoint" {
			count++
		}
	}

	return strings.Join(fields[:count], ":"), fields[count:], true
}

func serviceToken(token string) bool {
	const maximum = 32
	if token == "" || len(token) > maximum {
		return false
	}

	for i := range len(token) {
		if !xmlchar.IsASCIILetter(token[i]) && !xmlchar.IsASCIIDigit(token[i]) {
			return false
		}
	}

	return true
}
