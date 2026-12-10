package profile

import "slices"

// CloneEntityAllowlist validates exact, unique SAML entity identifiers and
// snapshots the caller's list. The empty list denies all peers.
func CloneEntityAllowlist(values []string) ([]string, error) {
	const maximumEntityPeers = 128

	if len(values) > maximumEntityPeers {
		return nil, ErrSchema
	}

	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if !URI(value) {
			return nil, ErrSchema
		}

		if _, present := seen[value]; present {
			return nil, ErrSchema
		}

		seen[value] = struct{}{}
	}

	return slices.Clone(values), nil
}
