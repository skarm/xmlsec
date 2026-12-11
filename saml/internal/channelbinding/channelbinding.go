// Package channelbinding owns the decoded SAML channel binding values.
package channelbinding

import (
	"bytes"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
)

const (
	// MaxBindings is the profile ceiling for one set of alternatives.
	MaxBindings = 8
	// MaxDataBytes is the profile ceiling for decoded bytes per alternative.
	MaxDataBytes = 4096
)

// ChannelBinding carries raw channel bytes, not their base64 representation.
// Empty Data is a verification signal in Advice; requests require actual data.
// The application must obtain these bytes from its authenticated transport.
type ChannelBinding struct {
	// Type identifies the channel binding method. Empty requires an out-of-band
	// agreement.
	Type string
	// Data contains raw transport-derived binding bytes. Empty is allowed only as
	// an Advice verification signal.
	Data []byte
}

// Clone returns independently owned channel binding data.
func Clone(in []ChannelBinding) []ChannelBinding {
	out := make([]ChannelBinding, len(in))
	for i, b := range in {
		out[i] = ChannelBinding{Type: strings.Clone(b.Type), Data: bytes.Clone(b.Data)}
	}

	return out
}

// Valid bounds a set and rejects ambiguous duplicate types.
// An empty Type is allowed when its meaning is established out of band.
func Valid(in []ChannelBinding, allowEmpty bool) bool {
	const (
		maximumChannelTypeBytes = 256
	)

	if len(in) > MaxBindings {
		return false
	}

	seen := map[string]bool{}
	for _, b := range in {
		if len(b.Type) > maximumChannelTypeBytes || strings.ContainsAny(b.Type, lexicon.XMLWhitespace) || seen[b.Type] || len(b.Data) > MaxDataBytes || !allowEmpty && len(b.Data) == 0 {
			return false
		}

		seen[b.Type] = true
	}

	return true
}
