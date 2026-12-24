package idp

import (
	"context"
	"net/http"

	"github.com/skarm/xmlsec/saml/binding"
	"github.com/skarm/xmlsec/saml/metadata"
)

// WritePOSTResponse delivers a signed success or refusal as a non-cacheable
// browser form, preserving the original RelayState and the selected ACS.
func (r *Issued) WritePOSTResponse(ctx context.Context, w http.ResponseWriter) error {
	if r == nil || r.responseBinding != "" && r.responseBinding != metadata.HTTPPost {
		return ErrPolicy
	}

	return binding.WritePOSTResponse(ctx, w, r.destination, r.doc, binding.Response, r.relayState(), r.limits)
}
