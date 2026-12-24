package protocol

import (
	"context"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/saml/metadata"
)

// UnsignedRequestErrorTarget identifies the registered recipient for a
// refusal. The ID is untrusted correlation data, never a request credential.
// No request object is created and no subject data is decrypted or processed.
func UnsignedRequestErrorTarget(ctx context.Context, d *document.Document, o RequestOptions) (string, metadata.Endpoint, error) {
	if err := validateRequestInputs(ctx, d, o); err != nil {
		return "", metadata.Endpoint{}, err
	}

	if err := ctx.Err(); err != nil {
		return "", metadata.Endpoint{}, err
	}

	limits, err := normalize(o.Limits)
	if err != nil || signingCount(d, 0) != nil {
		return "", metadata.Endpoint{}, ErrProfile
	}

	id, _, _, err := readAuthnRequestHeader(d.Root(), o, limits)
	if err != nil {
		return "", metadata.Endpoint{}, err
	}

	acs, err := selectRequestACS(d.Root(), o.ACS, o.ResponseBinding, false)
	if err != nil || acs.Binding != metadata.HTTPPost && acs.Binding != metadata.HTTPArtifact {
		return "", metadata.Endpoint{}, ErrProfile
	}

	return id, acs, nil
}
