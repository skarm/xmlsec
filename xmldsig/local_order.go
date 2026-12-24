package xmldsig

import (
	"fmt"
	"slices"

	"github.com/skarm/xmlsec/reference"
)

// This order is safe only for bounded, side-effect-free local inputs.
// Validate the permissions before building the selected signature plan.
func (o *SignatureOptions) localDigestOrder(mac bool) error {
	if mac || o.External != nil || o.OmittedURI != "" || o.AllowXPointerSchemes || o.Manifests.AllowExternal || o.Manifests.AllowTransformed {
		return fmt.Errorf("%w: local digest order requires local public-key references", ErrPolicy)
	}

	processing := o.Processing
	if processing.AllowXMLDTD || processing.Decryption != nil || processing.Extension != nil {
		return fmt.Errorf("%w: external processor or DTD in local digest order", ErrPolicy)
	}

	allowed := reference.DefaultOptions().AllowedTransforms
	for _, algorithm := range processing.AllowedTransforms {
		if !slices.Contains(allowed, algorithm) {
			return fmt.Errorf("%w: transformation in local digest order", ErrPolicy)
		}
	}

	if o.Manifests.Mode == ManifestNone {
		o.Manifests.Mode = ManifestRecursive
	}

	return nil
}
