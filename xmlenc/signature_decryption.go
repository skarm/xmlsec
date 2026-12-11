package xmlenc

import (
	"context"

	"github.com/skarm/xmlsec/internal/lexicon"

	"github.com/skarm/xmlsec/document"
)

// DecryptForSignatureWithKey authenticates the ciphertext of exactly selected
// EncryptedData using an application-selected AES-GCM data key. It returns owned
// plaintext bytes suitable for a [reference.DecryptionProcessorFunc]. The caller
// authorizes the operation and selects the key and exact GCM algorithm. The
// EncryptedData Type is interpreted by the signature transform. Only inline
// CipherValue is accepted.
//
// [reference.DecryptionProcessorFunc]: https://pkg.go.dev/github.com/skarm/xmlsec/reference#DecryptionProcessorFunc
func DecryptForSignatureWithKey(ctx context.Context, selected document.Element, key []byte, options SymmetricOptions, maxBytes int) ([]byte, error) {
	switch options.Data.DataAlgorithm {
	case "", AES128GCM, AES192GCM, AES256GCM:
	default:
		return nil, ErrPolicy
	}

	if maxBytes < 0 || options.Data.OctetStreamType != "" {
		return nil, ErrPolicy
	}

	if selected.Name() != elementName(Namespace, lexicon.XMLEncElementEncryptedData) {
		return nil, ErrFormat
	}

	p, err := symmetricDecryptProfile(ctx, key, options, DecryptOptions{})
	if err != nil {
		return nil, err
	}

	p.options.MaxPlaintextBytes = min(p.options.MaxPlaintextBytes, maxBytes)

	_, data, err := decodeDirectProfile(ctx, selected, p)
	if err != nil {
		return nil, err
	}

	if len(data) < p.data.overhead() {
		return nil, ErrDecrypt
	}

	return openData(ctx, data, p, p.direct, false)
}
