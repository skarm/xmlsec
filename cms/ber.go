package cms

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/skarm/xmlsec/internal/ber"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/streamio"
)

// Complete ASN.1 identifier octets shared by CMS wrapper normalization and
// streamed output; class and constructed bits are included.
const (
	encodedSequenceTag = 0x30
	encodedSetTag      = 0x31
	encodedContext0Tag = 0xa0
)

const (
	maximumBERDepth = 33
	maximumBERNodes = 100000
)

// ParseBER accepts the selected BER forms documented by [ParseBERReader].
// Input must remain unchanged during the call; the result owns its normalized
// encoding. It does not authenticate content or embedded certificates.
func ParseBER(ctx context.Context, b []byte, l Limits) (*SignedData, error) {
	if ctx == nil {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	l, err := normalize(l)
	if err != nil {
		return nil, err
	}

	return parseBER(ctx, b, l)
}

// ParseBERReader accepts definite or indefinite ContentInfo, SignedData and
// encapContentInfo wrappers, and recursively constructed eContent OCTET STRINGs.
// Other fields, including SignerInfos and signed attributes, retain the strict
// encoding rules of ParseReader. Signed attribute bytes are never repaired,
// reordered or re-encoded. There is no implicit BER support in Parse/ParseReader.
//
// Both source and normalized encodings obey MaxBytes; flattened content obeys
// MaxContentBytes. Structural parsing permits at most 33 levels (root depth one)
// and 100000 values. The complete source and normalized encoding
// coexist temporarily; this is a bounded materializing parser, not a streaming
// verifier. The caller must supply a reader that honors cancellation; src is
// left open. DER/Size/WriterTo refer to the normalized definite encoding, not
// the original BER representation. Verification and trust policies are unchanged.
func ParseBERReader(ctx context.Context, src io.Reader, l Limits) (*SignedData, error) {
	if ctx == nil || nilcheck.IsNil(src) {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	l, err := normalize(l)
	if err != nil {
		return nil, err
	}

	input, err := io.ReadAll(&streamio.Reader{Context: ctx, Source: src, Limit: int64(l.MaxBytes), LimitError: ErrPolicy})
	if err != nil {
		if errors.Is(err, ErrPolicy) {
			return nil, err
		}

		return nil, fmt.Errorf("%w: %w", ErrSyntax, err)
	}

	return parseBER(ctx, input, l)
}

// parseBER borrows input only during normalization; the result owns its DER.
func parseBER(ctx context.Context, input []byte, l Limits) (*SignedData, error) {
	normalized, err := normalizeContentBER(ctx, input, oidSignedData(), l)
	if err != nil {
		return nil, err
	}

	v, err := der.Read(normalized, l.MaxBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSyntax, err)
	}

	return parseOwned(ctx, v, l)
}

func cmsBERError(err error) error {
	if errors.Is(err, ber.ErrLimit) {
		return errors.Join(ErrPolicy, err)
	}

	if errors.Is(err, ber.ErrSyntax) {
		return errors.Join(ErrSyntax, err)
	}

	return err
}
