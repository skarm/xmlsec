package xmldsig

import (
	"context"
	"crypto/fips140"
	"hash"
	"io"

	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/whirlpool"
)

// WhirlpoolDigestReader computes WhirlpoolDigest over at most limit bytes.
// The caller owns src. One extra byte may be read to detect overflow.
func WhirlpoolDigestReader(ctx context.Context, src io.Reader, limit int64) ([]byte, error) {
	if fips140.Enabled() {
		return nil, ErrPolicy
	}

	return sumOptionalReader(ctx, src, limit, whirlpool.New())
}

func sumOptionalReader(ctx context.Context, src io.Reader, limit int64, h hash.Hash) ([]byte, error) {
	if ctx == nil || nilcheck.IsNil(src) || limit < 0 {
		return nil, ErrPolicy
	}

	r := streamio.Reader{Context: ctx, Source: src, Limit: limit, LimitError: ErrPolicy}
	if _, err := r.WriteTo(h); err != nil {
		return nil, err
	}

	return h.Sum(nil), nil
}
