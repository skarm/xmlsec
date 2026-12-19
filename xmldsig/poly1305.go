package xmldsig

import (
	"context"
	"io"
	"sync/atomic"

	//nolint:staticcheck // RFC 9231 specifically requires the raw MAC. Poly1305Key enforces one use.
	"golang.org/x/crypto/poly1305"

	"github.com/skarm/xmlsec/document"
)

// Poly1305 is the RFC 9231 one-time MAC identifier. It is not HMAC.
const Poly1305 = "http://www.w3.org/2021/04/xmldsig-more#poly1305"

// Poly1305Key permits one signing or verification attempt, including across
// copies. Never construct another key from the same material for a different
// message. A distinct one-time key is mandatory for each signature.
type (
	Poly1305Key struct{ state *oneTimeKey }
	oneTimeKey  struct {
		used   atomic.Bool
		secret [32]byte
	}
)

// NewPoly1305Key copies exactly 32 bytes of fresh one-time key material.
// The caller owns the original and is responsible for preventing reuse.
func NewPoly1305Key(secret []byte) (Poly1305Key, error) {
	if len(secret) != 32 {
		return Poly1305Key{}, ErrKey
	}

	k := &oneTimeKey{}
	copy(k.secret[:], secret)

	return Poly1305Key{state: k}, nil
}

func (k Poly1305Key) consume() (signatureCredential, error) {
	if k.state == nil || !k.state.used.CompareAndSwap(false, true) {
		return signatureCredential{}, ErrKey
	}

	return signatureCredential{mac: true, oneTime: true, secret: k.state.secret[:]}, nil
}

// SignTemplate authenticates SignedInfo under an explicitly allowed Poly1305
// method. The key is consumed even if signing fails.
func (k Poly1305Key) SignTemplate(ctx context.Context, d *document.Document, selected document.Element, opt TemplateSignOptions) (*document.Document, error) {
	c, err := k.consume()
	if err != nil {
		return nil, err
	}
	defer clear(c.secret)

	return signTemplate(ctx, d, selected, c, opt)
}

// VerifySignature authenticates the selected signature and required references.
// The key is consumed even on verification failure. No fingerprint is derived.
func (k Poly1305Key) VerifySignature(ctx context.Context, d *document.Document, selected document.Element, opt SignatureOptions) (*SignatureResult, error) {
	c, err := k.consume()
	if err != nil {
		return nil, err
	}
	defer clear(c.secret)

	r, _, err := verifySignatureDetailed(ctx, d, selected, c, opt)

	return r, err
}

func (c signatureCredential) polyTag(ctx context.Context, emit func(io.Writer) error) ([]byte, error) {
	tag := poly1305.New((*[32]byte)(c.secret))
	if err := emit(tag); err != nil {
		return nil, err
	}

	return tag.Sum(nil), ctx.Err()
}
