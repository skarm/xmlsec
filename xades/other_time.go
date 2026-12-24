package xades

import (
	"bytes"
	"context"
	"io"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/transformxml"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/xmldsig"
)

// TimestampObject binds one external object to one ordered ReferenceInfo.
// An empty URI allows omitted URI attributes. In that case the caller binds the
// object by position. Data is supplied offline and must be non-nil.
type TimestampObject struct {
	URI  string
	Data []byte
}

// WriteOtherTimestampInput checks each ReferenceInfo digest against the
// corresponding caller-supplied object and writes the canonical ReferenceInfo
// elements in order. The container can be a draft without a timestamp. This
// method does not establish token trust. Discard output on any error.
// MaxInputBytes bounds external data and canonical output separately.
func WriteOtherTimestampInput(ctx context.Context, dst io.Writer, container document.Element, objects []TimestampObject, limits DataTimestampLimits) (int64, error) {
	if ctx == nil || nilcheck.IsNil(dst) || container.Name() != name("OtherTimeStamp") || len(objects) == 0 || len(objects) > maximumTimestampObjectReferences || baselineAttrs(container, nil, lexicon.SecurityAttrID) != nil {
		return 0, ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return 0, err
	}

	limits, err := normalizeDataTimestampLimits(limits)
	if err != nil {
		return 0, err
	}

	values, err := baselineContent(container)
	if err != nil || len(values) < len(objects) {
		return 0, ErrProfile
	}

	method, tail, err := timestampHeader(values[len(objects):], limits.MaxInputBytes)
	if err != nil {
		return 0, err
	}

	if len(tail) > 1 || len(tail) == 1 && tail[0].Name() != name(nameEncapsulatedTimeStamp) && tail[0].Name() != name("XMLTimeStamp") {
		return 0, ErrProfile
	}

	remaining := limits.MaxInputBytes
	writer := streamio.Writer{Context: ctx, Target: dst, Limit: int64(limits.MaxInputBytes), LimitError: ErrProfile}

	for i, object := range objects {
		if len(object.Data) > remaining {
			return writer.Written, ErrProfile
		}

		remaining -= len(object.Data)
		if err := checkTimestampObject(ctx, values[i], object); err != nil {
			return writer.Written, err
		}

		if err := c14n.WriteElement(ctx, &writer, values[i], method); err != nil {
			return writer.Written, err
		}
	}

	return writer.Written, ctx.Err()
}

func checkTimestampObject(ctx context.Context, element document.Element, object TimestampObject) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if object.Data == nil || element.Name() != name("ReferenceInfo") || baselineAttrs(element, nil, lexicon.SecurityAttrID, lexicon.SecurityAttrURI) != nil {
		return ErrProfile
	}

	if !baselineURI(object.URI) || localAttribute(element, lexicon.SecurityAttrURI) != object.URI {
		return ErrProfile
	}

	method, want, err := parseBaselineDigestChildren(ctx, element, BaselineVerifyOptions{})
	if err != nil {
		return err
	}

	h, err := baselineHash(method, BaselineVerifyOptions{})
	if err != nil {
		return err
	}

	actual, err := signature.Sum(h, object.Data)
	if err != nil {
		return err
	}

	if !bytes.Equal(actual, want) {
		return ErrProfile
	}

	return ctx.Err()
}

func timestampHeader(tail []document.Element, maximum int) (c14n.Options, []document.Element, error) {
	method := c14n.Options{Algorithm: c14n.Canonical10, MaxOutputBytes: maximum}

	if len(tail) > 0 && tail[0].Name() == ds(lexicon.DSigElementCanonicalizationMethod) {
		_, n := tree.Unwrap(tail[0])

		transform, err := transformxml.ParseCanonical(n, lexicon.DSigElementCanonicalizationMethod)
		if err != nil {
			return method, nil, err
		}

		method.Algorithm = transform.Algorithm
		method.InclusivePrefixes = transform.InclusivePrefixes
		tail = tail[1:]
	}

	return method, tail, nil
}

func signatureTimestampHeader(stamp document.Element, maximum int) (c14n.Options, []document.Element, error) {
	if stamp.Name() != name(nameSignatureTimeStamp) || baselineAttrs(stamp, nil, lexicon.SecurityAttrID) != nil {
		return c14n.Options{}, nil, ErrProfile
	}

	values, err := baselineContent(stamp)
	if err != nil {
		return c14n.Options{}, nil, err
	}

	method, tokens, err := timestampHeader(values, maximum)
	if err != nil {
		return method, nil, err
	}

	for _, token := range tokens {
		if token.Name() != name(nameEncapsulatedTimeStamp) && token.Name() != name("XMLTimeStamp") {
			return method, nil, ErrProfile
		}
	}

	return method, tokens, nil
}

// WriteSignatureTimestampInput writes the complete authenticated SignatureValue
// element according to the implicit SignatureTimeStamp mechanism. Supply the
// intended draft or existing stamp explicitly. A missing canonicalization
// declaration selects Canonical XML 1.0. The caller checks timestamp authority
// and imprint equality separately. Discard output on error.
func WriteSignatureTimestampInput(ctx context.Context, dst io.Writer, sig *xmldsig.SignatureResult, stamp document.Element, limits DataTimestampLimits) (int64, error) {
	if ctx == nil || nilcheck.IsNil(dst) || !sig.Signature().Valid() {
		return 0, ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return 0, err
	}

	limits, err := normalizeDataTimestampLimits(limits)
	if err != nil {
		return 0, err
	}

	method, tokens, err := signatureTimestampHeader(stamp, limits.MaxInputBytes)
	if err != nil {
		return 0, err
	}

	if len(tokens) > limits.MaxTimestamps {
		return 0, ErrProfile
	}

	value, err := childNamed(sig.Signature(), ds(lexicon.DSigElementSignatureValue))
	if err != nil {
		return 0, err
	}

	writer := streamio.Writer{Context: ctx, Target: dst, Limit: int64(limits.MaxInputBytes), LimitError: ErrProfile}
	err = c14n.WriteElement(ctx, &writer, value, method)

	return writer.Written, err
}
