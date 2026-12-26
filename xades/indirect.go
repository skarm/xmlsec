package xades

import (
	"bytes"
	"context"
	"strings"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xmldsig"
)

// QualifyingPropertySet identifies the original property snapshots for
// one verified XML signature. Unsigned children remain untrusted.
type QualifyingPropertySet struct {
	// Properties preserves direct and referenced property document order.
	Properties []document.Element
	// Signed is the unique authenticated SignedProperties element.
	Signed document.Element
}

// ResolveQualifyingProperties binds direct and indirect QualifyingProperties
// to one authenticated XML signature. The caller pins the document snapshots
// and declares Id attributes. A detached SignedProperties reference requires
// canonical octets matching the external element, with no transforms or one
// canonicalization transform. No trust in individual claims is implied.
func ResolveQualifyingProperties(ctx context.Context, options IncludeOptions) (QualifyingPropertySet, error) {
	return resolveQualifyingProperties(ctx, options, false)
}

func resolveQualifyingProperties(ctx context.Context, options IncludeOptions, allowReserved bool) (QualifyingPropertySet, error) {
	var empty QualifyingPropertySet
	if ctx == nil || options.Signature == nil || !options.Signature.Signature().Valid() || len(options.Properties) > maximumTimestampObjectReferences {
		return empty, ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return empty, err
	}

	limits, err := normalizeDataTimestampLimits(DataTimestampLimits{MaxInputBytes: options.MaxInputBytes})
	if err != nil {
		return empty, err
	}

	state := includeWriter{allowReserved: allowReserved, options: options, indexes: make(map[*document.Document]*reference.SameDocumentResolver)}

	bound, err := state.bindProperties(ctx)
	if err != nil {
		return empty, err
	}

	if !bound.Signed.Valid() {
		return empty, ErrProfile
	}

	count := 0

	for _, ref := range options.Signature.References() {
		if ref.Type() != SignedPropertiesType {
			continue
		}

		count++

		if err := bound.checkSigned(ctx, ref, limits.MaxInputBytes); err != nil {
			return empty, err
		}
	}

	if count != 1 {
		return empty, ErrProfile
	}

	return bound.QualifyingPropertySet, nil
}

type propertyBinding struct {
	QualifyingPropertySet
	object     document.Element
	direct     bool
	signedBase string
}

func (b *propertyBinding) checkSigned(ctx context.Context, ref xmldsig.ReferenceResult, maximum int) error {
	if b.signedBase == "" {
		if !ref.Target().Same(b.Signed) || !ref.CoversElement(b.Signed) {
			return ErrProfile
		}

		return nil
	}

	id := localAttribute(b.Signed, lexicon.SecurityAttrID)
	if ref.ResourceURI() != b.signedBase+"#"+id {
		return ErrProfile
	}

	return checkExternalElement(ctx, ref, b.Signed, maximum)
}

func checkExternalElement(ctx context.Context, ref xmldsig.ReferenceResult, target document.Element, maximum int) error {
	method := c14n.Options{Algorithm: c14n.Canonical10, MaxOutputBytes: maximum}

	transforms := ref.Transforms()
	if len(transforms) > 1 {
		return ErrProfile
	}

	if len(transforms) == 1 {
		method.Algorithm = transforms[0].Algorithm
		method.InclusivePrefixes = transforms[0].InclusivePrefixes
	}

	var expected, actual bytes.Buffer
	if err := c14n.WriteElement(ctx, &expected, target, method); err != nil {
		return err
	}

	writer := streamio.Writer{Context: ctx, Target: &actual, Limit: int64(maximum), LimitError: ErrProfile}
	if _, err := ref.WriteDigestInput(ctx, &writer); err != nil {
		return err
	}

	if !bytes.Equal(expected.Bytes(), actual.Bytes()) {
		return ErrProfile
	}

	return nil
}

func (s *includeWriter) bindProperties(ctx context.Context) (propertyBinding, error) {
	var bound propertyBinding

	sig := s.options.Signature.Signature()

	id := localAttribute(sig, lexicon.SecurityAttrID)
	if !tree.NCName(id) {
		return bound, ErrProfile
	}

	owner, _ := tree.Unwrap(sig)
	for _, object := range sig.Children() {
		if object.Name() != ds(lexicon.DSigElementObject) {
			continue
		}

		for _, child := range object.Children() {
			if err := ctx.Err(); err != nil {
				return bound, err
			}

			if child.Name() != name(nameQualifyingProperties) && child.Name() != name(nameQualifyingPropertiesReference) {
				continue
			}

			if bound.object.Valid() && !bound.object.Same(object) || len(bound.Properties) >= maximumTimestampObjectReferences {
				return bound, ErrProfile
			}

			bound.object = object
			if err := bound.add(ctx, s, owner, child, id); err != nil {
				return bound, err
			}
		}
	}

	return bound, nil
}

func (b *propertyBinding) add(ctx context.Context, state *includeWriter, owner *document.Document, child document.Element, id string) error {
	qp := child
	base := ""
	target := "#" + id

	if child.Name() == name(nameQualifyingPropertiesReference) {
		uri := localAttribute(child, lexicon.SecurityAttrURI)

		resource, fragment, ok := strings.Cut(uri, "#")
		if !ok || resource == "" || !tree.NCName(fragment) || !baselineURI(uri) || state.options.SignatureURI == "" || resource == state.options.SignatureURI || baselineAttrs(child, []string{lexicon.SecurityAttrURI}, lexicon.SecurityAttrID) != nil {
			return ErrProfile
		}

		if _, err := children(child); err != nil {
			return err
		}

		resolved, err := state.externalProperties(ctx, owner, resource)
		if err != nil {
			return err
		}

		qp = resolved
		base = resource
		target = state.options.SignatureURI + target

		index, err := state.index(ctx, owner)
		if err != nil {
			return err
		}

		sig, _, err := index.Target(ctx, "#"+id)
		if err != nil || !sig.Same(state.options.Signature.Signature()) {
			return ErrProfile
		}
	} else {
		if b.direct {
			return ErrProfile
		}

		b.direct = true
	}

	return b.bindContents(ctx, state, qp, target, base)
}

func (b *propertyBinding) bindContents(ctx context.Context, state *includeWriter, qp document.Element, target, base string) error {
	if baselineAttrs(qp, []string{lexicon.SecurityAttrTarget}, lexicon.SecurityAttrID) != nil || localAttribute(qp, lexicon.SecurityAttrTarget) != target {
		return ErrProfile
	}

	values, err := baselineContent(qp)
	if err != nil || len(values) == 0 && (!state.allowReserved || base == "") || len(values) > 2 {
		return ErrProfile
	}

	if len(values) > 0 && values[0].Name() == name(nameSignedProperties) {
		if b.Signed.Valid() {
			return ErrProfile
		}

		b.Signed = values[0]

		b.signedBase = base
		if base != "" {
			doc, _ := tree.Unwrap(qp)

			idx, err := state.index(ctx, doc)
			if err != nil {
				return err
			}

			signed, _, err := idx.Target(ctx, "#"+localAttribute(b.Signed, lexicon.SecurityAttrID))
			if err != nil || !signed.Same(b.Signed) {
				return ErrProfile
			}
		}

		values = values[1:]
	}

	if len(values) > 1 || len(values) == 1 && values[0].Name() != name(nameUnsignedProperties) {
		return ErrProfile
	}

	b.Properties = append(b.Properties, qp)

	return nil
}
