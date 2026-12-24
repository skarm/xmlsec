package xades

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/transformxml"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xmldsig"
)

const (
	attrReferencedData               = "referencedData"
	nameInclude                      = "Include"
	defaultDataTimestampInputBytes   = 16 << 20
	defaultDataTimestamps            = 16
	maximumDataTimestampInputBytes   = 64 << 20
	maximumDataTimestamps            = 64
	maximumTimestampObjectReferences = 256
)

const (
	booleanTrueNumeric = "1"
)

// DataTimestampProperty supplies a pre-existing RFC3161 content timestamp.
// When Individual is true, ObjectReferences selects ordered Reference URIs.
// Otherwise, the timestamp covers direct SignedInfo data References in their
// signed order. Token authority is checked separately.
type DataTimestampProperty struct {
	// ID optionally identifies this signed timestamp for later validation data.
	ID string
	// Individual selects IndividualDataObjectsTimeStamp. False selects
	// AllDataObjectsTimeStamp.
	Individual bool
	// ObjectReferences lists ordered Reference fragment URIs for an individual timestamp.
	ObjectReferences []string
	// Canonicalization selects the timestamp input transform. An empty algorithm selects
	// Canonical XML 1.0.
	Canonicalization reference.Transform
	// TokenDER contains the complete RFC 3161 CMS timestamp token in DER.
	TokenDER []byte
	// AdditionalTokensDER appends RFC 3161 tokens to the same container.
	// All tokens share the same imprint input and count toward MaxTimestamps.
	AdditionalTokensDER [][]byte
}

// DataTimestampLimits bounds parsed content timestamp containers and replay.
// Zero fields select the defaults documented below.
type DataTimestampLimits struct {
	// MaxTimestamps bounds parsed content timestamp tokens. Zero selects 16. The maximum is
	// 64.
	MaxTimestamps int
	// MaxTokenBytes bounds each token's DER size. Zero selects 4 MiB. The maximum is 16
	// MiB.
	MaxTokenBytes int
	// MaxInputBytes bounds replayed timestamp input. Zero selects 16 MiB. The maximum is 64
	// MiB.
	MaxInputBytes int
}

// DataTimestamp is a signed content-timestamp claim bound to exact authenticated
// References. Token parses RFC3161 syntax; it has not acquired TSA trust or PoE.
type DataTimestamp struct {
	element     document.Element
	method      reference.Transform
	references  []xmldsig.ReferenceResult
	identifiers []string
	token       *timestamp.Token
	maximum     int
}

// Element returns the immutable content timestamp property element.
func (value DataTimestamp) Element() document.Element { return value.element }

// TokenDER returns an owned copy of the unverified timestamp token DER, or nil when
// absent.
func (value DataTimestamp) TokenDER() []byte {
	if value.token == nil {
		return nil
	}

	return value.token.DER()
}

// Token returns the immutable parsed timestamp token. Its TSA trust has not been
// established.
func (value DataTimestamp) Token() *timestamp.Token { return value.token }

// CanonicalizationMethod returns the algorithm URI used for timestamp input
// canonicalization.
func (value DataTimestamp) CanonicalizationMethod() string { return value.method.Algorithm }

// Canonicalization returns an independent copy of the timestamp input transform and its
// parameters.
func (value DataTimestamp) Canonicalization() reference.Transform {
	return reference.CloneTransforms([]reference.Transform{value.method})[0]
}

// ObjectReferences returns an independent slice of the Reference URIs in
// imprint order. Individual timestamps use their Include URIs. All-data
// timestamps derive fragment identifiers from SignedInfo references.
func (value DataTimestamp) ObjectReferences() []string { return slices.Clone(value.identifiers) }

// WriteImprintInput constructs EN319132-1 5.2.8 input in exact Reference/Include
// order. Each reference source/program is replayed once; the original signed
// digest and resource identity are rechecked before success. On any error the
// caller must discard all written bytes. This is not TSA authentication.
func (value DataTimestamp) WriteImprintInput(ctx context.Context, dst io.Writer) (int64, error) {
	if ctx == nil || nilcheck.IsNil(dst) || value.token == nil || value.maximum <= 0 {
		return 0, ErrProfile
	}

	return value.writeInput(ctx, dst)
}

func (value DataTimestamp) writeInput(ctx context.Context, dst io.Writer) (int64, error) {
	writer := streamio.Writer{Context: ctx, Target: dst, Limit: int64(value.maximum), LimitError: ErrProfile}
	for _, ref := range value.references {
		if _, err := ref.WriteCanonicalizedInput(ctx, &writer, value.method); err != nil {
			return writer.Written, err
		}
	}

	return writer.Written, ctx.Err()
}

func (value *DataTimestamp) bindReferences(verified *xmldsig.SignatureResult, individual bool, options BaselineVerifyOptions) error {
	refs, err := baselineDataReferences(verified)
	if err != nil {
		return err
	}

	if individual {
		for _, identifier := range value.identifiers {
			key, err := baselineReferenceKey(identifier, value.element, options)
			if err != nil {
				return err
			}

			ref, found := refs[key]
			if !found || ref.result.Type() == SignedPropertiesType {
				return ErrProfile
			}

			value.references = append(value.references, ref.result)
		}
	} else {
		si, err := childNamed(verified.Signature(), ds(lexicon.DSigElementSignedInfo))
		if err != nil {
			return err
		}

		references := verified.References()
		index := 0

		for _, element := range si.Children() {
			if element.Name() != ds(lexicon.DSigElementReference) {
				continue
			}

			ref := references[index]
			index++

			if ref.Type() == SignedPropertiesType {
				continue
			}

			value.references = append(value.references, ref)
			value.identifiers = append(value.identifiers, "#"+localAttribute(element, lexicon.SecurityAttrID))
		}
	}

	if len(value.references) == 0 {
		return ErrProfile
	}

	return nil
}

// DataTimestamps returns one signed claim per token in document order.
// Claims that share a container report the same Element. Their RFC3161 signatures, TSA
// trust and temporal order require the separate evidence validation workflow.
func (r *BaselineResult) DataTimestamps() []DataTimestamp {
	if r == nil {
		return nil
	}

	return slices.Clone(r.dataTimestamps)
}

func normalizeDataTimestampLimits(options DataTimestampLimits) (DataTimestampLimits, error) {
	if options.MaxTimestamps == 0 {
		options.MaxTimestamps = defaultDataTimestamps
	}

	if options.MaxTokenBytes == 0 {
		options.MaxTokenBytes = defaultTimestampTokenBytes
	}

	if options.MaxInputBytes == 0 {
		options.MaxInputBytes = defaultDataTimestampInputBytes
	}

	if options.MaxTimestamps < 1 || options.MaxTimestamps > maximumDataTimestamps || options.MaxTokenBytes < 1 || options.MaxTokenBytes > maximumTimestampTokenBytes || options.MaxInputBytes < 1 || options.MaxInputBytes > maximumDataTimestampInputBytes {
		return options, ErrProfile
	}

	return options, nil
}

func parseBaselineDataTimestamp(ctx context.Context, element document.Element, verified *xmldsig.SignatureResult, limits DataTimestampLimits, options BaselineVerifyOptions) ([]DataTimestamp, error) {
	out, tokens, err := bindContentTimestamp(element, verified, limits, options)
	if err != nil {
		return nil, err
	}

	claims := make([]DataTimestamp, 0, len(tokens))
	for _, token := range tokens {
		out.token, err = parseDataTimestampToken(ctx, token, limits)
		if err != nil {
			return nil, err
		}

		claims = append(claims, out)
	}

	return claims, nil
}

func bindContentTimestamp(element document.Element, verified *xmldsig.SignatureResult, limits DataTimestampLimits, options BaselineVerifyOptions) (DataTimestamp, []document.Element, error) {
	out := DataTimestamp{element: element, method: reference.Transform{Algorithm: c14n.Canonical10}, maximum: limits.MaxInputBytes}
	if baselineAttrs(element, nil, lexicon.SecurityAttrID) != nil {
		return out, nil, ErrProfile
	}

	values, err := baselineContent(element)
	if err != nil || len(values) == 0 {
		return out, nil, ErrProfile
	}

	at := 0
	for at < len(values) && values[at].Name() == name(nameInclude) {
		include := values[at]
		if baselineAttrs(include, []string{lexicon.SecurityAttrURI, attrReferencedData}) != nil {
			return out, nil, ErrProfile
		}

		if _, err := children(include); err != nil {
			return out, nil, err
		}

		truth := strings.Trim(localAttribute(include, attrReferencedData), lexicon.XMLWhitespace)
		if truth != lexicon.ValueTrue && truth != booleanTrueNumeric {
			return out, nil, ErrProfile
		}

		if len(out.identifiers) >= maximumTimestampObjectReferences {
			return out, nil, ErrProfile
		}

		out.identifiers = append(out.identifiers, localAttribute(include, lexicon.SecurityAttrURI))
		at++
	}

	individual := element.Name() == name(nameIndividualDataObjectsTimeStamp)
	if individual != (len(out.identifiers) > 0) {
		return out, nil, ErrProfile
	}

	if at < len(values) && values[at].Name() == ds(lexicon.DSigElementCanonicalizationMethod) {
		_, node := tree.Unwrap(values[at])

		out.method, err = transformxml.ParseCanonical(node, lexicon.DSigElementCanonicalizationMethod)
		if err != nil {
			return out, nil, errors.Join(ErrProfile, err)
		}

		at++
	}

	if at == len(values) || len(values)-at > limits.MaxTimestamps {
		return out, nil, ErrProfile
	}

	if err := out.bindReferences(verified, individual, options); err != nil {
		return out, nil, err
	}

	return out, values[at:], nil
}

func parseDataTimestampToken(ctx context.Context, token document.Element, limits DataTimestampLimits) (*timestamp.Token, error) {
	if token.Name() != name(nameEncapsulatedTimeStamp) || baselineAttrs(token, nil, lexicon.SecurityAttrID, attributeEncoding) != nil {
		return nil, ErrProfile
	}

	encoding := localAttribute(token, attributeEncoding)
	if encoding != "" && encoding != encodingDER && encoding != encodingBER {
		return nil, ErrProfile
	}

	raw, err := decodeElementBase64(ctx, token, limits.MaxTokenBytes*2, limits.MaxTokenBytes)
	if err != nil {
		return nil, err
	}

	parsed, err := timestamp.ParseToken(ctx, raw)
	if err != nil {
		return nil, errors.Join(ErrTimestamp, err)
	}

	return parsed, nil
}

func buildBaselineDataTimestamp(ctx context.Context, value DataTimestampProperty, limits DataTimestampLimits) (*tree.Node, error) {
	local := nameAllDataObjectsTimeStamp
	if value.Individual {
		local = nameIndividualDataObjectsTimeStamp
	}

	if len(value.ObjectReferences) > maximumTimestampObjectReferences || value.Individual != (len(value.ObjectReferences) > 0) || len(value.TokenDER) == 0 || len(value.TokenDER) > limits.MaxTokenBytes {
		return nil, ErrProfile
	}

	if _, err := timestamp.ParseToken(ctx, value.TokenDER); err != nil {
		return nil, errors.Join(ErrTimestamp, err)
	}

	node := xnode(local)

	if value.ID != "" {
		if !tree.NCName(value.ID) {
			return nil, ErrProfile
		}

		attr(node, lexicon.SecurityAttrID, value.ID)
	}

	for _, identifier := range value.ObjectReferences {
		if !baselineURI(identifier) {
			return nil, ErrProfile
		}

		include := xnode(nameInclude)
		attr(include, lexicon.SecurityAttrURI, identifier)
		attr(include, attrReferencedData, lexicon.ValueTrue)
		add(node, include)
	}

	method := value.Canonicalization
	if method.Algorithm != "" {
		canonical := dsnode(lexicon.DSigElementCanonicalizationMethod)
		attr(canonical, lexicon.SecurityAttrAlgorithm, method.Algorithm)

		if err := transformxml.AppendParameters(ctx, canonical, method); err != nil {
			return nil, err
		}

		if _, err := transformxml.ParseCanonical(canonical, lexicon.DSigElementCanonicalizationMethod); err != nil {
			return nil, err
		}

		add(node, canonical)
	} else if len(method.InclusivePrefixes)+len(method.XPath)+len(method.Stylesheet) != 0 {
		return nil, ErrProfile
	}

	leaf(node, nameEncapsulatedTimeStamp, base64.StdEncoding.EncodeToString(value.TokenDER))

	for _, raw := range value.AdditionalTokensDER {
		if len(raw) == 0 || len(raw) > limits.MaxTokenBytes {
			return nil, ErrProfile
		}

		if _, err := timestamp.ParseToken(ctx, raw); err != nil {
			return nil, errors.Join(ErrTimestamp, err)
		}

		leaf(node, nameEncapsulatedTimeStamp, base64.StdEncoding.EncodeToString(raw))
	}

	return node, nil
}
