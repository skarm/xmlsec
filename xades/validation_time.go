package xades

import (
	"context"
	"io"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
)

const (
	sigAndRefsTime = "SigAndRefsTimeStampV2"
	refsOnlyTime   = "RefsOnlyTimeStampV2"
)

// WriteValidationTimestampInput streams the imprint input for ArchiveTimeStamp,
// SigAndRefsTimeStampV2 or RefsOnlyTimeStampV2 (v1.4.1). The selected stamp
// must be in the supplied verified snapshot, or its explicitly bound external
// properties. It can be an issuance draft with no token. For distributed
// input supply the complete property snapshots as of issuance. No external
// fetch, validation of prior evidence or decision on digest renewal occurs.
// Discard all output on error.
func WriteValidationTimestampInput(ctx context.Context, dst io.Writer, stamp document.Element, options IncludeOptions) (int64, error) {
	if ctx == nil || nilcheck.IsNil(dst) || options.Signature == nil || !options.Signature.Signature().Valid() || len(options.Properties) > maximumTimestampObjectReferences {
		return 0, ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return 0, err
	}

	limits, err := normalizeDataTimestampLimits(DataTimestampLimits{MaxInputBytes: options.MaxInputBytes})
	if err != nil {
		return 0, err
	}

	plan, err := newValidationPlan(stamp, options, limits.MaxInputBytes)
	if err != nil {
		return 0, err
	}

	if err := plan.collect(ctx); err != nil {
		return 0, err
	}

	out := streamio.Writer{Context: ctx, Target: dst, Limit: int64(limits.MaxInputBytes), LimitError: ErrProfile}
	if err := plan.write(ctx, &out); err != nil {
		return out.Written, err
	}

	return out.Written, ctx.Err()
}

type validationPlan struct {
	stamp               document.Element
	method              c14n.Options
	includes            []document.Element
	state               includeWriter
	properties, objects []document.Element
	distributed, found  bool
}

func newValidationPlan(stamp document.Element, options IncludeOptions, maxBytes int) (*validationPlan, error) {
	switch stamp.Name() {
	case name141(nameArchiveTimeStamp), name141(sigAndRefsTime), name141(refsOnlyTime):
	default:
		return nil, ErrProfile
	}

	values, err := baselineContent(stamp)
	if err != nil || optionalID(stamp) != nil {
		return nil, ErrProfile
	}

	count := 0
	for count < len(values) && values[count].Name() == name(nameInclude) {
		count++
	}

	if count > maximumTimestampObjectReferences {
		return nil, ErrProfile
	}

	method, tokens, err := timestampHeader(values[count:], maxBytes)
	if err != nil {
		return nil, err
	}

	for _, token := range tokens {
		if token.Name() != name(nameEncapsulatedTimeStamp) && token.Name() != name("XMLTimeStamp") {
			return nil, ErrProfile
		}
	}

	state := includeWriter{options: options, method: reference.Transform{Algorithm: method.Algorithm, InclusivePrefixes: method.InclusivePrefixes}, indexes: make(map[*document.Document]*reference.SameDocumentResolver)}

	return &validationPlan{stamp: stamp, method: method, includes: values[:count], state: state}, nil
}

func (p *validationPlan) collect(ctx context.Context) error {
	bound, err := p.state.bindProperties(ctx)
	if err != nil {
		return err
	}

	for _, qp := range bound.Properties {
		if err := p.addProperties(qp); err != nil {
			return err
		}
	}

	for _, object := range p.state.options.Signature.Signature().Children() {
		if object.Name() == ds(lexicon.DSigElementObject) && !(bound.direct && object.Same(bound.object)) {
			p.objects = append(p.objects, object)
		}
	}

	if !p.found || p.distributed != (len(p.includes) > 0) || p.distributed && len(p.includes) != len(p.properties) {
		return ErrProfile
	}

	if p.stamp.Name().Local != nameArchiveTimeStamp {
		var counts [6]int
		for _, prop := range p.properties {
			counts[validationRank(prop.Name())]++
		}

		if counts[2] != 1 || counts[3] != 1 || counts[4] > 1 || counts[5] > 1 {
			return ErrProfile
		}
	}

	return nil
}

func (p *validationPlan) addProperties(qp document.Element) error {
	_, stamp := tree.Unwrap(p.stamp)

	var seen bool

	for _, unsigned := range qp.Children() {
		if unsigned.Name() != name(nameUnsignedProperties) {
			continue
		}

		if seen {
			return ErrProfile
		}

		seen = true

		entries, err := validationEntries(unsigned)
		if err != nil {
			return err
		}

		for _, entry := range entries {
			if entry.Same(p.stamp) {
				if p.found {
					return ErrProfile
				}

				p.found = true

				break
			}

			rank := validationRank(entry.Name())
			if p.stamp.Name().Local != nameArchiveTimeStamp && (rank == 0 || rank == 1 && p.stamp.Name().Local == refsOnlyTime) {
				continue
			}

			_, node := tree.Unwrap(entry)
			if node.Parent != stamp.Parent {
				p.distributed = true
			}

			if len(p.properties) >= maximumTimestampObjectReferences {
				return ErrProfile
			}

			p.properties = append(p.properties, entry)
		}
	}

	return nil
}

func validationRank(n document.Name) int {
	switch n {
	case name(nameSignatureTimeStamp):
		return 1
	case name141(completeCertificateRefs):
		return 2
	case name("CompleteRevocationRefs"):
		return 3
	case name141(attributeCertificateRefs):
		return 4
	case name("AttributeRevocationRefs"):
		return 5
	}

	return 0
}

func (p *validationPlan) write(ctx context.Context, dst io.Writer) error {
	sig := p.state.options.Signature

	archive := p.stamp.Name().Local == nameArchiveTimeStamp
	if archive {
		for _, ref := range sig.References() {
			if _, err := ref.WriteCanonicalizedInput(ctx, dst, p.state.method); err != nil {
				return err
			}
		}
	}

	if p.stamp.Name().Local != refsOnlyTime {
		for _, local := range []string{lexicon.DSigElementSignedInfo, lexicon.DSigElementSignatureValue, lexicon.DSigElementKeyInfo} {
			if !archive && local != lexicon.DSigElementSignatureValue {
				continue
			}

			item, err := childNamed(sig.Signature(), ds(local))
			if err != nil && local == lexicon.DSigElementKeyInfo {
				continue
			}

			if err != nil {
				return err
			}

			if err := c14n.WriteElement(ctx, dst, item, p.method); err != nil {
				return err
			}
		}
	}

	if err := p.writeProperties(ctx, dst, archive); err != nil {
		return err
	}

	if archive {
		for _, object := range p.objects {
			if err := c14n.WriteElement(ctx, dst, object, p.method); err != nil {
				return err
			}
		}
	}

	return nil
}

func (p *validationPlan) writeProperties(ctx context.Context, dst io.Writer, archive bool) error {
	if !p.distributed {
		for _, prop := range p.properties {
			if err := c14n.WriteElement(ctx, dst, prop, p.method); err != nil {
				return err
			}
		}

		return nil
	}

	pending := make(map[*tree.Node]bool)

	for _, prop := range p.properties {
		_, node := tree.Unwrap(prop)
		pending[node] = true
	}

	last := 0

	p.state.checkTarget = func(target document.Element) error {
		_, node := tree.Unwrap(target)

		rank := validationRank(target.Name())
		if !pending[node] || !archive && rank < last {
			return ErrProfile
		}

		last = rank

		delete(pending, node)

		return nil
	}
	for _, include := range p.includes {
		if err := p.state.write(ctx, dst, include); err != nil {
			return err
		}
	}

	if len(pending) != 0 {
		return ErrProfile
	}

	return nil
}

func validationEntries(unsigned document.Element) ([]document.Element, error) {
	var found document.Element

	for _, entry := range unsigned.Children() {
		if entry.Name() != name(nameUnsignedSignatureProperties) {
			continue
		}

		if found.Valid() {
			return nil, ErrProfile
		}

		found = entry
	}

	if !found.Valid() {
		return nil, nil
	}

	return baselineContent(found)
}
