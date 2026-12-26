package xades

import (
	"context"
	"io"
	"net/url"
	"strings"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/transformxml"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xmldsig"
)

// IncludeOptions supplies the offline context for EN 319 132-1 §5.1.4.4.2.
// The caller authenticates the binding between each URI and supplied snapshot.
type IncludeOptions struct {
	// Signature supplies verified references for referencedData=true and
	// identifies the signature for cross-document Include processing.
	Signature *xmldsig.SignatureResult
	// SignatureURI pins the fragment-free Target resource when the
	// timestamp container is outside the signature document.
	SignatureURI string
	// Properties maps exact QualifyingPropertiesReference URI values to their
	// authorized external QualifyingProperties elements. No network lookup occurs.
	Properties map[string]document.Element
	// IDRules explicitly type IDs in each addressed document, including ds:Reference Id.
	IDRules []reference.IDAttributeRule
	// MaxInputBytes limits the aggregate output. Zero selects 16 MiB, maximum 64 MiB.
	MaxInputBytes int
}

type includeWriter struct {
	allowReserved bool
	checkTarget   func(document.Element) error
	options       IncludeOptions
	method        reference.Transform
	indexes       map[*document.Document]*reference.SameDocumentResolver
	refs          map[string]baselineDataReference
}

// WriteIncludeInput writes the imprint input from an explicit timestamp
// container's leading Include elements and optional CanonicalizationMethod.
// It accepts a draft without a token for issuance. It does not check the
// enclosing property's grammar, token or authority. On error discard all bytes.
func WriteIncludeInput(ctx context.Context, dst io.Writer, container document.Element, options IncludeOptions) (int64, error) {
	if ctx == nil || nilcheck.IsNil(dst) || !container.Valid() || len(options.Properties) > maximumTimestampObjectReferences {
		return 0, ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return 0, err
	}

	limits, err := normalizeDataTimestampLimits(DataTimestampLimits{MaxInputBytes: options.MaxInputBytes})
	if err != nil {
		return 0, err
	}

	entries, err := baselineContent(container)
	if err != nil {
		return 0, err
	}

	count := 0
	for count < len(entries) && entries[count].Name() == name(nameInclude) {
		count++
	}

	if count == 0 || count > maximumTimestampObjectReferences {
		return 0, ErrProfile
	}

	state := includeWriter{options: options, method: reference.Transform{Algorithm: c14n.Canonical10}, indexes: make(map[*document.Document]*reference.SameDocumentResolver)}

	tail := entries[count:]
	if len(tail) > 0 && tail[0].Name() == ds(lexicon.DSigElementCanonicalizationMethod) {
		_, node := tree.Unwrap(tail[0])

		state.method, err = transformxml.ParseCanonical(node, lexicon.DSigElementCanonicalizationMethod)
		if err != nil {
			return 0, err
		}

		tail = tail[1:]
	}

	for _, token := range tail {
		if token.Name() != name(nameEncapsulatedTimeStamp) && token.Name() != name("XMLTimeStamp") {
			return 0, ErrProfile
		}
	}

	writer := streamio.Writer{Context: ctx, Target: dst, Limit: int64(limits.MaxInputBytes), LimitError: ErrProfile}
	for _, include := range entries[:count] {
		if err := state.write(ctx, &writer, include); err != nil {
			return writer.Written, err
		}
	}

	return writer.Written, ctx.Err()
}

func (s *includeWriter) write(ctx context.Context, dst io.Writer, include document.Element) error {
	if baselineAttrs(include, []string{lexicon.SecurityAttrURI}, attrReferencedData) != nil {
		return ErrProfile
	}

	if _, err := children(include); err != nil {
		return err
	}

	value := localAttribute(include, lexicon.SecurityAttrURI)

	uri, err := url.Parse(value)
	if err != nil || !tree.NCName(uri.Fragment) || !baselineURI(value) {
		return ErrProfile
	}

	resource, _, _ := strings.Cut(value, "#")
	doc, _ := tree.Unwrap(include)

	var scope document.Element
	if resource != "" {
		scope, err = s.externalScope(ctx, include, resource)
		if err != nil {
			return err
		}

		doc, _ = tree.Unwrap(scope)
	}

	index, err := s.index(ctx, doc)
	if err != nil {
		return err
	}

	selected, err := index.Resolve(ctx, "#"+uri.Fragment)
	if err != nil {
		return err
	}

	target := selected.Target()
	if scope.Valid() && !includeWithin(target, scope) {
		return ErrProfile
	}

	if s.checkTarget != nil {
		if err := s.checkTarget(target); err != nil {
			return err
		}
	}

	flag, present := include.Attribute(document.Name{Local: attrReferencedData})
	if present {
		if target.Name() != ds(lexicon.DSigElementReference) {
			return ErrProfile
		}

		switch strings.Trim(flag, lexicon.XMLWhitespace) {
		case lexicon.ValueTrue, booleanTrueNumeric:
			return s.replay(ctx, dst, target)
		case "false", "0":
		default:
			return ErrProfile
		}
	}

	nodes, ok := selected.Data().Nodes()
	if !ok {
		return ErrProfile
	}

	return c14n.WriteNodeSet(ctx, dst, nodes, c14n.Options{Algorithm: s.method.Algorithm, InclusivePrefixes: s.method.InclusivePrefixes, MaxOutputBytes: maximumDataTimestampInputBytes})
}

func (s *includeWriter) index(ctx context.Context, doc *document.Document) (*reference.SameDocumentResolver, error) {
	if index := s.indexes[doc]; index != nil {
		return index, nil
	}

	index, err := reference.NewSameDocumentResolverWithRules(ctx, doc, s.options.IDRules)
	if err != nil {
		return nil, err
	}

	s.indexes[doc] = index

	return index, nil
}

func (s *includeWriter) replay(ctx context.Context, dst io.Writer, target document.Element) error {
	if s.options.Signature == nil {
		return ErrProfile
	}

	if s.refs == nil {
		refs, err := baselineDataReferences(s.options.Signature)
		if err != nil {
			return err
		}

		s.refs = refs
	}

	for _, ref := range s.refs {
		if ref.element.Same(target) {
			_, err := ref.result.WriteCanonicalizedInput(ctx, dst, s.method)
			return err
		}
	}

	return ErrProfile
}

func includeWithin(target, scope document.Element) bool {
	_, root := tree.Unwrap(scope)

	_, n := tree.Unwrap(target)
	for ; n != nil; n = n.Parent {
		if n == root {
			return true
		}
	}

	return false
}

func (s *includeWriter) externalScope(ctx context.Context, include document.Element, resource string) (document.Element, error) {
	var none document.Element
	if s.options.Signature == nil {
		return none, ErrProfile
	}

	sig := s.options.Signature.Signature()
	owner, n := tree.Unwrap(include)
	sigDoc, _ := tree.Unwrap(sig)

	for n != nil && n.Name != name(nameQualifyingProperties) {
		n = n.Parent
	}

	if n == nil {
		return none, ErrProfile
	}

	qp := tree.Wrap(owner, n)
	id := localAttribute(sig, lexicon.SecurityAttrID)

	prefix, fragment, ok := strings.Cut(localAttribute(qp, lexicon.SecurityAttrTarget), "#")
	if !ok || !tree.NCName(id) || fragment != id || ((prefix == "") != (owner == sigDoc)) || (prefix != "" && prefix != s.options.SignatureURI) {
		return none, ErrProfile
	}

	sigIndex, err := s.index(ctx, sigDoc)
	if err != nil {
		return none, err
	}

	signature, _, err := sigIndex.Target(ctx, "#"+id)
	if err != nil || !signature.Same(sig) {
		return none, ErrProfile
	}

	if prefix == resource {
		return sig, nil
	}

	return s.externalProperties(ctx, owner, resource)
}

func (s *includeWriter) externalProperties(ctx context.Context, owner *document.Document, resource string) (document.Element, error) {
	var none, found document.Element

	sig := s.options.Signature.Signature()
	sigDoc, _ := tree.Unwrap(sig)

	for _, object := range sig.Children() {
		if object.Name() != ds(lexicon.DSigElementObject) {
			continue
		}

		for _, ref := range object.Children() {
			if ref.Name() != name(nameQualifyingPropertiesReference) {
				continue
			}

			value := localAttribute(ref, lexicon.SecurityAttrURI)

			base, frag, hasFragment := strings.Cut(value, "#")
			if base != resource {
				continue
			}

			target := s.options.Properties[value]

			doc, _ := tree.Unwrap(target)
			if found.Valid() || doc == owner || doc == sigDoc || target.Name() != name(nameQualifyingProperties) || (hasFragment && !tree.NCName(frag)) {
				return none, ErrProfile
			}

			index, err := s.index(ctx, doc)
			if err != nil {
				return none, err
			}

			resolved := doc.Root()
			if hasFragment {
				resolved, _, err = index.Target(ctx, "#"+frag)
			}

			if err != nil || !resolved.Same(target) {
				return none, ErrProfile
			}

			found = target
		}
	}

	if !found.Valid() {
		return none, ErrProfile
	}

	return found, nil
}
