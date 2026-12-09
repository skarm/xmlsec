package xmlenc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/url"
	"strings"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/transformxml"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/uriref"
	"github.com/skarm/xmlsec/internal/xmlchar"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/resource"
)

const (
	maximumCipherReferenceTransforms = 8
)

type graphCipherPlan struct {
	document   *graphDocument
	element    document.Element
	maximum    int
	uri        string
	transforms []reference.Transform
	local      bool
	inline     bool
}

func (g *keyGraph) absoluteReference(source *graphDocument, element document.Element, raw string) (string, error) {
	if !validGraphReference(raw) {
		return "", ErrFormat
	}

	_, node := tree.Unwrap(element)

	resolved, err := uriref.Resolve(raw, g.baseURI, source.uri, node)
	if err != nil {
		return "", errors.Join(ErrFormat, err)
	}

	if !validGraphReference(resolved) {
		return "", ErrFormat
	}

	uri, err := url.Parse(resolved)
	if err != nil || uri.User != nil {
		return "", ErrFormat
	}

	if !uri.IsAbs() {
		return "", ErrPolicy
	}

	// Use the resolved spelling for allowlists and resolver calls.
	return resolved, nil
}

func (g *keyGraph) referenceOptions(maximum int) (reference.Options, error) {
	if g.remaining.MaxBytes < 1 || g.remaining.MaxNodes < 1 {
		return reference.Options{}, graphLimitError()
	}

	allowed := g.options.CipherTransforms
	xmlLimits := g.profile.decryption.XMLLimits
	outputLimit := min(maximum, g.remaining.MaxBytes)

	var extension reference.ExtensionProcessor

	if processing := g.profile.decryption.CipherProcessing; processing != nil {
		if len(allowed) != 0 {
			return reference.Options{}, ErrPolicy
		}

		allowed, extension = processing.AllowedTransforms, processing.Extension
		xmlLimits = processing.XMLLimits
		outputLimit = g.remaining.MaxBytes
	}

	if len(allowed) == 0 {
		allowed = []string{reference.Base64, c14n.Canonical10}
	}

	for _, algorithm := range allowed {
		if !allowCipherTransform(algorithm, extension) {
			return reference.Options{}, ErrPolicy
		}
	}

	return reference.Options{AllowedTransforms: allowed, Extension: extension, IDRules: graphIDRules(g.options.IDRules), MaxTransforms: maximumCipherReferenceTransforms, MaxInputBytes: g.remaining.MaxBytes, MaxOutputBytes: outputLimit, MaxProducedBytes: g.remaining.MaxBytes, MaxNodeVisits: g.remaining.MaxNodes, XMLLimits: xmlLimits}, nil
}

func (g *keyGraph) cipherPlan(doc *graphDocument, data document.Element, maximum int) (*graphCipherPlan, error) {
	if !exactAttributes(data) || len(data.Children()) != 1 || !graphStructuralText(data) {
		return nil, ErrFormat
	}

	p := &graphCipherPlan{document: doc, element: data, maximum: maximum}

	child := data.Children()[0]
	if child.Name() == elementName(Namespace, nameCipherValue) {
		if !exactAttributes(child) || len(child.Children()) != 0 {
			return nil, ErrFormat
		}

		p.inline = true

		return p, nil
	}

	if child.Name() != elementName(Namespace, nameCipherReference) || !exactAttributes(child, lexicon.SecurityAttrURI) || !graphStructuralText(child) {
		return nil, ErrFormat
	}

	p.uri = attributeValue(child, lexicon.SecurityAttrURI)
	if !validGraphReference(p.uri) {
		return nil, ErrFormat
	}

	p.local = p.uri == "" || strings.HasPrefix(p.uri, "#")

	var err error

	p.transforms, err = graphCipherTransforms(g.ctx, child)
	if err != nil {
		return nil, err
	}

	options, err := g.referenceOptions(maximum)
	if err != nil {
		return nil, err
	}

	if err := prepareCipherTransforms(g.ctx, p.transforms, options, p.local); err != nil {
		return nil, err
	}

	if err := g.authorizeCipher(p); err != nil {
		return nil, err
	}

	return p, nil
}

func (g *keyGraph) authorizeCipher(p *graphCipherPlan) error {
	if p.local {
		if _, _, err := p.document.resolver.Target(g.ctx, p.uri); err != nil {
			return errors.Join(ErrFormat, err)
		}

		return nil
	}

	absolute, err := g.absoluteReference(p.document, p.element.Children()[0], p.uri)
	if err != nil {
		return err
	}

	if strings.Contains(absolute, "#") {
		return ErrPolicy
	}

	p.uri = absolute

	external := g.profile.decryption.External
	if external == nil || p.uri != external.URI {
		return ErrPolicy
	}

	if g.profile.decryption.CipherProcessing == nil &&
		(len(p.transforms) > 1 || len(p.transforms) == 1 && p.transforms[0].Algorithm != reference.Base64) {
		return ErrPolicy
	}

	return nil
}

func (g *keyGraph) readCipher(plan *graphCipherPlan) ([]byte, error) {
	if err := g.ctx.Err(); err != nil {
		return nil, err
	}

	if g.remaining.MaxBytes == 0 {
		return nil, graphLimitError()
	}

	if plan.inline {
		value, err := decodeCipherValue(g.ctx, plan.element, min(plan.maximum, g.remaining.MaxBytes))
		if err != nil {
			return nil, err
		}

		if err := g.charge(0, len(value)); err != nil {
			clear(value)
			return nil, err
		}

		return value, nil
	}

	if plan.local {
		resolved, err := plan.document.resolver.Resolve(g.ctx, plan.uri)
		if err != nil {
			return nil, errors.Join(ErrFormat, err)
		}

		options, err := g.referenceOptions(plan.maximum)
		if err != nil {
			return nil, err
		}

		value, report, err := processReferencedCiphertext(g.ctx, plan.maximum, func(dst io.Writer) (*reference.Report, error) {
			return reference.Write(g.ctx, dst, resolved.Data(), plan.transforms, options)
		})
		if err != nil {
			return nil, err
		}

		if err := g.charge(report.NodeVisits(), report.ProducedBytes()); err != nil {
			clear(value)
			return nil, err
		}

		return value, nil
	}

	if g.remaining.MaxResources < 1 || g.remaining.MaxBytes < 1 {
		return nil, graphLimitError()
	}

	g.remaining.MaxResources--

	external := *g.profile.decryption.External
	if g.profile.decryption.CipherProcessing != nil && len(plan.transforms) != 0 {
		return g.readProcessedExternalCipher(plan, &external)
	}

	original := external.Resolver
	actual := 0
	external.Resolver = resource.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
		source, err := original.Resolve(ctx, uri)
		if nilcheck.IsNil(source) {
			return source, err
		}

		return &graphCountedReader{ReadCloser: source, count: &actual}, err
	})
	limit := min(external.MaxBytes, g.remaining.MaxBytes)
	transformed := len(plan.transforms) == 1

	value, err := readCipherResource(g.ctx, &external, limit, min(plan.maximum, g.remaining.MaxBytes), transformed)
	if err != nil {
		return nil, err
	}

	produced := 0
	if transformed {
		produced = len(value)
	}

	if err := g.charge(0, actual+produced); err != nil {
		clear(value)
		return nil, err
	}

	return value, nil
}

func (g *keyGraph) readProcessedExternalCipher(plan *graphCipherPlan, external *ExternalCipherReference) ([]byte, error) {
	limit := min(external.MaxBytes, g.remaining.MaxBytes)

	raw, err := readCipherResource(g.ctx, external, limit, limit, false)
	if err != nil {
		return nil, err
	}

	defer clear(raw)

	if err := g.charge(0, len(raw)); err != nil {
		return nil, err
	}

	options, err := g.referenceOptions(plan.maximum)
	if err != nil {
		return nil, err
	}

	value, report, err := processReferencedCiphertext(g.ctx, plan.maximum, func(dst io.Writer) (*reference.Report, error) {
		return reference.WriteReader(g.ctx, dst, bytes.NewReader(raw), plan.transforms, options)
	})
	if err != nil {
		return nil, err
	}

	if err := g.charge(report.NodeVisits(), report.ProducedBytes()); err != nil {
		clear(value)
		return nil, err
	}

	return value, nil
}

func graphCipherTransforms(ctx context.Context, child document.Element) ([]reference.Transform, error) {
	if len(child.Children()) == 0 {
		return nil, nil
	}

	containers, err := childElements(child, elementName(Namespace, lexicon.DSigElementTransforms))
	if err != nil {
		return nil, err
	}

	transforms := containers[0]
	if !exactAttributes(transforms) || !graphStructuralText(transforms) || len(transforms.Children()) == 0 {
		return nil, ErrFormat
	}

	if len(transforms.Children()) > maximumCipherReferenceTransforms {
		return nil, ErrPolicy
	}

	result := make([]reference.Transform, 0, len(transforms.Children()))
	for _, item := range transforms.Children() {
		transform, err := graphCipherTransform(ctx, item)
		if err != nil {
			return nil, err
		}

		result = append(result, transform)
	}

	return result, nil
}

func graphCipherTransform(ctx context.Context, item document.Element) (reference.Transform, error) {
	if item.Name() != elementName(SignatureNamespace, lexicon.DSigElementTransform) || !exactAttributes(item, lexicon.SecurityAttrAlgorithm) || !graphStructuralText(item) {
		return reference.Transform{}, ErrFormat
	}

	t := reference.Transform{Algorithm: attributeValue(item, lexicon.SecurityAttrAlgorithm)}
	if reference.IsExtension(t.Algorithm) {
		doc, node := tree.Unwrap(item)

		program, err := transformxml.ParseProgram(ctx, node, doc)
		if err != nil {
			return reference.Transform{}, errors.Join(ErrFormat, err)
		}

		return program, nil
	}

	if len(item.Children()) == 0 {
		return t, nil
	}

	if t.Algorithm != c14n.Exclusive && t.Algorithm != c14n.ExclusiveWithComments {
		return reference.Transform{}, ErrFormat
	}

	children, err := childElements(item, elementName(c14n.Exclusive, lexicon.C14NElementInclusiveNamespaces))
	if err != nil || !exactAttributes(children[0], lexicon.C14NAttrPrefixList) || len(children[0].Children()) != 0 || !xmlSpace(children[0].Text()) {
		return reference.Transform{}, ErrFormat
	}

	t.InclusivePrefixes = strings.FieldsFunc(attributeValue(children[0], lexicon.C14NAttrPrefixList), xmlchar.IsSpace)

	return t, nil
}

func graphStructuralText(element document.Element) bool {
	_, node := tree.Unwrap(element)
	if node == nil {
		return false
	}

	for _, child := range node.Children {
		if child.Kind == tree.TextNode && !xmlSpace(child.Data) {
			return false
		}
	}

	return true
}

type graphCountedReader struct {
	io.ReadCloser
	count *int
}

func (r *graphCountedReader) Size() int64 {
	if sized, ok := r.ReadCloser.(resource.SizedReader); ok {
		return sized.Size()
	}

	return -1
}

func (r *graphCountedReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 && n <= len(p) {
		*r.count += n
	}

	return n, err
}
