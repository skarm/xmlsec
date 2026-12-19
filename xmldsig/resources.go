package xmldsig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"strings"

	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/uriref"
	"github.com/skarm/xmlsec/reference"
)

const (
	maximumAllowedURIs       = 1024
	resourceDigestChunkBytes = 32 << 10
)

// ExternalReferences authorizes external octets for the general Signature API.
// It supplies an adapter rather than enabling implicit network access. URI spelling
// is exact unless BaseURI enables relative resolution. KeyInfo discovery uses
// separate permissions and never invokes this Resolver.
//
// External Manifest traversal shares AllowedURIs and resource limits. AllowedURIs
// permits retrieval; use ExpectedURIs to require an exact set of direct SignedInfo
// references. Blocking resolver and reader methods must honor context themselves.
type ExternalReferences struct {
	// Resolver is the required trusted application adapter for authorized resources.
	// It receives the complete authorized URI, including any fragment, and must
	// return the identified subresource as octets. Fragment interpretation and
	// standalone XML serialization belong to this adapter, not to a hidden XML
	// selector or an HTTP request with its fragment silently discarded.
	Resolver Resolver
	// AllowedURIs is a required allowlist of exact URI strings. It does not
	// require every URI to be referenced; use SignatureOptions.ExpectedURIs for that.
	AllowedURIs []string
	// BaseURI opts into RFC 3986 relative URI resolution. It must be an absolute,
	// hierarchical, fragment-free URI identifying the signature document. Nested
	// external Manifests instead use their complete resolved resource URI as the
	// retrieval base. Inherited xml:base on permitted XML containers is applied
	// before checking the exact resolved URI against AllowedURIs. Empty keeps the
	// existing literal-URI contract. Empty and #fragment references always select
	// the containing document, independently of BaseURI and xml:base.
	BaseURI string
	// EncapsulatingURI and RetrievalURI are absolute trusted bases for
	// SignatureOptions.MapAnyURI. The encapsulating document takes priority
	// over the final retrieval URI, followed by BaseURI. Embedded xml:base
	// attributes apply within that context. Separately fetched Manifests
	// establish their own retrieval context.
	EncapsulatingURI string
	RetrievalURI     string
	// Limits bounds individual and aggregate external resource reads, including Manifest
	// traversal.
	Limits ResourceLimits
	replay *resourceSession
}

type resourceSession struct {
	// source is the application-owned external resolver.
	source Resolver
	// allowed contains the exact external URIs authorized by policy.
	allowed map[string]struct{}
	// cache reuses results only for matching reference-processing fingerprints.
	cache map[[sha256.Size]byte]ReferenceResult
	// fingerprints binds each fetched URI to its original raw-resource digest.
	fingerprints map[string][]byte
	// limits retains normalized per-resource and aggregate bounds.
	limits ResourceLimits
	// remaining is the aggregate raw external-resource byte budget still available.
	remaining int
	// captureManifests enables retaining original resource bytes for Manifest
	// traversal.
	captureManifests bool
	// captureTransformed enables retaining transformed Manifest input.
	captureTransformed bool
	// baseURI optionally enables trusted relative URI resolution.
	baseURI    *url.URL
	xmlContext *uriref.Context
}

func newResourceSession(opt *ExternalReferences, mapAnyURI bool) (*resourceSession, error) {
	if opt == nil {
		return nil, nil
	}

	if nilcheck.IsNil(opt.Resolver) || len(opt.AllowedURIs) == 0 || len(opt.AllowedURIs) > maximumAllowedURIs {
		return nil, fmt.Errorf("%w: external resolver and explicit bounded URI allowlist required", ErrPolicy)
	}

	limits, err := normalizeResourceLimits(opt.Limits)
	if err != nil {
		return nil, err
	}

	s := &resourceSession{source: opt.Resolver, allowed: make(map[string]struct{}), cache: make(map[[sha256.Size]byte]ReferenceResult), fingerprints: make(map[string][]byte), limits: limits, remaining: limits.MaxTotalResourceBytes}

	if mapAnyURI {
		s.xmlContext = &uriref.Context{Encapsulating: opt.EncapsulatingURI, Retrieval: opt.RetrievalURI, Application: opt.BaseURI}
		if _, err := s.xmlContext.XMLBase(nil); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrPolicy, err)
		}
	} else if opt.EncapsulatingURI != "" || opt.RetrievalURI != "" {
		return nil, fmt.Errorf("%w: additional URI contexts require MapAnyURI", ErrPolicy)
	}

	s.baseURI, err = resourceBaseURI(opt.BaseURI)
	if err != nil {
		return nil, err
	}

	if err := s.setAllowedURIs(opt.AllowedURIs); err != nil {
		return nil, err
	}

	if opt.replay != nil {
		maps.Copy(s.fingerprints, opt.replay.fingerprints)

		for key, result := range opt.replay.cache {
			if cacheableExternalTransforms(result.transforms) {
				s.cache[key] = result
			}
		}
	}

	return s, nil
}

func (s *resourceSession) permits(uri string) error {
	if s != nil {
		if _, allowed := s.allowed[uri]; allowed {
			return validExternalReferenceURI(uri)
		}
	}

	return fmt.Errorf("%w: external URI not allowed: %q", ErrPolicy, uri)
}

// replayOptions reuses authenticated processing evidence for the signing
// self-check. Only built-in chains independent of the signature are replayed
// from evidence; application extensions execute again with the final context.
func (s *resourceSession) replayOptions() *ExternalReferences {
	allowed := make([]string, 0, len(s.allowed))
	for uri := range s.allowed {
		allowed = append(allowed, uri)
	}

	opt := &ExternalReferences{AllowedURIs: allowed, Limits: s.limits, Resolver: s.source, replay: s}
	if s.baseURI != nil {
		opt.BaseURI = s.baseURI.String()
	}

	if s.xmlContext != nil {
		opt.EncapsulatingURI = s.xmlContext.Encapsulating
		opt.RetrievalURI = s.xmlContext.Retrieval
		opt.BaseURI = s.xmlContext.Application
	}

	return opt
}

// referenceURI does not authorize or fetch anything. Same-document references
// are handled by taskTarget before this method, including under xml:base.
func (s *resourceSession) referenceURI(scope *manifestScope, ref coreReference) (string, error) {
	if ref.binding != "" {
		return ref.binding, nil
	}

	if err := validExternalReferenceURI(ref.uri); err != nil {
		return "", err
	}

	if s != nil && s.xmlContext != nil {
		context := *s.xmlContext
		if scope.uri != "" {
			context = uriref.Context{Retrieval: scope.uri}
		}

		context.Document = scope.doc

		resolved, err := context.Resolve(ref.uri, ref.digestNode.Parent)
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrReference, err)
		}

		return resolved, nil
	}

	var base *url.URL
	if s != nil {
		base = s.baseURI
	}

	resolved, err := uriref.Resolve(ref.uri, base, scope.uri, ref.digestNode.Parent)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrReference, err)
	}

	return resolved, nil
}

func (s *resourceSession) process(ctx context.Context, b *coreBudget, ref coreReference, opt reference.Options) (ReferenceResult, error) {
	if err := s.permits(ref.uri); err != nil {
		return ReferenceResult{}, err
	}

	key, err := referenceCacheKey(ctx, ref)
	if err != nil {
		return ReferenceResult{}, err
	}

	cacheable := cacheableExternalTransforms(ref.transforms)
	if cached, ok := s.cache[key]; ok && cacheable {
		if cached.processed.ProducedBytes() > b.bytes || cached.processed.NodeVisits() > b.visits {
			return ReferenceResult{}, ErrPolicy
		}

		b.bytes -= cached.processed.ProducedBytes()
		b.visits -= cached.processed.NodeVisits()

		return cached, nil
	}

	h, err := hashForDigest(ref.method)
	if err != nil {
		return ReferenceResult{}, err
	}

	digest := h.New()
	source := &referenceSource{resolver: s.source, uri: ref.uri, limits: s.limits, captureManifest: s.captureManifests && ref.typeURI == ManifestType && externalManifestProvenance(ref.transforms)}

	opt.MaxNodeVisits = b.visits
	if b.visits <= 0 {
		return ReferenceResult{}, ErrPolicy
	}

	writer, captured := manifestOutputWriter(digest, s.captureTransformed && ref.typeURI == ManifestType && !externalManifestProvenance(ref.transforms))

	report, err := source.write(ctx, writer, ref.transforms, opt, &b.bytes, &s.remaining)
	if err != nil {
		return ReferenceResult{}, err
	}

	b.visits -= report.NodeVisits()

	result := ReferenceResult{uri: ref.uri, typeURI: ref.typeURI, digestMethod: ref.method, transforms: ref.transforms, processed: report, external: source, processing: opt, digest: digest.Sum(nil)}
	if captured != nil {
		result.manifestInput = captured.Bytes()
	}

	fingerprint, err := source.transportFingerprint()
	if err != nil {
		return ReferenceResult{}, err
	}

	if previous := s.fingerprints[ref.uri]; previous != nil && !bytes.Equal(previous, fingerprint) {
		return ReferenceResult{}, ErrDigest
	}

	s.fingerprints[ref.uri] = fingerprint
	if cacheable {
		s.cache[key] = result
	}

	return result, nil
}

func resourceBaseURI(value string) (*url.URL, error) {
	base, err := uriref.Base(value)
	if err != nil {
		return nil, fmt.Errorf("%w: BaseURI: %w", ErrPolicy, err)
	}

	return base, nil
}

// Program fingerprints exclude runtime expression handles. Even identical
// approved programs and decryption callbacks can make different execution decisions
// for two References and must run on each reference.
func cacheableExternalTransforms(transforms []reference.Transform) bool {
	for _, tr := range transforms {
		if reference.IsExtension(tr.Algorithm) || reference.IsDecryptionTransform(tr.Algorithm) {
			return false
		}
	}

	return true
}

// Keep only a fixed-size cache key, without Base64/JSON copies of stylesheets.
// Length-delimited source bytes preserve exact transform identity; application
// allowlist fingerprints remain the separate public ProgramFingerprint format.
func referenceCacheKey(ctx context.Context, ref coreReference) ([sha256.Size]byte, error) {
	const stylesheetLengthFieldBytes = 8 // big-endian Uint64 framing before bytes

	metadata := append([]reference.Transform(nil), ref.transforms...)
	for i := range metadata {
		metadata[i].Stylesheet = nil
	}

	encoded, err := json.Marshal(struct {
		URI        string
		Method     string
		Type       string
		Transforms []reference.Transform
	}{ref.uri, ref.method, ref.typeURI, metadata})
	if err != nil {
		return [sha256.Size]byte{}, err
	}

	hash := sha256.New()
	_, _ = hash.Write(encoded)

	var length [stylesheetLengthFieldBytes]byte
	for _, tr := range ref.transforms {
		binary.BigEndian.PutUint64(length[:], uint64(len(tr.Stylesheet)))
		_, _ = hash.Write(length[:])

		for data := tr.Stylesheet; len(data) != 0; {
			if err := ctx.Err(); err != nil {
				return [sha256.Size]byte{}, err
			}

			size := min(len(data), resourceDigestChunkBytes)
			_, _ = hash.Write(data[:size])
			data = data[size:]
		}
	}

	var result [sha256.Size]byte
	hash.Sum(result[:0])

	return result, ctx.Err()
}

func externalURI(uri string) bool { return uri != "" && !strings.HasPrefix(uri, "#") }

// processCoreTask is shared by generation and verification. Node identity is
// preserved only for the supported same-document provenance-preserving chain.
func processCoreTask(ctx context.Context, p *corePlan, b *coreBudget, task *coreTask) (*reference.Report, ReferenceResult, error) {
	ref := task.ref
	if task.external {
		ref.uri = task.resourceURI
		result, err := p.external.process(ctx, b, ref, p.processing)
		result.uri = task.ref.uri // expose signed spelling separately from resolver identity

		return result.processed, result, err
	}

	rr := ReferenceResult{uri: ref.uri, typeURI: ref.typeURI, digestMethod: ref.method, transforms: ref.transforms}

	resolved, err := task.selection.Resolve(ctx)
	if err != nil {
		return nil, rr, err
	}

	rr.target = resolved.Target()

	h, err := hashForDigest(ref.method)
	if err != nil {
		return nil, rr, err
	}

	digest := h.New()

	writer, captured := manifestOutputWriter(digest, p.graph.policy.AllowTransformed && transformedManifestEdge(task))

	out, err := b.write(ctx, writer, resolved.Data(), ref.transforms, p.processing)
	if err != nil {
		return nil, rr, err
	}

	rr.processed, rr.selection, rr.processing, rr.digest = out, task.selection, p.processing, digest.Sum(nil)
	if captured != nil {
		rr.manifestInput = captured.Bytes()
	}

	rr.coverageDoc, rr.coverageRoot, rr.coverageExclude = coreCoverage(task.scope.doc, p.sig, resolved, out)

	return out, rr, nil
}

func (b *manifestGraphBuilder) resolveTarget(task *coreTask) error {
	ref := task.ref
	if b.plan.mapAnyURI && ref.binding == "" {
		mapped, err := uriref.AnyURI(ref.uri)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrReference, err)
		}

		ref.uri = mapped
	}

	if ref.binding != "" || externalURI(ref.uri) {
		task.external = true
		session := b.plan.external

		uri, err := session.referenceURI(task.scope, ref)
		if err != nil {
			return err
		}

		task.resourceURI = uri
		if err := session.permits(uri); err != nil {
			return err
		}

		return validateDetachedTransforms(ref.transforms, b.plan.processing)
	}

	selection, pinned := b.pinned[ref.digestNode]
	if !pinned {
		var err error

		selection, err = task.scope.resolver.Select(b.ctx, ref.uri, *b.remainingVisits)
		*b.remainingVisits -= selection.NodeVisits()

		if errors.Is(err, reference.ErrLimit) {
			return processingError(err)
		}

		if err != nil {
			return err
		}
	}

	task.selection = selection
	_, task.target = tree.Unwrap(selection.Target())

	if selection.WholeDocument() {
		task.target = tree.Root(task.scope.doc)
	}

	return nil
}

func (s *resourceSession) setAllowedURIs(allowed []string) error {
	for _, uri := range allowed {
		if err := validExternalReferenceURI(uri); err != nil {
			return err
		}

		if s.xmlContext != nil {
			if !uriref.Absolute(uri) {
				return fmt.Errorf("%w: absolute URI allowlist required with MapAnyURI", ErrPolicy)
			}
		} else if s.baseURI != nil {
			parsed, err := url.Parse(uri)
			if err != nil {
				return fmt.Errorf("%w: invalid external URI: %w", ErrPolicy, err)
			}

			if !parsed.IsAbs() {
				return fmt.Errorf("%w: resolved absolute URI allowlist required with BaseURI", ErrPolicy)
			}
		}

		if _, exists := s.allowed[uri]; exists {
			return fmt.Errorf("%w: duplicate external URI allowlist entry", ErrPolicy)
		}

		s.allowed[uri] = struct{}{}
	}

	return nil
}
