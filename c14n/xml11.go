package c14n

import (
	"context"
	"io"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
)

// XML11Fragment writes a deterministic UTF-8 fragment from an explicit
// XML 1.1 source. This local format has no XMLDSig algorithm identifier.
// It applies inclusive Canonical XML 1.1 ordering and inheritance, escapes
// restricted characters, NEL and line separator in text and attributes,
// and resets prefixes which disappear from the output ancestor's scope.
// The result omits the declaration. Supply an XML 1.1 declaration to
// parse whole-document output again. Discard partial output on any error.
type XML11Fragment struct {
	// WithComments includes selected comments.
	WithComments bool
	// MaxOutputBytes bounds emitted bytes. Zero selects 32 MiB.
	MaxOutputBytes int
	// Limits, BaseURI and EntityResolver apply only to WriteOctets.
	// Zero limits select document.DefaultLimits. Nil denies external access.
	Limits         document.Limits
	BaseURI        string
	EntityResolver document.EntityResolver
}

func (f XML11Fragment) options() tree.CanonicalOptions {
	return tree.CanonicalOptions{
		Algorithm: tree.AlgorithmCanonical11, XML11Fragment: true,
		Comments: f.WithComments, MaxBytes: f.MaxOutputBytes,
	}
}

// WriteOctets parses bounded XML 1.1 with the DTD processing of [WriteOctets].
func (f XML11Fragment) WriteOctets(ctx context.Context, w io.Writer, src io.Reader) error {
	d, err := parseOctets(ctx, src, OctetOptions{
		Options: Options{AllowXML11: true}, Limits: f.Limits,
		BaseURI: f.BaseURI, EntityResolver: f.EntityResolver,
	})
	if err != nil {
		return err
	}

	return f.WriteDocument(ctx, w, d)
}

// WriteDocument includes the root and document-level processing instructions.
func (f XML11Fragment) WriteDocument(ctx context.Context, w io.Writer, d *document.Document) error {
	return tree.Canonical(ctx, w, d, nil, nil, f.options())
}

// WriteElement includes the entire subtree and its in-scope namespaces.
func (f XML11Fragment) WriteElement(ctx context.Context, w io.Writer, e document.Element) error {
	d, n := tree.Unwrap(e)
	return tree.Canonical(ctx, w, d, n, nil, f.options())
}

// WriteNodeSet writes the selected nodes. Sparse output may lack a root.
func (f XML11Fragment) WriteNodeSet(ctx context.Context, w io.Writer, set document.NodeSet) error {
	return tree.Canonical(ctx, w, set.Document(), nil, &set, f.options())
}
