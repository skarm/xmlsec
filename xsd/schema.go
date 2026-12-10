// Package xsd validates immutable XML snapshots against explicitly selected XML
// Schema documents. It supports the XSD 1.0 and opt-in XSD 1.1 engines of Helium.
package xsd

import (
	"context"
	"errors"
	"fmt"
	"io"

	helium "github.com/lestrrat-go/helium"
	backend "github.com/lestrrat-go/helium/xsd"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/uriref"
	"github.com/skarm/xmlsec/resource"
)

const (
	// Namespace is the XML Schema vocabulary namespace.
	Namespace = "http://www.w3.org/2001/XMLSchema"
	// InstanceNamespace contains attributes such as xsi:nil and xsi:type.
	InstanceNamespace = "http://www.w3.org/2001/XMLSchema-instance"

	maxSchemaDocuments = 128
	maxSchemaBytes     = 64 << 20
)

var (
	// ErrSchema indicates invalid schema syntax or inconsistent declarations.
	ErrSchema = errors.New("invalid XML Schema")
	// ErrUnsupported indicates a feature outside the selected host profile.
	ErrUnsupported = errors.New("unsupported XML Schema feature")
	// ErrValidation indicates that the instance did not validate.
	ErrValidation = errors.New("XML Schema validation failed")
	// ErrLimit indicates that a configured schema or instance budget was exceeded.
	ErrLimit = errors.New("XML Schema resource limit exceeded")
)

// Version selects the XML Schema edition.
type Version uint8

const (
	// Version10 selects XML Schema 1.0. It is the default.
	Version10 Version = iota
	// Version11 selects XML Schema 1.1.
	Version11
)

// CompileOptions controls schema compilation. The resolver is used only for
// explicit composition directives in the given schema graph. Instance location
// hints confer no permission to fetch schemas.
type CompileOptions struct {
	Version  Version
	BaseURI  string
	Resolver resource.Resolver
	// XMLLimits bounds each supplied XML snapshot and each loaded schema.
	// Zero selects the document package defaults.
	XMLLimits document.Limits
	// MaxSchemaDocuments bounds the number of schema documents, including the
	// supplied root. Zero selects 32.
	MaxSchemaDocuments int
	// MaxSchemaBytes bounds the total loaded schema bytes. Zero selects 16 MiB.
	MaxSchemaBytes int
}

// Schema is an immutable compiled schema, safe to validate concurrently.
type Schema struct {
	schema     *backend.Schema
	namespaces map[string]struct{}
	limits     document.Limits
	version    Version
}

// Compile compiles a schema and its explicitly authorized imports and
// includes. It does not retrieve any URI without the supplied resolver.
func Compile(ctx context.Context, schema *document.Document, options CompileOptions) (*Schema, error) {
	if ctx == nil || schema == nil || options.Version > Version11 {
		return nil, ErrSchema
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := normalizeOptions(&options); err != nil {
		return nil, err
	}

	base, err := uriref.Base(options.BaseURI)
	if err != nil {
		return nil, errors.Join(ErrSchema, err)
	}

	var diagnostic firstDiagnostic

	rootLimit := min(options.XMLLimits.MaxBytes, options.MaxSchemaBytes)

	size, err := schema.WriteXML(ctx, io.Discard, rootLimit)
	if err != nil {
		return nil, errors.Join(ErrSchema, err)
	}

	parser := helium.NewParser().AllowNetwork(false).LoadExternalDTD(false).
		SubstituteEntities(false).MaxDepth(options.XMLLimits.MaxDepth).
		MaxNodeContentSize(options.XMLLimits.MaxBytes)
	compiler := backend.NewCompiler().Version(backend.Version10).Parser(parser).ErrorHandler(&diagnostic)

	if options.Version == Version11 {
		compiler = compiler.Version(backend.Version11)
	}

	input, err := makeBridge(ctx, schema, options.XMLLimits, false)
	if err != nil {
		return nil, errors.Join(ErrSchema, err)
	}

	if options.Version == Version10 {
		if err := checkFacetValues(ctx, schema); err != nil {
			return nil, err
		}
	}

	if base != nil {
		input.doc.SetURL(base.String())
		compiler = compiler.BaseDir(base.String())
	}

	namespaces := newSchemaNamespaces()
	namespaces.record(schema, base, true)

	if !nilcheck.IsNil(options.Resolver) {
		loader := &schemaLoader{
			ctx: ctx, resolver: options.Resolver, limits: options.XMLLimits,
			remaining: options.MaxSchemaBytes - int(size), documents: options.MaxSchemaDocuments - 1,
			version:    options.Version,
			namespaces: namespaces,
		}
		defer loader.seal()

		compiler = compiler.FS(loader)
	}

	compiled, err := compiler.Compile(ctx, input.doc)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	if err != nil {
		return nil, errors.Join(ErrSchema, err, diagnostic.err)
	}

	return &Schema{schema: compiled, namespaces: namespaces.result(), limits: options.XMLLimits, version: options.Version}, nil
}

// Every XSD 1.0 constraining facet must provide its value. Validate this
// before the backend can interpret a missing value as an empty string.
func checkFacetValues(ctx context.Context, schema *document.Document) error {
	_, root := tree.Unwrap(schema.Root())
	return checkFacetElement(ctx, root)
}

func checkFacetElement(ctx context.Context, elem *tree.Node) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if elem == nil || elem.Name.Space != Namespace || elem.Name.Local == "annotation" {
		return nil
	}

	switch elem.Name.Local {
	case "length", "minLength", "maxLength", "pattern", "enumeration", "whiteSpace", "maxInclusive", "maxExclusive", "minInclusive", "minExclusive", "totalDigits", "fractionDigits":
		for _, attr := range elem.Attrs {
			if attr.Name.Space == "" && attr.Name.Local == "value" {
				return nil
			}
		}

		return fmt.Errorf("%w: xs:%s requires a value attribute", ErrSchema, elem.Name.Local)
	}

	for _, child := range elem.Children {
		if child.Kind == tree.ElementNode {
			if err := checkFacetElement(ctx, child); err != nil {
				return err
			}
		}
	}

	return nil
}

func normalizeOptions(options *CompileOptions) error {
	if options.XMLLimits == (document.Limits{}) {
		options.XMLLimits = document.DefaultLimits()
	}

	if err := options.XMLLimits.Validate(); err != nil {
		return errors.Join(ErrLimit, err)
	}

	if options.MaxSchemaDocuments == 0 {
		options.MaxSchemaDocuments = 32
	}

	if options.MaxSchemaBytes == 0 {
		options.MaxSchemaBytes = 16 << 20
	}

	if options.MaxSchemaDocuments < 1 || options.MaxSchemaDocuments > maxSchemaDocuments ||
		options.MaxSchemaBytes < 1 || options.MaxSchemaBytes > maxSchemaBytes {
		return ErrLimit
	}

	return nil
}

// TargetNamespace returns the compiled root schema's target namespace.
func (s *Schema) TargetNamespace() string {
	if s == nil || s.schema == nil {
		return ""
	}

	return s.schema.TargetNamespace()
}

// HasNamespace reports whether the compiled schema graph contains the
// namespace. Chameleon includes participate in their including namespace.
func (s *Schema) HasNamespace(namespace string) bool {
	if s == nil {
		return false
	}

	_, ok := s.namespaces[namespace]

	return ok
}

type firstDiagnostic struct{ err error }

func (d *firstDiagnostic) Handle(_ context.Context, err error) {
	if d.err == nil {
		d.err = err
	}
}

func failedValidation(err error) error {
	return fmt.Errorf("%w: %w", ErrValidation, err)
}
