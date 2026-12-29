// Compiled schema data is adapted from lestrrat-go/helium v0.12.0.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt.

// Package xsd validates immutable XML snapshots against explicitly selected XML
// Schema documents. It supports XSD 1.0 and opt-in XSD 1.1 validation.
package xsd

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/uriref"
	"github.com/skarm/xmlsec/resource"
)

const (
	// Namespace is the XML Schema vocabulary namespace.
	Namespace = lexicon.NamespaceXSD
	// InstanceNamespace contains attributes such as xsi:nil and xsi:type.
	InstanceNamespace = lexicon.NamespaceXSI

	maxSchemaDocuments = 128
	maxSchemaBytes     = 64 << 20
)

var (
	// ErrLocationAbsent may be returned alone, with a nil stream, by an
	// explicit schema resolver to indicate that a location contributes no
	// document. Use only for an intentional omission in a controlled schema
	// catalog. Policy denials, read errors and budget errors must be returned
	// as such. Redefinitions that need a target still fail.
	ErrLocationAbsent = errors.New("xsd: schema location intentionally absent")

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
	// RequireConsistentLocations rejects different instance hints for the
	// same namespace, including the absent namespace. It compares URI strings
	// after XSD whitespace collapse, without resolving them against a base.
	// Requires nonempty lists of complete xsi:schemaLocation pairs.
	RequireConsistentLocations bool
	// AllowRepeatedLocations permits an XSD 1.0 hint after namespace use
	// only if the same location was supplied before use and all hints for
	// that namespace agree after whitespace collapse. Relative references
	// are compared literally. XSD 1.1 ignores this option.
	AllowRepeatedLocations bool
	// AllowLegacyGMonth extends XSD 1.1 instance validation to accept the
	// older --MM-- spelling with an optional time zone, as in XSD 1.0 mode.
	// This compatibility extension applies only to unfaceted types, including
	// enclosing lists and unions. Schema literals and casts remain strict.
	AllowLegacyGMonth bool
	// UseLegacyPatternClasses selects the XSD 1.0 engine's Unicode 3.0
	// general categories, digit escapes and BMP-only IsPrivateUse block
	// for XSD 1.1 pattern facets. In this compatibility mode neither \d nor
	// \D matches supplementary characters. Other blocks, the 1.1 grammar
	// and XPath expressions are unaffected. Ignored for XSD 1.0.
	UseLegacyPatternClasses bool
}

// Schema is an immutable compiled schema, safe to validate concurrently.
type Schema struct {
	namespaces                 map[string]struct{}
	limits                     document.Limits
	version                    Version
	attributeDefaults          bool
	requireConsistentLocations bool
	allowRepeatedLocations     bool
	allowLegacyGMonth          bool

	targetNamespace   string
	elemFormQualified bool // elementFormDefault="qualified"
	attrFormQualified bool // attributeFormDefault="qualified"
	// hasAssertions reports that some component carries an xs:assert or an
	// xs:assertion facet (set by parseAssertion, OR-ed in from imported schemas). Only those assertions read the PSVI annotations a
	// 1.1 validation run records for them (validationContext.assertAnnotations),
	// so a run against a schema without assertions records none.
	hasAssertions     bool
	blockDefault      blockFlags
	finalDefault      finalFlags
	defaultAttributes schemaQName
	defaultAttrsSet   bool
	defaultAttrsSrc   attrGroupRefUseSource
	elements          map[schemaQName]*elementDeclaration
	types             map[schemaQName]*typeDefinition
	groups            map[schemaQName]*modelGroup
	attrGroups        map[schemaQName][]*attributeUse
	globalAttrs       map[schemaQName]*attributeUse
	substGroups       map[schemaQName][]*elementDeclaration // head QName → member element declarations
	// substClosures is the precomputed substitution-group closure of every
	// global element declaration with a non-empty closure, keyed by the head's
	// QName. nil until buildSubstClosures runs (at the end of compileSchema);
	// substitutableMembersFor falls back to the uncached walk while it is nil,
	// so every compile-time caller (which runs before this field is built) is
	// unaffected. See subst_closure.go.
	substClosures map[schemaQName]*substClosure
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

	compiler := schemaCompileOptions{
		Version: options.Version, Diagnostics: &diagnostic,
		legacyPatternClasses: options.Version == Version11 && options.UseLegacyPatternClasses,
	}

	if err := checkInput(ctx, schema, options.XMLLimits); err != nil {
		return nil, errors.Join(ErrSchema, err)
	}

	input, err := schemaDocument(ctx, schema)
	if err != nil {
		return nil, errors.Join(ErrSchema, err)
	}

	if options.Version == Version10 {
		if err := checkFacetValues(ctx, schema); err != nil {
			return nil, err
		}
	}

	if base != nil {
		input.SetURL(base.String())
	}

	namespaces := newSchemaNamespaces()
	namespaces.record(schema, base, true)

	_, root := tree.Unwrap(schema.Root())

	attributeDefaults, err := hasAttributeDefaults(ctx, root)
	if err != nil {
		return nil, err
	}

	var loader *schemaLoader
	if !nilcheck.IsNil(options.Resolver) {
		loader = &schemaLoader{
			resolver: options.Resolver, limits: options.XMLLimits,
			remaining: options.MaxSchemaBytes - int(size), documents: options.MaxSchemaDocuments - 1,
			version:           options.Version,
			namespaces:        namespaces,
			attributeDefaults: attributeDefaults,
		}
		compiler.LoadSchema = loader.load
	}

	compiled, err := compileSchema(ctx, input, compiler)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	if err != nil {
		return nil, errors.Join(ErrSchema, err, diagnostic.err)
	}

	if loader != nil {
		attributeDefaults = loader.attributeDefaults
	}

	compiled.namespaces = namespaces.result()
	compiled.limits = options.XMLLimits
	compiled.attributeDefaults = attributeDefaults
	compiled.requireConsistentLocations = options.RequireConsistentLocations
	compiled.allowRepeatedLocations = options.Version == Version10 && options.AllowRepeatedLocations
	compiled.allowLegacyGMonth = options.Version == Version10 || options.AllowLegacyGMonth

	return compiled, nil
}

// hasAttributeDefaults detects declarations that can make instance validation
// write attributes or namespace bindings. References inherit these constraints
// from declarations in the same schema graph. Element defaults are collected
// separately and do not write to the validator's instance tree.
func hasAttributeDefaults(ctx context.Context, node *tree.Node) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}

	if node.Kind != tree.ElementNode {
		return false, nil
	}

	if node.Name == (document.Name{Space: Namespace, Local: "attribute"}) {
		for _, attribute := range node.Attrs {
			if attribute.Name.Space == "" && (attribute.Name.Local == "default" || attribute.Name.Local == "fixed") {
				return true, nil
			}
		}
	}

	for _, child := range node.Children {
		if found, err := hasAttributeDefaults(ctx, child); found || err != nil {
			return found, err
		}
	}

	return false, nil
}

// Every XSD 1.0 constraining facet must provide its value. Validate this
// before the compiler can interpret a missing value as an empty string.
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

	if isSimpleTypeFacetElement(elem.Name.Local, false) {
		for _, attr := range elem.Attrs {
			if attr.Name.Space == "" && attr.Name.Local == attrValue {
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
	const (
		defaultSchemaDocuments = 32
		defaultSchemaBytes     = 16 << 20
	)

	if options.XMLLimits == (document.Limits{}) {
		options.XMLLimits = document.DefaultLimits()
	}

	if err := options.XMLLimits.Validate(); err != nil {
		return errors.Join(ErrLimit, err)
	}

	if options.MaxSchemaDocuments == 0 {
		options.MaxSchemaDocuments = defaultSchemaDocuments
	}

	if options.MaxSchemaBytes == 0 {
		options.MaxSchemaBytes = defaultSchemaBytes
	}

	if options.MaxSchemaDocuments < 1 || options.MaxSchemaDocuments > maxSchemaDocuments ||
		options.MaxSchemaBytes < 1 || options.MaxSchemaBytes > maxSchemaBytes {
		return ErrLimit
	}

	return nil
}

// Version returns the XSD edition used to compile the schema.
func (s *Schema) Version() Version {
	if s == nil {
		return 0
	}

	return s.version
}

// TargetNamespace returns the compiled root schema's target namespace.
func (s *Schema) TargetNamespace() string {
	if s == nil || s.elements == nil {
		return ""
	}

	return s.targetNamespace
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
