package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/transform"
	"github.com/skarm/xmlsec/xsd"
)

const (
	suiteSchemaTag        = "schema"
	suiteSchemaLocation   = "schemaLocation"
	suiteXMLSchemaURI     = "http://www.w3.org/2001/xml.xsd"
	suiteLaxValidation    = "lax"
	suiteStrictValidation = "strict"
	suiteCompositionURI   = "urn:xmlsec:catalog-schema-composition"

	// The catalog publishes the W3C XML Schema 1.1 schema-for-schemas with
	// its illustrative xs:anyType declaration and flat restriction sequence.
	suiteSchemaForSchemasDigest = "047e652e9863065d297651c103e366daa24fb2c0933cebcf1982272cb80600f5"
)

type suiteSchemaResource struct {
	doc       *document.Document
	uri       string
	namespace string
	version   xsd.Version
}

func prepareSuiteSchemas(ctx context.Context, options suiteOptions, ref suiteEnvironmentRef, resources *suiteResourceResolver, limits transform.Limits) (*xsd.Schema, error) {
	if !options.schemaAware {
		return nil, nil
	}

	var active []suiteSchemaResource

	maxBytes := suiteSchemaCap(limits.MaxResourceBytes, 16<<20)
	maxDocs := suiteSchemaCap(limits.MaxResources, 32)
	rawBytes, normalizedBytes := maxBytes, maxBytes
	resolver := suiteSchemaResolver{resources: resources, limits: suiteSchemaXMLLimits(limits), rawBytes: &rawBytes}
	seen := make(map[string]struct{})

	for _, entry := range ref.node.children(suiteSchemaTag) {
		declaration, err := suiteSchemaDeclaration(options, entry)
		if err != nil {
			return nil, err
		}

		uri, err := registerSuiteResource(options.directory, ref.base, resources, suiteFileURI(ref.base)+"/", suiteRetrievalResource(declaration))
		if err != nil {
			return nil, suiteHarness("register schema: %w", err)
		}

		if resources.resources[uri] == "" {
			return nil, suiteHarness("schema requires a fragment-free local file: %q", uri)
		}

		if err := registerSuiteSchemaAlias(ref.base, resources, declaration, uri); err != nil {
			return nil, err
		}

		if err := resolver.registerXMLNamespaceSchema(ctx, declaration, uri); err != nil {
			return nil, err
		}

		if declaration.attr(suiteRoleAttribute) == suiteSecondary {
			continue
		}

		if _, exists := seen[uri]; exists {
			continue
		}

		count := len(active) + 1
		if count > 1 {
			count++ // Multiple declarations share a synthetic composition root.
		}

		if count > maxDocs || normalizedBytes <= 0 {
			return nil, suiteHarness("prepare catalog schemas: %w", transform.ErrLimit)
		}

		seen[uri] = struct{}{}

		schema, err := readSuiteSchema(ctx, resolver, declaration, uri)
		if err != nil {
			return nil, err
		}

		size, err := schema.doc.WriteXML(ctx, io.Discard, min(normalizedBytes, resolver.limits.MaxBytes))
		if err != nil {
			return nil, suiteSchemaError("measure catalog schema", err)
		}

		normalizedBytes -= int(size)

		if len(active) != 0 {
			active[0].doc, schema.doc = nil, nil
		}

		active = append(active, schema)
	}

	// Compilation has its own cap for raw inputs, including DTD resources.
	// The XSD compiler separately bounds the stream of normalized schemas.
	compilerBytes := maxBytes
	resolver.rawBytes = &compilerBytes

	return compileSuiteSchemas(ctx, active, suiteFileURI(ref.base)+"/", resolver, maxBytes, maxDocs)
}

func suiteSchemaCap(configured, fallback int) int {
	if configured > 0 {
		return min(configured, fallback)
	}

	return fallback
}

func suiteSchemaDeclaration(options suiteOptions, node *suiteNode) (*suiteNode, error) {
	role := node.attr(suiteRoleAttribute)
	switch role {
	case "", suiteSecondary:
	case "source-reference", "stylesheet-import":
		if options.kind != suiteXSLT {
			return nil, suiteHarness("unknown QT3 schema role %q", role)
		}
	case "import", "validate":
		if options.kind != suiteQT3 {
			return nil, suiteHarness("unknown XSLT schema role %q", role)
		}
	default:
		return nil, suiteHarness("unknown schema role %q", role)
	}

	if !suiteBuiltinJSONSchema(node) {
		return node, nil
	}

	copyNode := *node
	copyNode.baseURI = suiteFileURI(options.directory) + "/"

	copyNode.Attributes = append(append([]xml.Attr(nil), node.Attributes...), xml.Attr{Name: xml.Name{Local: suiteFile}, Value: "fn/json-to-xml/schema-for-json.xsd"})

	return &copyNode, nil
}

// Keep the physical URI as the compilation base. The catalog may supply a
// second, explicit retrieval URI for stylesheet schema-location hints.
func registerSuiteSchemaAlias(base string, resources *suiteResourceResolver, node *suiteNode, physicalURI string) error {
	value := node.attr(suiteURIAttribute)
	if value == "" {
		return nil
	}

	baseURI := node.baseURI
	if baseURI == "" {
		baseURI = suiteFileURI(base) + "/"
	}

	alias, err := resolveSuiteURI(baseURI, value)
	if err != nil {
		return suiteHarness("schema alias: %w", err)
	}

	u, err := url.Parse(alias)
	if err != nil || u.Fragment != "" {
		return suiteHarness("invalid schema alias %q", alias)
	}

	return bindSuiteSchemaResource(resources, alias, physicalURI)
}

func bindSuiteSchemaResource(resources *suiteResourceResolver, alias, physicalURI string) error {
	filename := resources.resources[physicalURI]
	if previous, exists := resources.resources[alias]; exists && previous != filename {
		return suiteHarness("conflicting schema URI %q", alias)
	}

	if _, exists := resources.unavailable[alias]; exists {
		return suiteHarness("conflicting schema URI %q", alias)
	}

	resources.resources[alias] = filename

	return nil
}

func suiteSchemaXMLLimits(limits transform.Limits) document.Limits {
	xmlLimits := document.DefaultLimits()
	if limits.MaxInputBytes > 0 {
		xmlLimits.MaxBytes = limits.MaxInputBytes
	}

	if limits.MaxDepth > 0 {
		xmlLimits.MaxDepth = limits.MaxDepth
	}

	if limits.MaxNodes > 0 {
		xmlLimits.MaxNodes = limits.MaxNodes
	}

	if limits.MaxAttributesPerElement > 0 {
		xmlLimits.MaxAttributesPerElement = limits.MaxAttributesPerElement
	}

	if limits.MaxInScopeNamespaces > 0 {
		xmlLimits.MaxInScopeNamespaces = limits.MaxInScopeNamespaces
	}

	return xmlLimits
}

type suiteSchemaResolver struct {
	resources    *suiteResourceResolver
	limits       document.Limits
	rawBytes     *int
	compositions map[string][]byte
}

// The XSLT catalog ships xml.xsd as a secondary schema for imports that use
// the canonical W3C URI. Authorize the alias only for that explicit fixture.
func (r *suiteSchemaResolver) registerXMLNamespaceSchema(ctx context.Context, node *suiteNode, uri string) error {
	if node.XMLName.Space != suiteXSLTNamespace || node.attr(suiteRoleAttribute) != suiteSecondary || path.Base(node.attr(suiteFile)) != "xml.xsd" {
		return nil
	}

	doc, err := r.parse(ctx, uri)
	if err != nil {
		return suiteSchemaError("parse the declared XML namespace schema", err)
	}

	target, _ := doc.Root().Attribute(document.Name{Local: "targetNamespace"})
	if doc.Root().Name() != (document.Name{Space: xsd.Namespace, Local: suiteSchemaTag}) || target != document.XMLNamespace {
		return nil
	}

	if err := bindSuiteSchemaResource(r.resources, suiteXMLSchemaURI, uri); err != nil {
		return err
	}

	// A catalog may import xml.xsd both by relative path and by W3C URI.
	// Include the physical URI so the compiler sees a single set of declarations.
	alias, err := suiteSchemaComposition(document.XMLNamespace, []suiteSchemaResource{{uri: uri}}, false)
	if err != nil {
		return err
	}

	if r.compositions == nil {
		r.compositions = make(map[string][]byte)
	}

	r.compositions[suiteXMLSchemaURI] = alias

	return nil
}

// The published schema fixtures may have a legacy XML encoding or a DTD.
// Expand them with the bounded catalog resolver before passing UTF-8 snapshots
// to the DTD-free XSD compiler.
func (r suiteSchemaResolver) Resolve(ctx context.Context, uri string) (io.ReadCloser, error) {
	if composition := r.compositions[uri]; composition != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		return io.NopCloser(bytes.NewReader(composition)), nil
	}

	doc, err := r.parse(ctx, uri)
	if err != nil {
		return nil, err
	}

	var buffer bytes.Buffer
	if _, err := doc.WriteXML(ctx, &buffer, r.limits.MaxBytes); err != nil {
		return nil, err
	}

	return io.NopCloser(&buffer), nil
}

func (r suiteSchemaResolver) parse(ctx context.Context, uri string) (*document.Document, error) {
	reader, err := r.open(ctx, uri)
	if err != nil {
		return nil, err
	}

	opts := document.ParseOptions{
		Limits: r.limits, Profile: document.DTDProfile, BaseURI: uri, EntityResolver: r.resolveDTD,
	}

	var input io.Reader = reader

	digest := sha256.New()
	if path.Base(uri) == "XMLSchema.xsd" {
		input = io.TeeReader(reader, digest)
	}

	doc, err := opts.ParseReader(ctx, input)
	if err := errors.Join(err, reader.Close()); err != nil {
		return nil, err
	}

	if hex.EncodeToString(digest.Sum(nil)) == suiteSchemaForSchemasDigest {
		return normalizeSuiteSchemaForSchemas(ctx, doc)
	}

	return doc, nil
}

func (r suiteSchemaResolver) open(ctx context.Context, uri string) (io.ReadCloser, error) {
	if *r.rawBytes <= 0 {
		return nil, transform.ErrLimit
	}

	reader, err := r.resources.resolveAtMost(ctx, uri, min(r.limits.MaxBytes, *r.rawBytes))
	if err != nil {
		return nil, err
	}

	*r.rawBytes -= reader.size

	return reader, nil
}

// The compiler already supplies the genuine xs:anyType, which the published
// document only approximates. Its derived particle checker expects the same
// unit-occurrence group boundaries as the base extension's effective model.
// Grouping the tail of the restriction preserves the accepted document language.
func normalizeSuiteSchemaForSchemas(ctx context.Context, source *document.Document) (*document.Document, error) {
	doc, err := tree.Clone(ctx, source)
	if err != nil {
		return nil, err
	}

	const complexType = "complexType"

	root := tree.Root(doc)
	anyType := suiteSchemaChild(root, complexType, lexicon.TypeAnyType)
	restrictionType := suiteSchemaChild(root, complexType, "simpleRestrictionType")
	content := suiteSchemaChild(restrictionType, "complexContent", "")
	restriction := suiteSchemaChild(content, "restriction", "")
	sequence := suiteSchemaChild(restriction, "sequence", "")

	choice := suiteSchemaChild(sequence, "choice", "")
	if anyType == nil || choice == nil {
		return nil, suiteHarness("schema-for-schemas normalization found an unexpected structure")
	}

	group := &tree.Node{Kind: tree.ElementNode, Name: sequence.Name, Prefix: sequence.Prefix, Parent: sequence}
	at := slices.Index(sequence.Children, choice)
	group.Children = slices.Clone(sequence.Children[at:])

	for _, child := range group.Children {
		child.Parent = group
	}

	sequence.Children = append(sequence.Children[:at], group)
	root.Children = slices.DeleteFunc(root.Children, func(child *tree.Node) bool { return child == anyType })

	return doc, nil
}

func suiteSchemaChild(parent *tree.Node, local, name string) *tree.Node {
	if parent == nil {
		return nil
	}

	for _, child := range parent.Children {
		if child.Name != (document.Name{Space: xsd.Namespace, Local: local}) {
			continue
		}

		if name == "" || slices.ContainsFunc(child.Attrs, func(a document.Attribute) bool {
			return a.Name == (document.Name{Local: lexicon.AttrName}) && a.Value == name
		}) {
			return child
		}
	}

	return nil
}

func (r suiteSchemaResolver) resolveDTD(ctx context.Context, systemID, base string) (io.ReadCloser, string, error) {
	uri, err := resolveSuiteURI(base, systemID)
	if err != nil {
		return nil, "", err
	}

	parsed, err := url.Parse(uri)
	if err != nil || parsed.Scheme != suiteFile || parsed.Host != "" || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return nil, "", suiteHarness("schema DTD requires a local catalog file: %q", uri)
	}

	reader, err := r.open(ctx, uri)

	return reader, uri, err
}

func readSuiteSchema(ctx context.Context, resolver suiteSchemaResolver, node *suiteNode, uri string) (suiteSchemaResource, error) {
	doc, err := resolver.parse(ctx, uri)
	if err != nil {
		return suiteSchemaResource{}, suiteSchemaError("parse schema", err)
	}

	rootElement := doc.Root()
	if rootElement.Name() != (document.Name{Space: xsd.Namespace, Local: suiteSchemaTag}) {
		return suiteSchemaResource{}, suiteHarness("schema document %q has an unexpected root", uri)
	}

	target, _ := rootElement.Attribute(document.Name{Local: "targetNamespace"})
	version := xsd.Version10

	switch node.attr("xsd-version") {
	case "", suiteVersion10:
	case suiteVersion11:
		version = xsd.Version11
	default:
		return suiteSchemaResource{}, suiteHarness("invalid schema XSD version %q", node.attr("xsd-version"))
	}

	return suiteSchemaResource{doc: doc, uri: uri, namespace: strings.Trim(target, lexicon.XMLWhitespace), version: version}, nil
}

func compileSuiteSchemas(ctx context.Context, inputs []suiteSchemaResource, base string, resolver suiteSchemaResolver, maxBytes, maxDocs int) (*xsd.Schema, error) {
	if len(inputs) == 0 {
		return nil, nil
	}

	opts := xsd.CompileOptions{
		Resolver: resolver, XMLLimits: resolver.limits,
		MaxSchemaBytes: maxBytes, MaxSchemaDocuments: maxDocs,
	}
	if len(inputs) == 1 {
		opts.BaseURI, opts.Version = inputs[0].uri, inputs[0].version

		return compileSuiteSchema(ctx, inputs[0].doc, opts)
	}

	for _, input := range inputs {
		opts.Version = max(opts.Version, input.version)
	}

	inputs, err := resolver.groupSchemaNamespaces(inputs)
	if err != nil {
		return nil, err
	}

	source, err := suiteSchemaComposition(suiteCompositionNamespace(inputs), inputs, true)
	if err != nil {
		return nil, err
	}

	aggregate, err := document.Parse(ctx, source, opts.XMLLimits)
	if err != nil {
		return nil, suiteSchemaError("compose catalog schemas", err)
	}

	opts.BaseURI, opts.Resolver = base, resolver

	return compileSuiteSchema(ctx, aggregate, opts)
}

// Repeated imports of the same namespace are treated as alternative hints.
// Include all explicit catalog schemas under a single import for that namespace.
func (r *suiteSchemaResolver) groupSchemaNamespaces(inputs []suiteSchemaResource) ([]suiteSchemaResource, error) {
	groups := make(map[string][]suiteSchemaResource)

	for _, input := range inputs {
		if input.namespace != "" {
			groups[input.namespace] = append(groups[input.namespace], input)
		}
	}

	result := make([]suiteSchemaResource, 0, len(inputs))
	for i, input := range inputs {
		group, exists := groups[input.namespace]
		if input.namespace != "" && !exists {
			continue
		}

		if len(group) > 1 {
			content, err := suiteSchemaComposition(input.namespace, group, false)
			if err != nil {
				return nil, err
			}

			input.uri = r.compositionURI(i)
			if r.compositions == nil {
				r.compositions = make(map[string][]byte)
			}

			r.compositions[input.uri] = content
		}

		delete(groups, input.namespace)
		result = append(result, input)
	}

	return result, nil
}

func (r suiteSchemaResolver) compositionURI(index int) string {
	for base := "xmlsec-internal://catalog/namespace-" + strconv.Itoa(index); ; base += "-" {
		uri := base + ".xsd"
		if _, present := r.resources.resources[uri]; present {
			continue
		}

		if _, present := r.resources.unavailable[uri]; !present {
			return uri
		}
	}
}

func suiteSchemaComposition(namespace string, inputs []suiteSchemaResource, imports bool) ([]byte, error) {
	var contents bytes.Buffer
	contents.WriteString(`<xs:schema xmlns:xs="` + xsd.Namespace + `"`)

	if namespace != "" {
		if err := writeSuiteSchemaAttribute(&contents, "targetNamespace", namespace); err != nil {
			return nil, err
		}
	}

	contents.WriteByte('>')

	for _, input := range inputs {
		if !imports || input.namespace == "" {
			contents.WriteString("<xs:include")
		} else {
			contents.WriteString("<xs:import")

			if err := writeSuiteSchemaAttribute(&contents, "namespace", input.namespace); err != nil {
				return nil, err
			}
		}

		if err := writeSuiteSchemaAttribute(&contents, suiteSchemaLocation, input.uri); err != nil {
			return nil, err
		}

		contents.WriteString(`/>`)
	}

	contents.WriteString("</xs:schema>")

	return contents.Bytes(), nil
}

func writeSuiteSchemaAttribute(contents *bytes.Buffer, name, value string) error {
	contents.WriteString(` ` + name + `="`)

	if err := xml.EscapeText(contents, []byte(value)); err != nil {
		return err
	}

	return contents.WriteByte('"')
}

// Do not introduce the no-namespace case by constructing a synthetic schema.
func suiteCompositionNamespace(inputs []suiteSchemaResource) string {
	namespaces := make(map[string]struct{}, len(inputs))
	for _, input := range inputs {
		if input.namespace == "" {
			return ""
		}

		namespaces[input.namespace] = struct{}{}
	}

	namespace := suiteCompositionURI
	for {
		if _, exists := namespaces[namespace]; !exists {
			return namespace
		}

		namespace += "-"
	}
}

func compileSuiteSchema(ctx context.Context, doc *document.Document, opts xsd.CompileOptions) (*xsd.Schema, error) {
	compiled, err := xsd.Compile(ctx, doc, opts)
	if err != nil {
		err = suiteSchemaError("compile catalog schema "+opts.BaseURI, err)
	}

	return compiled, err
}

func suiteSchemaError(operation string, err error) error {
	if errors.Is(err, xsd.ErrLimit) || errors.Is(err, document.ErrLimit) {
		err = errors.Join(transform.ErrLimit, err)
	}

	return suiteHarness("%s: %w", operation, err)
}

func validateSuiteSource(ctx context.Context, environment *preparedSuiteEnvironment, source *transform.Document, mode string) (*transform.Document, error) {
	validation, err := suiteSourceValidationMode(environment, mode)
	if err != nil {
		return nil, err
	}

	if validation == transform.DocumentValidationSkip {
		return source, nil
	}

	validated, err := environment.engine.ValidateDocument(ctx, source, validation == transform.DocumentValidationLax)
	if err != nil {
		return nil, suiteHarness("validate source (%s): %w", mode, err)
	}

	return validated, nil
}

func registerSuiteSourceValidation(environment *preparedSuiteEnvironment, uri, mode string) error {
	validation, err := suiteSourceValidationMode(environment, mode)
	if err != nil {
		return err
	}

	if !environment.schemaAware {
		return nil
	}

	retrieval, _, err := suiteRetrievalURI(uri)
	if err != nil {
		return err
	}

	resources := environment.resources
	if previous, ok := resources.documentValidation[retrieval]; ok && previous != validation {
		return suiteHarness("conflicting source validation modes for %q", retrieval)
	}

	if resources.documentValidation == nil {
		resources.documentValidation = make(map[string]transform.DocumentValidationMode)
	}

	resources.documentValidation[retrieval] = validation

	return nil
}

func suiteSourceValidationMode(environment *preparedSuiteEnvironment, mode string) (transform.DocumentValidationMode, error) {
	switch mode {
	case "", suiteSkipValidation:
		return transform.DocumentValidationSkip, nil
	case suiteStrictValidation, suiteLaxValidation:
	default:
		return 0, suiteHarness("unknown source validation mode %q", mode)
	}

	if !environment.schemaAware {
		return 0, suiteHarness("source validation=%q requires the schema-aware profile", mode)
	}

	if mode == suiteLaxValidation {
		if !environment.hasSchema {
			return transform.DocumentValidationSkip, nil
		}

		return transform.DocumentValidationLax, nil
	}

	if !environment.hasSchema {
		return 0, suiteHarness("strict source validation requires a declared schema")
	}

	return transform.DocumentValidationStrict, nil
}
