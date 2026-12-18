package xslt

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/uripath"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xpath"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/resource"
	"github.com/skarm/xmlsec/transform/internal/schematypes"
	"github.com/skarm/xmlsec/xsd"
)

const nameSchemaLocation = "schema-location"

const emptyXMLSchema = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"/>`

const xmlNamespaceSchema = `<s:schema xmlns:s="http://www.w3.org/2001/XMLSchema" xmlns:xml="http://www.w3.org/XML/1998/namespace" targetNamespace="http://www.w3.org/XML/1998/namespace">
  <s:attribute type="s:anyURI" name="base"/>
  <s:attribute type="s:ID" name="id"/>
  <s:attribute name="lang"><s:simpleType>
    <s:union memberTypes="s:language"><s:simpleType><s:restriction base="s:string"><s:enumeration value=""/></s:restriction></s:simpleType></s:union>
  </s:simpleType></s:attribute>
  <s:attribute name="space"><s:simpleType>
    <s:restriction base="s:NCName"><s:enumeration value="default"/><s:enumeration value="preserve"/></s:restriction>
  </s:simpleType></s:attribute>
  <s:attributeGroup name="specialAttrs">
    <s:attribute ref="xml:base"/><s:attribute ref="xml:lang"/><s:attribute ref="xml:space"/><s:attribute ref="xml:id"/>
  </s:attributeGroup>
</s:schema>`

//nolint:gochecknoglobals // These caches share immutable built-in schemas across compiler instances.
var (
	builtinXMLSchema10  = sync.OnceValues(func() (*xsd.Schema, error) { return compileBuiltinXMLSchema(emptyXMLSchema, xsd.Version10) })
	builtinXMLSchema11  = sync.OnceValues(func() (*xsd.Schema, error) { return compileBuiltinXMLSchema(emptyXMLSchema, xsd.Version11) })
	builtinXMLNamespace = sync.OnceValues(func() (*xsd.Schema, error) { return compileBuiltinXMLSchema(xmlNamespaceSchema, xsd.Version10) })
)

func compileBuiltinXMLSchema(source string, version xsd.Version) (*xsd.Schema, error) {
	ctx := context.Background()

	doc, err := document.Parse(ctx, []byte(source), document.DefaultLimits())
	if err != nil {
		return nil, err
	}

	return xsd.Compile(ctx, doc, xsd.CompileOptions{Version: version})
}

func (c *compiler) initializeSchemaImports(ctx context.Context) error {
	if !c.stylesheet.schemaImportsEnabled {
		return nil
	}

	builtin := builtinXMLSchema11
	if xpath.XMLSchemaVersion(ctx) == xmlSchemaProfile10 {
		builtin = builtinXMLSchema10
	}

	schema, err := builtin()
	if err != nil {
		return err
	}

	c.stylesheet.schemaImports = schemaImportSet{lexicon.NamespaceXSD: {schema}}

	return nil
}

type schemaImportSet map[string][]*xsd.Schema

func (s schemaImportSet) add(namespace string, schema *xsd.Schema) {
	if slices.Contains(s[namespace], schema) {
		return
	}

	s[namespace] = append(s[namespace], schema)
}

func (s schemaImportSet) forElement(name document.Name) *xsd.Schema {
	for _, schema := range s[name.Space] {
		if _, ok := schema.LookupElement(name); ok {
			return schema
		}
	}

	return nil
}

func (s schemaImportSet) forAttribute(name document.Name) *xsd.Schema {
	for _, schema := range s[name.Space] {
		if _, ok := schema.LookupAttribute(name); ok {
			return schema
		}
	}

	return nil
}

func (s schemaImportSet) forType(name document.Name) *xsd.Schema {
	for _, schema := range s[name.Space] {
		if _, ok := schema.LookupType(name); ok {
			return schema
		}
	}

	return nil
}

func (s schemaImportSet) LookupSchemaElement(local, ns string) (string, bool) {
	qname := document.Name{Space: ns, Local: local}
	name, ok := s.forElement(qname).LookupElement(qname)

	return schematypes.AnnotationName(name), ok
}

func (s schemaImportSet) SchemaElementProperties(local, ns string) (abstract, nillable, declared bool) {
	name := document.Name{Space: ns, Local: local}

	return s.forElement(name).ElementProperties(name)
}

func (s schemaImportSet) LookupSchemaAttribute(local, ns string) (string, bool) {
	qname := document.Name{Space: ns, Local: local}
	name, ok := s.forAttribute(qname).LookupAttribute(qname)

	return schematypes.AnnotationName(name), ok
}

func (s schemaImportSet) LookupSchemaType(local, ns string) (string, bool) {
	name := document.Name{Space: ns, Local: local}
	info, ok := s.forType(name).LookupType(name)

	return schematypes.AnnotationName(info.Base), ok
}

func (s schemaImportSet) IsSubtypeOf(derived, base string) bool {
	name := schematypes.ExpandedName(derived)
	return s.forType(name).IsSubtypeOf(name, schematypes.ExpandedName(base))
}

func (s schemaImportSet) IsSubstitutionGroupMember(memberLocal, memberNS, headLocal, headNS string) bool {
	member := document.Name{Space: memberNS, Local: memberLocal}

	head := document.Name{Space: headNS, Local: headLocal}
	for _, schema := range s[memberNS] {
		if schema.IsSubstitutionGroupMember(member, head) {
			return true
		}
	}

	return false
}

func (s schemaImportSet) ValidateCast(ctx context.Context, value, typeName string) error {
	return s.ValidateCastWithNS(ctx, value, typeName, nil)
}

func (s schemaImportSet) ValidateCastWithNS(ctx context.Context, value, typeName string, ns map[string]string) error {
	name := schematypes.ExpandedName(typeName)
	if schema := s.forType(name); schema != nil {
		return schema.ValidateCast(ctx, name, value, ns)
	}

	return nil
}

func (s schemaImportSet) ListItemType(typeName string) (string, bool) {
	d := schematypes.Declarations{Schema: s.forType(schematypes.ExpandedName(typeName))}
	return d.ListItemType(typeName)
}

func (s schemaImportSet) UnionMemberTypes(typeName string) []string {
	d := schematypes.Declarations{Schema: s.forType(schematypes.ExpandedName(typeName))}
	return d.UnionMemberTypes(typeName)
}

func (s schemaImportSet) HasSchemaConstructor(local, ns string) bool {
	d := schematypes.Declarations{Schema: s.forType(document.Name{Space: ns, Local: local})}

	return d.HasSchemaConstructor(local, ns)
}

func (s schemaImportSet) PlainUnionMemberTypes(typeName string) []string {
	d := schematypes.Declarations{Schema: s.forType(schematypes.ExpandedName(typeName))}

	return d.PlainUnionMemberTypes(typeName)
}

func (s schemaImportSet) SchemaTypeContentKind(typeName string) (xpath.ContentTypeKind, bool) {
	d := schematypes.Declarations{Schema: s.forType(schematypes.ExpandedName(typeName))}
	return d.SchemaTypeContentKind(typeName)
}

func (ss *Stylesheet) typeValidationSchema(name document.Name) *xsd.Schema {
	if ss.schemaImportsEnabled {
		if name == (document.Name{Space: lexicon.NamespaceXSD, Local: lexicon.TypeUntypedAtomic}) {
			name.Local = lexicon.TypeString
		}

		return ss.schemaImports.forType(name)
	}

	if ss.schemaImported || name.Space == lexicon.NamespaceXSD {
		return ss.schema
	}

	return nil
}

func (ss *Stylesheet) elementValidationSchema(name document.Name, typeName string) *xsd.Schema {
	if !ss.schemaImportsEnabled {
		if ss.schemaImported {
			return ss.schema
		}

		return nil
	}

	if typeName != "" {
		return ss.typeValidationSchema(schematypes.ExpandedName(typeName))
	}

	if schema := ss.schemaImports.forElement(name); schema != nil {
		return schema
	}

	return ss.schema
}

func (ss *Stylesheet) attributeValidationSchema(name document.Name, typeName string) *xsd.Schema {
	if !ss.schemaImportsEnabled {
		if ss.schemaImported {
			return ss.schema
		}

		return nil
	}

	if typeName != "" {
		return ss.typeValidationSchema(schematypes.ExpandedName(typeName))
	}

	if name == (document.Name{Space: lexicon.NamespaceXML, Local: "id"}) {
		return ss.typeValidationSchema(document.Name{Space: lexicon.NamespaceXSD, Local: "ID"})
	}

	if schema := ss.schemaImports.forAttribute(name); schema != nil {
		return schema
	}

	return ss.schema
}

type schemaImportDeclaration struct {
	scope       *staticImportScope
	embedded    *xdm.Element
	namespace   string
	location    string
	base        string
	hasLocation bool
}

type schemaImportDocument struct {
	snapshot *document.Document
	base     string
	inline   bool
}

func (c *compiler) collectSchemaImport(elem *xdm.Element) error {
	namespace, hasNamespace := elem.GetAttribute(nameNamespace)

	namespace = strings.Trim(namespace, lexicon.XMLWhitespace)
	if hasNamespace && namespace == "" {
		return staticError(errCodeXTSE0220, "xsl:import-schema has an empty namespace")
	}

	location, hasLocation := elem.GetAttribute(nameSchemaLocation)
	location = strings.Trim(location, lexicon.XMLWhitespace)

	var embedded *xdm.Element

	for child := range xdm.Children(elem) {
		if node, ok := child.(*xdm.Element); ok {
			if embedded != nil || node.URI() != lexicon.NamespaceXSD || node.LocalName() != "schema" {
				return staticError(errCodeXTSE0010, "xsl:import-schema permits a single xs:schema child")
			}

			embedded = node
		} else if child.Type() == xdm.TextNode && strings.Trim(xdm.CharacterData(child), lexicon.XMLWhitespace) != "" {
			return staticError(errCodeXTSE0010, "xsl:import-schema does not allow character content")
		}
	}

	if embedded != nil && hasLocation {
		return staticError(errCodeXTSE0215, "xsl:import-schema cannot combine an embedded schema and schema-location")
	}

	base := stylesheetBaseURI(elem, c.baseURI, c.moduleRoot)

	if embedded != nil {
		target := strings.Trim(getAttr(embedded, "targetNamespace"), lexicon.XMLWhitespace)
		if hasNamespace && target != namespace {
			return staticError(errCodeXTSE0215, "xsl:import-schema namespace %q does not match schema target namespace %q", namespace, target)
		}

		namespace = target
		base = stylesheetBaseURI(embedded, c.baseURI, c.moduleRoot)
	}

	c.schemaImportDeclarations = append(c.schemaImportDeclarations, schemaImportDeclaration{
		scope: c.staticImportScope, namespace: namespace, location: location, base: base,
		embedded: embedded, hasLocation: hasLocation,
	})

	return nil
}

func (c *compiler) compileSchemaImports(ctx context.Context) error {
	precedence := make(map[string]int)
	byNamespace := make(map[string][]schemaImportDocument)

	var namespaces []string

	for _, declaration := range c.schemaImportDeclarations {
		precedence[declaration.namespace] = max(precedence[declaration.namespace], declaration.scope.schemaPrecedence)
	}

	for _, declaration := range c.schemaImportDeclarations {
		if err := xpath.Charge(ctx, 1); err != nil {
			return err
		}

		namespace := declaration.namespace
		if declaration.scope.schemaPrecedence != precedence[namespace] {
			continue
		}

		input, err := c.loadSchemaImport(ctx, declaration)
		if err != nil {
			return err
		}

		if input.snapshot == nil {
			continue
		}

		if _, present := byNamespace[namespace]; !present {
			namespaces = append(namespaces, namespace)
		}

		byNamespace[namespace] = append(byNamespace[namespace], input)
	}

	for _, namespace := range namespaces {
		inputs := byNamespace[namespace]

		schema, err := c.compileSchemaNamespace(ctx, namespace, inputs)
		if err != nil {
			return schemaImportError(ctx, err)
		}

		c.installSchemaImport(namespace, schema)
	}

	return nil
}

func (c *compiler) loadSchemaImport(ctx context.Context, declaration schemaImportDeclaration) (schemaImportDocument, error) {
	namespace, location := declaration.namespace, declaration.location
	embedded, hasLocation := declaration.embedded, declaration.hasLocation

	if namespace == xpath.NSFn {
		schema, err := schematypes.FunctionsSchema()
		if err != nil {
			return schemaImportDocument{}, err
		}

		c.installSchemaImport(namespace, schema)

		return schemaImportDocument{}, nil
	}

	if namespace == lexicon.NamespaceXML && embedded == nil && !hasLocation && !c.stylesheet.schema.HasNamespace(namespace) {
		schema, err := builtinXMLNamespace()
		if err != nil {
			return schemaImportDocument{}, err
		}

		c.installSchemaImport(namespace, schema)

		return schemaImportDocument{}, nil
	}

	var (
		input schemaImportDocument
		err   error
	)

	switch {
	case embedded != nil:
		input.inline, input.base = true, declaration.base
		input.snapshot, err = c.extractEmbeddedSchema(ctx, embedded)
	case hasLocation:
		if _, _, fragment := strings.Cut(location, "#"); fragment {
			return schemaImportDocument{}, staticError(errCodeXTSE0220, "xsl:import-schema schema-location contains a fragment")
		}

		location, err = resolveModuleURI(location, declaration.base)
		if err == nil {
			input.base = location
			input.snapshot, err = c.loadSchemaDocument(ctx, location)
		}
	default:
		// A namespace-only declaration imports the components explicitly supplied
		// by the host. A missing namespace may have no components to import.
		c.installSchemaImport(namespace, c.stylesheet.schema)
		return schemaImportDocument{}, nil
	}

	if err != nil {
		// A schema location is a hint. An application-supplied schema can
		// provide the namespace when the indicated resource is unavailable.
		if hasLocation && c.stylesheet.schema.HasNamespace(namespace) && errors.Is(err, resource.ErrResource) && preserveControlFailure(ctx, err) == nil {
			c.installSchemaImport(namespace, c.stylesheet.schema)
			return schemaImportDocument{}, nil
		}

		return schemaImportDocument{}, schemaImportError(ctx, err)
	}

	root := input.snapshot.Root()
	if root.Name() != (document.Name{Space: lexicon.NamespaceXSD, Local: "schema"}) {
		return schemaImportDocument{}, staticError(errCodeXTSE0220, "xsl:import-schema requires an xs:schema document")
	}

	targetNamespace, _ := root.Attribute(document.Name{Local: "targetNamespace"})
	if strings.Trim(targetNamespace, lexicon.XMLWhitespace) != namespace {
		if embedded == nil && c.stylesheet.schema.HasNamespace(namespace) {
			c.installSchemaImport(namespace, c.stylesheet.schema)
			return schemaImportDocument{}, nil
		}

		return schemaImportDocument{}, staticError(errCodeXTSE0220, "xsl:import-schema namespace %q does not match schema target namespace %q", namespace, targetNamespace)
	}

	return input, nil
}

func schemaImportError(ctx context.Context, err error) error {
	if failure := preserveControlFailure(ctx, err); failure != nil {
		return failure
	}

	if errors.Is(err, xsd.ErrLimit) || errors.Is(err, document.ErrLimit) {
		return errors.Join(ErrResourceTooLarge, err)
	}

	return staticErrorCause(errCodeXTSE0220, err, "cannot import XML Schema: %v", err)
}

// Compose all schemas of equal precedence in a namespace via xs:include.
// The backend otherwise treats a repeated xs:import as an alternative
// location and skips it, even when both XSLT declarations must apply.
func (c *compiler) compileSchemaNamespace(ctx context.Context, namespace string, inputs []schemaImportDocument) (*xsd.Schema, error) {
	if len(inputs) == 1 {
		input := inputs[0]
		return xsd.Compile(ctx, input.snapshot, c.schemaCompileOptions(ctx, input.base))
	}

	const syntheticBase = "xmlsec-internal://schema/"

	var source bytes.Buffer
	source.WriteString(`<x:schema xmlns:x="` + lexicon.NamespaceXSD + `"`)

	if namespace != "" {
		source.WriteString(` targetNamespace="`)

		if err := xml.EscapeText(&source, []byte(namespace)); err != nil {
			return nil, err
		}

		source.WriteByte('"')
	}

	source.WriteByte('>')

	options := c.schemaCompileOptions(ctx, syntheticBase+"namespace.xsd")
	documents := make(map[string]*document.Document)

	for i, input := range inputs {
		location := schemaCompileBase(input.base)
		if input.inline || location == "" {
			base, _ := url.Parse(location)
			if location == "" {
				base, _ = url.Parse(syntheticBase)
			}

			path := fmt.Sprintf(".xmlsec-inline-%d.xsd", i)
			location = base.ResolveReference(&url.URL{Path: path}).String()
		}

		if _, present := documents[location]; present {
			continue
		}

		documents[location] = input.snapshot

		source.WriteString(`<x:include schemaLocation="`)

		if err := xml.EscapeText(&source, []byte(location)); err != nil {
			return nil, err
		}

		source.WriteString(`"/>`)
	}

	source.WriteString(`</x:schema>`)

	root, err := document.ParseReader(ctx, &source, options.XMLLimits)
	if err != nil {
		return nil, err
	}

	options.Resolver = resource.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
		if doc := documents[uri]; doc != nil {
			var content bytes.Buffer
			if _, err := doc.WriteXML(ctx, &content, options.XMLLimits.MaxBytes); err != nil {
				return nil, err
			}

			return io.NopCloser(&content), nil
		}

		if c.resolver == nil || strings.HasPrefix(uri, syntheticBase) {
			return nil, resource.ErrPolicy
		}

		return c.resolver.Resolve(ctx, uri)
	})

	return xsd.Compile(ctx, root, options)
}

func (c *compiler) installSchemaImport(namespace string, schema *xsd.Schema) {
	c.stylesheet.schemaImported = true

	if schema == nil {
		return
	}

	c.stylesheet.schemaImports.add(namespace, schema)
}

func (c *compiler) extractEmbeddedSchema(ctx context.Context, schema *xdm.Element) (*document.Document, error) {
	ref, ok := schema.Reference().Element()
	if !ok {
		return nil, document.ErrMalformed
	}

	_, node := tree.Unwrap(ref)

	if err := xpath.ChargeTree(ctx, schema); err != nil {
		return nil, err
	}

	draft := tree.FromNodes([]*tree.Node{tree.ExtractSubtree(node)}, c.schemaParseOptions().Limits)

	return tree.Clone(ctx, draft)
}

func (c *compiler) loadSchemaDocument(ctx context.Context, location string) (*document.Document, error) {
	if c.resolver == nil {
		return nil, errors.New("no URI resolver configured for external schema")
	}

	reader, err := c.resolver.Resolve(ctx, location)
	if err != nil {
		return nil, closeFailedResolution(reader, err)
	}
	// Schemas are parsed with DTD processing disabled even if the caller
	// enabled DTDs for stylesheet modules and instance documents.
	opts := c.schemaParseOptions()

	doc, err := parseXMLResource(ctx, &opts, reader, location, c.maxResourceBytes)
	if err != nil {
		return nil, err
	}

	return doc.Snapshot(), nil
}

func (c *compiler) schemaParseOptions() xdm.ParseOptions {
	var options xdm.ParseOptions
	if c.parseOptions != nil {
		options.Limits = c.parseOptions.Limits
		options.AllowSingleByteEncodings = c.parseOptions.AllowSingleByteEncodings
	}

	return options.WithByteLimit(resolveResourceLimit(c.maxResourceBytes))
}

func (c *compiler) schemaCompileOptions(ctx context.Context, base string) xsd.CompileOptions {
	options := xsd.CompileOptions{BaseURI: schemaCompileBase(base), Resolver: c.resolver, XMLLimits: c.schemaParseOptions().Limits}
	if xpath.XMLSchemaVersion(ctx) != xmlSchemaProfile10 {
		options.Version = xsd.Version11
	}

	return options
}

func schemaCompileBase(base string) string {
	if uripath.IsAbsolutePath(base) {
		base = uripath.FileURIFromPath(base)
	}

	u, err := url.Parse(base)
	if err != nil || !u.IsAbs() || u.Opaque != "" {
		return ""
	}

	u.Fragment, u.RawFragment = "", ""

	return u.String()
}

func (s schemaImportSet) AnonymousElementType(local, ns string) bool {
	name := document.Name{Space: ns, Local: local}
	return s.forElement(name).AnonymousElementType(name)
}
