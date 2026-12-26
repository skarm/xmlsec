package tree

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/normalization"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

var errDTDPresent = errors.New("XML DOCTYPE present")

// DTDEntityResolver resolves a SYSTEM identifier against the entity containing
// its declaration. It returns both the authorized stream and its absolute URI.
// No filesystem or network fallback is supplied by the XML parser.
type DTDEntityResolver func(context.Context, string, string) (io.ReadCloser, string, error)

type dtdEntity struct {
	value           string
	systemID        string
	publicID        string
	notation        string
	base            string
	external        bool
	declaredOutside bool
}

type dtdAttribute struct {
	name       string
	kind       string
	value      string
	hasDefault bool
}

type dtdLoaded struct {
	text string
	base string
}

type dtdState struct {
	ctx                 context.Context
	options             ParseOptions
	entities            map[string]dtdEntity
	parameters          map[string]dtdEntity
	attributes          map[string]map[string]dtdAttribute
	elementOnly         map[string]bool
	defaults            map[string][]dtdAttribute
	active              map[string]struct{}
	work                int
	declarations        int
	inputBytes          int
	loaded              map[string]dtdLoaded
	info                DocumentType
	standalone          bool
	inDTD               bool
	hasPE, unreadPE     bool
	declared, mentioned map[string]bool
	references          map[string]bool
	xml11               bool
}

func newDTDState(ctx context.Context, options ParseOptions) *dtdState {
	return &dtdState{
		ctx:        ctx,
		options:    options,
		entities:   make(map[string]dtdEntity),
		parameters: make(map[string]dtdEntity),
		attributes: make(map[string]map[string]dtdAttribute),
		defaults:   make(map[string][]dtdAttribute),
		active:     make(map[string]struct{}),
		work:       options.Limits.MaxBytes,
		loaded:     make(map[string]dtdLoaded),
		info:       DocumentType{Notations: make(map[string]Notation)},
	}
}

func (d *dtdState) declare() error {
	d.declarations++
	if d.declarations > d.options.Limits.MaxNodes {
		return fmt.Errorf("%w: DTD declarations", ErrLimit)
	}

	return d.ctx.Err()
}

func (d *dtdState) charge(n int) error {
	if err := d.ctx.Err(); err != nil {
		return err
	}

	if n < 0 || n > d.work {
		return fmt.Errorf("%w: DTD expansion work", ErrLimit)
	}

	d.work -= n

	return nil
}

func (d *dtdState) enter(name string, size int) (func(), error) {
	if _, exists := d.active[name]; exists {
		return nil, fmt.Errorf("%w: recursive entity %q", ErrMalformed, name)
	}

	if len(d.active) >= d.options.Limits.MaxDepth {
		return nil, fmt.Errorf("%w: entity depth", ErrLimit)
	}

	if err := d.charge(size + 1); err != nil {
		return nil, err
	}

	d.active[name] = struct{}{}

	return func() { delete(d.active, name) }, nil
}

func (d *dtdState) load(entity dtdEntity) (string, string, error) {
	key := entity.base + "\x00" + entity.systemID
	if loaded, ok := d.loaded[key]; ok {
		return loaded.text, loaded.base, nil
	}

	if d.options.DTDResolver == nil {
		return "", "", fmt.Errorf("%w: external XML entity requires an explicit resolver", ErrUnsupported)
	}

	r, base, err := d.options.DTDResolver(d.ctx, entity.systemID, entity.base)
	if err != nil {
		if r != nil && !nilcheck.IsNil(r) {
			err = errors.Join(err, r.Close())
		}

		return "", "", err
	}

	if nilcheck.IsNil(r) {
		return "", "", fmt.Errorf("%w: nil external entity stream", ErrMalformed)
	}

	remaining := d.options.Limits.MaxBytes - d.inputBytes

	text, rawBytes, err := decodeDTDInput(d.ctx, r, d.options, remaining, true, d.xml11)
	if err = errors.Join(err, r.Close()); err != nil {
		return "", "", err
	}

	d.inputBytes += max(rawBytes, len(text))
	d.loaded[key] = dtdLoaded{text: text, base: base}

	return text, base, nil
}

// decodeDTDInput decodes one physical entity once. Internal replacement text
// never passes through this function, preserving CR created by character refs.
func decodeDTDInput(ctx context.Context, source io.Reader, options ParseOptions, maximum int, external, documentXML11 bool) (string, int, error) {
	input, err := newXMLInputMode(ctx, source, int64(maximum), maximum, false)
	if err != nil {
		return "", 0, err
	}

	p := readerParser(input, options.Limits)
	p.singleByteEncodings = options.AllowSingleByteEncodings

	p.allowXML11 = options.AllowXML11
	if !external {
		if err := p.transport(options.TransportEncoding); err != nil {
			return "", 0, err
		}
	}

	input.xml11 = documentXML11

	var result strings.Builder

	checked := false

	for {
		if err := ctx.Err(); err != nil {
			return "", 0, err
		}

		r, err := p.input.literalRune()
		if err != nil {
			if err == io.EOF { //nolint:errorlint // Preserve resource failures joined with EOF.
				break
			}

			return "", 0, err
		}

		result.WriteRune(r)

		if !checked {
			checked, err = checkDTDInputPrefix(&p, &result, external, documentXML11)
			if err != nil {
				return "", 0, err
			}
		}
	}

	if p.encoding.name != nameUTF8 && !p.encoding.bom && !p.seenDecl {
		return "", 0, fmt.Errorf("%w: missing encoding declaration", ErrMalformed)
	}

	text := result.String()

	if options.CanonicalOctets && input.charmap != nil {
		var normalized strings.Builder

		if err := normalization.NFC.Each(ctx, text, func(segment string) error {
			if len(segment) > maximum-normalized.Len() {
				return ErrLimit
			}

			normalized.WriteString(segment)

			return nil
		}); err != nil {
			return "", 0, err
		}

		text = normalized.String()
	}

	return normalizeDTDLineEndings(text, input.xml11), int(input.source.ReadBytes), nil
}

func checkDTDInputPrefix(p *documentParser, result *strings.Builder, external, documentXML11 bool) (bool, error) {
	prefix := result.String()
	// An XML declaration needs "<?xml" and a separating space. A shorter
	// ordinary PI, such as "<?A?>", cannot be sliced as a declaration.
	if len(prefix) < 6 {
		return false, nil
	}

	if !strings.HasPrefix(prefix, "<?xml") || !spaceByte(prefix[5]) {
		return true, nil
	}

	if !strings.HasSuffix(prefix, "?>") {
		return false, nil
	}

	if err := processDTDDeclaration(p, prefix, external, documentXML11); err != nil {
		return false, err
	}

	if external {
		// A validated TextDecl is not part of replacement text.
		result.Reset()

		p.input.xml11 = documentXML11
	}

	p.seenDecl = true

	return true, nil
}

func normalizeDTDLineEndings(text string, xml11 bool) string {
	if xml11 && strings.ContainsAny(text, "\u0085\u2028") {
		return strings.NewReplacer("\r\n", "\n", "\r\u0085", "\n", "\u0085", "\n", "\u2028", "\n", "\r", "\n").Replace(text)
	}

	if !strings.ContainsRune(text, '\r') {
		return text
	}

	return strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text)
}

func dtdDocumentXML11(text string, allowed bool) (bool, error) {
	if !allowed || len(text) < 6 || !strings.HasPrefix(text, "<?xml") || !spaceByte(text[5]) {
		return false, nil
	}

	end := strings.Index(text, "?>")
	if end < 0 {
		return false, fmt.Errorf("%w: unterminated XML declaration", ErrMalformed)
	}

	_, xml11, err := validateDocumentDeclaration([]byte(text[5:end]), true)

	return xml11, err
}

// parseDTDText validates and expands the complete internal subset before the
// ordinary namespace-aware parser sees the resulting XML. Both the original
// characters and expanded lexical output have independent MaxBytes bounds.
func (o ParseOptions) parseDTDText(ctx context.Context, text string, rawBytes int) (*Document, error) {
	if ctx == nil {
		return nil, ErrMalformed
	}

	if err := o.Limits.Validate(); err != nil {
		return nil, err
	}

	inputBytes := max(len(text), rawBytes)
	if inputBytes > o.Limits.MaxBytes {
		return nil, ErrLimit
	}

	text = strings.TrimPrefix(text, "\uFEFF")

	// Never let the DTD compatibility mode silently process declared XML 1.1
	// octets using XML 1.0 line-end rules when computing canonical bytes.
	xml11, err := dtdDocumentXML11(text, o.AllowXML11 || o.CanonicalOctets)
	if err != nil {
		return nil, err
	}

	if xml11 && !o.AllowXML11 {
		return nil, fmt.Errorf("%w: XML 1.1 canonicalization input", ErrUnsupported)
	}

	if err := validateXMLLiteralCharacters([]byte(text), xml11); err != nil {
		return nil, err
	}

	state := newDTDState(ctx, o)

	state.inputBytes = inputBytes
	if err := state.checkNormalization(text); err != nil {
		return nil, err
	}

	state.xml11 = xml11

	output := dtdOutput{maximum: o.Limits.MaxBytes, maximumNodes: o.Limits.MaxNodes, xml11: xml11}
	if err := state.content(normalizeDTDLineEndings(text, xml11), o.BaseURI, &output, true); err != nil {
		return nil, err
	}

	doc, err := o.parseReader(ctx, strings.NewReader(output.String()), true)
	if err != nil {
		return nil, err
	}

	metadata := dtdMetadata{doc: doc, state: state, output: &output}
	for _, child := range doc.children {
		if err := metadata.visit(child); err != nil {
			return nil, err
		}
	}

	doc.unparsedEntities = make(map[string]UnparsedEntity)

	for name, entity := range state.entities {
		if entity.notation != "" {
			doc.unparsedEntities[name] = UnparsedEntity{SystemID: entity.systemID, PublicID: entity.publicID, BaseURI: entity.base, Notation: entity.notation}
		}
	}

	if state.info.Name != "" {
		state.info.UnparsedEntities = doc.unparsedEntities
		doc.dtdInfo = &state.info
	}

	doc.inputBytes = state.inputBytes

	return doc, nil
}

func (o ParseOptions) parseDTDReader(ctx context.Context, source io.Reader) (*Document, error) {
	replay, present, err := o.ProbeDTD(ctx, source)
	if err != nil {
		return nil, err
	}

	if !present && !o.CanonicalOctets && o.DTDReport == nil {
		parser, err := o.newDocumentReader(ctx, replay, false)
		if err != nil {
			return nil, err
		}

		parser.compatibleVersions = true

		return finishXMLParse(ctx, &parser)
	}

	text, rawBytes, err := decodeDTDInput(ctx, replay, o, o.Limits.MaxBytes, false, false)
	if err != nil {
		return nil, err
	}

	if strings.HasPrefix(text, "\uFEFF") {
		return nil, ErrMalformed
	}

	return o.parseDTDText(ctx, text, rawBytes)
}

// ProbeDTD identifies a DOCTYPE without reading the whole source. The returned
// reader replays the bounded prolog and any prefetched bytes and errors.
func (o ParseOptions) ProbeDTD(ctx context.Context, source io.Reader) (io.Reader, bool, error) {
	if nilcheck.IsNil(source) {
		return nil, false, ErrMalformed
	}

	captured := dtdProbeReader{source: source}

	probe, err := o.newDocumentReader(ctx, &captured, false)
	if err != nil {
		return nil, false, err
	}

	probe.input.dtdProbe, probe.stopAtRoot, probe.compatibleVersions = true, true, true

	_, probeErr := probe.parse(ctx)
	if probeErr != nil && !errors.Is(probeErr, errDTDPresent) {
		return nil, false, probeErr
	}

	captured.replay = true

	return io.MultiReader(bytes.NewReader(captured.prefix.Bytes()), &captured), errors.Is(probeErr, errDTDPresent), nil
}

type dtdOutput struct {
	strings.Builder
	maximum      int
	maximumNodes int
	fixes        []dtdTextFix
	bases        []string
	xml11        bool
}

func (b *dtdOutput) nodeBudget() error {
	if len(b.bases)+len(b.fixes) >= b.maximumNodes {
		return fmt.Errorf("%w: expanded XML nodes", ErrLimit)
	}

	return nil
}

func (b *dtdOutput) write(text string) error {
	if len(text) > b.maximum-b.Len() {
		return fmt.Errorf("%w: expanded XML bytes", ErrLimit)
	}

	_, _ = b.WriteString(text)

	return nil
}

func (b *dtdOutput) attribute(name, value string) error {
	if err := b.write(" " + name + `="`); err != nil {
		return err
	}

	if err := b.writeEscaped(value, true); err != nil {
		return err
	}

	return b.write(`"`)
}

// Expand one bounded lexical chunk directly, rather than allocating an escaped
// string before checking the expanded-output byte limit.
func (b *dtdOutput) writeEscaped(text string, attribute bool) error {
	start := 0

	for at, r := range text {
		replacement := ""

		switch r {
		case '&':
			replacement = lexicon.EscapeAmpersand
		case '<':
			replacement = lexicon.EscapeLessThan
		case '>':
			if !attribute {
				replacement = lexicon.EscapeGreaterThan
			}
		case '"':
			if attribute {
				replacement = lexicon.EscapeQuote
			}
		case '\r':
			replacement = "&#13;"
		case '\n':
			if attribute {
				replacement = "&#10;"
			}
		case '\t':
			if attribute {
				replacement = "&#9;"
			}
		default:
			if b.xml11 && xmlchar.IsXML11SerializeAsCharRef(r) {
				replacement = "&#" + strconv.Itoa(int(r)) + ";"
			}
		}

		if replacement == "" {
			continue
		}

		if err := b.write(text[start:at]); err != nil {
			return err
		}

		if err := b.write(replacement); err != nil {
			return err
		}

		start = at + utf8.RuneLen(r)
	}

	return b.write(text[start:])
}

func dtdReference(text string) (name string, rest string, err error) {
	before, after, ok := strings.Cut(text, ";")
	if !ok {
		return "", "", fmt.Errorf("%w: unterminated entity reference", ErrMalformed)
	}

	name = before
	if !xmlchar.IsValidNCName(name) {
		return "", "", fmt.Errorf("%w: entity name", ErrMalformed)
	}

	return name, after, nil
}

func dtdCharacterReference(text string, xml11 bool) (string, int, error) {
	end := strings.IndexByte(text, ';')
	if end < 0 {
		return "", 0, fmt.Errorf("%w: unterminated character reference", ErrMalformed)
	}

	lexical := []byte(text[:end+1])
	if err := validateCharReferenceVersion(lexical, xml11); err != nil {
		return "", 0, err
	}

	value, err := tokenValue(lexical, false)

	return string(value), end + 1, err
}

func dtdPredefined(name string) (string, bool) {
	switch name {
	case entityAmp:
		return "&", true
	case entityLt:
		return "<", true
	case entityGt:
		return ">", true
	case entityApos:
		return "'", true
	case entityQuot:
		return `"`, true
	default:
		return "", false
	}
}

func dtdNameEnd(text string) int {
	at := 0
	for at < len(text) {
		r, n := utf8.DecodeRuneInString(text[at:])

		valid := r == ':' || xmlchar.IsNCNameChar(r)
		if at == 0 {
			valid = r == ':' || xmlchar.IsNCNameStartChar(r)
		}

		if !valid {
			break
		}

		at += n
	}

	return at
}

// dtdDelimitedEnd finds the end of a leading comment or processing instruction.
func dtdDelimitedEnd(text string) (int, bool, error) {
	if strings.HasPrefix(text, dtdCommentOpen) {
		end := strings.Index(text[4:], "-->")
		if end < 0 || strings.Contains(text[4:4+end], "--") || strings.HasSuffix(text[4:4+end], "-") {
			return 0, true, fmt.Errorf("%w: comment", ErrMalformed)
		}

		return end + 7, true, nil
	}

	if strings.HasPrefix(text, dtdPIOpen) {
		end := strings.Index(text[2:], "?>")
		if end < 0 {
			return 0, true, ErrMalformed
		}

		return end + 4, true, nil
	}

	return 0, false, nil
}

// dtdMarkupEnd respects quotes, comments and processing instructions. The
// DOCTYPE scanner also tracks internal-subset brackets.
func dtdMarkupEnd(text string, doctype bool) (int, error) {
	if end, special, err := dtdDelimitedEnd(text); special {
		return end, err
	}

	if !doctype {
		return dtdTagEnd(text)
	}

	quote, brackets := byte(0), 0
	for at := 0; at < len(text); at++ {
		if quote != 0 {
			if text[at] == quote {
				quote = 0
			}

			continue
		}

		if end, special, err := dtdDelimitedEnd(text[at:]); special {
			if err != nil {
				return 0, err
			}

			at += end - 1

			continue
		}

		switch text[at] {
		case '\'', '"':
			quote = text[at]
		case '[':
			brackets++
		case ']':
			brackets--
		case '>':
			if brackets == 0 {
				return at + 1, nil
			}
		}
	}

	return 0, fmt.Errorf("%w: unterminated DOCTYPE", ErrMalformed)
}

func dtdTagEnd(text string) (int, error) {
	quote := byte(0)
	for at := 0; at < len(text); at++ {
		if quote != 0 {
			if text[at] == quote {
				quote = 0
			}

			continue
		}

		switch text[at] {
		case '\'', '"':
			quote = text[at]
		case '>':
			return at + 1, nil
		}
	}

	return 0, fmt.Errorf("%w: unterminated XML markup", ErrMalformed)
}

// Once replay starts, a prefetched terminal error is delivered after the
// captured bytes, even when the root start tag made the probe return early.
type dtdProbeReader struct {
	source   io.Reader
	prefix   bytes.Buffer
	terminal error
	replay   bool
}

func (r *dtdProbeReader) Read(dst []byte) (int, error) {
	if r.replay && r.terminal != nil {
		return 0, r.terminal
	}

	n, err := r.source.Read(dst)
	if n < 0 || n > len(dst) {
		return 0, errors.Join(io.ErrShortBuffer, err)
	}

	if !r.replay {
		r.prefix.Write(dst[:n])
		r.terminal = err
	}

	return n, err
}

func processDTDDeclaration(p *documentParser, prefix string, external, documentXML11 bool) error {
	raw := []byte(prefix[5 : len(prefix)-2])
	if external && !documentXML11 {
		attrs, e := declarationAttributes(raw)
		if e != nil {
			return e
		}

		if attrs[0].Name.Local == lexicon.DeclVersion && attrs[0].Value == lexicon.XMLVersion11 {
			return fmt.Errorf("%w: XML 1.1 external entity", ErrMalformed)
		}
	}

	declaration, err := normalizeDTDVersion(raw, p.allowXML11)
	if err != nil {
		return err
	}

	if external {
		attrs, err := declarationAttributes(declaration)
		if err != nil {
			return err
		}

		if attrs[0].Name != (xml.Name{Local: lexicon.DeclVersion}) {
			declaration = append([]byte(` version="1.0" `), declaration...)
		}

		if _, _, err := parseTextDeclaration("<?xml"+string(declaration)+"?>", p.allowXML11); err != nil {
			return err
		}
	}

	if err := p.declaration(declaration); err != nil {
		return err
	}

	return nil
}

// XML 1.0 Fifth Edition [26] accepts VersionNum 1.x. The expanded document
// is processed as XML 1.0 in the compatibility profile. The XML 1.1-enabled
// profile instead interprets the exact declared version.
func normalizeDTDVersion(declaration []byte, allowXML11 bool) ([]byte, error) {
	attrs, err := declarationAttributes(declaration)
	if err != nil {
		return nil, err
	}

	if attrs[0].Name.Local != lexicon.DeclVersion || attrs[0].Name.Space != "" {
		return declaration, nil
	}

	version := attrs[0].Value
	if !strings.HasPrefix(version, "1.") || len(version) < 3 {
		return nil, fmt.Errorf("%w: XML 1.x is required", ErrUnsupported)
	}

	for _, c := range version[2:] {
		if c < '0' || c > '9' {
			return nil, fmt.Errorf("%w: XML VersionNum", ErrMalformed)
		}
	}

	if allowXML11 {
		return declaration, nil
	}

	return bytes.Replace(declaration, []byte(version), []byte(lexicon.XMLVersion10), 1), nil
}

type dtdMetadata struct {
	doc       *Document
	state     *dtdState
	output    *dtdOutput
	baseIndex int
	fixIndex  int
}

func (m *dtdMetadata) visit(node *Node) error {
	if err := m.state.ctx.Err(); err != nil {
		return err
	}

	switch node.Kind {
	case ElementNode:
		if err := m.visitElement(node); err != nil {
			return err
		}
	case CommentNode, PINode:
		if m.fixIndex >= len(m.output.fixes) || m.output.fixes[m.fixIndex].kind != node.Kind {
			return ErrMalformed
		}

		node.Data = strings.Clone(m.output.fixes[m.fixIndex].value)
		SetNodeBase(m.doc, node, m.output.fixes[m.fixIndex].base)
		m.fixIndex++
	}

	for _, child := range node.Children {
		if err := m.visit(child); err != nil {
			return err
		}
	}

	return nil
}

func (m *dtdMetadata) visitElement(node *Node) error {
	if m.baseIndex >= len(m.output.bases) {
		return ErrMalformed
	}

	if base := m.output.bases[m.baseIndex]; base != "" {
		if m.doc.nodeBases == nil {
			m.doc.nodeBases = make(map[*Node]string)
		}

		m.doc.nodeBases[node] = base
	}

	m.baseIndex++

	name := dtdElementName(node)
	if m.state.elementOnly[name] {
		stripElementOnlyWhitespace(node)
	}

	for i := range node.Attrs {
		attribute := &node.Attrs[i]

		attrName := attribute.Name.Local
		if attribute.Prefix != "" {
			attrName = attribute.Prefix + ":" + attrName
		}

		if declaration, ok := m.state.attributes[name][attrName]; ok {
			kind := DTDNoType
			switch declaration.kind {
			case lexicon.TypeID:
				kind = DTDID
			case lexicon.TypeIDREF:
				kind = DTDIDRef
			case lexicon.TypeIDREFS:
				kind = DTDIDRefs
			}

			SetAttributeDTDType(m.doc, node, attribute.Name, kind)
		}
	}

	return nil
}

func dtdElementName(node *Node) string {
	name := node.Name.Local
	if node.Prefix != "" {
		name = node.Prefix + ":" + name
	}

	return name
}

func stripElementOnlyWhitespace(node *Node) {
	// XDM construction discards whitespace classified by the DTD as
	// element-content whitespace, independent of XSLT strip rules.
	node.Children = slices.DeleteFunc(node.Children, func(child *Node) bool {
		return child.Kind == TextNode && strings.IndexFunc(child.Data, func(r rune) bool {
			return !xmlchar.IsSpace(r)
		}) < 0
	})
}
