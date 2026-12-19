package tree

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

const (
	dtdSystem              = "SYSTEM"
	dtdPublic              = "PUBLIC"
	dtdNData               = "NDATA"
	dtdInclude             = "INCLUDE"
	dtdIgnore              = "IGNORE"
	dtdRequired            = "#REQUIRED"
	dtdImplied             = "#IMPLIED"
	dtdFixed               = "#FIXED"
	dtdPCDATA              = "#PCDATA"
	dtdEmpty               = "EMPTY"
	dtdAny                 = "ANY"
	dtdEntityOpen          = "<!ENTITY"
	dtdAttlistOpen         = "<!ATTLIST"
	dtdElementOpen         = "<!ELEMENT"
	dtdNotationOpen        = "<!NOTATION"
	dtdConditionalOpen     = "<!["
	dtdConditionalClose    = "]]>"
	dtdCommentOpen         = "<!--"
	dtdPIOpen              = "<?"
	dtdPublicIDPunctuation = "-'()+,./:=?;!*#@$_%"
)

type dtdFrame struct {
	text     string
	base     string
	at       int
	external bool
	release  func()
}

type dtdScanner struct {
	state            *dtdState
	frames           []dtdFrame
	err              error
	conditionalDepth int
	inDeclaration    bool
	parameterOrigin  bool
}

func (s *dtdScanner) raw() string {
	for len(s.frames) > 0 {
		frame := &s.frames[len(s.frames)-1]

		if frame.at < len(frame.text) {
			return frame.text[frame.at:]
		}

		if frame.release != nil {
			frame.release()
		}

		s.frames = s.frames[:len(s.frames)-1]
	}

	return ""
}

func (s *dtdScanner) fail(message string) {
	if s.err == nil {
		s.err = fmt.Errorf("%w: DTD %s", ErrMalformed, message)
	}
}

func (s *dtdScanner) external() bool {
	s.raw()
	return len(s.frames) > 0 && s.frames[len(s.frames)-1].external
}

func (s *dtdScanner) base() string {
	s.raw()

	if len(s.frames) == 0 {
		return ""
	}

	return s.frames[len(s.frames)-1].base
}

func (s *dtdScanner) advance(n int) {
	if n < 0 || len(s.frames) == 0 || n > len(s.raw()) {
		s.fail("token boundary")
		return
	}

	s.frames[len(s.frames)-1].at += n
}

func (s *dtdScanner) text() string {
	for s.err == nil {
		text := s.raw()

		if !strings.HasPrefix(text, "%") {
			return text
		}

		if s.inDeclaration && !s.external() {
			s.fail("parameter reference within internal markup declaration")
			return ""
		}

		name, rest, err := dtdReference(text[1:])
		if err != nil {
			s.err = err
			return ""
		}

		base, external := s.base(), s.external()
		s.advance(len(text) - len(rest))

		s.state.hasPE = true

		entity, ok := s.state.parameters[name]
		if !ok {
			s.fail("undeclared parameter entity")
			return ""
		}

		value := entity.value

		if entity.external {
			if s.state.options.SkipExternal && !s.inDeclaration {
				s.state.report("skipped-parameter", name)
				s.state.unreadPE = !s.state.standalone

				continue
			}

			value, base, err = s.state.load(entity)
			external = true

			if err != nil {
				s.err = err
				return ""
			}
		}

		release, err := s.state.enter("%"+name, len(value))
		if err != nil {
			s.err = err
			return ""
		}

		if !s.inDeclaration {
			// A PE used as DeclSep is a complete extSubsetDecl, not a
			// fragment that can open markup and finish it in its parent.
			err := s.includeParameterSubset(value, base, external)

			release()

			if err != nil {
				s.err = err
				return ""
			}

			continue
		}

		s.frames = append(s.frames, dtdFrame{text: " " + value + " ", base: base, external: external, release: release})
	}

	return ""
}

func (s *dtdScanner) includeParameterSubset(text, base string, external bool) error {
	child := s.state.scanner(text, base, external)
	defer child.close()

	child.parameterOrigin = true
	child.conditionalDepth = s.conditionalDepth

	return child.declarations("")
}

func (s *dtdScanner) take(token string) bool {
	if !strings.HasPrefix(s.text(), token) {
		return false
	}

	s.advance(len(token))

	return true
}

func (s *dtdScanner) require(token string) {
	if !s.take(token) {
		s.fail("expected " + token)
	}
}

func (s *dtdScanner) space(required bool) {
	count := 0

	for {
		text := s.text()
		at := 0

		for at < len(text) && spaceByte(text[at]) {
			at++
		}

		if at == 0 {
			break
		}

		count += at
		s.advance(at)
	}

	if required && count == 0 {
		s.fail("missing whitespace")
	}
}

func (s *dtdScanner) name() string {
	text := s.text()

	end := dtdNameEnd(text)
	if end == 0 {
		s.fail("expected XML name")

		return ""
	}

	s.advance(end)

	return strings.Clone(text[:end])
}

func (s *dtdScanner) qualifiedName() string {
	name := s.name()
	if !xmlchar.IsValidQName(name) {
		s.fail("QName")
	}

	return name
}

func (s *dtdScanner) quoted() string {
	text := s.text()
	if len(text) == 0 || text[0] != '\'' && text[0] != '"' {
		s.fail("expected quoted literal")

		return ""
	}

	end := strings.IndexByte(text[1:], text[0])
	if end < 0 {
		s.fail("unterminated literal")

		return ""
	}

	value := strings.Clone(text[1 : end+1])
	s.advance(end + 2)

	return value
}

func (s *dtdScanner) close() {
	for _, frame := range s.frames {
		if frame.release != nil {
			frame.release()
		}
	}

	s.frames = nil
}

func (s *dtdScanner) systemLiteral() string {
	id := s.quoted()
	if strings.Contains(id, "#") {
		s.fail("fragment in system identifier")
	}

	return id
}

func (s *dtdScanner) externalID(publicOnly bool) (string, string) {
	public := ""

	if s.take(dtdSystem) {
		s.space(true)
		return s.systemLiteral(), public
	}

	s.require(dtdPublic)
	s.space(true)
	public = s.quoted()

	for _, r := range public {
		if !(r == '\r' || r == '\n' || r == ' ' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(dtdPublicIDPunctuation, r)) {
			s.fail("public identifier character")
		}
	}

	public = xmlchar.CollapseSpace(public)
	before := s.text()
	s.space(false)

	if publicOnly && (s.text() == "" || s.text()[0] != '\'' && s.text()[0] != '"') {
		return "", public
	}

	if before == s.text() {
		s.fail("missing system identifier separator")
	}

	return s.systemLiteral(), public
}

func (s *dtdScanner) declarations(stop string) error {
	for s.err == nil {
		if err := s.state.ctx.Err(); err != nil {
			return err
		}

		s.space(false)

		text := s.text()
		if text == "" || stop != "" && strings.HasPrefix(text, stop) {
			return s.err
		}

		switch {
		case strings.HasPrefix(text, dtdCommentOpen):
			end, err := dtdMarkupEnd(text, false)
			if err != nil {
				return err
			}

			s.advance(end)
		case strings.HasPrefix(text, dtdPIOpen):
			if err := s.processingInstruction(text); err != nil {
				return err
			}
		case strings.HasPrefix(text, dtdConditionalOpen):
			if !s.external() {
				s.fail("conditional section in internal subset")
				break
			}

			if err := s.conditional(); err != nil {
				return err
			}
		default:
			if err := s.state.declare(); err != nil {
				return err
			}

			s.inDeclaration = true

			switch {
			case s.take(dtdEntityOpen):
				s.entity()
			case s.take(dtdAttlistOpen):
				s.attlist()
			case s.take(dtdElementOpen):
				s.element()
			case s.take(dtdNotationOpen):
				s.notation()
			default:
				s.fail("markup declaration")
			}

			s.inDeclaration = false
		}
	}

	return s.err
}

func (s *dtdScanner) processingInstruction(text string) error {
	end, err := dtdMarkupEnd(text, false)
	if err != nil {
		return err
	}

	body := text[2 : end-2]

	nameEnd := dtdNameEnd(body)
	if nameEnd == 0 || !xmlchar.IsValidNCName(body[:nameEnd]) || strings.EqualFold(body[:nameEnd], lexicon.PrefixXML) || nameEnd < len(body) && !spaceByte(body[nameEnd]) {
		s.fail("processing instruction")
	}

	if s.err == nil {
		if err := s.state.declare(); err != nil {
			return err
		}

		s.state.info.ProcessingInstructions = append(s.state.info.ProcessingInstructions, ProcessingInstruction{
			Target: body[:nameEnd], Data: strings.TrimLeft(body[nameEnd:], lexicon.XMLWhitespace), BaseURI: s.base(),
		})
	}

	s.advance(end)

	return s.err
}

func (s *dtdScanner) conditional() error {
	if s.conditionalDepth >= s.state.options.Limits.MaxDepth {
		return fmt.Errorf("%w: DTD conditional depth", ErrLimit)
	}

	s.conditionalDepth++
	defer func() { s.conditionalDepth-- }()

	s.inDeclaration = true
	s.require(dtdConditionalOpen)
	s.space(false)
	kind := s.name()
	s.space(false)
	s.require("[")
	s.inDeclaration = false

	if kind == dtdInclude {
		if err := s.declarations(dtdConditionalClose); err != nil {
			return err
		}

		s.require(dtdConditionalClose)

		return s.err
	}

	if kind != dtdIgnore {
		s.fail("conditional section keyword")
		return s.err
	}

	depth := s.conditionalDepth

	for depth >= s.conditionalDepth && s.err == nil {
		text := s.raw()
		if text == "" {
			s.fail("unterminated ignored section")
			break
		}

		if strings.HasPrefix(text, dtdConditionalOpen) {
			depth++

			s.advance(len(dtdConditionalOpen))
		} else if strings.HasPrefix(text, dtdConditionalClose) {
			depth--

			s.advance(len(dtdConditionalClose))
		} else {
			s.advance(1)
		}

		if depth > s.state.options.Limits.MaxDepth {
			return fmt.Errorf("%w: DTD conditional depth", ErrLimit)
		}

		if err := s.state.ctx.Err(); err != nil {
			return err
		}
	}

	return s.err
}

func (s *dtdScanner) rawSpace(required bool) {
	text := s.raw()
	at := 0

	for at < len(text) && spaceByte(text[at]) {
		at++
	}

	if required && at == 0 {
		s.fail("missing whitespace")
	}

	s.advance(at)
}

func (s *dtdScanner) entity() {
	s.rawSpace(true)

	parameter := false
	// A declaration's percent sign is followed by S, unlike a reference.
	if strings.HasPrefix(s.raw(), "%") {
		parameter = true

		s.advance(1)
		s.rawSpace(true)
	}

	name := s.name()
	if !xmlchar.IsValidNCName(name) {
		s.fail("entity NCName")
	}

	s.space(true)
	entity := dtdEntity{base: s.base(), declaredOutside: s.external() || s.parameterOrigin || len(s.frames) > 1}

	if strings.HasPrefix(s.text(), dtdSystem) || strings.HasPrefix(s.text(), dtdPublic) {
		entity.external = true
		entity.systemID, entity.publicID = s.externalID(false)
	} else {
		external := s.external()
		raw := s.quoted()

		value, err := s.state.entityValue(raw, external)
		if err != nil {
			s.err = err
			return
		}

		entity.value = value
	}

	before := s.text()
	s.space(false)
	separated := before != s.text()

	if !parameter && s.take(dtdNData) {
		if !separated {
			s.fail("NDATA separator")
		}

		if !entity.external {
			s.fail("NDATA on internal entity")
		}

		s.space(true)

		entity.notation = s.name()
		if !xmlchar.IsValidNCName(entity.notation) {
			s.fail("notation NCName")
		}

		s.space(false)
	}

	s.require(">")

	s.bindEntity(name, entity, parameter)
}

func (s *dtdScanner) bindEntity(name string, entity dtdEntity, parameter bool) {
	if wanted, predefined := dtdPredefined(name); predefined && !parameter {
		valid := !entity.external && entity.notation == ""

		if valid && strings.HasPrefix(entity.value, "&#") {
			value, n, err := dtdCharacterReference(entity.value, s.state.xml11)
			valid = err == nil && n == len(entity.value) && value == wanted
		} else {
			valid = valid && name != entityAmp && name != entityLt && entity.value == wanted
		}

		if !valid {
			s.fail("invalid predefined entity declaration")
		}
	}

	entities := s.state.entities

	if parameter {
		entities = s.state.parameters
	}

	if s.err != nil || s.state.unreadPE {
		return
	}

	if _, exists := entities[name]; exists {
		s.state.report("duplicate-entity", name)
	} else {
		entities[name] = entity
	}
}

func (s *dtdScanner) attlist() {
	s.space(true)

	element := s.qualifiedName()
	s.state.mention(element)

	for s.err == nil {
		before := s.text()
		s.space(false)

		if s.take(">") {
			return
		}

		if before == s.text() {
			s.fail("attribute declaration separator")
			return
		}

		attribute := s.attributeDeclaration()
		if s.err != nil {
			return
		}

		if s.state.unreadPE {
			continue
		}

		existing := s.state.attributes[element]
		if existing == nil {
			existing = make(map[string]dtdAttribute)
			s.state.attributes[element] = existing
		}

		if _, duplicate := existing[attribute.name]; duplicate {
			s.state.report("duplicate-attribute", attribute.name)
		} else {
			existing[attribute.name] = attribute
			if attribute.hasDefault {
				s.state.defaults[element] = append(s.state.defaults[element], attribute)
			}
		}
	}
}

func (s *dtdScanner) attributeDeclaration() dtdAttribute {
	var attribute dtdAttribute

	if err := s.state.declare(); err != nil {
		s.err = err
		return attribute
	}

	attribute.name = s.name()
	if !xmlchar.IsValidQName(attribute.name) {
		s.fail("attribute QName")
	}

	s.space(true)

	if strings.HasPrefix(s.text(), "(") {
		attribute.kind = lexicon.TypeNMToken

		s.enumeration(false)
	} else {
		attribute.kind = s.name()

		switch attribute.kind {
		case dtdCDATA, lexicon.TypeID, lexicon.TypeIDREF, lexicon.TypeIDREFS, lexicon.TypeENTITY, lexicon.TypeENTITIES, lexicon.TypeNMToken, lexicon.TypeNMTokens:
		case lexicon.TypeNotation:
			s.space(true)
			s.enumeration(true)
		default:
			s.fail("attribute type")
		}
	}

	s.space(true)

	if !s.take(dtdRequired) && !s.take(dtdImplied) {
		if s.take(dtdFixed) {
			s.space(true)
		}

		attribute.hasDefault = true

		value, err := s.state.attributeValue(s.quoted())
		if err != nil {
			s.err = err
			return attribute
		}

		if attribute.kind != dtdCDATA {
			value = collapseDTDSpace(value)
		}

		attribute.value = value
	}

	return attribute
}

func (s *dtdScanner) enumeration(notation bool) {
	s.require("(")
	s.space(false)

	for s.err == nil {
		text := s.text()
		end := 0

		for end < len(text) {
			r, n := utf8.DecodeRuneInString(text[end:])
			if r != ':' && !xmlchar.IsNCNameChar(r) {
				break
			}

			end += n
		}

		if end == 0 || notation && !xmlchar.IsValidNCName(text[:end]) {
			s.fail("enumeration token")
			return
		}

		s.advance(end)
		s.space(false)

		if s.take(")") {
			return
		}

		s.require("|")
		s.space(false)
	}
}

func (s *dtdScanner) notation() {
	base := s.base()
	s.space(true)

	name := s.name()
	if !xmlchar.IsValidNCName(name) {
		s.fail("notation NCName")
	}

	s.space(true)
	system, public := s.externalID(true)
	s.space(false)
	s.require(">")

	if s.err == nil {
		if _, exists := s.state.info.Notations[name]; !exists {
			s.state.info.Notations[name] = Notation{SystemID: system, PublicID: public, BaseURI: base}
		}
	}
}

func (s *dtdScanner) element() {
	s.space(true)

	name := s.qualifiedName()
	if s.state.options.DTDReport != nil {
		if s.state.declared == nil {
			s.state.declared = map[string]bool{}
		}

		s.state.declared[name] = true
	}

	s.space(true)

	elementOnly := false

	if strings.HasPrefix(s.text(), "(") {
		s.require("(")
		s.space(false)

		if s.take(dtdPCDATA) {
			count := 0

			s.space(false)

			for s.take("|") {
				s.space(false)
				s.state.mention(s.qualifiedName())

				count++

				s.space(false)
			}

			s.require(")")

			star := s.take("*")
			if count > 0 && !star {
				s.fail("mixed content repetition")
			}
		} else {
			elementOnly = true

			s.group(1)
			s.quantifier()
		}
	} else if kind := s.name(); kind != dtdEmpty && kind != dtdAny {
		s.fail("element content model")
	}

	s.space(false)
	s.require(">")

	if s.err == nil && s.state.options.StripDTDElementWhitespace {
		if s.state.elementOnly == nil {
			s.state.elementOnly = make(map[string]bool)
		}

		if _, declared := s.state.elementOnly[name]; declared {
			// A multiply declared element has no unambiguous Infoset
			// element-content-whitespace classification.
			elementOnly = false
		}

		s.state.elementOnly[name] = elementOnly
	}
}

func (s *dtdScanner) quantifier() {
	if !s.take("?") && !s.take("*") {
		s.take("+")
	}
}

// group starts just after '(', and consumes the matching ')'.
func (s *dtdScanner) group(depth int) {
	if depth > s.state.options.Limits.MaxDepth {
		s.err = fmt.Errorf("%w: content model depth", ErrLimit)
		return
	}

	s.cp(depth)
	s.space(false)

	separator := ""

	for s.err == nil {
		if s.take(")") {
			return
		}

		if separator == "" {
			if s.take("|") {
				separator = "|"
			} else {
				s.require(",")

				separator = ","
			}
		} else {
			s.require(separator)
		}

		s.space(false)
		s.cp(depth)
		s.space(false)
	}
}

func (s *dtdScanner) cp(depth int) {
	if s.take("(") {
		s.space(false)
		s.group(depth + 1)
	} else {
		s.state.mention(s.qualifiedName())
	}

	s.quantifier()
}

func (d *dtdState) scanner(text, base string, external bool) *dtdScanner {
	return &dtdScanner{state: d, frames: []dtdFrame{{text: text, base: base, external: external}}}
}

func (d *dtdState) doctype(text, base string) error {
	d.inDTD = true
	defer func() { d.inDTD = false }()

	s := d.scanner(text, base, false)
	defer s.close()

	s.require(dtdDoctypeOpen)
	s.space(true)
	d.info.Name = s.qualifiedName()
	s.space(false)

	entity := dtdEntity{base: base}

	if strings.HasPrefix(s.text(), dtdSystem) || strings.HasPrefix(s.text(), dtdPublic) {
		entity.systemID, entity.publicID = s.externalID(false)
		entity.external = true
		d.info.SystemID, d.info.PublicID = entity.systemID, entity.publicID

		s.space(false)
	}

	if s.take("[") {
		if err := s.declarations("]"); err != nil {
			return err
		}

		s.require("]")
		s.rawSpace(false)
	}

	// PE references belong only to intSubset/extSubsetDecl. In particular,
	// whitespace after ']' must not expand a declared parameter entity.
	if !strings.HasPrefix(s.raw(), ">") {
		s.fail("expected >")
	} else {
		s.advance(1)
	}

	if s.raw() != "" {
		s.fail("trailing DOCTYPE content")
	}

	if s.err != nil {
		return s.err
	}

	if entity.external && d.options.SkipExternal {
		d.report("skipped-subset", entity.systemID)
	} else if entity.external {
		text, base, err := d.load(entity)
		if err != nil {
			return err
		}

		external := d.scanner(text, base, true)
		defer external.close()

		if err := external.declarations(""); err != nil {
			return err
		}
	}

	return d.finishDeclarations()
}

func (d *dtdState) entityValue(text string, external bool) (string, error) {
	var output dtdOutput

	output.maximum = d.options.Limits.MaxBytes
	for text != "" {
		if err := d.ctx.Err(); err != nil {
			return "", err
		}

		at := strings.IndexAny(text, "&%")
		if at < 0 {
			at = len(text)
		}

		if err := output.write(text[:at]); err != nil {
			return "", err
		}

		text = text[at:]
		if text == "" {
			break
		}

		value, rest, err := d.entityValueReference(text, external)
		if err != nil {
			return "", err
		}

		if err := output.write(value); err != nil {
			return "", err
		}

		text = rest
	}

	return output.String(), nil
}

func (d *dtdState) entityValueReference(text string, external bool) (string, string, error) {
	if strings.HasPrefix(text, "&#") {
		value, n, err := dtdCharacterReference(text, d.xml11)
		return value, text[n:], err
	}

	marker := text[0]

	name, rest, err := dtdReference(text[1:])
	if err != nil {
		return "", "", err
	}

	if marker == '&' {
		if d.references == nil {
			d.references = map[string]bool{}
		}

		d.references[strings.Clone(name)] = true

		return text[:len(text)-len(rest)], rest, nil
	}

	if !external {
		return "", "", fmt.Errorf("%w: parameter entity in internal entity value", ErrMalformed)
	}

	value, err := d.parameterValue(name)

	return value, rest, err
}

func (d *dtdState) parameterValue(name string) (string, error) {
	entity, ok := d.parameters[name]
	if !ok {
		return "", fmt.Errorf("%w: undeclared parameter entity", ErrMalformed)
	}

	value := entity.value
	if entity.external {
		var err error

		value, _, err = d.load(entity)
		if err != nil {
			return "", err
		}
	}

	release, err := d.enter("%"+name, len(value))
	if err != nil {
		return "", err
	}
	defer release()

	return d.entityValue(value, true)
}
