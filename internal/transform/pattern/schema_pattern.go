// Derived from github.com/lestrrat-go/helium v0.12.0. Copyright (c) 2015 lestrrat.
// MIT License; see licenses/MIT-helium.txt at the repository root.

package pattern

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/skarm/xmlsec/internal/lexicon"
)

type regexSyntax uint8

const (
	xpathSyntax regexSyntax = iota
	schema10Syntax
	schema11Syntax
	schema11LegacyClasses
)

func (s regexSyntax) legacyClasses() bool {
	return s == schema10Syntax || s == schema11LegacyClasses
}

const (
	schemaPrivateUseBlockRange = `\x{E000}-\x{F8FF}`
	schemaSupplementaryRange   = `\x{10000}-\x{10FFFF}`
	matchAnyCharRange          = `\x{0}-\x{10FFFF}`
)

// XML Schema uses the full XML NameChar range, including U+0346.
const schemaNameCharRange = xmlNameStartCharRange + `\-.0-9\x{B7}\x{300}-\x{36F}\x{203F}-\x{2040}`

// The complements are computed once from the same edition-specific ranges as the positive classes.
//
//nolint:gochecknoglobals // Read-only Unicode data avoids rebuilding the complemented classes for each pattern.
var (
	schemaNameCharRangeNeg = mustComplementClassRanges(schemaNameCharRange)
	schema10NonDigitRange  = mustComplementClassRanges(xsd10UnicodeCategoryRanges["Nd"] + schemaSupplementaryRange)
)

// Schema facets share immutable programs process-wide, keyed by edition.
//
//nolint:gochecknoglobals // The bounded, mutex-protected cache shares immutable programs between schema compilations.
var schemaPatternCache = NewCache(1024, 0)

// CompileSchemaPattern checks the selected XML Schema grammar before using the
// shared matcher. The result matches the whole value, and source ^ and $ are literals.
func CompileSchemaPattern(source string, xsd11 bool) (*Program, error) {
	syntax := schema10Syntax
	if xsd11 {
		syntax = schema11Syntax
	}

	return compileSchemaPattern(source, syntax)
}

// CompileLegacyClassPattern uses the XSD 1.1 grammar with the XSD 1.0
// category, digit and historical block ranges. Keep cache entries separate
// because identical sources can compile to three different programs.
func CompileLegacyClassPattern(source string) (*Program, error) {
	return compileSchemaPattern(source, schema11LegacyClasses)
}

func compileSchemaPattern(source string, syntax regexSyntax) (*Program, error) {
	key := CacheKey{Source: source, SchemaVersion: int(syntax)}
	if cached, ok := schemaPatternCache.Load(key); ok {
		return cached, nil
	}

	if err := rejectPerlSpecific(source, syntax); err != nil {
		return nil, err
	}

	if err := validateRegex(source, false, syntax); err != nil {
		return nil, err
	}

	if err := rejectNonXSDConstructs(source); err != nil {
		return nil, err
	}

	if err := rejectNonXSDEscapes(source); err != nil {
		return nil, err
	}

	if syntax == schema10Syntax {
		if err := rejectXSD10CharClassRanges(source); err != nil {
			return nil, err
		}
	}

	translated, err := translateRegex(source, false, false, syntax)
	if err != nil {
		return nil, err
	}

	program, err := Compile("^(?:"+translated+")$", Options{})
	if err != nil {
		return nil, err
	}

	cached, _ := schemaPatternCache.LoadOrStore(key, program)

	return cached, nil
}

func translateSchemaProperty(name string, neg, inClass bool, syntax regexSyntax) (string, error) {
	if strings.HasPrefix(name, unicodeBlockPrefix) {
		block := name[len(unicodeBlockPrefix):]

		// XSD 1.1 G.4.2 [96] requires an ASCII block name. Only a
		// syntactically valid but unknown name gets the wildcard fallback.
		if syntax != schema10Syntax && !validSchemaBlockName(block) {
			return "", &regexError{Code: lexicon.ErrFORX0002, Message: "invalid Unicode block: " + name}
		}

		ranges, ok := schemaUnicodeBlock(block, syntax)

		if !ok {
			if syntax == schema10Syntax || block == "" {
				return "", &regexError{Code: lexicon.ErrFORX0002, Message: "unknown Unicode block: " + name}
			}
			// XSD 1.1 defines an unrecognized block as the full character space.
			// XSD 1.1 section G.4.2 gives both escape forms the same
			// interpretation for an unknown block, including inside a class.
			neg = false

			ranges = matchAnyCharRange
		}

		return schemaPropertyClass(ranges, neg, inClass)
	}

	if syntax.legacyClasses() {
		if ranges, ok := xsd10UnicodeCategoryRanges[name]; ok {
			return schemaPropertyClass(ranges, neg, inClass)
		}
	}

	if !isGoSupportedProperty(name) {
		return "", &regexError{Code: lexicon.ErrFORX0002, Message: "unknown Unicode property: " + name}
	}

	prefix := `\p`
	if neg {
		prefix = `\P`
	}

	return prefix + "{" + name + "}", nil
}

func schemaPropertyClass(ranges string, neg, inClass bool) (string, error) {
	if inClass {
		if neg {
			return complementClassRanges(ranges)
		}

		return ranges, nil
	}

	if neg {
		return "[^" + ranges + "]", nil
	}

	return "[" + ranges + "]", nil
}

// The XSD 1.0 grammar retains its historical, case-insensitive block vocabulary.
// Most ranges also occur in the shared Unicode table. The two supplementary
// private-use ranges exclude the final noncharacters in the legacy table.
//
//nolint:gochecknoglobals // The read-only index avoids rebuilding the legacy block table for each lookup.
var schemaUnicodeBlocks = newSchemaUnicodeBlocks()

func schemaUnicodeBlock(name string, syntax regexSyntax) (string, bool) {
	// XSD 1.1 §G.4.2.3 preserves case and hyphens in normalized
	// names. Only the 1.0 compatibility profile folds case.
	if syntax != schema10Syntax {
		if syntax == schema11LegacyClasses && name == "PrivateUse" {
			return schemaPrivateUseBlockRange, true
		}

		return lookupUnicodeBlockRange(name)
	}

	if strings.EqualFold(name, "PrivateUse") {
		return schemaPrivateUseBlockRange, true
	}

	lower := strings.ToLower(name)
	if ranges, ok := schemaUnicodeBlocks[lower]; ok && strings.EqualFold(name, lower) {
		return ranges, true
	}

	for block, ranges := range schemaUnicodeBlocks {
		if strings.EqualFold(name, block) {
			return ranges, true
		}
	}

	return "", false
}

func newSchemaUnicodeBlocks() map[string]string {
	blocks := map[string]string{
		"supplementaryprivateusearea-a": `\x{F0000}-\x{FFFFD}`,
		"supplementaryprivateusearea-b": `\x{100000}-\x{10FFFD}`,
	}
	for name := range strings.FieldsSeq(`
BasicLatin Latin-1Supplement LatinExtended-A LatinExtended-B IPAExtensions SpacingModifierLetters CombiningDiacriticalMarks
Greek GreekandCoptic Cyrillic CyrillicSupplement Armenian Hebrew Arabic
Syriac ArabicSupplement Thaana NKo Devanagari Bengali Gurmukhi
Gujarati Oriya Tamil Telugu Kannada Malayalam Sinhala
Thai Lao Tibetan Myanmar Georgian HangulJamo Ethiopic
EthiopicSupplement Cherokee UnifiedCanadianAboriginalSyllabics Ogham Runic Tagalog Hanunoo
Buhid Tagbanwa Khmer Mongolian Limbu TaiLe NewTaiLue
KhmerSymbols Buginese PhoneticExtensions PhoneticExtensionsSupplement CombiningDiacriticalMarksSupplement LatinExtendedAdditional GreekExtended
GeneralPunctuation SuperscriptsandSubscripts CurrencySymbols CombiningDiacriticalMarksforSymbols CombiningMarksforSymbols LetterlikeSymbols NumberForms
Arrows MathematicalOperators MiscellaneousTechnical ControlPictures OpticalCharacterRecognition EnclosedAlphanumerics BoxDrawing
BlockElements GeometricShapes MiscellaneousSymbols Dingbats MiscellaneousMathematicalSymbols-A SupplementalArrows-A BraillePatterns
SupplementalArrows-B MiscellaneousMathematicalSymbols-B SupplementalMathematicalOperators MiscellaneousSymbolsandArrows CJKRadicalsSupplement KangxiRadicals IdeographicDescriptionCharacters
CJKSymbolsandPunctuation Hiragana Katakana Bopomofo HangulCompatibilityJamo Kanbun BopomofoExtended
KatakanaPhoneticExtensions EnclosedCJKLettersandMonths CJKCompatibility CJKUnifiedIdeographsExtensionA YijingHexagramSymbols CJKUnifiedIdeographs YiSyllables
YiRadicals HangulSyllables HighSurrogates HighPrivateUseSurrogates LowSurrogates PrivateUseArea CJKCompatibilityIdeographs
AlphabeticPresentationForms ArabicPresentationForms-A VariationSelectors CombiningHalfMarks CJKCompatibilityForms SmallFormVariants ArabicPresentationForms-B
HalfwidthandFullwidthForms Specials OldItalic Gothic Deseret Emoticons ByzantineMusicalSymbols
MusicalSymbols MathematicalAlphanumericSymbols CJKUnifiedIdeographsExtensionB CJKCompatibilityIdeographsSupplement Tags PrivateUse`) {
		blocks[strings.ToLower(name)] = unicodeBlocks[name]
	}

	return blocks
}

func validSchemaBlockName(name string) bool {
	for _, r := range name {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}

	return name != ""
}

func complementClassRanges(spec string) (string, error) {
	ranges, err := parseClassRanges(spec)
	if err != nil {
		return "", err
	}

	if len(ranges) == 0 {
		return formatRuneRange(0, unicode.MaxRune), nil
	}

	ranges = mergeClassRanges(ranges)

	var (
		parts  []string
		cursor int64
	)
	for _, rng := range ranges {
		if cursor < rng.low {
			parts = append(parts, formatRuneRange(cursor, rng.low-1))
		}

		if rng.high+1 > cursor {
			cursor = rng.high + 1
		}
	}

	if cursor <= unicode.MaxRune {
		parts = append(parts, formatRuneRange(cursor, unicode.MaxRune))
	}

	return strings.Join(parts, ""), nil
}

func mergeClassRanges(ranges []classRange) []classRange {
	if len(ranges) == 0 {
		return nil
	}

	slices.SortFunc(ranges, func(a, b classRange) int { return cmp.Compare(a.low, b.low) })

	merged := ranges[:1]
	for _, next := range ranges[1:] {
		last := &merged[len(merged)-1]
		if next.low > last.high+1 {
			merged = append(merged, next)

			continue
		}

		last.high = max(last.high, next.high)
	}

	return merged
}

func formatRuneRange(low, high int64) string {
	if low == high {
		return fmt.Sprintf(`\x{%X}`, low)
	}

	return fmt.Sprintf(`\x{%X}-\x{%X}`, low, high)
}

func mustComplementClassRanges(spec string) string {
	out, err := complementClassRanges(spec)
	if err != nil {
		panic(err)
	}

	return out
}

// rejectNonXSDConstructs enforces the xs:pattern grammar for groups and
// quantifiers:
//
//   - reluctant (non-greedy) quantifiers: a quantifier ('?', '*', '+', or a
//     '{n,m}' block) immediately followed by '?'. XSD's grammar (XML Schema
//     Part 2 Appendix F) allows exactly one quantifier per atom.
//   - group extensions '(?...)' — including non-capturing groups '(?:...)' and
//     inline-flag groups. XSD's atom grammar has only '(' regExp ')'.
//   - unbalanced parentheses: a ')' with no matching '(', or an unclosed '('.
//
// A '{' that is not a valid quantifier brace, and '^'/'$' (literal in XSD), are
// left to the other validators; this pass only concerns the three classes above.
func rejectNonXSDConstructs(pattern string) error {
	runes := []rune(pattern)
	inCharClass := 0
	parenDepth := 0
	// lastWasQuantifier is true immediately after a quantifier metacharacter
	// ('*', '+', '?') or a valid '{n,m}' block; a '?' seen while it is true is a
	// reluctant quantifier.
	lastWasQuantifier := false

	for i := 0; i < len(runes); i++ {
		r := runes[i]

		if r == '\\' {
			i = skipRegexEsc(runes, i) - 1

			lastWasQuantifier = false

			continue
		}

		switch r {
		case '[':
			inCharClass++
			lastWasQuantifier = false

			continue
		case ']':
			inCharClass = max(0, inCharClass-1)
			lastWasQuantifier = false

			continue
		}

		if inCharClass > 0 {
			continue // metacharacters are literal inside a character class
		}

		switch r {
		case '(':
			if i+1 < len(runes) && runes[i+1] == '?' {
				return &regexError{
					Code:    lexicon.ErrFORX0002,
					Message: "group extensions '(?...)' are not allowed in XML Schema regular expressions",
				}
			}

			parenDepth++
			lastWasQuantifier = false
		case ')':
			if parenDepth == 0 {
				return &regexError{
					Code:    lexicon.ErrFORX0002,
					Message: "unbalanced ')' in XML Schema regular expression",
				}
			}

			parenDepth--
			lastWasQuantifier = false
		case '*', '+':
			lastWasQuantifier = true
		case '?':
			if lastWasQuantifier {
				return &regexError{
					Code:    lexicon.ErrFORX0002,
					Message: "reluctant quantifiers are not allowed in XML Schema regular expressions",
				}
			}

			lastWasQuantifier = true
		case '{':
			if isValidQuantifierBrace(runes, i, schema10Syntax) {
				if end := findClosingBrace(runes, i+1); end >= 0 {
					i = end // skip the whole quantifier body; loop ++ passes '}'
				}

				lastWasQuantifier = true

				continue
			}

			lastWasQuantifier = false
		default:
			lastWasQuantifier = false
		}
	}

	if parenDepth > 0 {
		return &regexError{
			Code:    lexicon.ErrFORX0002,
			Message: "unbalanced '(' in XML Schema regular expression",
		}
	}

	return nil
}

// rejectNonXSDEscapes rejects a '\' escape whose character is not one the XML
// Schema regex grammar defines (XML Schema Part 2, Appendix F in 1.0 and
// Appendix G in 1.1, the same set in both): the single-character escapes
// \n \r \t \\ \| \. \? \* \+ \( \) \{ \} \- \[ \] \^, the multi-character
// escapes \s \S \i \I \c \C \d \D \w \W, and the category escapes \p{...} and
// \P{...}. RE2 accepts any escaped punctuation, so without this check a pattern
// such as 'a\/b' or 'a\$' compiled and matched the escaped character as a
// literal. A \p or \P must open a '{...}' group (catEsc/complEsc), so the
// one-letter RE2 form '\pL' is rejected too. The rule applies inside and outside
// character classes. It runs ONLY
// on the XSD Compile path: the XPath flavor used by xpath3 (Translate/Validate)
// additionally allows '\$'.
func rejectNonXSDEscapes(pattern string) error {
	runes := []rune(pattern)
	for i := 0; i < len(runes); {
		if runes[i] != '\\' {
			i++
			continue
		}

		if i+1 < len(runes) && !isXSDEscapeChar(runes[i+1]) {
			return &regexError{
				Code:    lexicon.ErrFORX0002,
				Message: fmt.Sprintf("'\\%c' is not a valid escape in XML Schema regular expressions", runes[i+1]),
			}
		}

		if i+1 < len(runes) && (runes[i+1] == 'p' || runes[i+1] == 'P') && (i+2 >= len(runes) || runes[i+2] != '{') {
			return &regexError{
				Code:    lexicon.ErrFORX0002,
				Message: fmt.Sprintf("'\\%c' must be followed by '{' in XML Schema regular expressions", runes[i+1]),
			}
		}

		i = skipRegexEsc(runes, i)
	}

	return nil
}

// isXSDEscapeChar reports whether c may follow '\' in an XML Schema regular
// expression (SingleCharEsc, MultiCharEsc, or the \p/\P category escapes).
func isXSDEscapeChar(c rune) bool {
	switch c {
	case 'n', 'r', 't', '\\', '|', '.', '?', '*', '+', '(', ')', '{', '}', '-', '[', ']', '^',
		's', 'S', 'i', 'I', 'c', 'C', 'd', 'D', 'w', 'W', 'p', 'P':
		return true
	default:
		return false
	}
}

// rejectXSD10CharClassRanges rejects a character-class range operator '-' that
// has no available left endpoint because the immediately-preceding atom was
// already consumed as the END of a preceding range — e.g. '[a-d-b-c]' (a-d is a
// range, so the following '-' is a range operator whose left operand 'd' is
// taken) or '[a-a-x-x]'. The XSD 1.0 charRange grammar (XML Schema Part 2,
// Appendix F, productions 15/16) treats a mid-group '-' as a range operator and
// requires a fresh single-character left endpoint, so these patterns are invalid
// in XSD 1.0. XSD 1.1 admits a mid-group '-' as a literal singleChar.
//
// A '-' is LITERAL (not a range operator) at the start of the group content,
// immediately before the closing ']', or as the '-[' subtraction operator; only
// a genuine range-operator '-' following a completed range is rejected.
func rejectXSD10CharClassRanges(pattern string) error {
	runes := []rune(pattern)
	for i := 0; i < len(runes); {
		r := runes[i]
		if r == '\\' {
			i = skipRegexEsc(runes, i)
			continue
		}

		if r == '[' {
			end := matchCharClassEnd(runes, i)
			if end < 0 {
				return nil // unterminated; other validators diagnose it
			}

			if err := checkXSD10ClassRanges(runes, i, end); err != nil {
				return err
			}

			i = end + 1

			continue
		}

		i++
	}

	return nil
}

// matchCharClassEnd returns the index of the ']' closing the character class that
// opens at start ('['), honoring escapes and nested '[...]' subtraction operands,
// or -1 if unterminated.
func matchCharClassEnd(runes []rune, start int) int {
	depth := 0

	for i := start; i < len(runes); i++ {
		switch runes[i] {
		case '\\':
			i++ // skip the escaped character
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i
			}
		}
	}

	return -1
}

// skipRegexEsc returns the index just past the escape atom that begins at i
// (runes[i] == '\\'), skipping a whole '\p{...}'/'\P{...}' brace group so its '{'
// is not misread.
func skipRegexEsc(runes []rune, i int) int {
	if i+1 >= len(runes) {
		return i + 1
	}

	if (runes[i+1] == 'p' || runes[i+1] == 'P') && i+2 < len(runes) && runes[i+2] == '{' {
		if end := findClosingBrace(runes, i+3); end >= 0 {
			return end + 1
		}

		return len(runes)
	}

	return i + 2
}

func isSingleCharRangeEscape(runes []rune, i int) bool {
	if i+1 >= len(runes) {
		return false
	}

	switch runes[i+1] {
	case 'n', 'r', 't', '\\', '|', '.', '-', '^', '?', '*', '+', '{', '}', '(', ')', '[', ']':
		return true
	default:
		return false
	}
}

// checkXSD10ClassRanges scans the content of the character class runes[start:end+1]
// (runes[start]=='[', runes[end]==']') and rejects a range-operator '-' that
// follows an already-completed range. It recurses into a '-[...]' subtraction
// operand.
func checkXSD10ClassRanges(runes []rune, start, end int) error {
	i := start + 1
	if i < end && runes[i] == '^' {
		i++
	}

	contentStart := i
	prevRangeEnd := false
	prevSingleEndpoint := false

	for i < end {
		c := runes[i]
		if c == '\\' {
			prevSingleEndpoint = isSingleCharRangeEscape(runes, i)
			i = skipRegexEsc(runes, i)
			prevRangeEnd = false

			continue
		}

		if c == '[' {
			ne := matchCharClassEnd(runes, i)
			if ne < 0 || ne > end {
				return nil
			}

			if err := checkXSD10ClassRanges(runes, i, ne); err != nil {
				return err
			}

			i = ne + 1
			prevRangeEnd = false
			prevSingleEndpoint = false

			continue
		}

		// A '-' is literal at the group start, immediately before the
		// closing ']' (i+1 == end), as the '-[' subtraction operator, or
		// as a literal member directly abutting the '-[' subtraction (the
		// first '-' of "--[", e.g. [a-z--[b-z]]).
		if c == '-' && !schemaClassLiteralHyphen(runes, i, contentStart, end) {
			// Range operator: its left endpoint must not already be a range end.
			if prevRangeEnd || !prevSingleEndpoint {
				return &regexError{
					Code:    lexicon.ErrFORX0002,
					Message: "invalid character range in XML Schema 1.0 regular expression: " + string(runes[start:end+1]),
				}
			}

			i++
			if i < end && runes[i] == '[' {
				return nil // malformed; other validators diagnose it
			}

			next, valid := schemaClassRangeEnd(runes, i, end)
			if !valid {
				return &regexError{
					Code:    lexicon.ErrFORX0002,
					Message: "invalid character range in XML Schema 1.0 regular expression: " + string(runes[start:end+1]),
				}
			}

			i = next

			prevRangeEnd = true
			prevSingleEndpoint = true

			continue
		}

		i++
		prevRangeEnd = false
		prevSingleEndpoint = true
	}

	return nil
}

func schemaClassLiteralHyphen(runes []rune, i, start, end int) bool {
	return i == start || i+1 >= end || runes[i+1] == '[' ||
		(runes[i+1] == '-' && i+2 < end && runes[i+2] == '[')
}

func schemaClassRangeEnd(runes []rune, i, end int) (int, bool) {
	if i >= end {
		return i, true
	}

	if runes[i] == '\\' {
		return skipRegexEsc(runes, i), isSingleCharRangeEscape(runes, i)
	}

	return i + 1, true
}
