// Derived from github.com/lestrrat-go/helium v0.12.0. Copyright (c) 2015 lestrrat.
// MIT License; see licenses/MIT-helium.txt at the repository root.

package xsd

import (
	"maps"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

func compileIDCExpression(source string) (*xpath.Expression, error) {
	return xpath.NewCompiler().Language(10, nil).Compile(normalizeIDCXPath(source))
}

func idcNamespaces(in map[string]string, defaultURI string) map[string]string {
	namespaces := maps.Clone(in)
	if namespaces == nil {
		namespaces = make(map[string]string)
	}

	namespaces[""] = defaultURI

	return namespaces
}

// normalizeIDCXPath adapts the original source for the shared parser. The XSD lexical
// gate checks the original expression before validating the location paths.
func normalizeIDCXPath(source string) string {
	source = normalizeIDCWhitespace(source)
	if !strings.ContainsRune(source, '.') {
		return source
	}

	var expanded strings.Builder

	for remaining := source; ; {
		end := strings.IndexAny(remaining, "/|")
		if end < 0 {
			expanded.WriteString(expandSelfStep(remaining))

			return expanded.String()
		}

		expanded.WriteString(expandSelfStep(remaining[:end]))
		expanded.WriteByte(remaining[end])

		remaining = remaining[end+1:]
	}
}

// The previous selector lexer skipped Unicode whitespace between tokens. The
// lexical gate rejects XML whitespace after a single QName colon, so older
// sources could still contain a non-XML space there.
func normalizeIDCWhitespace(source string) string {
	var (
		beforePrevious, previous rune
		joinQName                bool
	)

	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			nonXMLSpace := !strings.ContainsRune(lexicon.XMLWhitespace, r)
			if joinQName || nonXMLSpace && previous == ':' && beforePrevious != ':' {
				joinQName = true

				return -1
			}

			if nonXMLSpace {
				r = ' '
			}
		}

		joinQName = false
		beforePrevious, previous = previous, r

		return r
	}, source)
}

// Expand abbreviated self steps so they are always parsed as location steps.
func expandSelfStep(step string) string {
	if strings.Trim(step, lexicon.XMLWhitespace) == "." {
		return "self::node()"
	}

	return step
}

// idcExcerptByteLimit is the maximum byte length returned by
// idcDiagnosticExcerpt, including its truncation marker.
const idcExcerptByteLimit = 128

const idcTruncationMarker = "...[truncated]"

// idcDiagnosticExcerpt returns a bounded, valid UTF-8 excerpt for diagnostics.
// Valid UTF-8 strings within idcExcerptByteLimit are returned unchanged.
func idcDiagnosticExcerpt(s string) string {
	var excerpt strings.Builder
	excerpt.Grow(idcExcerptByteLimit)

	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]

		if excerpt.Len()+utf8.RuneLen(r) > idcExcerptByteLimit {
			return truncateIDCExcerpt(excerpt.String())
		}

		excerpt.WriteRune(r)
	}

	return excerpt.String()
}

func truncateIDCExcerpt(s string) string {
	end := idcExcerptByteLimit - len(idcTruncationMarker)
	for !utf8.RuneStart(s[end]) {
		end--
	}

	return s[:end] + idcTruncationMarker
}
