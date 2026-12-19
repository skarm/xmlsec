package document

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

// Diagnostic reports an untrusted, nonfatal processor event. A fatal ParseText
// error may additionally report invalid-character offsets without delivering
// any document or attempting to resume markup processing.
type Diagnostic = tree.DTDDiagnostic

func reportCharacters(ctx context.Context, text string, report func(Diagnostic)) {
	const maxReports = 32
	for i, n := 0, 0; i < len(text) && n < maxReports && ctx.Err() == nil; {
		r, size := utf8.DecodeRuneInString(text[i:])
		if !xmlchar.IsChar(r) || r == utf8.RuneError && size == 1 {
			report(Diagnostic{Code: "invalid-character", Offset: i})

			n++
		}

		i += size
	}
}

// EscapeSystemID applies XML 1.0 section 4.2.2 at retrieval time, retaining
// existing escapes and URI delimiters. It does not grant access or resolve
// the identifier against a base URI.
func EscapeSystemID(id string) (string, error) {
	if !utf8.ValidString(id) || strings.Contains(id, "#") {
		return "", ErrMalformed
	}

	const hex = "0123456789ABCDEF"

	var b strings.Builder

	for i := 0; i < len(id); i++ {
		c := id[i]
		if c <= 0x20 || c >= 0x7f || strings.IndexByte("<>\"{}|\\^`", c) >= 0 {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		} else {
			b.WriteByte(c)
		}
	}

	return b.String(), nil
}

// ValidNames checks XML 1.0 production [6] after attribute normalization.
func ValidNames(value string) bool { return validList(value, false) }

// ValidNmtokens checks XML 1.0 production [8] after attribute normalization.
func ValidNmtokens(value string) bool { return validList(value, true) }

func validList(value string, tokens bool) bool {
	if !utf8.ValidString(value) {
		return false
	}

	for word := range strings.SplitSeq(value, " ") {
		if word == "" {
			return false
		}

		if !tokens {
			if !xmlchar.IsValidName(word) {
				return false
			}

			continue
		}

		for _, r := range word {
			if r != ':' && !xmlchar.IsNCNameChar(r) {
				return false
			}
		}
	}

	return true
}

// ResolveNotation maps one declared notation through the caller's registry.
// It does not retrieve the system identifier or execute the named application.
// The resolver receives the declaration's original base and normalized public ID.
func ResolveNotation[T any](doc *Document, name string, resolve func(Notation) (T, error)) (T, error) {
	var zero T
	if doc == nil || resolve == nil {
		return zero, ErrUnsupported
	}

	info, ok := doc.DTD()
	if !ok {
		return zero, ErrMalformed
	}

	n, ok := info.Notations[name]
	if !ok {
		return zero, ErrMalformed
	}

	return resolve(n)
}
