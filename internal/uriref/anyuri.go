package uriref

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

// AnyURI applies XML Schema whiteSpace collapse, then escapes the XML
// character data before URI interpretation. Existing escapes are opaque.
func AnyURI(raw string) (string, error) {
	return escapeLEIRI(xmlchar.CollapseSpace(raw))
}

// Absolute checks for a URI with a scheme, optionally with a fragment.
// net/url.Parse rejects valid percent escapes in registered host names.
func Absolute(value string) bool {
	c, err := split(value)
	return err == nil && c.scheme != ""
}

// escapeLEIRI implements the modified ucschar production in W3C LEIRI
// sections 3 and 4, followed by IRI-to-URI UTF-8 percent encoding.
func escapeLEIRI(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", Err
	}

	const hex = "0123456789ABCDEF"

	var b strings.Builder

	start := 0

	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch > ' ' && ch < 0x7f && !strings.ContainsRune("<>\"{}|\\^`", rune(ch)) {
			continue
		}

		b.WriteString(raw[start:i])
		b.WriteByte('%')
		b.WriteByte(hex[ch>>4])
		b.WriteByte(hex[ch&15])

		start = i + 1
	}

	if start != 0 {
		b.WriteString(raw[start:])
		raw = b.String()
	}

	if _, err := split(raw); err != nil {
		return "", err
	}

	return raw, nil
}

func parseLEIRI(value string) (components, error) {
	if _, err := escapeLEIRI(value); err != nil {
		return components{}, err
	}

	return separate(value), nil
}

// Context defines the trusted document base sources in descending priority.
// A separately retrieved entity gets its own context.
type Context struct {
	// Document supplies parsed external entity boundaries, if present.
	Document                              *tree.Document
	Encapsulating, Retrieval, Application string
}

// XMLBase returns the unescaped XML Base value in scope. It retains literal
// whitespace and non-ASCII characters, including those in ancestors.
func (c Context) XMLBase(source *tree.Node) (string, error) {
	var base components

	for _, candidate := range []string{c.Encapsulating, c.Retrieval, c.Application} {
		if candidate == "" {
			continue
		}

		parsed, err := parseLEIRI(candidate)
		if err != nil || parsed.scheme == "" {
			return "", fmt.Errorf("%w: absolute context required", Err)
		}

		parsed.fragment = ""
		base = parsed

		break
	}

	result, err := xmlBase(base, source, c.Document, parseLEIRI)
	if err != nil {
		return "", err
	}

	if result.authority == "" && strings.HasPrefix(result.path, "//") {
		return "", Err
	}

	return result.String(), nil
}

// Resolve maps an external anyURI (already converted by AnyURI) against
// the XML context. Caller must authorize the final absolute URI.
func (c Context) Resolve(mapped string, source *tree.Node) (string, error) {
	uri, err := split(mapped)
	if err != nil {
		return "", err
	}

	var base components

	if uri.scheme == "" {
		raw, err := c.XMLBase(source)
		if err != nil {
			return "", err
		}

		base = separate(raw)
		if base.scheme == "" {
			return "", fmt.Errorf("%w: missing absolute base", Err)
		}
	}

	resolved := uri.resolve(base)
	if resolved.authority == "" && strings.HasPrefix(resolved.path, "//") {
		return "", Err
	}

	return escapeLEIRI(resolved.String())
}
