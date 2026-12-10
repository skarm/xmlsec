package transform_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/transform"
)

func TestEngineOptInXML11(t *testing.T) {
	t.Parallel()

	const input = "<?xml version='1.1'?><r>one\u0085two&#1;</r>"
	ctx := t.Context()
	plain := engine(t, transform.Config{})
	if doc, err := plain.Parse(ctx, []byte(input)); doc != nil || !errors.Is(err, document.ErrUnsupported) {
		t.Fatalf("default engine parsed XML 1.1: %v, %v", doc, err)
	}

	configured := engine(t, transform.Config{AllowXML11: true})
	parsed, err := configured.ParseReader(ctx, strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}

	exported, err := configured.Export(ctx, parsed)
	if err != nil || exported.Version() != "1.1" {
		t.Fatalf("exported version = %v, %v", exported, err)
	}

	result, err := query(t, configured, "string(/r)", transform.XPath31).Evaluate(ctx, parsed, transform.XPathContext{})
	if err != nil || text(t, result) != "one\ntwo\x01" {
		t.Fatalf("XPath XML 1.1 input = %v, %v", result, err)
	}

	result, err = query(t, configured, `string(parse-xml("<?xml version='1.1'?><r>&#1;</r>")/r)`, transform.XPath31).
		Evaluate(ctx, nil, transform.XPathContext{})
	if err != nil || text(t, result) != "\x01" {
		t.Fatalf("parse-xml with configured XML 1.1 = %v, %v", result, err)
	}
}

func TestXPathXML11Characters(t *testing.T) {
	t.Parallel()

	plain := engine(t, transform.Config{})
	configured := engine(t, transform.Config{AllowXML11: true})
	ctx := t.Context()
	const formFeed = `codepoints-to-string(12)`

	for _, test := range []struct {
		name       string
		expression string
		want       string
		code       string
	}{
		{name: "character", expression: formFeed, want: "\x0c"},
		{name: "range", expression: `codepoints-to-string(8 to 13)`, want: "\x08\t\n\x0b\x0c\r"},
		{name: "not token whitespace", expression: `contains-token('a' || ` + formFeed + ` || 'b', 'b')`, want: "false"},
		{name: "not JSON whitespace", expression: `json-to-xml('[' || ` + formFeed + ` || '1]')`, code: "FOJS0001"},
		{name: "null remains invalid", expression: `codepoints-to-string(0)`, code: errCodeFOCH0001},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := query(t, plain, test.expression, transform.XPath31).Evaluate(ctx, nil, transform.XPathContext{})
			if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != errCodeFOCH0001 {
				t.Fatalf("default XPath error = %v, want %s", err, errCodeFOCH0001)
			}

			result, err := query(t, configured, test.expression, transform.XPath31).Evaluate(ctx, nil, transform.XPathContext{})
			if test.code != "" {
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != test.code {
					t.Fatalf("XML 1.1 XPath error = %v, want %s", err, test.code)
				}

				return
			}
			if err != nil || text(t, result) != test.want {
				t.Fatalf("XML 1.1 XPath result = %v, %v, want %q", result, err, test.want)
			}
		})
	}
}
