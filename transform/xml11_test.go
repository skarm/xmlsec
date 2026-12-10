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
