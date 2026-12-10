package transform_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXPathFLWORReusesScopeIndependentPaths(t *testing.T) {
	t.Parallel()

	e := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 2000}})
	input := "<root>" + strings.Repeat("<item>other</item>", 60) + "<item>target</item></root>"
	doc, err := e.Parse(t.Context(), []byte(input))
	if err != nil {
		t.Fatal(err)
	}

	source := `count(for $i in 1 to 25, $item in //item[contains(., 'target')] return $item)`
	q := query(t, e, source, transform.XPath20)
	result, err := q.Evaluate(t.Context(), doc, transform.XPathContext{})
	if err != nil || text(t, result) != "25" {
		t.Fatalf("repeated path within operation budget = %v, %v; want 25", result, err)
	}

	shortDoc, err := e.Parse(t.Context(), []byte("<root><item>other</item></root>"))
	if err != nil {
		t.Fatal(err)
	}

	result, err = q.Evaluate(t.Context(), shortDoc, transform.XPathContext{})
	if err != nil || text(t, result) != "0" {
		t.Errorf("same program with a different document = %v, %v; want 0", result, err)
	}
}

func TestXPathFLWORPathFocusAndScope(t *testing.T) {
	t.Parallel()

	e := engine(t, transform.Config{})
	doc, err := e.Parse(t.Context(), []byte("<r><group><item>match first</item></group><group><item>match second</item></group></r>"))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		source, want string
	}{
		{
			`string-join(/r/group ! (for $i in 1 to 2, $item in item[contains(., 'match')] return string($item)), '|')`,
			"match first|match first|match second|match second",
		},
		{
			`string-join(for $term in ('second', 'first'), $item in //item[contains(., $term)] return string($item), '|')`,
			"match second|match first",
		},
	} {
		result, err := query(t, e, tc.source, transform.XPath31).Evaluate(t.Context(), doc, transform.XPathContext{})
		if err != nil || text(t, result) != tc.want {
			t.Errorf("%s = %v, %v; want %q", tc.source, result, err, tc.want)
		}
	}
}

func TestXPathFLWORPathPreservesCallbacksAndErrors(t *testing.T) {
	t.Parallel()

	calls := 0
	e := engine(t, transform.Config{Functions: []transform.Function{{
		Name:  transform.Name{Space: namespaceApplication, Local: "contains"},
		Arity: 2,
		Call: func(context.Context, []transform.Sequence) (transform.Sequence, error) {
			calls++
			return transform.Values(transform.Boolean(calls%2 != 0)), nil
		},
	}}})
	doc, err := e.Parse(t.Context(), []byte("<r><item/></r>"))
	if err != nil {
		t.Fatal(err)
	}

	q, err := e.CompileXPath(t.Context(), `string-join(for $i in 1 to 4, $item in //item[fn:contains('a', 'a')] return string($i), ' ')`, transform.XPathOptions{
		Namespaces: map[string]string{"fn": namespaceApplication},
	})
	if err != nil {
		t.Fatal(err)
	}

	result, err := q.Evaluate(t.Context(), doc, transform.XPathContext{})
	if err != nil || calls != 4 || text(t, result) != "1 3" {
		t.Errorf("host predicate = %v, %v, calls %d; want 1 3 with four calls", result, err, calls)
	}

	const lazy = `empty(for $i in (), $item in //item return $item)`
	if got := text(t, evaluate(t, e, lazy, transform.XPath31)); got != "true" {
		t.Errorf("%s = %q; want true", lazy, got)
	}

	const eager = `for $i in 1 to 2, $item in //item return $item`
	_, err = query(t, e, eager, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
	if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XPDY0002" {
		t.Errorf("reached path without a context item: %v; want XPDY0002", err)
	}
}

func TestXPathFLWORPathReuseKeepsResultLimit(t *testing.T) {
	t.Parallel()

	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 10}})
	doc, err := e.Parse(t.Context(), []byte("<r><item/><item/><item/><item/></r>"))
	if err != nil {
		t.Fatal(err)
	}

	const source = `for $i in 1 to 5, $item in //item return $item`
	_, err = query(t, e, source, transform.XPath31).Evaluate(t.Context(), doc, transform.XPathContext{})
	if !errors.Is(err, transform.ErrLimit) {
		t.Errorf("oversized result with a reused binding path: %v; want ErrLimit", err)
	}
}
func TestXPathFLWOREmptyComparisonStopsAfterFirstItem(t *testing.T) {
	t.Parallel()

	e := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 100}})
	for _, test := range []struct {
		expression string
		want       string
	}{
		{`count(for $i in 1 to 1000 return if ($i mod 2 = 0) then $i else ()) eq 0`, "false"},
		{`count(for $i in 1 to 3 return if ($i = 5) then $i else ()) = 0`, "true"},
		{`count(for $i in 3 to 2 return if (1 div $i = 0) then $i else ()) = 0`, "true"},
	} {
		got, err := query(t, e, test.expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if err != nil || text(t, got) != test.want {
			t.Errorf("%s = %v, %v; want %s", test.expression, got, err, test.want)
		}
	}

	failure := `count(for $i in 0 to 4 return if (1 div $i = 1) then $i else ()) = 0`
	_, err := query(t, e, failure, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
	if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "FOAR0001" {
		t.Fatalf("error before the first item = %v; want FOAR0001", err)
	}
}

func TestXPathFLWOREmptyComparisonKeepsHostCallbacks(t *testing.T) {
	t.Parallel()

	calls := 0
	e := engine(t, transform.Config{Functions: []transform.Function{{
		Name:  transform.Name{Space: namespaceApplication, Local: "floor"},
		Arity: 1,
		Call: func(context.Context, []transform.Sequence) (transform.Sequence, error) {
			calls++
			return transform.Values(transform.Integer(1)), nil
		},
	}}})
	expression, err := e.CompileXPath(t.Context(), `count(for $i in 1 to 4 return if (fn:floor($i) = 1) then $i else ()) = 0`,
		transform.XPathOptions{Version: transform.XPath31, Namespaces: map[string]string{"fn": namespaceApplication}})
	if err != nil {
		t.Fatal(err)
	}

	got, err := expression.Evaluate(t.Context(), nil, transform.XPathContext{})
	if err != nil || calls != 4 || text(t, got) != "false" {
		t.Fatalf("callback comparison = %v, %v after %d calls; want false after 4 calls", got, err, calls)
	}
}
