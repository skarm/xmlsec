package transform_test

import (
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXPathPositionRangeFilter(t *testing.T) {
	t.Parallel()

	e := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 200}})
	for _, test := range []struct {
		expression string
		want       string
	}{
		{expression: `string-join((1 to 90000)[position() = (999 to 1001)], '|')`, want: "999|1000|1001"},
		{expression: `string-join((1 to 90000)[(89999 to 100000000000000000000000000000) = fn:position()], '|')`, want: "89999|90000"},
		{expression: `string-join(('a', 'b', 'c')[position() = (-10 to 2)], '|')`, want: "a|b"},
		{expression: `string-join(('a', 'b', 'c')[position() = (3 to 2)], '|')`},
		{expression: `string-join(('a', 'b', 'c')[position() = (100000000000000000000000000000 to 100000000000000000000000000001)], '|')`},
		{expression: `string-join(('a', 'b', 'c')[position() = (last() to last())], '|')`, want: "c"},
	} {
		t.Run(test.expression, func(t *testing.T) {
			t.Parallel()

			compiled := query(t, e, test.expression, transform.XPath31)
			result, err := compiled.Evaluate(t.Context(), nil, transform.XPathContext{})
			if err != nil {
				t.Fatal(err)
			}

			got, err := result.Text()
			if err != nil || got != test.want {
				t.Fatalf("got %q, want %q (%v)", got, test.want, err)
			}
		})
	}
}
