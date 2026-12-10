package transform_test

import (
	"errors"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXPathIntegerRangeConsumers(t *testing.T) {
	t.Parallel()

	const hugeRange = "1 to 3000000000"
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, test := range []struct {
			expression string
			want       string
		}{
			{"fn:count(1 to 10000000)", "10000000"},
			{"count(subsequence(" + hugeRange + ", -2147483648, 2147483647))", "0"},
			{"count(subsequence(" + hugeRange + ", -2147483649))", "3000000000"},
			{"count(subsequence(" + hugeRange + ", 2147483648))", "852516353"},
			{"count(subsequence(" + hugeRange + ", 2147483647))", "852516354"},
			{"count(subsequence(subsequence(" + hugeRange + ", 2147483648), 3, 5))", "5"},
			{"string-join(for $x in subsequence(" + hugeRange + ", 2147483647, 5) return string($x), ' ')", "2147483647 2147483648 2147483649 2147483650 2147483651"},
			{"count((-9223372036854775808) to 9223372036854775807)", "18446744073709551616"},
			{"count(subsequence(1 to 99999999999999999999, 9007199254740992, 2))", "2"},
			{"string(subsequence(99999999999999999999 to 100000000000000000001, 2, 1))", "100000000000000000000"},
			{"count(subsequence(" + hugeRange + ", xs:double('-INF'), xs:double('INF')))", "0"},
			{"count(subsequence(" + hugeRange + ", xs:double('NaN')))", "0"},
			{"count(subsequence(4 to 3, 2, 5))", "0"},
		} {
			value, err := query(t, e, test.expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})
			if err != nil {
				t.Errorf("XPath %v, %s: %v", version, test.expression, err)
				continue
			}

			got, err := value.Text()
			if err != nil || got != test.want {
				t.Errorf("XPath %v, %s: %q, %v; want %q", version, test.expression, got, err, test.want)
			}
		}
	}

	for _, expression := range []string{hugeRange, "subsequence(" + hugeRange + ", 1)"} {
		value, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if !errors.Is(err, transform.ErrLimit) {
			t.Errorf("%s: ordinary large result = %v, %v; want ErrLimit", expression, value, err)
		}
	}
}
