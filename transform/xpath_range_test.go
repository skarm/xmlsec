package transform_test

import (
	"errors"
	"strings"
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

func TestXPathIntegerRangeReduction(t *testing.T) {
	t.Parallel()

	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 10}})
	for _, tc := range []struct {
		source, want string
	}{
		{`string-length(codepoints-to-string(65536 to 66535))`, "1000"},
		{`codepoints-to-string(subsequence(9 to 1000, 1, 2))`, "\t\n"},
		{`codepoints-to-string(2 to 1)`, ""},
		{`fn:string-join(for $x in subsequence(1 to 1000, 2, 13) return 'α', 'β')`, strings.Repeat("αβ", 12) + "α"},
		{`string-length(string-join(for $x in 1 to 500000 return 'x'))`, "500000"},
		{`fn:string-join(for $x in 1 to 99999999999999999999 return '', '')`, ""},
		{`string-join(for $x in 3 to 2 return 'x', ',')`, ""},
		{`(string-join(for $x in 1 to 3 return 'x', ?))('|')`, "x|x|x"},
		{`Q{http://www.w3.org/2005/xpath-functions}fold-left(1 to 1000000, 5, function($acc, $item) {$acc + 2})`, "2000005"},
		{`fn:fold-right(subsequence(1 to 1000, 3, 25), 5, function($item, $acc) {$acc + 2})`, "55"},
		{`fold-right(1 to 99999999999999999999, 2, function($item, $acc) {$acc + 3})`, "299999999999999999999"},
		{`fold-left(5 to 2, 42, function($acc, $item) {$acc + 2})`, "42"},
		{`fold-left(1 to 3, 0, function($acc, $item) {$acc + $item})`, "6"},
		{`fold-right(1 to 3, 0, function($item, $acc as xs:integer) {$acc + 2})`, "6"},
		{`sum((-100000 to 100000) ! (. * .))`, "666676666700000"},
		{`fn:sum((-4 to -2) ! (. * .))`, "29"},
		{`sum((2 to 4) ! (. * .))`, "29"},
		{`sum((4 to 2) ! (. * .))`, "0"},
		{`sum(subsequence((-4 to 4), 2, 4) ! (. * .))`, "14"},
		{`sum((10000000000 to 10000000001) ! (. * .))`, "200000000020000000001"},
	} {
		if got := text(t, evaluate(t, e, tc.source, transform.XPath31)); got != tc.want {
			t.Errorf("%s = %q; want %q", tc.source, got, tc.want)
		}
	}

	for _, tc := range []struct {
		source, code string
	}{
		{`codepoints-to-string(65536 to 1114112)`, "FOCH0001"},
		{`codepoints-to-string(55295 to 55296)`, "FOCH0001"},
		{`codepoints-to-string(65533 to 65534)`, "FOCH0001"},
		{`codepoints-to-string(9 to 11)`, "FOCH0001"},
		{`codepoints-to-string(-1 to 10)`, "FOCH0001"},
		{`codepoints-to-string(99999999999999999999 to 100000000000000000000)`, "FOCH0001"},
		{`string-join(for $x in 1 to 1000 return 'x', 12)`, "XPTY0004"},
		{`string-join(for $x in 3 to 2 return 'x', error(xs:QName('err:FOER0000')))`, "FOER0000"},
		{`fold-left(1 div 2 to 1000, 0, function($acc, $item) {$acc + 1})`, "XPTY0004"},
		{`sum((1 div 2 to 1000) ! (. * .))`, "XPTY0004"},
	} {
		_, err := query(t, e, tc.source, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != tc.code {
			t.Errorf("%s: %v; want %s", tc.source, err, tc.code)
		}
	}
}

func TestXPathIntegerRangeReductionLimits(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		limits transform.Limits
		source string
	}{
		{transform.Limits{MaxNodes: 10}, `for $x in 1 to 1000 return 'x'`},
		{transform.Limits{MaxNodes: 10}, `fold-left(1 to 1000, 0, function($acc, $item) {$acc + $item})`},
		{transform.Limits{MaxNodes: 10}, `fold-right(1 to 1000, 0, function($item as xs:string, $acc) {$acc + 1})`},
		{transform.Limits{MaxNodes: 10}, `string-join(for $x in 1 to 1000 return string($x))`},
		{transform.Limits{MaxOperations: 64}, `codepoints-to-string(65536 to 66000)`},
		{transform.Limits{MaxOutputBytes: 64}, `codepoints-to-string(65536 to 66000)`},
		{transform.Limits{MaxOperations: 64}, `string-join(for $x in 1 to 1000 return 'x')`},
		{transform.Limits{MaxOutputBytes: 64}, `string-join(for $x in 1 to 1000 return 'α', ',')`},
		{transform.Limits{MaxNodes: 10}, `sum((1 to 1000) ! (. * 2))`},
		{transform.Limits{MaxOperations: 64}, `string-join(for $x in 1 to 99999999999999999999 return '', ',')`},
	} {
		e := engine(t, transform.Config{Limits: tc.limits})
		_, err := query(t, e, tc.source, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if !errors.Is(err, transform.ErrLimit) {
			t.Errorf("%s with limits %+v: %v; want ErrLimit", tc.source, tc.limits, err)
		}
	}
}

func TestXPathIntegerSquareSumCompatibility(t *testing.T) {
	t.Parallel()

	e := engine(t, transform.Config{})
	query, err := e.CompileXPath(t.Context(), `sum((1 to 3) ! (. * .)) instance of xs:double`, transform.XPathOptions{
		Version: transform.XPath31, XPath10Compatibility: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := query.Evaluate(t.Context(), nil, transform.XPathContext{})
	if err != nil || text(t, got) != "true" {
		t.Errorf("compatibility square sum = %v, %v; want xs:double result", got, err)
	}
}

func TestXPathIntegerSingletonSquareSumBudget(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		limits transform.Limits
		number string
		want   string
	}{
		{limits: transform.Limits{MaxOutputBytes: 13}, number: "100", want: "10000"},
		{limits: transform.Limits{MaxOperations: 36}, number: "10000000000000000000000000000000", want: "1" + strings.Repeat("0", 62)},
	} {
		e := engine(t, transform.Config{Limits: test.limits})
		source := "sum((" + test.number + " to " + test.number + ") ! (. * .))"
		got, err := query(t, e, source, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if err != nil || text(t, got) != test.want {
			t.Errorf("%s = %v, %v; want %s", source, got, err, test.want)
		}
	}
}

func TestXPathIntegerRangeFoldCompatibility(t *testing.T) {
	t.Parallel()

	e := engine(t, transform.Config{})
	for _, tc := range []struct {
		call, want string
	}{
		{`fold-left(1 to 3, 5, function($acc, $item) {$acc + 0})`, "5"},
		{`fold-left(1 to 3, 5, function($acc, $item) {$acc + 2})`, "11"},
		{`fold-right(1 to 3, 5, function($item, $acc) {$acc + 0})`, "5"},
		{`fold-right(1 to 3, 5, function($item, $acc) {$acc + 2})`, "11"},
	} {
		for _, mode := range []struct {
			compatible bool
			resultType string
		}{{false, "xs:integer"}, {true, "xs:double"}} {
			source := "let $sum := " + tc.call + " return $sum instance of " + mode.resultType + " and $sum eq " + tc.want
			q, err := e.CompileXPath(t.Context(), source, transform.XPathOptions{Version: transform.XPath31, XPath10Compatibility: mode.compatible})
			if err != nil {
				t.Fatal(err)
			}

			result, err := q.Evaluate(t.Context(), nil, transform.XPathContext{})
			if err != nil || text(t, result) != "true" {
				t.Errorf("%s with compatibility %t = %v, %v; want true", source, mode.compatible, result, err)
			}
		}
	}
}
