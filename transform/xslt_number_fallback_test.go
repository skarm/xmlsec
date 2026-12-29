package transform_test

import (
	"errors"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXSLTNumberUnsupportedToken(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	for _, tc := range []struct{ name, value, picture, want string }{
		{"Roman boundary", "(3999,4000)", "I", "MMMCMXCIX.4,000"},
		{"lower Roman", "4001", "i", "4,001"},
		{"circled boundary", "(1,1234)", "①", "①.1,234"},
		{"big Roman", "1208925819614629174706176", "I", "1,208,925,819,614,629,174,706,176"},
		{"big circled", "1208925819614629174706176", "①", "1,208,925,819,614,629,174,706,176"},
		{"unknown word", "7", "foo", "7"},
		{"mixed families", "7", "٠01", "7"},
		{"unsupported digit sequence", "7", "222", "7"},
		{"repeated token", "(7,8,9)", "[001-foo]", "[007-8-9]"},
		{"localized decimal", "7", "٠٠١", "٠٠٧"},
		{"zero extension", "7", "000", "007"},
		{"title case", "7", "Ww", "Seven"},
		{"big integer", "1208925819614629174706176", "unsupportedNumberingSequence", "1,208,925,819,614,629,174,706,176"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			source := sheet(version30, `<xsl:output method="text"/><xsl:template name="start">
				<xsl:number value="`+tc.value+`" format="`+tc.picture+`" grouping-size="3" grouping-separator=","/>
			</xsl:template>`)
			got, err := resourceStylesheetResult(t, e, source, false)
			if err != nil || got != tc.want {
				t.Fatalf("got %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}

// A double near the top of its range fits in eight bytes, but forming
// the integer for the place marker also consumes the invocation budget.
func TestXSLTNumberConversionBudget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, value, version, want string
	}{
		{"small", "1e1", "3.0", "10"},
		{"ordinary conversion error", "'abc'", "3.0", "caught"},
		{"compatible conversion error", "'abc'", "1.0", "NaN"},
		{"large", "1e300", "3.0", ""},
		{"compatibility", "1e300", "1.0", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 150}})
			source := sheet(version30, `<xsl:template name="start">
				<xsl:variable name="n" select="`+tc.value+`"/>
				<xsl:try><xsl:number version="`+tc.version+`" value="$n"/><xsl:catch>caught</xsl:catch></xsl:try>
			</xsl:template>`)
			got, err := resourceStylesheetResult(t, e, source, false)
			if tc.want == "" {
				if !errors.Is(err, transform.ErrLimit) {
					t.Fatalf("expected invocation limit, got %q (%v)", got, err)
				}
			} else if err != nil || got != tc.want {
				t.Fatalf("got %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}

// XSLT §12.2 applies number() before the per-position start-at offsets.
// Around 2^53 this differs from adding the offsets using exact integers.
func TestXSLTNumberPrecisionBeforeRebasing(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	source := sheet(version30, `<xsl:template name="start">
		<xsl:number value="(9007199254740991,9007199254740992,9007199254740993)" start-at="3 2 1" format="1|1"/>
	</xsl:template>`)
	const want = "9007199254740993|9007199254740993|9007199254740992"
	for _, nested := range []bool{false, true} {
		got, err := resourceStylesheetResult(t, e, source, nested)
		if err != nil || got != want {
			t.Errorf("nested=%t: got %q (%v), want %q", nested, got, err, want)
		}
	}
}

func TestXSLTNumberNegativeStartAt(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	for _, tc := range []struct{ name, start, picture, want string }{
		{"padding", "-7", "001", "-007"},
		{"group boundary", "-123", "1", "-123"},
		{"localized boundary", "-123", "١", "-١٢٣"},
		{"localized padding", "-7", "٠٠٠١", "-٠,٠٠٧"},
		{"minimum int64", "-9223372036854775808", "1", "-9,223,372,036,854,775,808"},
		{"large boundary", "-123456789012345678901", "1", "-123,456,789,012,345,678,901"},
		{"large padding", "-123456789012345678901", "0000000000000000000001", "-0,123,456,789,012,345,678,901"},
		{"large localized", "-123456789012345678901", "١", "-١٢٣,٤٥٦,٧٨٩,٠١٢,٣٤٥,٦٧٨,٩٠١"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			source := sheet(version30, `<xsl:output method="text"/><xsl:template name="start">
				<xsl:number value="1" start-at="`+tc.start+`" format="`+tc.picture+`" grouping-size="3" grouping-separator=","/>
			</xsl:template>`)
			got, err := resourceStylesheetResult(t, e, source, false)
			if err != nil || got != tc.want {
				t.Fatalf("got %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}

func TestXSLTNumberAlphabeticDecimalFallback(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	for _, tc := range []struct{ picture, first string }{
		{"a", "a"}, {"A", "A"}, {"α", "α"}, {"Α", "Α"}, {"а", "а"}, {"字", "字"},
	} {
		t.Run(tc.picture, func(t *testing.T) {
			t.Parallel()
			source := sheet(version30, `<xsl:output method="text"/><xsl:template name="start">
				<xsl:number value="(1,1,1)" start-at="-1234 0 1" format="`+tc.picture+`" grouping-size="3" grouping-separator=","/>
			</xsl:template>`)
			got, err := resourceStylesheetResult(t, e, source, false)
			if want := "-1,234.0." + tc.first; err != nil || got != want {
				t.Fatalf("got %q (%v), want %q", got, err, want)
			}
		})
	}
}
