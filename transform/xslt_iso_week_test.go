package transform_test

import (
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXSLTISOWeekOfMonthAtMidnightGap(t *testing.T) {
	t.Parallel()

	e := engine(t, transform.Config{})

	// The ISO week belongs to its Thursday's month. The Monday in Sao Paulo
	// began at 01:00. The first two instants straddle the local date change.
	for _, tc := range []struct{ name, expr, want string }{
		{"before gap", `format-dateTime(xs:dateTime('1997-10-06T02:59:59Z'), '[Y]-[M01]-[D01] [w]', 'en', 'ISO', 'America/Sao_Paulo')`, "1997-10-05 1"},
		{"after gap", `format-dateTime(xs:dateTime('1997-10-06T03:00:00Z'), '[Y]-[M01]-[D01] [w]', 'en', 'ISO', 'America/Sao_Paulo')`, "1997-10-06 2"},
		{"Thursday in next month", `format-date(xs:date('2006-01-30'), '[w]', (), 'ISO', ())`, "1"},
		{"Thursday in prior month", `format-date(xs:date('2013-02-01'), '[w]', (), 'ISO', ())`, "5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			body := `<xsl:template name="start"><xsl:value-of select="` + tc.expr + `"/></xsl:template>`
			got, err := resourceStylesheetResult(t, e, sheet(version30, body), false)
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v, want %q", got, err, tc.want)
			}
		})
	}
}
