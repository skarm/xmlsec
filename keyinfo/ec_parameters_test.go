package keyinfo_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/keyinfo"
)

func TestExplicitECParameters(t *testing.T) {
	const open = `<ECParameters xmlns="` + ns11 + `"><FieldID>`
	const body = `</FieldID><Curve><A>AQ==</A><B>AA==</B></Curve><Base>BAEC</Base><Order>Aw==</Order>`
	const extra = `<CoFactor>+001</CoFactor><ValidationData hashAlgorithm="urn:hash"><seed>AAE=</seed></ValidationData>`
	const end = `</ECParameters>`
	for _, tc := range []struct {
		kind, field string
		k           int
	}{
		{"Prime", "<P>EQ==</P>", 0},
		{"GnB", "<M>5</M>", 0},
		{"TnB", "<M>5</M><K>2</K>", 1},
		{"PnB", "<M>5</M><K1>1</K1><K2>2</K2><K3>3</K3>", 3},
	} {
		xml := open + "<" + tc.kind + ">" + tc.field + "</" + tc.kind + ">" + body + extra + end
		params, err := keyinfo.ParseECParameters(t.Context(), parseXML(t, xml).Root(), keyinfo.Limits{})
		if err != nil || params.Field.Kind != tc.kind || len(params.Field.K) != tc.k || params.CoFactor != "1" || params.HashAlgorithm != "urn:hash" || len(params.Seed) != 2 {
			t.Fatal(tc, params, err)
		}
		if _, err := keyinfo.ParseECParameters(t.Context(), parseXML(t, xml).Root(), keyinfo.Limits{MaxTotalBytes: 2}); !errors.Is(err, keyinfo.ErrLimit) {
			t.Fatal(err)
		}
	}
	valid := open + "<TnB><M>5</M><K>2</K></TnB>" + body + extra + end
	for _, bad := range []string{
		strings.Replace(valid, "<M>5</M>", "<M>0</M>", 1),
		strings.Replace(valid, "<K>2</K>", "<K>7</K>", 1),
		strings.Replace(valid, "<A>AQ==</A>", "", 1),
		strings.Replace(valid, "BAEC", "AQEC", 1),
		strings.Replace(valid, extra, extra+extra, 1),
		strings.Replace(valid, ` hashAlgorithm="urn:hash"`, "", 1),
		strings.Replace(valid, "<Order>Aw==</Order>", "<Order>AA==</Order>", 1),
	} {
		if value, err := keyinfo.ParseECParameters(t.Context(), parseXML(t, bad).Root(), keyinfo.Limits{}); err == nil || value != nil {
			t.Fatal(bad)
		}
	}
}
