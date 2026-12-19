package keyinfo_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/keyinfo"
)

func TestRFC4050KeyValue(t *testing.T) {
	const open = `<ECDSAKeyValue xmlns="http://www.w3.org/2001/04/xmldsig-more#" xmlns:e="http://www.w3.org/2001/04/xmldsig-more#" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">`
	const end = `</ECDSAKeyValue>`
	const named = `<DomainParameters><NamedCurve URN="urn:oid:1.2.840.10045.3.1.7"/></DomainParameters>`
	const point = `<X xsi:type="e:PrimeFieldElemType" Value="1"/><Y xsi:type="PrimeFieldElemType" Value="2"/>`
	const public = `<PublicKey>` + point + `</PublicKey>`
	const explicit = `<DomainParameters><ExplicitParams><FieldParams xsi:type="e:PrimeFieldParamsType"><P>17</P></FieldParams><CurveParams><A xsi:type="PrimeFieldElemType" Value="0"/><B xsi:type="PrimeFieldElemType" Value="3"/><Seed>33ff</Seed></CurveParams><BasePointParams><BasePoint>` + point + `</BasePoint><Order>5</Order><Cofactor>1</Cofactor></BasePointParams></ExplicitParams></DomainParameters>`
	parse := func(body string) (*keyinfo.RFC4050KeyValue, error) {
		return keyinfo.ParseRFC4050KeyValue(t.Context(), parseXML(t, open+body+end).Root(), keyinfo.Limits{})
	}
	for _, domain := range []string{"", named, explicit} {
		v, err := parse(domain + public)
		if err != nil || v.PublicKey.X != "1" || v.PublicKey.Y != "2" || (domain == named) != (v.NamedCurve != "") || (domain == explicit) != (v.Explicit != nil) {
			t.Fatal(v, err)
		}
		if v.Explicit != nil && (v.Explicit.Order != "5" || v.Explicit.Base.Y != "2" || len(v.Explicit.Seed) != 2 || v.Explicit.P != "17") {
			t.Fatal(v.Explicit)
		}
	}
	if v, err := parse("<PublicKey/>"); err != nil || v.PublicKey.Type != "" {
		t.Fatal(v, err)
	}
	for _, bad := range []string{named, named + named + public, strings.Replace(named, "URN", "URI", 1) + public, strings.Replace(public, "e:", "xsi:", 1), strings.Replace(public, "PrimeField", "CharTwoField", 1), strings.Replace(public, "1", "-1", 1), strings.Replace(explicit, "<Order>5", "<Order>0", 1) + public, strings.Replace(explicit, "33ff", "xyz", 1) + public} {
		if v, err := parse(bad); v != nil || !errors.Is(err, keyinfo.ErrInput) {
			t.Fatal(bad, v, err)
		}
	}
}
