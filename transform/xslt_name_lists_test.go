package transform_test

import (
	"errors"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXSLTNameListTokens(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	const sets = `<xsl:attribute-set name="a"/><xsl:attribute-set name="b"/>`
	for _, tc := range []struct{ name, declarations, body, code string }{
		{"strip NBSP", `<xsl:strip-space elements="a&#xA0;b"/>`, "", "XTSE0020"},
		{"preserve em space", `<xsl:preserve-space elements="a&#x2003;b"/>`, "", "XTSE0020"},
		{"malformed wildcard", `<xsl:strip-space elements="*:*"/>`, "", "XTSE0020"},
		{"malformed EQName", `<xsl:strip-space elements="Q{urn:x}a:b"/>`, "", "XTSE0020"},
		{"unbound wildcard", `<xsl:strip-space elements="missing:*"/>`, "", "XTSE0280"},
		{"valid name tests", `<xsl:strip-space xmlns:p="urn:p" elements="p:*&#x9;*:name&#xA;Q{urn:other}*&#xD;Q{}other"/>`, "", ""},
		{"attribute set", `<xsl:attribute-set name="c" use-attribute-sets="a&#xA0;b"/>`, "", "XTSE0710"},
		{"literal", "", `<r xsl:use-attribute-sets="a&#xA0;b"/>`, "XTSE0710"},
		{"constructed", "", `<xsl:element name="r" use-attribute-sets="a&#xA0;b"/>`, "XTSE0710"},
		{"copy", "", `<xsl:copy use-attribute-sets="a&#xA0;b"/>`, "XTSE0710"},
		{"invalid reference token", "", `<xsl:element name="e" use-attribute-sets="#z"/>`, "XTSE0710"},
		{"unbound attribute set", "", `<r xsl:use-attribute-sets="missing:a"/>`, "XTSE0280"},
		{"unknown attribute set", "", `<r xsl:use-attribute-sets="missing"/>`, "XTSE0710"},
		{"declaration scope", `<xsl:attribute-set name="Q{urn:attr}base"/><xsl:attribute-set xmlns:z="urn:attr" name="z:local" use-attribute-sets="z:base"/>`, `<r xsl:use-attribute-sets="Q{urn:attr}local"/>`, ""},
		{"XML whitespace", "", `<r xsl:use-attribute-sets="a&#xD;&#xA;&#x9;Q{}b"/>`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			source := sheet(version30, sets+tc.declarations+`<xsl:template name="start">`+tc.body+`</xsl:template>`)
			_, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{})
			if tc.code == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != tc.code {
				t.Fatalf("got %v, want %s", err, tc.code)
			}
		})
	}
}

func TestXSLTAttributeSetChildNamespaceScope(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	const body = `<xsl:attribute-set name="a" xmlns:f="urn:outer">
		<xsl:attribute xmlns:f="http://www.w3.org/2005/xpath-functions" name="{f:lower-case('X')}" select="f:upper-case('ok')"/>
		<xsl:attribute name="y" select="namespace-uri-from-QName(xs:QName('f:value'))"/>
	</xsl:attribute-set>
	<xsl:template name="start">
		<xsl:variable name="v" as="element()"><r xsl:use-attribute-sets="a"/></xsl:variable>
		<xsl:value-of select="$v/@x, $v/@y"/>
	</xsl:template>`
	for _, nested := range []bool{false, true} {
		got, err := resourceStylesheetResult(t, e, sheet(version30, body), nested)
		if err != nil || got != "OK urn:outer" {
			t.Errorf("nested=%t: got %q (%v)", nested, got, err)
		}
	}
}
