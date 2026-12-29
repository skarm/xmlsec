package transform_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXSLTMapConstructorErrorScope(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	const constructor = `map{'author':1, 'author':2}`
	_, err := query(t, e, constructor, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
	if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XQDY0137" {
		t.Fatal("standalone XPath", err)
	}

	source := sheet(version30, `<xsl:template name="start" xmlns:err="http://www.w3.org/2005/xqt-errors">
		<xsl:try select="`+constructor+`">
			<xsl:catch errors="err:XTDE3365"><xsl:value-of select="local-name-from-QName($err:code)"/></xsl:catch>
		</xsl:try>
		<xsl:text>|</xsl:text>
		<xsl:try select="map{'author':1, 'title':error(xs:QName('err:XQDY0137'))}">
			<xsl:catch errors="err:XQDY0137"><xsl:value-of select="local-name-from-QName($err:code)"/></xsl:catch>
		</xsl:try>
		<xsl:text>|</xsl:text>
		<xsl:variable name="key" select="'author'"/>
		<xsl:variable name="make" select="function($k){map{$key :1, $k :2}}"/>
		<xsl:try select="$make('author')">
			<xsl:catch errors="err:XTDE3365"><xsl:value-of select="local-name-from-QName($err:code)"/></xsl:catch>
		</xsl:try>
		<xsl:text>|</xsl:text>
		<xsl:try>
			<xsl:evaluate xpath="'map{1:1,1:2}'"/>
			<xsl:catch errors="err:XQDY0137"><xsl:value-of select="local-name-from-QName($err:code)"/></xsl:catch>
		</xsl:try>
	</xsl:template>`)
	for _, nested := range []bool{false, true} {
		got, err := resourceStylesheetResult(t, e, source, nested)
		if err != nil || got != "XTDE3365|XQDY0137|XTDE3365|XQDY0137" {
			t.Fatalf("nested=%t: got %q, %v", nested, got, err)
		}
	}
}

func TestXSLTStreamedMapConstructorDuplicate(t *testing.T) {
	t.Parallel()
	const source = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:mode streamable="yes"/>
		<xsl:template match="/">
			<xsl:fork>
				<xsl:for-each-group select="cities/city" group-by="@country">
					<xsl:sequence select="map{'country': count(current-group()), current-grouping-key() : 1}"/>
				</xsl:for-each-group>
			</xsl:fork>
		</xsl:template>
	</xsl:stylesheet>`
	e := engine(t, transform.Config{})
	sheet, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{Streaming: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = sheet.ExecuteStream(t.Context(), strings.NewReader(`<cities><city country="country"/></cities>`), "", transform.XSLTContext{})
	if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTDE3365" || !detail.StreamedPrincipal() {
		t.Fatalf("got %v, want XTDE3365 after reading the principal stream", err)
	}
}
