package transform_test

import (
	"errors"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

// XSLT 3.0 §10.4.1 builds a new target static context from the current
// parameter names. Only static failures in that context become XTDE3160.
func TestXSLTEvaluateChangingTargetErrors(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	const namespace = "http://www.w3.org/2005/xqt-errors"
	const declarations = `<xsl:param name="expr" select="'$p1 + $p2'"/>`
	const iterations = `<xsl:for-each select="(2, 3, 2)">
 <xsl:try>
   <xsl:evaluate xpath="$expr" with-params="map{xs:QName('p'||.): position()}">
     <xsl:with-param name="p1" select="20"/>
   </xsl:evaluate>
   <xsl:catch xmlns:err="http://www.w3.org/2005/xqt-errors" errors="err:XTDE3160">missing</xsl:catch>
 </xsl:try>
 <xsl:text>|</xsl:text>
 </xsl:for-each>`
	const lookup = `function-lookup(QName('http://www.w3.org/2005/xpath-functions','document'),1)`
	for _, nested := range []bool{false, true} {
		got, err := resourceStylesheetResult(t, e, dynamicXPathSheet(dynamicXPathCase{global: declarations, body: iterations}), nested)
		if err != nil || got != "21|missing|23|" {
			t.Fatalf("nested=%t: values %q, err %v", nested, got, err)
		}

		// A direct reference to the XSLT-only function fails static analysis.
		// An empty dynamic lookup is legal until the result is invoked.
		for _, tc := range []struct{ expression, code, cause string }{
			{`document('urn:unused')`, "XTDE3160", "XPST0017"},
			{lookup + `('urn:unused')`, "XPTY0004", ""},
		} {
			body := `<xsl:variable name="target" as="xs:string">` + tc.expression + `</xsl:variable><xsl:evaluate xpath="$target"/>`
			_, err := resourceStylesheetResult(t, e, dynamicXPathSheet(dynamicXPathCase{body: body}), nested)
			detail, ok := errors.AsType[*transform.Error](err)
			if !ok || detail.CodeName() != (transform.Name{Space: namespace, Local: tc.code}) {
				t.Fatalf("nested=%t expression %s: %v", nested, tc.expression, err)
			}
			var want transform.Name
			if tc.cause != "" {
				want = transform.Name{Space: namespace, Local: tc.cause}
			}
			if got := detail.TargetExpressionErrorCode(); got != want {
				t.Fatalf("nested=%t expression %s: target error %v, want %v", nested, tc.expression, got, want)
			}
		}
	}
}
