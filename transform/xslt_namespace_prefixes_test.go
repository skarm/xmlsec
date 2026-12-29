package transform_test

import (
	"errors"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXSLTNamespacePrefixWhitespace(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:p="urn:p" xmlns:q="urn:q" xmlns:xs="http://www.w3.org/2001/XMLSchema" `
	const open = `><xsl:output omit-xml-declaration="yes"/><xsl:template name="start">`
	const end = `</xsl:template></xsl:stylesheet>`
	for _, tc := range []struct{ name, attrs, body, want string }{
		{"module all", `exclude-result-prefixes=" &#x9;#all&#xA; "`, `<out/>`, "<out/>"},
		{"local all", "", `<out xsl:exclude-result-prefixes="&#xD;#all "/>`, "<out/>"},
		{"extension prefix NBSP", `extension-element-prefixes="p&#xA0;q"`, `<out/>`, "XTSE1430"},
		{"reserved suffix", `extension-element-prefixes="p&#xA0;xs"`, `<out/>`, "XTSE1430"},
		{"reserved token", `extension-element-prefixes="p&#xD;xs"`, `<out/>`, "XTSE0085"},
		{"local extension prefix NBSP", "", `<out xsl:extension-element-prefixes="p&#xA0;q"/>`, "XTSE1430"},
		{"local exclusion NBSP", "", `<out xsl:exclude-result-prefixes="p&#xA0;q"/>`, "XTSE0808"},
		{"XML separators", `extension-element-prefixes="p&#x9;q" exclude-result-prefixes="xs"`, `<out><q:test><xsl:fallback>ok</xsl:fallback></q:test></out>`, "<out>ok</out>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			source := start + tc.attrs + open + tc.body + end
			for _, nested := range []bool{false, true} {
				got, err := resourceStylesheetResult(t, e, source, nested)
				if err != nil {
					detail, ok := errors.AsType[*transform.Error](err)
					if !ok {
						t.Fatal(err)
					}
					got = detail.Code
				}
				if got != tc.want {
					t.Errorf("nested=%t: got %q (%v), want %q", nested, got, err, tc.want)
				}
			}
		})
	}
}
