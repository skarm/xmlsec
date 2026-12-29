package transform_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

const (
	errCodeSENR0001       = "SENR0001"
	serializationXML      = "xml"
	serializationHTML     = "html"
	serializationUTF8     = "UTF-8"
	serializationJSON     = "json"
	serializationText     = "text"
	serializationNull     = "null"
	serializationNodeXML  = `<p>text</p>`
	serializationControls = "controls"
	errCodeSERE0020       = "SERE0020"
	errCodeSERE0021       = "SERE0021"
	errCodeSERE0022       = "SERE0022"
	errCodeSERE0023       = "SERE0023"
	errCodeSEPM0016       = "SEPM0016"
	errCodeSEPM0017       = "SEPM0017"
	errCodeSEPM0018       = "SEPM0018"
	errCodeSEPM0019       = "SEPM0019"
)

type markupSerializationCase struct {
	name         string
	declarations string
	body         string
	want         string
	check        string
}

func markupSerializationCases() []markupSerializationCase {
	const before = `<xsl:comment>lead</xsl:comment><xsl:processing-instruction name="p">v</xsl:processing-instruction>`
	const xmlOutput = `<xsl:output method="xml" indent="no" omit-xml-declaration="yes" doctype-system="d.dtd"/>`
	const xhtml5 = `<xsl:output method="xhtml" html-version="5" indent="no" omit-xml-declaration="yes" include-content-type="no"/>`
	const ms = `<xsl:character-map name="m"><xsl:output-character character="a" string="A"/><xsl:output-character character="&#13;" string="BAD"/></xsl:character-map>`
	tests := []markupSerializationCase{
		{"XML default omits prefix undeclarations", `<xsl:output method="xml" indent="no" omit-xml-declaration="yes"/>`, `<r xmlns:p="urn:p" xsl:inherit-namespaces="no"><xsl:element name="c"/></r>`, `<r xmlns:p="urn:p"><c/></r>`, ""},
		{"XML 1.1 keeps requested prefix undeclarations", `<xsl:output method="xml" version="1.1" undeclare-prefixes="yes" indent="no"/>`, `<r xmlns:p="urn:p" xsl:inherit-namespaces="no"><xsl:element name="c"/></r>`, `<?xml version="1.1" encoding="UTF-8"?><r xmlns:p="urn:p"><c xmlns:p=""/></r>`, ""},
		{"XHTML5 normalizes all element prefixes", xhtml5, `<h:html xmlns:h="http://www.w3.org/1999/xhtml"><h:body><s:svg xmlns:s="http://www.w3.org/2000/svg"><s:title>x</s:title></s:svg><m:math xmlns:m="http://www.w3.org/1998/Math/MathML"><m:mi>y</m:mi></m:math></h:body></h:html>`, `<!DOCTYPE html><html xmlns="http://www.w3.org/1999/xhtml"><body><svg xmlns="http://www.w3.org/2000/svg"><title>x</title></svg><math xmlns="http://www.w3.org/1998/Math/MathML"><mi>y</mi></math></body></html>`, ""},
		{"XHTML5 removes unused bindings on unrelated elements", xhtml5, `<r xmlns:h="http://www.w3.org/1999/xhtml" xmlns:s="http://www.w3.org/2000/svg" xmlns:m="http://www.w3.org/1998/Math/MathML"><c>v</c></r>`, `<r><c>v</c></r>`, ""},
		{"XHTML5 retains ancestor attribute prefix", xhtml5, `<h:html xmlns:h="http://www.w3.org/1999/xhtml" h:a="v"><h:body><h:p>x</h:p></h:body></h:html>`, `<!DOCTYPE html><html xmlns:h="http://www.w3.org/1999/xhtml" xmlns="http://www.w3.org/1999/xhtml" h:a="v"><body><p>x</p></body></html>`, `matches($s,'^<!DOCTYPE html>\s*<html (xmlns:h="http://www\.w3\.org/1999/xhtml" xmlns="http://www\.w3\.org/1999/xhtml"|xmlns="http://www\.w3\.org/1999/xhtml" xmlns:h="http://www\.w3\.org/1999/xhtml") h:a="v"><body><p>x</p></body></html>$')`},
		{"XHTML5 retains local attribute prefix", xhtml5, `<h:html xmlns:h="http://www.w3.org/1999/xhtml"><h:body><h:p h:a="v">x</h:p><h:p>y</h:p></h:body></h:html>`, `<!DOCTYPE html><html xmlns="http://www.w3.org/1999/xhtml"><body><p xmlns:h="http://www.w3.org/1999/xhtml" h:a="v">x</p><p>y</p></body></html>`, ""},
		{"XML doctype", xmlOutput, before + `<r><c/></r>`, `<!--lead--><?p v?><!DOCTYPE r SYSTEM "d.dtd"><r><c/></r>`, ""},
		{"HTML fragment doctype once", `<xsl:output method="html" indent="no" doctype-system="d.dtd"/>`, before + `<r/><s/>`, "<!--lead--><?p v><!DOCTYPE html SYSTEM \"d.dtd\">\n<r></r><s></s>", `matches($s,'^<!--lead--><\?p v><!DOCTYPE (html|HTML)\s+SYSTEM\s+"d.dtd">\s*<r></r><s></s>$')`},
		{"XML rootless", xmlOutput, before, `<!--lead--><?p v?>`, ""},
		{"XML qualified doctype", xmlOutput, before + `<p:r xmlns:p="urn:r"/>`, `<!--lead--><?p v?><!DOCTYPE p:r SYSTEM "d.dtd"><p:r xmlns:p="urn:r"/>`, ""},
		{"XML fallback doctype", xmlOutput, before + `<r><xsl:text disable-output-escaping="yes">&lt;c/&gt;</xsl:text></r>`, `<!--lead--><?p v?><!DOCTYPE r SYSTEM "d.dtd"><r><c/></r>`, ""},
		{"XHTML5 prefixed explicit doctype", xhtml5 + `<xsl:output doctype-system="d.dtd"/>`, `<h:html xmlns:h="http://www.w3.org/1999/xhtml"/>`, `<!DOCTYPE html SYSTEM "d.dtd"><html xmlns="http://www.w3.org/1999/xhtml"></html>`, ""},
		{"XHTML doctype", `<xsl:output method="xhtml" indent="no" omit-xml-declaration="yes" doctype-system="d.dtd"/>`, before + `<r/>`, `<!--lead--><?p v?><!DOCTYPE r SYSTEM "d.dtd"><r></r>`, ""},
		{"HTML doctype", `<xsl:output method="html" indent="no" doctype-system="d.dtd"/>`, before + `<r/>`, "<!--lead--><?p v><!DOCTYPE html SYSTEM \"d.dtd\">\n<r></r>", `matches($s,'^<!--lead--><\?p v><!DOCTYPE (html|HTML)\s+SYSTEM\s+"d.dtd">\s*<r></r>$')`},
		{"HTML empty explicit doctype", `<xsl:output method="html" indent="no" doctype-system="d.dtd"/>`, "", "<!DOCTYPE html SYSTEM \"d.dtd\">\n", `matches($s,'^<!DOCTYPE (html|HTML)\s+SYSTEM\s+"d.dtd">\s*$')`},
		{"HTML rootless explicit doctype", `<xsl:output method="html" indent="no" doctype-system="d.dtd"/>`, before, "<!--lead--><?p v><!DOCTYPE html SYSTEM \"d.dtd\">\n", `matches($s,'^(<!DOCTYPE (html|HTML)\s+SYSTEM\s+"d.dtd">\s*)?<!--lead--><\?p v>(<!DOCTYPE (html|HTML)\s+SYSTEM\s+"d.dtd">\s*)?$') and contains($s,'<!DOCTYPE') and not(contains(substring-after($s,'<!DOCTYPE'),'<!DOCTYPE'))`},
		{"HTML rootless fallback doctype", `<xsl:output method="html" indent="no" doctype-system="d.dtd"/>`, before + `<xsl:text disable-output-escaping="yes">text</xsl:text>`, "<!--lead--><?p v>text<!DOCTYPE html SYSTEM \"d.dtd\">\n", `matches($s,'^(<!DOCTYPE (html|HTML)\s+SYSTEM\s+"d.dtd">\s*)?<!--lead--><\?p v>text(<!DOCTYPE (html|HTML)\s+SYSTEM\s+"d.dtd">\s*)?$') and contains($s,'<!DOCTYPE') and not(contains(substring-after($s,'<!DOCTYPE'),'<!DOCTYPE'))`},
		{"HTML fallback doctype", `<xsl:output method="html" indent="no" doctype-system="d.dtd"/>`, before + `<r><xsl:text disable-output-escaping="yes">&lt;c&gt;&lt;/c&gt;</xsl:text></r>`, "<!--lead--><?p v><!DOCTYPE html SYSTEM \"d.dtd\">\n<r><c></c></r>", `matches($s,'^<!--lead--><\?p v><!DOCTYPE (html|HTML)\s+SYSTEM\s+"d.dtd">\s*<r><c></c></r>$')`},
		{"HTML5 automatic doctype", `<xsl:output method="html" html-version="5" indent="no" include-content-type="no"/>`, before + `<html/>`, `<!--lead--><?p v><!DOCTYPE html><html></html>`, `matches($s,'^<!--lead--><\?p v><!DOCTYPE (html|HTML)>\s*<html></html>$')`},
		{"HTML5 non HTML root", `<xsl:output method="html" html-version="5" indent="no"/>`, before + `<r/>`, `<!--lead--><?p v><r></r>`, ""},
		{"HTML5 leading text", `<xsl:output method="html" html-version="5" indent="no" include-content-type="no"/>`, `text<html/>`, `text<html></html>`, ""},
		{"XHTML5 automatic doctype", `<xsl:output method="xhtml" html-version="5" indent="no" include-content-type="no"/>`, before + `<html xmlns="http://www.w3.org/1999/xhtml"/>`, `<?xml version="1.0" encoding="UTF-8"?><!--lead--><?p v?><!DOCTYPE html><html xmlns="http://www.w3.org/1999/xhtml"></html>`, ""},
		{"XHTML5 leading text", `<xsl:output method="xhtml" html-version="5" indent="no" include-content-type="no"/>`, `text<html xmlns="http://www.w3.org/1999/xhtml"/>`, `<?xml version="1.0" encoding="UTF-8"?>text<html xmlns="http://www.w3.org/1999/xhtml"></html>`, ""},
		{"CDATA maps excluded", `<xsl:output method="xml" omit-xml-declaration="yes" cdata-section-elements="b" use-character-maps="m"/>` + ms, `<r a="aaa"><a>aaa</a><b>aaa&#13;]]&gt;</b></r>`, `<r a="AAA"><a>AAA</a><b><![CDATA[aaa]]>&#xD;<![CDATA[]]]]><![CDATA[>]]></b></r>`, `contains($s,'<a>AAA</a>') and contains($s,'<![CDATA[aaa') and not(contains($s,'BAD'))`},
		{"CDATA namespace union", `<xsl:output method="xml" indent="no" omit-xml-declaration="yes" xmlns="urn:r" cdata-section-elements="a"/><xsl:output xmlns="urn:r" cdata-section-elements="b"/>`, `<r xmlns="urn:r"><a>x&amp;y</a><b>z&lt;t</b><a xmlns="">x&amp;y</a></r>`, `<r xmlns="urn:r"><a><![CDATA[x&y]]></a><b><![CDATA[z<t]]></b><a xmlns="">x&amp;y</a></r>`, ""},
		{"CDATA no namespace stays exact", `<xsl:output method="xml" indent="no" omit-xml-declaration="yes" cdata-section-elements="a"/>`, `<r><a>x&amp;y</a><a xmlns="urn:r">x&amp;y</a></r>`, `<r><a><![CDATA[x&y]]></a><a xmlns="urn:r">x&amp;y</a></r>`, ""},
		{"CDATA fallback namespace stays exact", `<xsl:output method="xml" indent="no" omit-xml-declaration="yes" cdata-section-elements="a"/>`, `<r><xsl:text disable-output-escaping="yes">x</xsl:text><a xmlns="urn:r">x&amp;y</a></r>`, `<r>x<a xmlns="urn:r">x&amp;y</a></r>`, ""},
	}
	return slices.Concat(tests, characterExpansionCases(), htmlNamespaceCases(), htmlCDATACases(), htmlVersionCases(), xmlControlCases(), xhtmlSerializationCases(), serializationSequenceMarkupCases(), serializationParameterBoundaryCases())
}

// These elementary vectors exercise the actual selected host paths. Their
// expectations are the published declaration, character-reference and BOM rules.
func serializationParameterBoundaryCases() []markupSerializationCase {
	var cases []markupSerializationCase
	for _, method := range []string{"xml", "xhtml", "html", "text"} {
		plain := `<r>é</r>`
		if method == "text" {
			plain = "é"
		}
		output := `<xsl:output method="` + method + `" indent="no" omit-xml-declaration="yes"`
		for _, bom := range []string{"yes", "no"} {
			want := plain
			if bom == "yes" {
				want = "\uFEFF" + want
			}
			cases = append(cases, markupSerializationCase{strings.ToUpper(method) + " UTF8 BOM " + bom, output + ` encoding="UTF-8" byte-order-mark="` + bom + `"/>`, `<r>é</r>`, want, ""})
		}
		if method == "text" {
			continue
		}
		ascii := `<r>&#233;</r>`
		if method == "html" {
			ascii = `<r>&#xE9;</r>`
		}
		check := `string(parse-xml($s)) eq 'é' and (every $c in string-to-codepoints($s) satisfies $c lt 128)`
		cases = append(cases, markupSerializationCase{strings.ToUpper(method) + " ASCII text reference", output + ` encoding="US-ASCII"/>`, `<r>é</r>`, ascii, check})
		if method == "html" {
			continue
		}
		declaration := `<xsl:output method="` + method + `" indent="no" omit-xml-declaration="no"`
		cases = append(cases, markupSerializationCase{strings.ToUpper(method) + " standalone declaration", declaration + ` standalone="yes"/>`, `<r/>`, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><r` + map[string]string{"xml": "/>", "xhtml": "></r>"}[method], ""})
		cases = append(cases, markupSerializationCase{strings.ToUpper(method) + " XML11 declaration", declaration + ` version="1.1"/>`, `<r/>`, `<?xml version="1.1" encoding="UTF-8"?><r` + map[string]string{"xml": "/>", "xhtml": "></r>"}[method], ""})
		cases = append(cases, markupSerializationCase{strings.ToUpper(method) + " CDATA exact selection", output + ` cdata-section-elements="a"/>`, `<r><a>x&amp;y</a><b>x&amp;y</b></r>`, `<r><a><![CDATA[x&y]]></a><b>x&amp;y</b></r>`, ""})
	}
	cases = append(cases,
		markupSerializationCase{"Sequence adjacent atomics", `<xsl:output method="xml" omit-xml-declaration="yes"/>`, `<xsl:sequence select="(1,'',2)"/>`, "1  2", ""},
		markupSerializationCase{"Sequence empty document interrupts atomics", `<xsl:output method="xml" omit-xml-declaration="yes"/>`, `<xsl:sequence select="1"/><xsl:document/><xsl:sequence select="2"/>`, "12", ""},
		markupSerializationCase{"Sequence text coalesces before normalization", `<xsl:output method="xml" omit-xml-declaration="yes" normalization-form="NFC"/>`, `<xsl:value-of select="'e'"/><xsl:sequence select="codepoints-to-string(769)"/>`, "é", ""},
	)
	cases = append(cases,
		markupSerializationCase{"HTML media-type metadata", `<xsl:output method="html" version="4.01" indent="no" media-type="application/proof" include-content-type="yes"/>`, `<html><head><title>x</title></head></html>`, `<html><head><meta http-equiv="Content-Type" content="application/proof; charset=UTF-8"><title>x</title></head></html>`, ""},
		markupSerializationCase{"XHTML media-type metadata", `<xsl:output method="xhtml" omit-xml-declaration="yes" indent="no" media-type="application/proof" include-content-type="yes"/>`, `<html xmlns="http://www.w3.org/1999/xhtml"><head><title>x</title></head></html>`, `<html xmlns="http://www.w3.org/1999/xhtml"><head><meta http-equiv="Content-Type" content="application/proof; charset=UTF-8" /><title>x</title></head></html>`, ""},
		markupSerializationCase{"XHTML character map original values", `<xsl:output method="xhtml" omit-xml-declaration="yes" indent="no" use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="a" string="&lt;x/&gt;"/></xsl:character-map>`, `<r a="a">a</r>`, `<r a="<x/>"><x/></r>`, ""},
	)

	cases = append(cases,
		markupSerializationCase{"HTML ordinary attribute delimiters", `<xsl:output method="html" version="4.01" indent="no"/>`, `<r a="&lt;&amp;{{a}}&amp;z"/>`, `<r a="<&{a}&amp;z"></r>`, ""},
		markupSerializationCase{"HTML URI attribute delimiters", `<xsl:output method="html" version="4.01" indent="no"/>`, `<a href="é&lt;&amp;{{a}}&amp;z"/>`, `<a href="%C3%A9<&{a}&amp;z"></a>`, ""},
		markupSerializationCase{"HTML normalized attribute delimiters", `<xsl:output method="html" version="4.01" indent="no" normalization-form="NFD"/>`, `<r a="é&lt;&amp;{{a}}&amp;z"/>`, "<r a=\"e\u0301<&{a}&amp;z\"></r>", ""},
		markupSerializationCase{"XML attribute delimiter contrast", `<xsl:output method="xml" omit-xml-declaration="yes" indent="no"/>`, `<r a="&lt;&amp;{{a}}&amp;z"/>`, `<r a="&lt;&amp;{a}&amp;z"/>`, ""},
		markupSerializationCase{"XHTML attribute delimiter contrast", `<xsl:output method="xhtml" omit-xml-declaration="yes" indent="no"/>`, `<a xmlns="http://www.w3.org/1999/xhtml" href="é&lt;&amp;{{a}}&amp;z"/>`, `<a xmlns="http://www.w3.org/1999/xhtml" href="%C3%A9&lt;&amp;{a}&amp;z"></a>`, ""},
	)

	cases = append(cases,
		markupSerializationCase{"HTML recognized void and foreign markup", `<xsl:output method="html" version="4.01" indent="no"/>`, `<r><BR/><input/><p>x</p><script>&lt;&amp;&gt;</script><x:br xmlns:x="urn:x"/></r>`, `<r><BR><input><p>x</p><script><&></script><x:br xmlns:x="urn:x"></x:br></r>`, `matches($s,'^<r><BR><input><p>x</p><script><&></script><x:br xmlns:x="urn:x"(/>|></x:br>)</r>$')`},
		markupSerializationCase{"HTML character data contexts", `<xsl:output method="html" version="4.01" indent="no"/>`, `<r>&lt;&amp;<script>&lt;&amp;</script><foreign xmlns="urn:x">&lt;&amp;</foreign></r>`, `<r>&lt;&amp;<script><&</script><foreign xmlns="urn:x">&lt;&amp;</foreign></r>`, ""},
		markupSerializationCase{"HTML explicit item separator", `<xsl:output method="html" item-separator="|"/>`, `<xsl:sequence select="('a','b')"/>`, "a|b", ""},
		markupSerializationCase{"TEXT explicit item separator", `<xsl:output method="text" item-separator="|"/>`, `<xsl:sequence select="('a','b')"/>`, "a|b", ""},
	)

	cases = append(cases, markupSerializationCase{"XHTML explicit item separator", `<xsl:output method="xhtml" omit-xml-declaration="yes" item-separator="|"/>`, `<xsl:sequence select="('a','b')"/>`, "a|b", ""})

	return cases
}

func htmlNamespaceCases() []markupSerializationCase {
	const html5 = `<xsl:output method="html" html-version="5" indent="no" include-content-type="no"/>`
	const html4 = `<xsl:output method="html" html-version="4.01" indent="no" include-content-type="no"/>`
	const svg = "http://www.w3.org/2000/svg"
	const math = "http://www.w3.org/1998/Math/MathML"
	const xhtml = "http://www.w3.org/1999/xhtml"
	cases := make([]markupSerializationCase, 0, 25)
	cases = append(cases, []markupSerializationCase{
		{"HTML5 XML island special names", html5, `<svg xmlns="` + svg + `"><script>&lt;&amp;&gt;</script><br disabled="disabled" href="café"/></svg>`, `<svg xmlns="` + svg + `"><script>&lt;&amp;&gt;</script><br disabled="disabled" href="café"></br></svg>`, ""},
		{"HTML4 XHTML XML island", html4, `<h:html xmlns:h="` + xhtml + `"><h:script>&lt;&amp;&gt;</h:script><h:br disabled="disabled" href="café"/></h:html>`, `<h:html xmlns:h="` + xhtml + `"><h:script>&lt;&amp;&gt;</h:script><h:br disabled="disabled" href="café"></h:br></h:html>`, ""},
		{"HTML5 XHTML prefixes", html5, `<h:html xmlns:h="` + xhtml + `"><h:body><h:br/></h:body></h:html>`, `<!DOCTYPE html><html xmlns="` + xhtml + `"><body><br></body></html>`, `matches($s,'^<!DOCTYPE (html|HTML)>\s*<html xmlns="http://www.w3.org/1999/xhtml"><body><br></body></html>$')`},
		{"HTML5 descendant attribute prefix", html5, `<m:math xmlns:m="` + math + `"><m:mi m:a="v"/></m:math>`, `<math xmlns="` + math + `"><mi xmlns:m="` + math + `" m:a="v"></mi></math>`, ""},
		{"HTML5 own attribute prefix", html5, `<s:svg xmlns:s="` + svg + `" s:a="v"/>`, `<svg xmlns:s="` + svg + `" xmlns="` + svg + `" s:a="v"></svg>`, ""},
		{"HTML5 conflicting default binding", html5, `<s:svg xmlns:s="` + svg + `" xmlns="urn:other"><s:g/></s:svg>`, `<svg xmlns="` + svg + `"><g></g></svg>`, ""},
		{"HTML5 nested HTML binding", html5, `<html><body xmlns:p="urn:p"><p p:a="v"/></body></html>`, `<!DOCTYPE html><html><body xmlns:p="urn:p"><p p:a="v"></p></body></html>`, ""},
		{"HTML5 foreign head", `<xsl:output method="html" html-version="5" indent="no" include-content-type="yes"/>`, `<html><m:head xmlns:m="` + math + `"><m:title>x</m:title></m:head></html>`, `<!DOCTYPE html><html><head xmlns="` + math + `"><title>x</title></head></html>`, ""},
		{"HTML foreign default namespace", html5, `<r xmlns="urn:foreign"><a href="café" disabled="disabled"/><script>&lt;&amp;&gt;</script></r>`, `<r xmlns="urn:foreign"><a href="café" disabled="disabled"></a><script>&lt;&amp;&gt;</script></r>`, ""},
		{"HTML namespaced attributes", html5, `<html xmlns:p="urn:p"><p p:disabled="disabled" p:href="café"/></html>`, `<!DOCTYPE html><html xmlns:p="urn:p"><p p:disabled="disabled" p:href="café"></p></html>`, ""},
		{"HTML implicit XML namespace", html5, `<r xmlns:xml="http://www.w3.org/XML/1998/namespace" xml:lang="en"/>`, `<r xml:lang="en"></r>`, ""},
		{"HTML foreign prefixed void", html5, `<f:br xmlns:f="urn:foreign" disabled="disabled"/>`, `<f:br xmlns:f="urn:foreign" disabled="disabled"></f:br>`, ""},
	}...)
	const metadata = `<xsl:output method="html" html-version="5" indent="no" include-content-type="yes"/>`
	const head = `<head><title>x</title><meta http-equiv=" content-type " content="old"/><meta http-equiv="CONTENT-TYPE" content="old2"/></head>`
	const wantedHead = `<head><meta http-equiv="Content-Type" content="text/html; charset=UTF-8"><title>x</title></head>`
	cases = append(cases, markupSerializationCase{"HTML5 metadata first and unique", metadata, head, wantedHead, `$s eq '` + wantedHead + `'`})
	cases = append(cases, markupSerializationCase{"HTML5 nested metadata", metadata, `<r><section>` + head + `</section></r>`, `<r><section>` + wantedHead + `</section></r>`, `$s eq '<r><section>` + wantedHead + `</section></r>'`})
	// Appendix D URI attributes include uncommon HTML 4 and HTML 5 names.
	const uris = `<r><object archive="café" classid="café" codebase="café" data="café" datasrc="café" usemap="café"/><blockquote cite="café"/><script for="café" src="café"/><input formaction="café" longdesc="café" usemap="café" value="café"/><command icon="café"/><video poster="café" src="café"/><head profile="café"/><a name="café" href="café"/></r>`
	const encodedURIs = `<r><object archive="caf%C3%A9" classid="caf%C3%A9" codebase="caf%C3%A9" data="caf%C3%A9" datasrc="caf%C3%A9" usemap="caf%C3%A9"></object><blockquote cite="caf%C3%A9"></blockquote><script for="caf%C3%A9" src="caf%C3%A9"></script><input formaction="caf%C3%A9" longdesc="café" usemap="caf%C3%A9" value="caf%C3%A9"><command icon="caf%C3%A9"></command><video poster="caf%C3%A9" src="caf%C3%A9"></video><head profile="caf%C3%A9"></head><a name="caf%C3%A9" href="caf%C3%A9"></a></r>`
	cases = append(cases, markupSerializationCase{"HTML URI attribute names", html5, uris, encodedURIs, `$s eq '` + encodedURIs + `'`})
	const otherAttrs = `<r href="café" src="café" action="café"><a src="café"/><input href="café"/><p xmlns:p="urn:p" p:href="café"/></r>`
	const wantedOtherAttrs = `<r href="café" src="café" action="café"><a src="café"></a><input href="café"><p xmlns:p="urn:p" p:href="café"></p></r>`
	cases = append(cases, markupSerializationCase{"HTML ordinary attributes", html5, otherAttrs, wantedOtherAttrs, `$s eq '` + wantedOtherAttrs + `'`})
	cases = append(cases, markupSerializationCase{"HTML5 matching default binding", html5, `<s:svg xmlns:s="` + svg + `" xmlns="` + svg + `"><s:g/></s:svg>`, `<svg xmlns="` + svg + `"><g></g></svg>`, ""})
	for _, index := range []int{0, 3, 7, 12, 13, 14, 15, 16} {
		fallback := cases[index]
		fallback.name += " fallback"
		fallback.body = `<xsl:text disable-output-escaping="yes">X</xsl:text>` + fallback.body
		fallback.want = "X" + strings.TrimPrefix(fallback.want, "<!DOCTYPE html>")
		if fallback.check != "" {
			fallback.check = `$s eq '` + strings.ReplaceAll(fallback.want, "'", "''") + `'`
		}
		cases = append(cases, fallback)
	}
	for i := range cases {
		if cases[i].check != "" {
			continue
		}
		want := strings.TrimPrefix(cases[i].want, "<!DOCTYPE html>")
		cases[i].check = `deep-equal(parse-xml-fragment(replace($s,'<!DOCTYPE (html|HTML)>\s*','')),parse-xml-fragment('` + strings.ReplaceAll(want, "'", "''") + `'))`
		if cases[i].declarations == html5 {
			cases[i].check += ` and not(matches($s,'</?[msh]:'))`
		}
	}
	return cases
}

func htmlSerializationExpressions() []string {
	tests := htmlNamespaceCases()
	expressions := make([]string, 0, len(tests))
	for _, test := range tests {
		if strings.Contains(test.body, "<xsl:text") {
			continue // disable-output-escaping belongs to XSLT instructions
		}
		expressions = append(expressions, htmlSerializationExpression(test))
	}
	return expressions
}

func htmlSerializationExpression(test markupSerializationCase) string {
	version, contentType := "5", "false()"
	if strings.Contains(test.declarations, `html-version="4.01"`) {
		version = "4.01"
	}
	if strings.Contains(test.declarations, `include-content-type="yes"`) {
		contentType = "true()"
	}
	return `let $s := serialize(parse-xml('` + strings.ReplaceAll(test.body, "'", "''") + `'),map{'method':'html','html-version':` + version + `,'include-content-type':` + contentType + `,'indent':false()}) return ` + test.check
}

func characterExpansionCases() []markupSerializationCase {
	const mapC = `<xsl:character-map name="m"><xsl:output-character character="c" string="#ç#"/></xsl:character-map>`
	const nfd = `<xsl:output method="xml" indent="no" omit-xml-declaration="yes" normalization-form="NFD" use-character-maps="m"/>`
	const nfc = `<xsl:output method="xml" indent="no" omit-xml-declaration="yes" normalization-form="NFC" use-character-maps="m"/>`
	return []markupSerializationCase{
		{"XML xml space preserve indentation", `<xsl:output method="xml" indent="yes" omit-xml-declaration="yes"/>`, `<r xml:space="preserve"><a><b/></a><c/></r>`, `<r xml:space="preserve"><a><b/></a><c/></r>`, `normalize-space($s) eq '<r xml:space="preserve"><a><b/></a><c/></r>'`},
		{"XML xml space default override", `<xsl:output method="xml" indent="yes" omit-xml-declaration="yes"/>`, `<r xml:space="preserve"><a xml:space="default"><b/></a></r>`, "<r xml:space=\"preserve\"><a xml:space=\"default\">\n    <b/>\n  </a></r>", `let $r:=parse-xml($s)/r return $r/@xml:space eq 'preserve' and count($r/node()) eq 1 and $r/a/@xml:space eq 'default' and count($r/a/*) eq 1 and exists($r/a/b) and (every $t in $r/a/text() satisfies matches(string($t),'^\s*$'))`},
		{"NFD character map immunity", nfd + mapC, `<r a="abcçde">abcçde</r>`, "<r a=\"ab#ç#c\u0327de\">ab#ç#c\u0327de</r>", ""},
		{"NFC map matches original", nfc + `<xsl:character-map name="m"><xsl:output-character character="é" string="BAD"/></xsl:character-map>`, "<r a=\"e\u0301\">e\u0301</r>", `<r a="é">é</r>`, ""},
		{"NFC map boundaries", nfc + `<xsl:character-map name="m"><xsl:output-character character="@" string="e"/></xsl:character-map>`, "<r a=\"@\u0301\">@\u0301</r>", "<r a=\"e\u0301\">e\u0301</r>", ""},
		{"Namespace character expansion excluded", nfd + `<xsl:character-map name="m"><xsl:output-character character="u" string="U"/></xsl:character-map>`, `<r xmlns="urn:é" u="u">u</r>`, `<r xmlns="urn:é" u="U">U</r>`, ""},
		{"Names and namespaces normalization excluded", `<xsl:output method="xml" indent="no" omit-xml-declaration="yes" normalization-form="NFD"/>`, `<é xmlns="urn:é" é="é">é</é>`, "<é xmlns=\"urn:é\" é=\"e\u0301\">e\u0301</é>", ""},
		{"NFD fallback immunity", nfd + mapC, `<r a="abcçde"><xsl:text disable-output-escaping="yes">x</xsl:text>abcçde</r>`, "<r a=\"ab#ç#c\u0327de\">xab#ç#c\u0327de</r>", ""},
		{"NFD HTML map immunity", `<xsl:output method="html" indent="no" normalization-form="NFD" use-character-maps="m"/>` + mapC, `<r a="abcçde">abcçde</r>`, "<r a=\"ab#ç#c\u0327de\">ab#ç#c\u0327de</r>", ""},
		{"NFD text map immunity", `<xsl:output method="text" normalization-form="NFD" use-character-maps="m"/>` + mapC, `<r>abcçde</r>`, "ab#ç#c\u0327de", ""},
	}
}

// DTD whitespace and the HTML name's case may vary between serializers.
// Native API tests above retain an exact-byte expectation for every case.
func markupSerializationCheck(test markupSerializationCase) string {
	if test.check != "" {
		return test.check
	}
	before, rest, found := strings.Cut(test.want, "<!DOCTYPE ")
	if found {
		declaration, after, _ := strings.Cut(rest, ">")
		declarationPattern := strings.ReplaceAll(regexp.QuoteMeta(declaration), " ", `\s+`)
		if strings.HasPrefix(test.name, "HTML ") && strings.HasPrefix(declaration, "html") {
			declarationPattern = `(html|HTML)` + strings.TrimPrefix(declarationPattern, "html")
		}
		pattern := "^" + regexp.QuoteMeta(before) + `\s*<!DOCTYPE ` + declarationPattern + `>\s*` + regexp.QuoteMeta(after) + "$"
		return `matches($s,'` + strings.ReplaceAll(pattern, "'", "''") + `')`
	}
	return `$s eq '` + strings.ReplaceAll(test.want, "'", "''") + `'`
}

func markupSerializationSheet(test markupSerializationCase, secondary bool) string {
	body := test.body
	if secondary {
		body += `<xsl:result-document href="secondary">` + test.body + `</xsl:result-document>`
	}
	return `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0">` + test.declarations + `<xsl:template name="start">` + body + `</xsl:template></xsl:stylesheet>`
}

func TestMarkupSerializationContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range markupSerializationCases() {
		t.Run(test.name, func(t *testing.T) {
			compiled := stylesheet(t, e, markupSerializationSheet(test, true))
			for _, mode := range []transform.ResultMode{transform.ResultRaw, transform.ResultDefault, transform.ResultDocument} {
				result, err := compiled.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: mode})
				if err != nil {
					t.Fatal(err)
				}
				output, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatalf("mode %d: %v", mode, err)
				}
				if string(output.Primary) != test.want || string(output.Secondary["secondary"]) != test.want {
					t.Fatalf("mode %d: %q / %v, %v; want %q", mode, output.Primary, output.Secondary, err, test.want)
				}
				var writer, secondary bytes.Buffer
				if _, err := result.WriterTo(t.Context()).WriteTo(&writer); err != nil || writer.String() != test.want {
					t.Fatal(writer.String(), err)
				}
				if _, err := result.WriteSecondary(t.Context(), "secondary", &secondary); err != nil || secondary.String() != test.want {
					t.Fatal(secondary.String(), err)
				}
			}
		})
	}
}

func xmlSerializationExpressions() []string {
	return []string{
		`let $s := serialize(parse-xml('<!--lead--><?p v?><r><c/></r>'),map{'doctype-system':'d.dtd','omit-xml-declaration':true(),'indent':false()}) return matches($s,'^<!--lead--><\?p v\?>\s*<!DOCTYPE r\s+SYSTEM\s+"d.dtd">\s*<r><c/></r>$')`,
		`let $s := serialize(parse-xml('<!--lead--><p:r xmlns:p="urn:r"/>'),map{'doctype-system':'d.dtd','omit-xml-declaration':true(),'indent':false()}) return matches($s,'^<!--lead-->\s*<!DOCTYPE p:r\s+SYSTEM\s+"d.dtd">\s*<p:r xmlns:p="urn:r"/>$')`,
		`serialize(parse-xml-fragment('<!--lead--><?p v?>'),map{'doctype-system':'d.dtd','omit-xml-declaration':true()}) eq '<!--lead--><?p v?>'`,
		`let $s := serialize(parse-xml('<r a="aaa"><a>aaa</a><b>aaa</b></r>'),map{'cdata-section-elements':QName('','b'),'use-character-maps':map{'a':'A'},'omit-xml-declaration':true(),'indent':false()}) return $s eq '<r a="AAA"><a>AAA</a><b><![CDATA[aaa]]></b></r>'`,
		`serialize(parse-xml('<r a="abcçde">abcçde</r>'),map{'normalization-form':'NFD','use-character-maps':map{'c':'#ç#'},'omit-xml-declaration':true(),'indent':false()}) eq concat('<r a="ab#ç#c',codepoints-to-string(807),'de">ab#ç#c',codepoints-to-string(807),'de</r>')`,
		`serialize(parse-xml('<r xmlns="urn:é" u="u">u</r>'),map{'normalization-form':'NFD','use-character-maps':map{'u':'U'},'omit-xml-declaration':true(),'indent':false()}) eq '<r xmlns="urn:é" u="U">U</r>'`,
	}
}

func defaultMarkupMethodExpressions() []string {
	expressions := make([]string, 0, 4)
	for _, test := range []struct {
		version  string
		name     string
		explicit bool
		xhtml    bool
	}{
		{"1.0", "html", false, false},
		{"1.0", "html", true, true},
		{"3.0", "html", false, true},
		{"3.0", "HTML", false, false},
	} {
		body := `<` + test.name + ` xmlns="http://www.w3.org/1999/xhtml"><a href="file:///café">link</a></` + test.name + `>`
		if test.explicit {
			body = `<xsl:result-document>` + body + `</xsl:result-document>`
		}
		source := `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="` + test.version + `"><xsl:template name="start">` + body + `</xsl:template></xsl:stylesheet>`
		want := `href="file:///café"`
		if test.xhtml {
			want = `href="file:///caf%C3%A9"`
		}
		expressions = append(expressions, `contains(transform(map{'stylesheet-text':'`+source+`','xslt-version':3,'initial-template':QName('', 'start'),'delivery-format':'serialized'})?output,'`+want+`')`)
	}
	return expressions
}

func TestSerializeMarkupContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, expression := range slices.Concat(xmlSerializationExpressions(), defaultMarkupMethodExpressions(), htmlSerializationExpressions()) {
		value, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if err != nil || text(t, value) != nameTrue {
			t.Fatal(expression, value, err)
		}
	}
}

func TestXSLTISO88591MarkupEncoding(t *testing.T) {
	e := engine(t, transform.Config{})
	source, err := e.Parse(t.Context(), []byte("<root/>"))
	if err != nil {
		t.Fatal(err)
	}

	const markup = `<doc a="€">€é</doc>`
	const expectedXML = "<doc a=\"&#8364;\">&#8364;\xe9</doc>"
	for _, test := range []struct{ method, want string }{
		{"xml", expectedXML},
		{"xhtml", expectedXML},
		{"html", "<doc a=\"\x80\">\x80\xe9</doc>"},
	} {
		for _, mode := range []struct{ name, attributes string }{
			{"default", ""},
			{"fully-normalized", ` normalization-form="fully-normalized"`},
		} {
			t.Run(test.method+"/"+mode.name, func(t *testing.T) {
				sheet := stylesheet(t, e, sheetStart+version30+`" exclude-result-prefixes="xs"><xsl:output method="`+test.method+
					`" encoding="ISO-8859-1" omit-xml-declaration="yes"`+mode.attributes+`/>`+
					`<xsl:template match="/">`+markup+`</xsl:template></xsl:stylesheet>`)
				result, err := sheet.Transform(t.Context(), source, transform.XSLTContext{})
				if err != nil {
					t.Fatal(err)
				}

				if got := string(result.Primary); got != test.want {
					t.Fatalf("output = %q; want %q", got, test.want)
				}
			})
		}
	}
}

func TestXSLTMarkupRejectsInvalidEncodingName(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, tc := range []struct{ name, method, options string }{
		{"XML streaming", "xml", ""},
		{"XML streaming without declaration", "xml", ` omit-xml-declaration="yes"`},
		{"XML buffered", "xml", ` normalization-form="fully-normalized"`},
		{"XML buffered without declaration", "xml", ` normalization-form="fully-normalized" omit-xml-declaration="yes"`},
		{"XHTML buffered", "xhtml", ""},
		{"XHTML buffered without declaration", "xhtml", ` omit-xml-declaration="yes"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sheet := stylesheet(t, e, markupSerializationSheet(markupSerializationCase{
				declarations: `<xsl:output method="` + tc.method + `" encoding=" UTF-8 "` + tc.options + `/>`,
				body:         `<r>café</r>`,
			}, false))
			result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
			if err != nil {
				t.Fatal(err)
			}

			var dst bytes.Buffer
			n, err := result.WriterTo(t.Context()).WriteTo(&dst)
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != "SERE0006" || n != 0 || dst.Len() != 0 {
				t.Fatalf("WriteTo = %d bytes, %v, output %q; want SERE0006 with no bytes", n, err, dst.String())
			}
		})
	}
}

func TestResultOutputEncoding(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, explicit := range []bool{false, true} {
		primary := `text`
		if explicit {
			primary = `<xsl:result-document encoding="{$encoding}">text</xsl:result-document>`
		}
		source := `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0"><xsl:param name="encoding"/><xsl:output method="text"/><xsl:template name="start">` + primary + `<xsl:result-document href="secondary" encoding="{$encoding}">text</xsl:result-document></xsl:template></xsl:stylesheet>`
		compiled := stylesheet(t, e, source)
		for _, mode := range []transform.ResultMode{transform.ResultRaw, transform.ResultDefault, transform.ResultDocument} {
			results := make([]*transform.Result, 0, 2)
			for _, encoding := range []string{"ISO-8859-1", "UTF-16LE"} {
				result, err := compiled.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: mode, Parameters: transform.Bindings{{Local: "encoding"}: transform.Values(transform.String(encoding))}})
				if err != nil {
					t.Fatal(err)
				}
				results = append(results, result)
			}
			for i, encoding := range []string{"ISO-8859-1", "UTF-16LE"} {
				result := results[i]
				primaryEncoding := "UTF-8"
				if explicit {
					primaryEncoding = encoding
				}
				for uri, want := range map[string]string{"": primaryEncoding, "secondary": encoding} {
					got, err := result.OutputEncoding(uri)
					if err != nil || got != want {
						t.Fatal(explicit, mode, uri, got, err, want)
					}
				}
				if _, err := result.OutputEncoding("missing"); !errors.Is(err, transform.ErrInput) {
					t.Fatal(err)
				}
			}
		}
	}
	for _, result := range []*transform.Result{nil, new(transform.Result)} {
		if _, err := result.OutputEncoding(""); !errors.Is(err, transform.ErrInput) {
			t.Fatal(err)
		}
	}
	// The adaptive method ignores its encoding parameter and writes UTF-8.
	adaptive := markupSerializationCase{declarations: `<xsl:output method="adaptive" encoding="US-ASCII"/>`, body: `<r>ª</r>`}
	result, err := stylesheet(t, e, markupSerializationSheet(adaptive, false)).Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
	if err != nil {
		t.Fatal(err)
	}
	if encoding, err := result.OutputEncoding(""); err != nil || encoding != "UTF-8" {
		t.Fatal(encoding, err)
	}
}

func TestOutputNameListsAcrossImports(t *testing.T) {
	const header = `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0">`
	modules := map[string]string{
		"urn:low":    header + `<xsl:output cdata-section-elements="a" suppress-indentation="b"/></xsl:stylesheet>`,
		"urn:middle": header + `<xsl:import href="urn:low"/><xsl:output cdata-section-elements="c" suppress-indentation="d"/></xsl:stylesheet>`,
	}
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
		source, ok := modules[uri]
		if !ok {
			return nil, transform.ErrResource
		}
		return io.NopCloser(strings.NewReader(source)), ctx.Err()
	})})
	compiled := stylesheet(t, e, header+`<xsl:import href="urn:middle"/><xsl:output method="xml" indent="yes" omit-xml-declaration="yes" cdata-section-elements="e" suppress-indentation="f"/><xsl:template name="start"><r><a>x&amp;y</a><c>x&amp;y</c><e>x&amp;y</e><b><z/></b><d><z/></d><f><z/></f></r><xsl:result-document href="secondary" xmlns="urn:r" cdata-section-elements="b"><r><b>x&amp;y</b><b xmlns="">x&amp;y</b></r></xsl:result-document></xsl:template></xsl:stylesheet>`)
	result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
	if err != nil {
		t.Fatal(err)
	}
	primary := string(result.Primary)
	for _, fragment := range []string{"\n", `<a><![CDATA[x&y]]></a>`, `<c><![CDATA[x&y]]></c>`, `<e><![CDATA[x&y]]></e>`, `<b><z/></b>`, `<d><z/></d>`, `<f><z/></f>`} {
		if !strings.Contains(primary, fragment) {
			t.Fatal("imported output name list lost", fragment, primary)
		}
	}
	secondary := string(result.Secondary["secondary"])
	if !strings.Contains(secondary, `<b><![CDATA[x&y]]></b>`) || !strings.Contains(secondary, `<b xmlns="">x&amp;y</b>`) {
		t.Fatal("dynamic CDATA namespace", secondary)
	}
}

func TestMarkupSerializationDestinationErrors(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range slices.Concat(markupSerializationCases(), jsonCharacterExpansionMarkupCases()) {
		t.Run(test.name, func(t *testing.T) {
			result, err := stylesheet(t, e, markupSerializationSheet(test, true)).Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
			if err != nil {
				t.Fatal(err)
			}
			for _, limit := range []int{1, len(test.want) / 2, len(test.want) - 1} {
				for _, secondary := range []bool{false, true} {
					writer := &markupCutWriter{remaining: limit}
					var n int64
					if secondary {
						n, err = result.WriteSecondary(t.Context(), "secondary", writer)
					} else {
						n, err = result.WriterTo(t.Context()).WriteTo(writer)
					}
					if !errors.Is(err, io.ErrClosedPipe) || n != int64(limit) || writer.String() != test.want[:limit] {
						t.Fatalf("limit %d, secondary %v: %d %q %v", limit, secondary, n, writer.String(), err)
					}
				}
			}
			output, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if string(output.Primary) != test.want || string(output.Secondary["secondary"]) != test.want {
				t.Fatal("failed write changed the result", output, err)
			}
		})
	}
}

// TestStreamingSequenceAdjacency checks that atomic values are joined before
// document children are expanded.
// See https://www.w3.org/TR/xslt-xquery-serialization-31/#serdm.
func TestStreamingSequenceAdjacency(t *testing.T) {
	e := engine(t, transform.Config{})

	cases := []struct {
		body string
		want string
	}{
		{`<xsl:sequence select="('a','','b')"/><xsl:sequence select="''"/><xsl:sequence select="'c'"/>`, "a  b  c"},
		{`<xsl:sequence select="'a'"/><xsl:document/><xsl:sequence select="'b'"/>`, "ab"},
		{`<xsl:sequence select="'a'"/><xsl:text/><xsl:sequence select="'b'"/>`, "ab"},
		{`<xsl:variable name="v"><a/><xsl:sequence select="('one','two')"/><b/></xsl:variable><xsl:value-of select="$v"/>`, "one two"},
	}
	for _, tc := range cases {
		s := stylesheet(t, e, sheet(version30, `<xsl:template name="start">`+tc.body+`</xsl:template>`))

		out, err := s.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
		if err != nil {
			t.Fatal(err)
		}

		if got := string(out.Primary); got != tc.want {
			t.Fatalf("%s: got %q, want %q", tc.body, got, tc.want)
		}
	}
}

func BenchmarkSerializationStreaming(b *testing.B) {
	cases := []struct {
		method   string
		encoding string
	}{
		{serializationXML, serializationUTF8},
		{serializationHTML, serializationUTF8},
		{serializationJSON, serializationUTF8},
		{serializationText, serializationUTF8},
		{serializationXML, "UTF-16"},
		{serializationHTML, xmlLatinEncoding},
	}
	for _, tc := range cases {
		for _, content := range []string{"plain", "escaped", serializationControls} {
			if content == serializationControls && tc.method != serializationJSON {
				continue
			}

			for _, size := range []int{16 << 10, 1 << 20} {
				b.Run(fmt.Sprintf("%s/%s/%s/%d", tc.method, serializationEncoding(tc.encoding), content, size), func(b *testing.B) {
					payload := serializationPayload(tc.method, content, size)
					result := serializationFixture(b, tc.method, tc.encoding, payload)
					benchmarkSerializationResult(b, result, size)
				})
			}
		}
	}
}

// BenchmarkNormalizationStreaming measures requested NFC over resident results.
// Compilation and result construction are excluded from serialization timings.
func BenchmarkNormalizationStreaming(b *testing.B) {
	for _, method := range []string{serializationXML, serializationHTML, serializationText} {
		for _, size := range []int{16 << 10, 1 << 20} {
			b.Run(fmt.Sprintf("%s/%d", method, size), func(b *testing.B) {
				payload := strings.Repeat("e\u0301", size/3)
				e := engine(b, transform.Config{Limits: transform.Limits{MaxOutputBytes: 16 << 20}})
				compiled := stylesheet(b, e, sheetStart+version30+`"><xsl:param name="normalizationData"/><xsl:output method="`+method+`" normalization-form="NFC" omit-xml-declaration="yes" include-content-type="no"/><xsl:template name="start"><r><xsl:value-of select="$normalizationData"/></r></xsl:template></xsl:stylesheet>`)

				result, err := compiled.CallTemplate(b.Context(), nil, transform.Name{Local: nameStart}, transform.XSLTContext{Parameters: transform.Bindings{{Local: "normalizationData"}: transform.Values(transform.String(payload))}})
				if err != nil {
					b.Fatal(err)
				}

				writer := result.WriterTo(b.Context())
				b.ReportAllocs()
				b.SetBytes(int64(len(payload)))

				for b.Loop() {
					if _, err := writer.WriteTo(io.Discard); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func serializationEncoding(name string) string {
	if name == "" {
		return serializationUTF8
	}

	return name
}

func serializationPayload(method, content string, size int) string {
	character := "x"
	if content == serializationControls {
		character = "\x01"
	}

	if content == "escaped" {
		character = "&"
		if method == serializationJSON {
			character = "\""
		}
	}

	return strings.Repeat(character, size)
}

func benchmarkSerializationResult(b *testing.B, result *transform.Result, size int) {
	b.Helper()
	b.Run("Writer", func(b *testing.B) {
		writer := result.WriterTo(b.Context())
		b.ReportAllocs()
		b.SetBytes(int64(size))

		for b.Loop() {
			if _, err := writer.WriteTo(io.Discard); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Buffered", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(size))

		for b.Loop() {
			if _, err := result.Serialize(b.Context()); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func serializationFixture(b *testing.B, method, encoding, payload string) *transform.Result {
	b.Helper()
	e := engine(b, transform.Config{Limits: transform.Limits{MaxOutputBytes: 16 << 20}})

	body := `<r><xsl:value-of select="$data"/></r>`
	if method == serializationJSON {
		body = `<xsl:sequence select="map{'value':$data}"/>`
	}

	compiled := stylesheet(b, e, sheetStart+version30+`"><xsl:param name="data"/><xsl:output method="`+method+`" encoding="`+serializationEncoding(encoding)+`" omit-xml-declaration="yes"/><xsl:template name="start">`+body+`</xsl:template></xsl:stylesheet>`)

	result, err := compiled.CallTemplate(b.Context(), nil, transform.Name{Local: nameStart}, transform.XSLTContext{Parameters: transform.Bindings{{Local: "data"}: transform.Values(transform.String(payload))}})
	if err != nil {
		b.Fatal(err)
	}

	return result
}

func TestSerializationExactNormalization(t *testing.T) {
	e := engine(t, transform.Config{})
	input := "a" + strings.Repeat("\u0315", 4100) + "\u0300\u034f\u0301"
	want := "à" + strings.Repeat("\u0315", 4100) + "\u034f\u0301"

	for _, method := range []string{serializationXML, serializationHTML, serializationText, serializationJSON, "adaptive"} {
		t.Run(method, func(t *testing.T) {
			body := `<r a="{$normalizationData}"><xsl:value-of select="$normalizationData"/></r>`
			if method == "json" || method == "adaptive" {
				body = `<xsl:sequence select="$normalizationData"/>`
			}

			style := stylesheet(t, e, sheetStart+version30+`"><xsl:param name="normalizationData"/><xsl:output method="`+method+`" normalization-form="NFC" omit-xml-declaration="yes" include-content-type="no"/><xsl:template name="start">`+body+`</xsl:template></xsl:stylesheet>`)

			result, err := style.CallTemplate(t.Context(), nil, transform.Name{Local: nameStart}, transform.XSLTContext{Parameters: transform.Bindings{{Local: "normalizationData"}: transform.Values(transform.String(input))}})
			if err != nil {
				t.Fatal(err)
			}

			output, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			if !bytes.Contains(output.Primary, []byte(want)) || bytes.Count(output.Primary, []byte("\u034f")) != bytes.Count(output.Primary, []byte(want)) {
				t.Fatal("wrong normalization or CGJ insertion")
			}

			var streamed bytes.Buffer
			if _, err := result.WriterTo(t.Context()).WriteTo(&streamed); err != nil || !bytes.Equal(streamed.Bytes(), output.Primary) {
				t.Fatal("writer mismatch", err)
			}
		})
	}
}

type fullyNormalizedSerializationCase struct {
	name         string
	declarations string
	body         string
	want         string
	code         string
}

func fullyNormalizedSerializationCases() []fullyNormalizedSerializationCase {
	const markToA = `<xsl:character-map name="m"><xsl:output-character character="&#x301;" string="A"/></xsl:character-map>`
	const deleteX = `<xsl:character-map name="m"><xsl:output-character character="X" string=""/></xsl:character-map>`
	return []fullyNormalizedSerializationCase{
		{"mapped composing start", `use-character-maps="m"/>` + markToA, `<xsl:text>&#x301;</xsl:text>`, "A", ""},
		{"deleted composing start", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="&#x301;" string=""/></xsl:character-map>`, `<xsl:text>&#x301;</xsl:text>`, "", ""},
		{"deleted prefix exposes composing start", `use-character-maps="m"/>` + deleteX, `<xsl:text>X&#x301;</xsl:text>`, "", "SERE0012"},
		{"literal replacement composing start", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="A" string="&#x301;"/></xsl:character-map>`, `<xsl:text>A</xsl:text>`, "", "SERE0012"},
		{"escaped replacement excluded", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="A" string="&amp;#x301;"/></xsl:character-map>`, `<xsl:text>A</xsl:text>`, "&#x301;", ""},
		{"unmapped composing start", `/>`, `<xsl:text>&#x301;</xsl:text>`, "", "SERE0012"},
		{"Hangul vowel composing start", `/>`, `<xsl:text>&#x1161;</xsl:text>`, "", "SERE0012"},
		{"Hangul trailing composing start", `/>`, `<xsl:text>&#x11A8;</xsl:text>`, "", "SERE0012"},
		{"class zero CGJ start", `/>`, `<xsl:text>&#x34F;</xsl:text>`, "\u034f", ""},
		{"adjacent text coalesces", `/>`, `<xsl:text>A</xsl:text><xsl:text>&#x301;</xsl:text>`, "Á", ""},
		{"comment creates text boundary", `/>`, `<xsl:text>A</xsl:text><xsl:comment>c</xsl:comment><xsl:text>&#x301;</xsl:text>`, "", "SERE0012"},
		{"CDATA excludes map", `use-character-maps="m" cdata-section-elements="r"/>` + markToA, `<r>&#x301;</r>`, "", "SERE0012"},
		{"CDATA normalizes original text", `use-character-maps="m" cdata-section-elements="r"/>` + markToA, `<r>A&#x301;</r>`, "<r><![CDATA[Á]]></r>", ""},
		{"namespace expansion excluded", `use-character-maps="m"/>` + markToA, `<r xmlns:p="urn:e&#x301;"/>`, "<r xmlns:p=\"urn:e\u0301\"/>", ""},
		{"attribute is not character data", `/>`, `<r a="&#x301;"/>`, "<r a=\"\u0301\"/>", ""},
		{"comment content excluded", `/>`, `<xsl:comment>&#x301;</xsl:comment>`, "<!--\u0301-->", ""},
		{"text method flattens boundaries", `method="text"/>`, `<r>A<c/>&#x301;</r>`, "Á", ""},
		{"element composing name", `/>`, `<xsl:element name="&#x1161;"/>`, "", "SERE0012"},
		{"attribute composing name", `/>`, `<r><xsl:attribute name="&#x1161;">x</xsl:attribute></r>`, "", "SERE0012"},
		{"PI composing name", `/>`, `<xsl:processing-instruction name="&#x1161;">x</xsl:processing-instruction>`, "", "SERE0012"},
		{"prefixed composing local name", `/>`, `<xsl:element name="p:&#x1161;" namespace="urn:p"/>`, "<p:ᅡ xmlns:p=\"urn:p\"/>", ""},
		{"XHTML removes safe name prefix", `method="xhtml"/>`, `<xsl:element name="p:&#x1161;" namespace="http://www.w3.org/1999/xhtml"/>`, "", "SERE0012"},
		{"name interior CGJ", `/>`, `<xsl:element name="A&#x34F;"/>`, "<A\u034f/>", ""},
		{"name excludes character map", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&#x301;"/></xsl:character-map>`, `<X/>`, "<X/>", ""},
		{"text method excludes names", `method="text"/>`, `<xsl:element name="&#x1161;">x</xsl:element>`, "x", ""},
		{"attribute namespace fixup supplies prefix", `/>`, `<r><xsl:attribute name="&#x1161;" namespace="urn:a">x</xsl:attribute></r>`, `<r xmlns:ns0="urn:a" ns0:ᅡ="x"/>`, ""},
		{"mapped markup exposes composing start", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;r/>"/></xsl:character-map>`, `<xsl:text>X&#x301;</xsl:text>`, "", "SERE0012"},
		{"mapped markup followed by ordinary text", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;r/>"/></xsl:character-map>`, `<xsl:text>XA&#x301;</xsl:text>`, "<r/>Á", ""},
		{"mapped comment creates boundary", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;!--c-->"/></xsl:character-map>`, `<xsl:text>AX&#x301;</xsl:text>`, "", "SERE0012"},
		{"mapped PI creates boundary", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;?p v?>"/></xsl:character-map>`, `<xsl:text>AX&#x301;</xsl:text>`, "", "SERE0012"},
		{"mapped CDATA starts composing", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;![CDATA["/><xsl:output-character character="Y" string="]]>"/></xsl:character-map>`, `<xsl:text>X&#x301;Y</xsl:text>`, "", "SERE0012"},
		{"mapped CDATA ends before composing", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;![CDATA[A]]>"/></xsl:character-map>`, `<xsl:text>X&#x301;</xsl:text>`, "", "SERE0012"},
		{"mapped quoted tag delimiter", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;r a='>attribute'/>"/></xsl:character-map>`, `<xsl:text>X&#x301;</xsl:text>`, "", "SERE0012"},
		{"mapped markup splits replacements", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;r a='"/><xsl:output-character character="Y" string="v'/>"/></xsl:character-map>`, `<xsl:text>XY&#x301;</xsl:text>`, "", "SERE0012"},
		{"mapped markup splits text nodes", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;r a='"/><xsl:output-character character="Y" string="v'/>"/></xsl:character-map>`, `<xsl:text>X</xsl:text><xsl:text>Y&#x301;</xsl:text>`, "", "SERE0012"},
		{"ordinary markup prefix stays text", `/>`, `<xsl:text>&lt;r/>&#x301;</xsl:text>`, "&lt;r/&gt;\u0301", ""},
		{"comment spans source element", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;!--"/><xsl:output-character character="Y" string="-->"/></xsl:character-map>`, `<r>X<e/>&#x301;Y</r>`, "<r><!--<e/>\u0301--></r>", ""},
		{"CDATA spans source element", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;![CDATA["/><xsl:output-character character="Y" string="]]>"/></xsl:character-map>`, `<r>X<e/>&#x301;Y</r>`, "<r><![CDATA[<e/>\u0301]]></r>", ""},
		{"PI spans source element", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;?p "/><xsl:output-character character="Y" string="?>"/></xsl:character-map>`, `<r>X<e/>&#x301;Y</r>`, "<r><?p <e/>\u0301?></r>", ""},
		{"comment ends before composing data", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;!--"/><xsl:output-character character="Y" string="-->"/></xsl:character-map>`, `<r>X<e/>Y&#x301;</r>`, "", "SERE0012"},
		{"HTML ordinary CDATA selection ignored", `method="html" cdata-section-elements="r" use-character-maps="m"/>` + markToA, `<r>&#x301;</r>`, "<r>A</r>", ""},
		{"HTML island CDATA selection active", `method="html" cdata-section-elements="p:r" xmlns:p="urn:r" use-character-maps="m"/>` + markToA, `<p:r xmlns:p="urn:r">&#x301;</p:r>`, "", "SERE0012"},
		{"ASCII composing reference expanded", `encoding="US-ASCII"/>`, `<xsl:text>&#x301;</xsl:text>`, "", "SERE0012"},
		{"ASCII mapped reference opaque", `encoding="US-ASCII" use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="A" string="&amp;#x301;"/></xsl:character-map>`, `<xsl:text>A</xsl:text>`, "&#x301;", ""},
		{"ordinary reference remains character data", `/>`, `<xsl:text>&lt;&#x301;</xsl:text>`, "&lt;\u0301", ""},
		{"mapped reference in CDATA literal", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;![CDATA[&amp;#x301;]]>"/></xsl:character-map>`, `<xsl:text>X</xsl:text>`, "<![CDATA[&#x301;]]>", ""},
		{"mapped reference in comment literal", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;!--&amp;#x301;-->"/></xsl:character-map>`, `<xsl:text>X</xsl:text>`, "<!--&#x301;-->", ""},
		{"HTML script literal markup stays raw", `method="html"/>`, `<script><e>&lt;&#x1161;</e></script>`, "<script><e><ᅡ</e></script>", ""},
		{"HTML style literal markup stays raw", `method="html"/>`, `<style><e>&lt;&#x1161;</e></style>`, "<style><e><ᅡ</e></style>", ""},
		{"HTML foreign script stays XML", `method="html"/>`, `<script xmlns="urn:foreign">&lt;&#x1161;</script>`, "<script xmlns=\"urn:foreign\">&lt;ᅡ</script>", ""},
		{"HTML foreign script ASCII reference", `method="html" encoding="US-ASCII"/>`, `<script xmlns="urn:foreign">&#x301;</script>`, "", "SERE0012"},
		{"HTML raw map markup stays text", `method="html" use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;&#x1161;"/></xsl:character-map>`, `<script>X</script>`, "<script><ᅡ</script>", ""},
		{"HTML dotted I name stays ordinary", `method="html" use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;e/>"/></xsl:character-map>`, `<SCRİPT>X&#x301;</SCRİPT>`, "", "SERE0012"},
		{"HTML long s name stays ordinary", `method="html" use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;e/>"/></xsl:character-map>`, `<xsl:element name="ſcript">X&#x301;</xsl:element>`, "", "SERE0012"},
		{"HTML uppercase script stays raw", `method="html" use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;e/>"/></xsl:character-map>`, `<SCRIPT>X&#x301;</SCRIPT>`, "<SCRIPT><e/>́</SCRIPT>", ""},
		{"UTF8 boundary content", `/>`, `<xsl:sequence select="concat(string-join(for $i in 1 to 4095 return 'A',''),'é𐀀')"/>`, strings.Repeat("A", 4095) + "é𐀀", ""},
		{"mapped malformed markup is not validated", `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;r"/></xsl:character-map>`, `<xsl:text>X</xsl:text>`, "<r", ""},
		{"text method mapped markup stays text", `method="text" use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="&lt;r/>"/></xsl:character-map>`, `<xsl:text>X&#x301;</xsl:text>`, "<r/>\u0301", ""},
	}
}

type rawHTMLDescendantCase struct {
	name         string
	body         string
	declarations string
	want         string
	minimum      int
	maximum      int
}

func rawHTMLDescendantCases() []rawHTMLDescendantCase {
	return []rawHTMLDescendantCase{
		{"script descendant text", `<script><e>&lt;&amp;</e></script>`, "", `<script><e><&</e></script>`, 20, 31},
		{"style descendant text", `<style><e>&lt;&amp;</e></style>`, "", `<style><e><&</e></style>`, 20, 31},
		{"script descendant attributes", `<script><e a="&lt;&amp;&quot;">&lt;&amp;</e></script>`, "", `<script><e a="<&""><&</e></script>`, 30, 31},
		{"style descendant attributes", `<style><e a="&lt;&amp;&quot;">&lt;&amp;</e></style>`, "", `<style><e a="<&""><&</e></style>`, 30, 31},
		{"legacy descendant attributes", `<script><e a="&lt;&amp;">&lt;&amp;</e></script>`, "", `<script><e a="<&amp;"><&</e></script>`, 20, 20},
		{"foreign descendant attributes", `<script><f:e xmlns:f="urn:f" f:a="&lt;&amp;&quot;">&lt;&amp;</f:e></script>`, "", `<script><f:e xmlns:f="urn:f" f:a="<&""><&</f:e></script>`, 30, 31},
		{"URI phase retained", `<script><a href="café?x=&amp;v=&quot;q&quot;">&lt;&amp;</a></script>`, "", `<script><a href="caf%C3%A9?x=&v="q""><&</a></script>`, 30, 31},
		{"outside raw scope", `<r><script><e>&lt;&amp;</e></script><e>&lt;&amp;</e></r>`, "", `<r><script><e><&</e></script><e>&lt;&amp;</e></r>`, 20, 31},
		{"script own attribute escaped", `<script a="&lt;&amp;"><e a="&lt;&amp;">&lt;&amp;</e></script>`, "", `<script a="<&amp;"><e a="<&"><&</e></script>`, 30, 31},
		{"maps and NFC retained", `<script><e a="e&#x301;X&lt;&amp;">e&#x301;X&lt;&amp;</e></script>`, `<xsl:character-map name="m"><xsl:output-character character="X" string="Z"/></xsl:character-map><xsl:output use-character-maps="m" normalization-form="NFC"/>`, `<script><e a="éZ<&">éZ<&</e></script>`, 30, 31},
		{"foreign script is not raw", `<f:script xmlns:f="urn:f"><e>&lt;&amp;</e></f:script>`, "", `<f:script xmlns:f="urn:f"><e>&lt;&amp;</e></f:script>`, 20, 31},
		{"Unicode long s script", `<xsl:element name="ſcript"><e>&lt;&amp;</e></xsl:element>`, "", `<ſcript><e>&lt;&amp;</e></ſcript>`, 20, 31},
		{"Unicode dotted I script", `<SCRİPT><e>&lt;&amp;</e></SCRİPT>`, "", `<SCRİPT><e>&lt;&amp;</e></SCRİPT>`, 20, 31},
		{"Unicode dotted I void", `<İnput>x</İnput>`, "", `<İnput>x</İnput>`, 20, 31},
		{"Unicode dotted I URI element", `<lİnk href="café"/>`, "", `<lİnk href="café"></lİnk>`, 20, 31},
		{"Unicode Kelvin URI element", `<linK href="café"/>`, "", `<linK href="café"></linK>`, 20, 31},
		{"Unicode dotted I URI attribute", `<form actİon="café"/>`, "", `<form actİon="café"></form>`, 20, 31},
		{"Unicode long s boolean value", `<option selected="ſelected"/>`, "", `<option selected="ſelected"></option>`, 20, 31},
	}
}

func rawHTMLDescendantVector(test rawHTMLDescendantCase) markupSerializationCase {
	return markupSerializationCase{name: test.name, body: test.body, declarations: `<xsl:output method="html" version="4.01" include-content-type="no" indent="no"/>` + test.declarations, want: test.want}
}

func TestSerializationRawHTMLDescendants(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, edition := range []string{"20", "30", "31"} {
		selected, _ := strconv.Atoi(edition)
		for _, test := range rawHTMLDescendantCases() {
			if selected < test.minimum || selected > test.maximum {
				continue
			}
			t.Run("SER"+edition+"/"+test.name, func(t *testing.T) {
				vector := rawHTMLDescendantVector(test)
				constructor := stylesheet(t, e, markupSerializationSheet(markupSerializationCase{body: vector.body}, false))
				input, err := constructor.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: transform.ResultRaw})
				if err != nil {
					t.Fatal(err)
				}
				actual, err := selectedSerializationVector(t, edition, vector, input.Primary())
				if err != nil || actual != test.want {
					t.Fatal(actual, err, test.want)
				}
				publishedProofVector(t, test.want)
			})
		}
	}
}

func TestSerializationFullyNormalizedCharacterMaps(t *testing.T) {
	for _, processor := range []transform.XSLTVersion{transform.XSLT20, transform.XSLT30} {
		version := version30
		if processor == transform.XSLT20 {
			version = version20
		}
		for _, test := range fullyNormalizedSerializationCases() {
			t.Run(version+"/"+test.name, func(t *testing.T) {
				want := test.want
				if test.code != "" {
					want = test.code
				}
				publishedProofVector(t, want)
				if want == "" {
					// The literal empty output has length zero; the proof
					// register requires a nonempty vector description.
					publishedProofVector(t, "0")
				}
				e := engine(t, transform.Config{})
				source := fullyNormalizedSerializationSource(version, test)
				compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: processor})
				if err != nil {
					t.Fatal(err)
				}
				result, err := compiled.CallTemplate(t.Context(), nil, transform.Name{Local: nameStart}, transform.XSLTContext{})
				if err != nil {
					assertSerializationResult(t, "result", "", err, test.want, test.code)
					return
				}
				output, err := result.Serialize(t.Context())
				assertSerializationOutput(t, "buffered", output, err, test.want, test.code)
				var writer bytes.Buffer
				_, err = result.WriterTo(t.Context()).WriteTo(&writer)
				assertSerializationResult(t, "streamed", writer.String(), err, test.want, test.code)
			})
		}
	}
}

func TestSerializationFullyNormalizedControls(t *testing.T) {
	e := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 2048, MaxOutputBytes: 1 << 20}})
	for _, mode := range []transform.ResultMode{transform.ResultDefault, transform.ResultRaw} {
		for _, count := range []int{10, 4096} {
			t.Run(fmt.Sprintf("%d/%d", mode, count), func(t *testing.T) {
				test := fullyNormalizedSerializationCase{
					declarations: `use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="X" string="` + strings.Repeat("A", 64) + `"/></xsl:character-map>`,
					body:         `<xsl:text>` + strings.Repeat("X", count) + `</xsl:text>`,
				}
				compiled := stylesheet(t, e, fullyNormalizedSerializationSource(version30, test))
				result, err := compiled.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: mode})
				if err != nil {
					t.Fatal(err)
				}
				for _, streamed := range []bool{false, true} {
					checkFullyNormalizedControl(t, result, count, streamed)
				}
			})
		}
	}
}

func checkFullyNormalizedControl(t *testing.T, result *transform.Result, count int, streamed bool) {
	t.Helper()
	var err error
	var writer bytes.Buffer
	if streamed {
		_, err = result.WriterTo(t.Context()).WriteTo(&writer)
	} else {
		var output *transform.Output
		output, err = result.Serialize(t.Context())
		if output != nil {
			writer.Write(output.Primary)
		}
	}
	if count == 10 {
		if err != nil || writer.String() != strings.Repeat("A", 640) {
			t.Fatal("bounded expansion", writer.Len(), err)
		}
	} else {
		var detail *transform.Error
		if !errors.Is(err, transform.ErrLimit) || !errors.As(err, &detail) || detail.Code != "" || writer.Len() != 0 {
			t.Fatal("preflight work bound", writer.Len(), err)
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	writer.Reset()
	if streamed {
		_, err = result.WriterTo(cancelled).WriteTo(&writer)
	} else {
		_, err = result.Serialize(cancelled)
	}
	if !errors.Is(err, context.Canceled) || writer.Len() != 0 {
		t.Fatal("cancelled preflight", writer.Len(), err)
	}
}

// TestJSONSerializationRules exercises the same SER31 §9 values through the
// XPath function and both buffered and streaming XSLT result delivery.
func TestJSONSerializationRules(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, tc := range []struct {
		expression string
		want       string
		code       string
	}{
		{`(1, 2)`, "", errCodeSERE0023},
		{`[(1, 2)]`, "", errCodeSERE0023},
		{`map{'x':(1, 2)}`, "", errCodeSERE0023},
		{`[map{'x':[(1, 2)]}]`, "", errCodeSERE0023},
		{`xs:double('NaN')`, "", errCodeSERE0020},
		{`xs:double('INF')`, "", errCodeSERE0020},
		{`map{'x':[xs:float('-INF')]}`, "", errCodeSERE0020},
		{`string#1`, "", errCodeSERE0021},
		{`[map{'x':string#1}]`, "", errCodeSERE0021},
		{`map{1:'a', '1':'b'}`, "", errCodeSERE0022},
		{`[map{1:'a', '1':'b'}]`, "", errCodeSERE0022},
		{`()`, serializationNull, ""},
		{`[]`, "[]", ""},
		{emptyMapExpression, "{}", ""},
		{`[(), [1, 2], map{'x':()}]`, `[null,[1,2],{"x":null}]`, ""},
		{`[true(), false(), 1.25, 'x']`, `[true,false,1.25,"x"]`, ""},
		{`array{1, 2, (3, 4)}`, `[1,2,3,4]`, ""},
		{`parse-xml('<r/>')`, `"<r\/>"`, ""},
		{`parse-xml('<r><!--c--></r>')/r/comment()`, `"<!--c-->"`, ""},
		{`parse-xml('<r><?p x?></r>')/r/processing-instruction()`, `"<?p x?>"`, ""},
		{`parse-xml('<r>&lt;&amp;</r>')/r/text()`, `"&lt;&amp;"`, ""},
		{`parse-xml('<r a="x"/>')/r/@a`, "", errCodeSENR0001},
		{`parse-xml('<r/>')/r/namespace::*[name()='xml']`, "", errCodeSENR0001},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			expected := tc.want
			if tc.code != "" {
				expected = tc.code
			}
			publishedProofVector(t, expected)
			expression := tc.expression
			value, err := query(t, e, `serialize(`+expression+`, map{'method':'json'})`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			assertSerializationSequence(t, "fn:serialize", value, err, tc.want, tc.code)

			source := sheetStart + version30 + `"><xsl:output method="json"/><xsl:template name="start"><xsl:sequence select="` + strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;").Replace(expression) + `"/></xsl:template></xsl:stylesheet>`
			compiled := stylesheet(t, e, source)

			result, err := compiled.CallTemplate(t.Context(), nil, transform.Name{Local: nameStart}, transform.XSLTContext{})
			if err != nil {
				assertSerializationResult(t, "CallTemplate", "", err, tc.want, tc.code)
			} else {
				output, err := result.Serialize(t.Context())
				assertSerializationOutput(t, "Serialize", output, err, tc.want, tc.code)

				var writer strings.Builder

				_, err = result.WriterTo(t.Context()).WriteTo(&writer)
				assertSerializationResult(t, "WriterTo", writer.String(), err, tc.want, tc.code)
			}

			output, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
			assertSerializationOutput(t, "Transform", output, err, tc.want, tc.code)

			value, err = query(t, e, transformSerializedQuery, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{
				{Local: variableStylesheet}: transform.Values(transform.String(source)),
			}})
			assertSerializationSequence(t, "fn:transform", value, err, tc.want, tc.code)
		})
	}
}

func TestSerializationEscapeBytes(t *testing.T) {
	e := engine(t, transform.Config{})
	input := "\x00\x01\x1f\"\\/\b\f\n\r\t\x7f\u009fé😀"
	bindings := transform.Bindings{{Local: sourceName}: transform.Values(transform.String(input))}

	for _, tc := range []struct {
		encoding string
		want     string
	}{
		{serializationUTF8, `"\u0000\u0001\u001F\"\\\/\b\f\n\r\t\u007F\u009Fé😀"`},
		{xmlASCIIEncoding, `"\u0000\u0001\u001F\"\\\/\b\f\n\r\t\u007F\u009F\u00E9\uD83D\uDE00"`},
	} {
		program := query(t, e, `serialize($source, map{'method':'json', 'encoding':'`+tc.encoding+`'})`, transform.XPath31)
		value, err := program.Evaluate(t.Context(), nil, transform.XPathContext{Variables: bindings})
		assertSerializationSequence(t, tc.encoding, value, err, tc.want, "")
	}

	// SER31 §9 requires escaping C1 controls as well as the JSON C0 controls.
	want := `"\u0000\u0001\u001F\"\\\/\b\f\n\r\t\u007F\u009Fé😀"`

	for _, normalization := range []string{"", ` normalization-form="NFC"`} {
		compiled := stylesheet(t, e, sheetStart+version30+`"><xsl:param name="source"/><xsl:output method="json"`+normalization+`/><xsl:template name="start"><xsl:sequence select="$source"/></xsl:template></xsl:stylesheet>`)

		result, err := compiled.CallTemplate(t.Context(), nil, transform.Name{Local: nameStart}, transform.XSLTContext{Parameters: bindings})
		if err != nil {
			t.Fatal(err)
		}

		output, err := result.Serialize(t.Context())
		assertSerializationOutput(t, "Serialize"+normalization, output, err, want, "")

		var streamed strings.Builder

		_, err = result.WriterTo(t.Context()).WriteTo(&streamed)
		assertSerializationResult(t, "WriterTo"+normalization, streamed.String(), err, want, "")
	}
}

// TestSerializeParameterDocuments keeps argument type errors separate from
// parameter extraction, duplicate parameters and duplicate character mappings.
func TestSerializeParameterDocuments(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		for _, tc := range []struct {
			body string
			code string
		}{
			{`<indent value="perhaps"/>`, errCodeSEPM0017},
			{`<encoding value="bad encoding"/>`, errCodeSEPM0017},
			{`<encoding value="1bad"/>`, errCodeSEPM0017},
			{`<encoding value=""/>`, errCodeSEPM0017},
			{`<indent/>`, errCodeSEPM0017},
			{`<indent value="yes" other="no"/>`, errCodeSEPM0017},
			{`<indent value="yes">text</indent>`, errCodeSEPM0017},
			{`<indent value="yes"/><indent value="no"/>`, errCodeSEPM0019},
			{`<cdata-section-elements value="missing:name"/>`, errCodeSEPM0017},
			{`<use-character-maps value="yes"/>`, errCodeSEPM0017},
			{`<use-character-maps><wrong/></use-character-maps>`, errCodeSEPM0017},
			{`<use-character-maps><character-map character="ab"/></use-character-maps>`, errCodeSEPM0017},
			{`<use-character-maps><character-map character="a" other="x"/></use-character-maps>`, errCodeSEPM0017},
			{`<use-character-maps><character-map character="a" map-string="x"/><character-map character="a" map-string="y"/></use-character-maps>`, errCodeSEPM0018},
			{`<use-character-maps/><use-character-maps/>`, errCodeSEPM0019},
		} {
			params := `<serialization-parameters xmlns="http://www.w3.org/2010/xslt-xquery-serialization"><method value="text"/>` + tc.body + `</serialization-parameters>`
			value, err := query(t, e, `serialize('x', parse-xml($params)/*)`, version).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{
				{Local: "params"}: transform.Values(transform.String(params)),
			}})
			assertSerializationSequence(t, tc.body, value, err, "x", tc.code)
		}
	}

	for expression, code := range map[string]string{
		`serialize('x',map{'encoding':'bad encoding'})`:           errCodeSEPM0016,
		`serialize('x',map{'encoding':'1bad'})`:                   errCodeSEPM0016,
		`serialize('x',map{'encoding':''})`:                       errCodeSEPM0016,
		`serialize('x',map{'normalization-form':''})`:             errCodeSEPM0016,
		`serialize('x',map{'normalization-form':'unavailable'})`:  "SESU0011",
		`serialize('x', 1)`:                                       errCodeXPTY0004,
		`serialize('x', parse-xml('<wrong/>')/*)`:                 errCodeXPTY0004,
		`serialize('x', (map{}, map{}))`:                          errCodeXPTY0004,
		`serialize('x', map{'indent':'yes'})`:                     errCodeXPTY0004,
		`serialize('x', map{'use-character-maps':map{'ab':'x'}})`: errCodeSEPM0016,
	} {
		value, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		assertSerializationSequence(t, expression, value, err, "", code)
	}
}

// The function's originating language fixes the serialization edition, including
// when a named reference escapes to a later XPath caller.
func serializeEditionCases() []struct {
	name       string
	parameters string
	want30     string
	want31     string
} {
	const root = `<serialization-parameters xmlns="http://www.w3.org/2010/xslt-xquery-serialization"`
	const method = `<method value="text"/>`
	const end = `</serialization-parameters>`

	return []struct {
		name       string
		parameters string
		want30     string
		want31     string
	}{
		{"text", `<method value="text"/>`, "x", "x"},
		{"empty namespace method EQName", `<method value="Q{}text"/>`, "SEPM0017", "x"},
		{"whitespace namespace method EQName", `<method value="Q{ }text"/>`, "SEPM0017", "x"},
		{"empty namespace JSON node EQName", `<method value="text"/><json-node-output-method value="Q{}xml"/>`, "SEPM0017", "x"},
		{"whitespace namespace unknown method", `<method value="Q{ }unknown"/>`, "SEPM0017", "SEPM0017"},
		{"nonempty namespace method EQName", `<method value="Q{urn:e}method"/>`, "SEPM0017", "SEPM0016"},
		{"json", `<method value="json"/>`, "SEPM0017", `"x"`},
		{"adaptive", `<method value="adaptive"/>`, "SEPM0017", `"x"`},
		{"boolean yes", `<method value="text"/><indent value=" yes "/>`, "x", "x"},
		{"boolean true", `<method value="text"/><indent value="true"/>`, "SEPM0017", "x"},
		{"boolean false", `<method value="text"/><indent value="false"/>`, "SEPM0017", "x"},
		{"boolean one", `<method value="text"/><indent value="1"/>`, "SEPM0017", "x"},
		{"boolean zero", `<method value="text"/><indent value="0"/>`, "SEPM0017", "x"},
		{"standalone true", `<method value="text"/><standalone value="true"/>`, "SEPM0017", "x"},
		{"standalone omit", `<method value="text"/><standalone value="omit"/>`, "x", "x"},
		{"duplicate names", `<method value="text"/><allow-duplicate-names value="yes"/>`, "SEPM0017", "x"},
		{"JSON node method", `<method value="text"/><json-node-output-method value="text"/>`, "SEPM0017", "x"},
		{"foreign parameter attribute", `<method xmlns:e="urn:ext" e:hint="x" value="text"/>`, "x", "x"},
		{"foreign parameter element", `<method value="text"/><e:parameter xmlns:e="urn:ext"><e:child/></e:parameter>`, "SEPM0017", "x"},
		{"missing map character", `<method value="text"/><use-character-maps><character-map map-string="ignored"/></use-character-maps>`, "x", "x"},
		{"foreign character map attributes", `<method value="text"/><use-character-maps xmlns:e="urn:ext" e:hint="x"><character-map character="x" map-string="y" e:hint="x"/></use-character-maps>`, "y", "y"},
		{"foreign character map element", `<method value="text"/><use-character-maps><e:extra xmlns:e="urn:ext"><e:child/></e:extra></use-character-maps>`, "x", "x"},
		{"foreign map unknown xsi type", `<method value="text"/><use-character-maps><e:x xmlns:e="urn:e" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="missing"/></use-character-maps>`, "SEPM0017", "SEPM0017"},
		{"foreign map required typed value", `<method value="text"/><use-character-maps><e:x xmlns:e="urn:e" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="string-param-type"/></use-character-maps>`, "SEPM0017", "SEPM0017"},
		{"foreign map valid typed value", `<method value="text"/><use-character-maps><e:x xmlns:e="urn:e" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="string-param-type" value="ok"/></use-character-maps>`, "x", "x"},
		{"foreign map builtin invalid value", `<method value="text"/><use-character-maps><e:x xmlns:e="urn:e" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:boolean">bad</e:x></use-character-maps>`, "SEPM0017", "SEPM0017"},
		{"foreign map builtin valid value", `<method value="text"/><use-character-maps><e:x xmlns:e="urn:e" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:boolean">true</e:x></use-character-maps>`, "x", "x"},
		{"foreign map builtin child content", `<method value="text"/><use-character-maps><e:x xmlns:e="urn:e" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string"><e:y/></e:x></use-character-maps>`, "SEPM0017", "SEPM0017"},
		{"foreign map builtin attribute", `<method value="text"/><use-character-maps><e:x xmlns:e="urn:e" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string" e:hint="x">ok</e:x></use-character-maps>`, "SEPM0017", "SEPM0017"},
		{"foreign map nested invalid known parameter", `<method value="text"/><use-character-maps><e:x xmlns:e="urn:e"><indent value="bad"/></e:x></use-character-maps>`, "SEPM0017", "SEPM0017"},
		{"foreign map nested valid known parameter", `<method value="text"/><use-character-maps><e:x xmlns:e="urn:e"><indent value="yes"/></e:x></use-character-maps>`, "x", "x"},
		{"foreign map nested unknown xsi type", `<method value="text"/><use-character-maps><e:x xmlns:e="urn:e"><e:y xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="missing"/></e:x></use-character-maps>`, "SEPM0017", "SEPM0017"},
		{"foreign map nil without declaration", `<method value="text"/><use-character-maps><e:x xmlns:e="urn:e" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:nil="yes"/></use-character-maps>`, "x", "x"},
		{"foreign map nested duplicate maps", `<method value="text"/><use-character-maps><e:x xmlns:e="urn:e"><use-character-maps><character-map character="x" map-string="y"/><character-map character="x" map-string="z"/></use-character-maps></e:x></use-character-maps>`, "x", "x"},
		{"foreign map nested root attributes", `<method value="text"/><use-character-maps><e:x xmlns:e="urn:e"><serialization-parameters extra="x"/></e:x></use-character-maps>`, "SEPM0017", "SEPM0017"},
		{"foreign map nested root unknown child", `<method value="text"/><use-character-maps><e:x xmlns:e="urn:e"><serialization-parameters><unknown/></serialization-parameters></e:x></use-character-maps>`, "SEPM0017", "SEPM0017"},
		{"foreign map base type empty", `<method value="text"/><use-character-maps><e:x xmlns:e="urn:e" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="base-param-type"/></use-character-maps>`, "x", "x"},
		{"foreign map base type value attribute", `<method value="text"/><use-character-maps><e:x xmlns:e="urn:e" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="base-param-type" value="bad"/></use-character-maps>`, "SEPM0017", "SEPM0017"},
		{"EQName list", `<method value="text"/><cdata-section-elements value="Q{urn:e}r"/>`, "SEPM0017", "x"},
		{"unbound method prefix", `<method value="missing:method"/>`, "SEPM0017", "SEPM0017"},
		{"unbound JSON node method prefix", `<method value="text"/><json-node-output-method value="missing:method"/>`, "SEPM0017", "SEPM0017"},
		{"version whitespace edition", `<method value="xml"/><version value=" 1.0 "/>`, "SESU0013", "x"},
		{"root attribute", root + ` extra="x">` + method + end, "SEPM0017", "x"},
		{"root foreign attribute", root + ` xmlns:e="urn:e" e:extra="x">` + method + end, "SEPM0017", "x"},
		{"root unknown xsi attribute", root + ` xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:unknown="x">` + method + end, "SEPM0017", "x"},
		{"root schema location", root + ` xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="urn:ext">` + method + end, "x", "x"},
		{"parameter unknown xsi attribute", `<method xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:unknown="x" value="text"/>`, "x", "x"},
		{"root text", root + `>ignored` + method + end, "SEPM0017", "x"},
		{"unknown parameter", method + `<unknown value="yes"/>`, "SEPM0017", "x"},
		{"unknown typed parameter", method + `<unknown xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="string-param-type" value="yes"/>`, "SEPM0017", "x"},
		{"unqualified parameter", method + `<indent xmlns="" value="yes"/>`, "SEPM0017", "x"},
		{"invalid xsi type", `<method xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="yes-no-param-type" value="text"/>`, "SEPM0017", "SEPM0017"},
		{"unbound xsi type", `<method xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="missing:t" value="text"/>`, "SEPM0017", "SEPM0017"},
		{"unknown xsi type", `<method xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="missing-type" value="text"/>`, "SEPM0017", "SEPM0017"},
		{"same xsi type", `<method xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="method-param-type" value="text"/>`, "x", "x"},
		{"xsi nil true", `<method xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:nil="true" value="text"/>`, "SEPM0017", "SEPM0017"},
		{"xsi nil invalid", `<method xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:nil="yes" value="text"/>`, "SEPM0017", "SEPM0017"},
		{"xsi nil false", `<method xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:nil="false" value="text"/>`, "SEPM0017", "SEPM0017"},
		{"multiple foreign map children", method + `<use-character-maps><e:x xmlns:e="urn:e"/><e:y xmlns:e="urn:e"/></use-character-maps>`, "SEPM0017", "SEPM0017"},
		{"foreign map child ordering", method + `<use-character-maps><e:x xmlns:e="urn:e"/><character-map character="x" map-string="y"/></use-character-maps>`, "SEPM0017", "SEPM0017"},
		{"method whitespace edition", `<method value=" text "/>`, "SEPM0017", "x"},
		{"encoding whitespace edition", `<method value="text"/><encoding value=" UTF-8 "/>`, "SEPM0017", "x"},
		{"invalid public identifier", `<method value="text"/><doctype-public value="é"/>`, "SEPM0017", "SEPM0017"},
		{"invalid system identifier", `<method value="text"/><doctype-system value="&quot;'"/>`, "SEPM0017", "SEPM0017"},
		{"empty normalization", `<method value="text"/><normalization-form value=""/>`, "SEPM0017", "SEPM0017"},
		{"unsupported normalization", `<method value="text"/><normalization-form value="unavailable"/>`, "SESU0011", "SESU0011"},
		{"invalid boolean", `<method value="text"/><indent value="YES"/>`, "SEPM0017", "SEPM0017"},
	}
}

func serializeParameterDocument(body string) string {
	if strings.HasPrefix(body, "<serialization-parameters ") {
		return body
	}
	return `<serialization-parameters xmlns="http://www.w3.org/2010/xslt-xquery-serialization">` + body + `</serialization-parameters>`
}

func serializeEditionOutputCases() []struct {
	name       string
	expression string
	want30     string
	want31     string
} {
	const prefix = `<serialization-parameters xmlns="http://www.w3.org/2010/xslt-xquery-serialization">`
	const suffix = `</serialization-parameters>`
	public := prefix + `<method value="xml"/><omit-xml-declaration value="yes"/><doctype-public value=" a  b "/><doctype-system value="d.dtd"/>` + suffix
	media := prefix + `<method value="html"/><html-version value="5"/><media-type value=" text/plain  "/><include-content-type value="yes"/>` + suffix
	return []struct {
		name       string
		expression string
		want30     string
		want31     string
	}{
		{"public identifier whitespace", `serialize(parse-xml('<r/>'),parse-xml('` + public + `')/*)`, `<!DOCTYPE r PUBLIC " a  b " "d.dtd"><r/>`, `<!DOCTYPE r PUBLIC "a b" "d.dtd"><r/>`},
		{"media type whitespace", `contains(serialize(parse-xml('<html><head/></html>'),parse-xml('` + media + `')/*),'content="text/plain; charset=UTF-8"')`, "false", "true"},
	}
}

func TestSerializeParameterNamePrecedence(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, tc := range []struct{ name, parameters, want30, want31 string }{
		{"duplicate expanded extension names", `<a:x xmlns:a="urn:one"/><b:x xmlns:b="urn:one"/>`, errCodeSEPM0019, errCodeSEPM0019},
		{"distinct extension namespaces", `<method value="text"/><a:x xmlns:a="urn:one"/><a:x xmlns:a="urn:two"/>`, "SEPM0017", "x"},
		{"duplicate invalid standard parameter", `<indent value="bad"/><indent value="yes"/>`, errCodeSEPM0019, errCodeSEPM0019},
	} {
		for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
			t.Run(tc.name+strconv.Itoa(int(version)), func(t *testing.T) {
				want := tc.want31
				if version == transform.XPath30 {
					want = tc.want30
				}
				code := ""
				if comparisonErrorCode(want) {
					code, want = want, ""
				}
				params := serializeParameterDocument(tc.parameters)
				bindings := transform.XPathContext{Variables: transform.Bindings{{Local: "params"}: transform.Values(transform.String(params))}}
				const call = `serialize('x',parse-xml($params)/*)`
				got, err := query(t, e, call, version).Evaluate(t.Context(), nil, bindings)
				assertSerializationSequence(t, call, got, err, want, code)
			})
		}
	}
}

func TestSerializeEditionContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, tc := range serializeEditionCases() {
		for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
			t.Run(tc.name+strconv.Itoa(int(version)), func(t *testing.T) {
				want := tc.want31
				if version == transform.XPath30 {
					want = tc.want30
				}
				publishedProofVector(t, want)
				code := ""
				if comparisonErrorCode(want) {
					code, want = want, ""
				}
				params := serializeParameterDocument(tc.parameters)
				bindings := transform.XPathContext{Variables: transform.Bindings{{Local: "params"}: transform.Values(transform.String(params))}}
				for _, call := range []string{`serialize('x',parse-xml($params)/*)`, `serialize#2('x',parse-xml($params)/*)`, `function-lookup(QName('http://www.w3.org/2005/xpath-functions','serialize'),2)('x',parse-xml($params)/*)`} {
					got, err := query(t, e, call, version).Evaluate(t.Context(), nil, bindings)
					assertSerializationSequence(t, call, got, err, want, code)
				}
				f := evaluate(t, e, `serialize#2`, version)
				bindings.Variables[transform.Name{Local: "f"}] = f
				got, err := query(t, e, `$f('x',parse-xml($params)/*)`, transform.XPath31).Evaluate(t.Context(), nil, bindings)
				assertSerializationSequence(t, "escaped reference", got, err, want, code)
			})
		}
	}
	for _, tc := range serializeEditionOutputCases() {
		for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
			want := tc.want31
			if version == transform.XPath30 {
				want = tc.want30
			}
			got, err := query(t, e, tc.expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})
			assertSerializationSequence(t, tc.name, got, err, want, "")
		}
	}
}

func serialization20Cases() []markupSerializationCase {
	return []markupSerializationCase{
		{"XML escaping", `<xsl:output method="xml" omit-xml-declaration="yes" indent="no"/>`, `<r a="&lt;&amp;&quot;">&lt;&amp;</r>`, `<r a="&lt;&amp;&quot;">&lt;&amp;</r>`, ""},
		{"XHTML empty element", `<xsl:output method="xhtml" omit-xml-declaration="yes" indent="no"/>`, `<r/>`, `<r></r>`, ""},
		{"HTML void", `<xsl:output method="html" indent="no"/>`, `<br/>`, `<br>`, ""},
		{"text content", `<xsl:output method="text"/>`, `<r>&lt;&amp;</r>`, `<&`, ""},
		{"sequence normalization", `<xsl:output method="text"/>`, `<xsl:sequence select="(1,2)"/>`, `1 2`, ""},
		{"normalization", `<xsl:output method="text" normalization-form="NFC"/>`, `<xsl:value-of select="concat('e',codepoints-to-string(769))"/>`, "é", ""},
		{"character map", `<xsl:output method="text" use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="x" string="y"/></xsl:character-map>`, `x`, `y`, ""},
		{"invalid boolean", `<xsl:output method="xml" indent="true"/>`, `x`, `XTSE0020`, ""},
		{"new output parameter", `<xsl:output method="text" item-separator="|"/>`, `<xsl:sequence select="(1,2)"/>`, `XTSE0090`, ""},
	}
}

func serialization20Sheet(test markupSerializationCase) string {
	source := sheet(version20, test.declarations+`<xsl:template name="start">`+test.body+`</xsl:template>`)
	source = strings.Replace(source, `<xsl:output method="text"/>`, "", 1)
	return strings.Replace(source, `<xsl:stylesheet `, `<xsl:stylesheet exclude-result-prefixes="xs" `, 1)
}

func TestXSLTSerializationEditions(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range serialization20Cases() {
		source := serialization20Sheet(test)
		compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: transform.XSLT20})
		got := ""
		if err == nil {
			result, runErr := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
			err = runErr
			if err == nil {
				got = string(result.Primary)
			}
		}
		want, code := test.want, ""
		if comparisonErrorCode(want) {
			want, code = "", want
		}
		assertSerializationResult(t, test.name, got, err, want, code)
	}

	for _, attr := range []string{`item-separator="|"`, `suppress-indentation="r"`, `html-version="5"`} {
		for _, secondary := range []bool{false, true} {
			declarations, body := `<xsl:output method="text" `+attr+`/>`, `<xsl:sequence select="(1,2)"/>`
			if secondary {
				declarations, body = "", `<xsl:result-document href="urn:out" method="text" `+attr+`>`+body+`</xsl:result-document>`
			}
			source := sheet(version20, declarations+`<xsl:template name="start">`+body+`</xsl:template>`)
			for _, processor := range []transform.XSLTVersion{transform.XSLT20, transform.XSLT30} {
				_, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: processor})
				if processor == transform.XSLT20 {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != "XTSE0090" {
						t.Error(attr, secondary, processor, err)
					}
				} else if err != nil {
					t.Error(attr, secondary, processor, err)
				}
			}
		}
	}
}

func TestJSONResultDocuments(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, tc := range []struct {
		expression string
		want       string
		code       string
	}{
		{`()`, serializationNull, ""},
		{`[(), map{'x':[1,2]}]`, `[null,{"x":[1,2]}]`, ""},
		{`[(1,2)]`, "", errCodeSERE0023},
		{`map{'x':(1,2)}`, "", errCodeSERE0023},
		{`[xs:double('NaN')]`, "", errCodeSERE0020},
		{`map{'x':string#1}`, "", errCodeSERE0021},
		{`map{1:'a','1':'b'}`, "", errCodeSERE0022},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			const uri = "urn:json-result"

			source := sheet(version30, `<xsl:template name="start"><xsl:result-document href="`+uri+`" method="json"><xsl:sequence select="`+tc.expression+`"/></xsl:result-document><xsl:text>done</xsl:text></xsl:template>`)
			compiled := stylesheet(t, e, source)

			result, err := compiled.CallTemplate(t.Context(), nil, transform.Name{Local: nameStart}, transform.XSLTContext{})
			if err != nil {
				assertSerializationResult(t, "CallTemplate", "", err, tc.want, tc.code)
			} else {
				output, err := result.Serialize(t.Context())

				got := ""
				if output != nil {
					got = string(output.Secondary[uri])
				}

				assertSerializationResult(t, "secondary Serialize", got, err, tc.want, tc.code)

				var writer strings.Builder

				_, err = result.WriteSecondary(t.Context(), uri, &writer)
				assertSerializationResult(t, "WriteSecondary", writer.String(), err, tc.want, tc.code)
			}

			value, err := query(t, e, `transform(map{'stylesheet-text':$stylesheet,'initial-template':QName('', 'start'),'delivery-format':'serialized'})('`+uri+`')`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{
				{Local: variableStylesheet}: transform.Values(transform.String(source)),
			}})
			assertSerializationSequence(t, "fn:transform secondary", value, err, tc.want, tc.code)
		})
	}
}

func dynamicParameterDocumentCases() []struct {
	body string
	want string
} {
	const loop = `<xsl:template name="start"><xsl:for-each select="('text','xml','text')"><xsl:result-document href="urn:result-{position()}" parameter-document="urn:params:{.}"><r xsl:exclude-result-prefixes="xs"><xsl:value-of select="."/></r></xsl:result-document></xsl:for-each></xsl:template>`
	const recursive = `<xsl:template name="emit"><xsl:param name="values" as="xs:string*"/><xsl:result-document href="urn:result-{count($values)}" parameter-document="urn:params:{$values[1]}"><r xsl:exclude-result-prefixes="xs"><xsl:value-of select="$values[1]"/></r><xsl:if test="count($values) gt 1"><xsl:call-template name="emit"><xsl:with-param name="values" select="tail($values)"/></xsl:call-template></xsl:if></xsl:result-document></xsl:template><xsl:template name="start"><xsl:call-template name="emit"><xsl:with-param name="values" select="('xml','text','xml')"/></xsl:call-template></xsl:template>`
	return []struct {
		body string
		want string
	}{{loop, "text|<r>xml</r>|text"}, {recursive, "<r>xml</r>|text|<r>xml</r>"}}
}

func TestDynamicResultParameterDocuments(t *testing.T) {
	for _, test := range dynamicParameterDocumentCases() {
		for _, nested := range []bool{false, true} {
			calls := make(map[string]int)
			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
				method, found := strings.CutPrefix(uri, "urn:params:")
				if !found || method != "text" && method != "xml" {
					return nil, transform.ErrResource
				}
				calls[uri]++
				data := `<serialization-parameters xmlns="http://www.w3.org/2010/xslt-xquery-serialization"><method value="` + method + `"/><omit-xml-declaration value="yes"/></serialization-parameters>`
				return io.NopCloser(strings.NewReader(data)), ctx.Err()
			})})
			source := sheet(version30, test.body)
			got := ""
			if nested {
				values, err := query(t, e, `let $r := transform(map{'stylesheet-text':$stylesheet,'initial-template':QName('', 'start'),'delivery-format':'serialized'}) return string-join((1 to 3)!$r('urn:result-'||.),'|')`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: variableStylesheet}: transform.Values(transform.String(source))}})
				if err != nil {
					t.Fatal(err)
				}
				got = text(t, values)
			} else {
				output, err := stylesheet(t, e, source).Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
				if err != nil {
					t.Fatal(err)
				}
				got = string(output.Secondary["urn:result-1"]) + "|" + string(output.Secondary["urn:result-2"]) + "|" + string(output.Secondary["urn:result-3"])
			}
			if got != test.want || calls["urn:params:text"] != 1 || calls["urn:params:xml"] != 1 {
				t.Fatal(nested, got, calls)
			}
		}
	}
}

func TestSerializeMarkupAtomics(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		if got := text(t, evaluate(t, e, `serialize(('a', true(), '<&>'))`, version)); got != "a true &lt;&amp;&gt;" {
			t.Fatal("default XML serialization", version, got)
		}
	}

	for _, method := range []string{serializationXML, serializationHTML} {
		got := text(t, evaluate(t, e, `serialize(('a', true(), '<&>'), map{'method':'`+method+`','use-character-maps':map{'a':'mapped'}})`, transform.XPath31))
		if got != "mapped true &lt;&amp;&gt;" {
			t.Fatal(method, got)
		}
	}
}

func TestSerializeJSONNodeMethods(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, tc := range []struct {
		method string
		node   string
		want   string
	}{
		{serializationXML, serializationNodeXML, serializationNodeXML},
		{serializationText, serializationNodeXML, serializationText},
		{serializationHTML, `<p>text<br/></p>`, `<p>text<br></p>`},
	} {
		value := text(t, evaluate(t, e, `parse-json(serialize(parse-xml('`+tc.node+`'), map{'method':'json','json-node-output-method':'`+tc.method+`'}))`, transform.XPath31))
		if value != tc.want {
			t.Fatal(tc.method, value, tc.want)
		}
	}
}

func TestJSONHTMLHeadMetadata(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, tc := range []struct {
		xml  string
		path string
	}{
		{`<head xmlns=""><title>One</title></head>`, `/*`},
		{`<html xmlns="http://www.w3.org/1999/xhtml"><head><title>Two</title></head></html>`, `/*`},
		{`<html><head><title>Three</title></head></html>`, ""},
	} {
		expression := `parse-xml($source)` + tc.path
		variables := transform.Bindings{{Local: sourceName}: transform.Values(transform.String(tc.xml))}
		program := query(t, e, `let $node := `+expression+` return let $html := parse-json(serialize($node, map{'method':'json','json-node-output-method':'html'})) return contains($html, '<meta http-equiv="Content-Type"') and not(contains($html, '<head xmlns="">')) and not(exists($node//meta))`, transform.XPath31)

		value, err := program.Evaluate(t.Context(), nil, transform.XPathContext{Variables: variables})
		if err != nil || text(t, value) != nameTrue {
			t.Fatal("fn:serialize HTML metadata or source mutation", tc, value, err)
		}

		source := sheetStart + version30 + `"><xsl:param name="source"/><xsl:output method="json" json-node-output-method="html"/><xsl:template name="start"><xsl:sequence select="` + expression + `"/></xsl:template></xsl:stylesheet>`

		output, err := stylesheet(t, e, source).Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, Parameters: variables})
		if err != nil {
			t.Fatal(err)
		}

		value, err = query(t, e, `contains(parse-json($json), '<meta http-equiv="Content-Type"')`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{
			{Local: serializationJSON}: transform.Values(transform.String(string(output.Primary))),
		}})
		if err != nil || text(t, value) != nameTrue {
			t.Fatal("XSLT HTML metadata", tc, value, err)
		}

		variables[transform.Name{Local: variableStylesheet}] = transform.Values(transform.String(source))

		value, err = query(t, e, `contains(parse-json(transform(map{'stylesheet-text':$stylesheet,'initial-template':QName('', 'start'),'delivery-format':'serialized','stylesheet-params':map{QName('', 'source'):$source}})?output), '<meta http-equiv="Content-Type"')`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: variables})
		if err != nil || text(t, value) != nameTrue {
			t.Fatal("fn:transform HTML metadata", tc, value, err)
		}
	}
}

func TestMarkupSerializationContentErrors(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range markupSerializationErrorCases() {
		t.Run(test.name, func(t *testing.T) {
			publishedProofVector(t, test.code)
			expression := strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;").Replace(test.expression)
			source := sheetStart + version30 + `"><xsl:output ` + test.attributes + `/><xsl:template name="start"><xsl:sequence select="` + expression + `"/></xsl:template></xsl:stylesheet>`
			if test.options != "" {
				value, err := query(t, e, `serialize(`+test.expression+`,`+test.options+`)`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
				assertSerializationSequence(t, "fn:serialize", value, err, "", test.code)
			}
			compiled := stylesheet(t, e, source)
			for _, mode := range []transform.ResultMode{transform.ResultRaw, transform.ResultDocument} {
				result, err := compiled.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: mode})
				if err != nil {
					assertSerializationResult(t, "final tree normalization", "", err, "", test.code)
					continue
				}
				output, err := result.Serialize(t.Context())
				assertSerializationOutput(t, "Serialize", output, err, "", test.code)
				var writer strings.Builder
				_, err = result.WriterTo(t.Context()).WriteTo(&writer)
				assertSerializationResult(t, "WriterTo", writer.String(), err, "", test.code)
			}
			value, err := query(t, e, transformSerializedQuery, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: variableStylesheet}: transform.Values(transform.String(source))}})
			assertSerializationSequence(t, "fn:transform", value, err, "", test.code)
		})
	}
}

func htmlCDATACases() []markupSerializationCase {
	const names = `xmlns:p="urn:p" xmlns:h="http://www.w3.org/1999/xhtml" xmlns:s="http://www.w3.org/2000/svg" xmlns:m="http://www.w3.org/1998/Math/MathML" cdata-section-elements="p:r p:script h:script s:script m:mi script div"`
	output := func(version, extra string) string {
		return `<xsl:output method="html" html-version="` + version + `" indent="no" include-content-type="no" ` + names + ` ` + extra + `/>`
	}
	html5, html4 := output("5", ""), output("4.01", "")
	cases := make([]markupSerializationCase, 0, 28)
	cases = append(cases, []markupSerializationCase{
		{"HTML CDATA XML island", html5, `<p:r xmlns:p="urn:p">a&lt;b&amp;c</p:r>`, `<p:r xmlns:p="urn:p"><![CDATA[a<b&c]]></p:r>`, ""},
		{"HTML CDATA special script", html5, `<p:script xmlns:p="urn:p">a&lt;b&amp;c</p:script>`, `<p:script xmlns:p="urn:p"><![CDATA[a<b&c]]></p:script>`, ""},
		{"HTML CDATA SVG", html5, `<s:script xmlns:s="http://www.w3.org/2000/svg">a&lt;b&amp;c</s:script>`, `<script xmlns="http://www.w3.org/2000/svg"><![CDATA[a<b&c]]></script>`, ""},
		{"HTML CDATA MathML", html5, `<m:mi xmlns:m="http://www.w3.org/1998/Math/MathML">a&lt;b&amp;c</m:mi>`, `<mi xmlns="http://www.w3.org/1998/Math/MathML"><![CDATA[a<b&c]]></mi>`, ""},
		{"HTML4 CDATA XHTML", html4, `<h:script xmlns:h="http://www.w3.org/1999/xhtml">a&lt;b&amp;c</h:script>`, `<h:script xmlns:h="http://www.w3.org/1999/xhtml"><![CDATA[a<b&c]]></h:script>`, ""},
		{"HTML5 CDATA XHTML ignored", html5, `<h:script xmlns:h="http://www.w3.org/1999/xhtml">a&lt;b&amp;c</h:script>`, `<script xmlns="http://www.w3.org/1999/xhtml">a<b&c</script>`, ""},
		{"HTML CDATA script ignored", html5, `<script>a&lt;b&amp;c</script>`, `<script>a<b&c</script>`, ""},
		{"HTML CDATA div ignored", html5, `<div>a&lt;b&amp;c</div>`, `<div>a&lt;b&amp;c</div>`, ""},
		{"HTML CDATA QName selection", html5, `<p:other xmlns:p="urn:p">a&lt;b&amp;c</p:other>`, `<p:other xmlns:p="urn:p">a&lt;b&amp;c</p:other>`, ""},
		{"HTML CDATA split and CR", html5, `<p:r xmlns:p="urn:p">a]]&gt;b&#13;</p:r>`, `<p:r xmlns:p="urn:p"><![CDATA[a]]]]><![CDATA[>b]]>&#xD;</p:r>`, ""},
		{"HTML CDATA normalization", output("5", `normalization-form="NFC"`), `<p:r xmlns:p="urn:p">e&#769;</p:r>`, `<p:r xmlns:p="urn:p"><![CDATA[é]]></p:r>`, ""},
		{"HTML CDATA character map immunity", output("5", `use-character-maps="cm"`) + `<xsl:character-map name="cm"><xsl:output-character character="a" string="A"/></xsl:character-map>`, `<p:r xmlns:p="urn:p" a="a">a</p:r>`, `<p:r xmlns:p="urn:p" a="A"><![CDATA[a]]></p:r>`, ""},
		{"HTML CDATA output repertoire", output("5", `encoding="US-ASCII" normalization-form="NFD"`), `<p:r xmlns:p="urn:p">ç</p:r>`, `<p:r xmlns:p="urn:p"><![CDATA[c]]>&#807;</p:r>`, ""},
		{"HTML XML island whitespace", html5, `<p:other xmlns:p="urn:p" a="&#9;&#10;&#13;">x&#13;y&#127;</p:other>`, `<p:other xmlns:p="urn:p" a="&#x9;&#xA;&#xD;">x&#xD;y&#127;</p:other>`, ""},
		{"HTML XML qualified attribute", html5, `<div xmlns:p="urn:p" p:a="&#9;&#10;&#13;"/>`, `<div xmlns:p="urn:p" p:a="&#x9;&#xA;&#xD;"></div>`, ""},
		{"HTML4 XML island control", html4, `<p:other xmlns:p="urn:p">&#127;</p:other>`, `<p:other xmlns:p="urn:p">&#127;</p:other>`, ""},
		{"HTML4 XML qualified attribute control", html4, `<div xmlns:p="urn:p" p:a="&#127;"/>`, `<div xmlns:p="urn:p" p:a="&#127;"></div>`, ""},
		{"HTML XML island PI", html5, `<p:other xmlns:p="urn:p"><xsl:processing-instruction name="p">a&gt;b</xsl:processing-instruction></p:other>`, `<p:other xmlns:p="urn:p"><?p a>b?></p:other>`, ""},
		{"HTML4 XML island PI", html4, `<p:other xmlns:p="urn:p"><xsl:processing-instruction name="p">a&gt;b</xsl:processing-instruction></p:other>`, `<p:other xmlns:p="urn:p"><?p a>b?></p:other>`, ""},
		{"HTML XML island normalization mapping", output("5", `normalization-form="NFC" use-character-maps="cm"`) + `<xsl:character-map name="cm"><xsl:output-character character="é" string="BAD"/></xsl:character-map>`, `<p:other xmlns:p="urn:p">e&#769;</p:other>`, `<p:other xmlns:p="urn:p">é</p:other>`, ""},
		{"HTML CDATA namespace selection", html5, `<q:r xmlns:q="urn:other">a&lt;b&amp;c</q:r>`, `<q:r xmlns:q="urn:other">a&lt;b&amp;c</q:r>`, ""},
		{"HTML CDATA default SVG", html5, `<script xmlns="http://www.w3.org/2000/svg">a&lt;b&amp;c</script>`, `<script xmlns="http://www.w3.org/2000/svg"><![CDATA[a<b&c]]></script>`, ""},
		{"HTML XML island line separator", html5, `<p:other xmlns:p="urn:p" a="&#x2028;">&#x2028;</p:other>`, `<p:other xmlns:p="urn:p" a="&#8232;">&#8232;</p:other>`, ""},
		{"HTML URI quoted printable characters", html5, `<a href="cafe&#769; &quot;&lt;&gt;&amp;">x</a>`, `<a href="caf%C3%A9 &quot;<>&amp;">x</a>`, ""},
	}...)

	for i := range cases {
		test := &cases[i]
		if strings.Contains(test.name, "ignored") {
			test.check = `$s eq '` + test.want + `'`
		} else {
			test.check = `deep-equal(parse-xml-fragment($s),parse-xml-fragment('` + test.want + `'))`
			if strings.Contains(test.want, "<![CDATA[") {
				test.check += ` and contains($s,'<![CDATA[')`
			} else {
				test.check += ` and not(contains($s,'<![CDATA['))`
			}
		}
		if test.name == "HTML URI quoted printable characters" {
			test.check = `matches($s,'^<a href="caf%C3%A9 (&quot;|&#34;|&#x22;)<(>|&gt;)&amp;">x</a>$')`
		}

		if strings.Contains(test.name, "line separator") {
			test.check += ` and not(contains($s,codepoints-to-string(8232)))`
		}
		if strings.Contains(test.declarations, `encoding="US-ASCII"`) {
			test.check += ` and (every $c in string-to-codepoints($s) satisfies $c lt 128)`
		}
	}
	for _, i := range []int{0, 9, 11, 12} {
		test := cases[i]
		test.name += " fallback"
		test.body = `<xsl:text disable-output-escaping="yes">X</xsl:text>` + test.body
		test.want = "X" + test.want
		test.check = `starts-with($s,'X') and ` + strings.ReplaceAll(test.check, "$s", "substring($s,2)")
		cases = append(cases, test)
	}
	return cases
}

func htmlCDATAExpression(test markupSerializationCase) string {
	version := "5"
	if strings.Contains(test.declarations, `html-version="4.01"`) {
		version = "4.01"
	}
	parameters := `'method':'html','html-version':` + version + `,'include-content-type':false(),'indent':false(),'cdata-section-elements':(QName('urn:p','r'),QName('urn:p','script'),QName('http://www.w3.org/1999/xhtml','script'),QName('http://www.w3.org/2000/svg','script'),QName('http://www.w3.org/1998/Math/MathML','mi'),QName('','script'),QName('','div'))`
	if strings.Contains(test.declarations, `normalization-form="NFC"`) {
		parameters += `,'normalization-form':'NFC'`
	}
	if strings.Contains(test.declarations, `normalization-form="NFD"`) {
		parameters += `,'normalization-form':'NFD'`
	}
	if strings.Contains(test.declarations, `encoding="US-ASCII"`) {
		parameters += `,'encoding':'US-ASCII'`
	}
	if strings.Contains(test.declarations, `use-character-maps=`) {
		if strings.Contains(test.declarations, `character="é"`) {
			parameters += `,'use-character-maps':map{'é':'BAD'}`
		} else {
			parameters += `,'use-character-maps':map{'a':'A'}`
		}
	}
	source := strings.ReplaceAll(test.body, `<xsl:processing-instruction name="p">a&gt;b</xsl:processing-instruction>`, `<?p a>b?>`)
	return `let $s:=serialize(parse-xml('` + strings.ReplaceAll(source, "'", "''") + `'),map{` + parameters + `}) return ` + test.check
}

func TestSerializeHTMLCDATA(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range htmlCDATACases() {
		if strings.Contains(test.body, "<xsl:text") {
			continue
		}
		t.Run(test.name, func(t *testing.T) {
			got, err := query(t, e, htmlCDATAExpression(test), transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			if err != nil || text(t, got) != nameTrue {
				t.Fatal(got, err)
			}
		})
	}
}

func htmlVersionCases() []markupSerializationCase {
	const body = `<html><h:br xmlns:h="http://www.w3.org/1999/xhtml"/></html>`
	const html4 = `<html><h:br xmlns:h="http://www.w3.org/1999/xhtml"></h:br></html>`
	const html5 = `<!DOCTYPE html><html><br xmlns="http://www.w3.org/1999/xhtml"></html>`
	cases := make([]markupSerializationCase, 0, 9)
	for _, test := range []struct {
		name       string
		attributes string
		want       string
	}{
		{"version 4", `method="html" version="4.01"`, html4},
		{"version 5", `method="html" version="5"`, html5},
		{"html-version 4 priority", `method="html" version="5" html-version="4.01"`, html4},
		{"html-version 5 priority", `method="html" version="4.01" html-version="5"`, html5},
		{"html-version 5 ignores unsupported version", `method="html" version="0.0" html-version="5"`, html5},
		{"html-version 4 ignores unsupported version", `method="html" version="0.0" html-version="4.01"`, html4},
		{"default version", `method="html"`, html5},
		{"auto method version", `version="5"`, html5},
	} {
		declaration := `<xsl:output indent="no" include-content-type="no" ` + test.attributes + `/>`
		check := ""
		if test.want == html4 {
			check = `deep-equal(parse-xml($s),parse-xml('` + html4 + `'))`
		}
		cases = append(cases, markupSerializationCase{"HTML " + test.name, declaration, body, test.want, check})
	}
	cases = append(cases, markupSerializationCase{"HTML empty output declaration", "<xsl:output/>", body, html5, ""})
	return cases
}

func htmlVersionExpressions() []string {
	const source = `<html><h:br xmlns:h="http://www.w3.org/1999/xhtml"/></html>`
	const html4 = `<html><h:br xmlns:h="http://www.w3.org/1999/xhtml"></h:br></html>`
	const html5Check = `not(contains($s,'<h:br')) and contains($s,'<br') and matches($s,'<!DOCTYPE (html|HTML)>')`
	expressions := make([]string, 0, 4)
	for _, options := range []string{
		`map{'method':'html','version':'4.01','include-content-type':false()}`,
		`map{'method':'html','version':'4.01','html-version':(),'include-content-type':false()}`,
		`map{'method':'html','version':'0.0','include-content-type':false()}`,
	} {
		expressions = append(expressions, `let $s:=serialize(parse-xml('`+source+`'),`+options+`) return `+html5Check)
	}
	// Element-form defaults are implementation-defined. An absent html-version
	// retains version fallback, unlike the fixed default in the map form.
	options := `parse-xml('<serialization-parameters xmlns="http://www.w3.org/2010/xslt-xquery-serialization"><method value="html"/><version value="4.01"/><include-content-type value="no"/><indent value="no"/></serialization-parameters>')/*`
	expressions = append(expressions, `let $s:=serialize(parse-xml('`+source+`'),`+options+`) return deep-equal(parse-xml($s),parse-xml('`+html4+`'))`)
	return expressions
}

func TestSerializeHTMLVersions(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, expression := range htmlVersionExpressions() {
		got, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if err != nil || text(t, got) != nameTrue {
			t.Fatal(expression, got, err)
		}
	}
}

func TestSerializeHTMLVersionPrecision(t *testing.T) {
	const nearHTML4 = "4.0100000000000000000000001"
	const unsupportedVersion = "SESU0013"

	e := engine(t, transform.Config{})
	for _, attribute := range []string{"version", "html-version"} {
		t.Run("XSLT/"+attribute, func(t *testing.T) {
			source := markupSerializationSheet(markupSerializationCase{
				declarations: `<xsl:output method="html" ` + attribute + `="` + nearHTML4 + `"/>`,
				body:         `<p/>`,
			}, false)
			out, err := stylesheet(t, e, source).Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
			assertSerializationOutput(t, attribute, out, err, "", unsupportedVersion)
		})
	}

	expression := `serialize(parse-xml('<p/>'),map{'method':'html','html-version':` + nearHTML4 + `})`
	value, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
	assertSerializationSequence(t, "XPath map parameter", value, err, "", unsupportedVersion)
}

func TestImplicitHTMLSerializationDefault(t *testing.T) {
	e := engine(t, transform.Config{})
	source := markupSerializationSheet(markupSerializationCase{body: `<html><h:br xmlns:h="http://www.w3.org/1999/xhtml"/></html>`}, false)
	compiled := stylesheet(t, e, source)
	const want = `<!DOCTYPE html><html><br xmlns="http://www.w3.org/1999/xhtml"></html>`
	for _, mode := range []transform.ResultMode{transform.ResultRaw, transform.ResultDefault, transform.ResultDocument} {
		result, err := compiled.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: mode})
		if err != nil {
			t.Fatal(err)
		}
		output, err := result.Serialize(t.Context())
		if err != nil || string(output.Primary) != want {
			t.Fatal(mode, output, err)
		}
	}

	const (
		xmlDecl   = `<?xml version="1.0" encoding="UTF-8"?>`
		html      = `<html><body><br/></body></html>`
		xhtml     = `<html xmlns="http://www.w3.org/1999/xhtml"><body><br/></body></html>`
		upperHTML = `<HtMl><body><br/></body></HtMl>`
		upperOut  = `<HtMl><body><br></body></HtMl>`
	)
	input, err := e.Parse(t.Context(), []byte(`<input/>`))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, version, method, body, want string
		processor                         transform.XSLTVersion
	}{
		{"mixed case HTML", "3.0", "", upperHTML, "<!DOCTYPE html>" + upperOut, transform.XSLT30},
		{"leading text", "3.0", "", `<xsl:text>leading</xsl:text>` + html, xmlDecl + "leading" + html, transform.XSLT30},
		{"leading text before XHTML", "3.0", "", `<xsl:text>leading</xsl:text>` + xhtml, xmlDecl + "leading" + xhtml, transform.XSLT30},
		{"leading whitespace", "3.0", "", `<xsl:text> </xsl:text>` + html, " <!DOCTYPE html><html><body><br></body></html>", transform.XSLT30},
		{"explicit XML", "3.0", `method="xml"`, upperHTML, xmlDecl + upperHTML, transform.XSLT30},
		{"leading text with DOE", "3.0", "", `<xsl:text disable-output-escaping="yes">leading</xsl:text>` + html, xmlDecl + "leading" + html, transform.XSLT30},
		{"XHTML in 2.0", "2.0", "", xhtml, xmlDecl + strings.Replace(xhtml, "<br/>", "<br />", 1), transform.XSLT20},
		{"XHTML in 1.0", "1.0", "", xhtml, xmlDecl + xhtml, transform.XSLT10},
		{"mixed case HTML in 1.0", "1.0", "", upperHTML, upperOut, transform.XSLT10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.body
			if tc.processor != transform.XSLT10 {
				body += `<xsl:result-document href="urn:side">` + tc.body + `</xsl:result-document>`
			}

			source := `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="` + tc.version +
				`"><xsl:output indent="no" ` + tc.method + `/><xsl:template match="/">` + body + `</xsl:template></xsl:stylesheet>`
			compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: tc.processor})
			if err != nil {
				t.Fatal(err)
			}

			for _, mode := range []transform.ResultMode{transform.ResultRaw, transform.ResultDefault, transform.ResultDocument} {
				result, err := compiled.Execute(t.Context(), input, transform.XSLTContext{ResultMode: mode})
				if err != nil {
					t.Fatal(mode, err)
				}

				out, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(mode, err)
				}

				if got := string(out.Primary); got != tc.want {
					t.Errorf("mode %v primary = %q; want %q", mode, got, tc.want)
				}

				if tc.processor != transform.XSLT10 {
					if got := string(out.Secondary["urn:side"]); got != tc.want {
						t.Errorf("mode %v secondary = %q; want %q", mode, got, tc.want)
					}
				}
			}
		})
	}
}

func serializationRepertoireExpressions() []string {
	expressions := make([]string, 0, 9)
	for _, method := range []string{"xml", "html", "xhtml"} {
		for _, encoding := range []string{"US-ASCII", "ISO-8859-1", "UTF-16"} {
			check := `deep-equal(parse-xml($s),parse-xml('<p:r xmlns:p="urn:p">c&#807;</p:r>')) and contains($s,'<![CDATA[')`
			if encoding != "UTF-16" {
				check += ` and (every $c in string-to-codepoints($s) satisfies $c lt 128)`
			} else {
				check += ` and contains($s,codepoints-to-string(807))`
			}
			expressions = append(expressions, `let $s:=serialize(parse-xml('<p:r xmlns:p="urn:p">ç</p:r>'),map{'method':'`+method+`','encoding':'`+encoding+`','cdata-section-elements':QName('urn:p','r'),'normalization-form':'NFD'}) return `+check)
		}
	}
	return expressions
}

func TestSerializationRepertoires(t *testing.T) {
	e := engine(t, transform.Config{})
	for i, expression := range serializationRepertoireExpressions() {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			got, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			if err != nil || text(t, got) != nameTrue {
				t.Fatal(expression, got, err)
			}
		})
	}
}

// SER31 section 5 requires references even with version 1.0: an external parsed
// entity may later be included by an XML 1.1 document.
func xmlControlCases() []markupSerializationCase {
	const body = `<r a="&#127;&#133;&#8232;">a&#127;b&#133;c&#8232;d</r>`
	const cdata = `<r a="&#127;&#133;&#8232;"><![CDATA[a]]>&#127;<![CDATA[b]]>&#133;<![CDATA[c]]>&#8232;<![CDATA[d]]></r>`
	cases := make([]markupSerializationCase, 0, 4)
	for _, selected := range []bool{false, true} {
		extra, name, want := "", "XML 1.0 control references", body
		if selected {
			extra, name, want = ` cdata-section-elements="r"`, "XML 1.0 CDATA control references", cdata
		}
		declaration := `<xsl:output method="xml" version="1.0" indent="no" omit-xml-declaration="yes"` + extra + `/>`
		check := `deep-equal(parse-xml($s),parse-xml('` + body + `')) and (every $c in string-to-codepoints($s) satisfies $c lt 127)`
		if selected {
			check += ` and contains($s,'<![CDATA[')`
		}
		cases = append(cases, markupSerializationCase{name, declaration, body, want, check})
		cases = append(cases, markupSerializationCase{name + " fallback", declaration, `<xsl:text disable-output-escaping="yes">X</xsl:text>` + body, "X" + want, `starts-with($s,'X') and ` + strings.ReplaceAll(check, "$s", "substring($s,2)")})
	}
	return cases
}

func serializationControlExpressions() []string {
	expressions := make([]string, 0, 4)
	for _, method := range []string{"xml", "xhtml"} {
		for _, test := range xmlControlCases() {
			if strings.Contains(test.name, "fallback") {
				continue
			}
			options := `'method':'` + method + `','version':'1.0'`
			if strings.Contains(test.declarations, "cdata-section-elements") {
				options += `,'cdata-section-elements':QName('','r')`
			}
			expressions = append(expressions, `let $s:=serialize(parse-xml('`+test.body+`'),map{`+options+`}) return `+test.check)
		}
	}
	return expressions
}

func TestSerializationControlReferences(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, expression := range serializationControlExpressions() {
		got, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if err != nil || text(t, got) != nameTrue {
			t.Fatal(expression, got, err)
		}
	}
}

func xhtmlSerializationCases() []markupSerializationCase {
	const ns = `http://www.w3.org/1999/xhtml`
	output := func(version, extra string) string {
		return `<xsl:output method="xhtml" html-version="` + version + `" indent="no" omit-xml-declaration="yes" include-content-type="no" ` + extra + `/>`
	}
	v4, v5 := output("4.01", ""), output("5", "")
	cases := make([]markupSerializationCase, 0, 15)
	cases = append(cases, []markupSerializationCase{
		{"XHTML4 empty element models", v4, `<r xmlns="` + ns + `"><br/><p/><source/><basefont/><keygen/></r>`, `<r xmlns="` + ns + `"><br /><p></p><source></source><basefont /><keygen></keygen></r>`, ""},
		{"XHTML5 empty element models", v5, `<r xmlns="` + ns + `"><br/><p/><source/><basefont/><keygen/></r>`, `<r xmlns="` + ns + `"><br /><p></p><source /><basefont></basefont><keygen /></r>`, ""},
		{"XHTML4 foreign void names", v4, `<r><br/><f:br xmlns:f="urn:f"/></r>`, `<r><br></br><f:br xmlns:f="urn:f"></f:br></r>`, ""},
		{"XHTML5 null namespace", v5, `<html><body><br/><p/><source src="café"/></body></html>`, `<!DOCTYPE html><html><body><br /><p></p><source src="caf%C3%A9" /></body></html>`, ""},
		{"XHTML5 head metadata", strings.ReplaceAll(v5, `include-content-type="no"`, `include-content-type="yes"`), `<head xmlns="` + ns + `"><title>x</title><meta http-equiv=" content-type " content="old"/><meta http-equiv="CONTENT-TYPE" content="old2"/></head>`, `<head xmlns="` + ns + `"><meta http-equiv="Content-Type" content="text/html; charset=UTF-8" /><title>x</title></head>`, ""},
		{"XHTML5 nested head metadata", strings.ReplaceAll(v5, `include-content-type="no"`, `include-content-type="yes"`), `<r><section><head xmlns="` + ns + `"><title>x</title></head></section></r>`, `<r><section><head xmlns="` + ns + `"><meta http-equiv="Content-Type" content="text/html; charset=UTF-8" /><title>x</title></head></section></r>`, ""},
		{"XHTML5 foreign head excluded", strings.ReplaceAll(v5, `include-content-type="no"`, `include-content-type="yes"`), `<r><f:head xmlns:f="urn:f"><f:title>x</f:title></f:head></r>`, `<r><f:head xmlns:f="urn:f"><f:title>x</f:title></f:head></r>`, ""},
		{"XHTML5 original URI values", v5, `<r xmlns="` + ns + `"><a href="cafe&#769; &#150;&quot;&lt;&gt;&amp;"/><p href="café"/></r>`, `<r xmlns="` + ns + `"><a href="caf%C3%A9 %C2%96&quot;&lt;>&amp;"></a><p href="café"></p></r>`, ""},
		{"XHTML5 URI expansion exclusions", output("5", `normalization-form="NFD" use-character-maps="cm"`) + `<xsl:character-map name="cm"><xsl:output-character character="é" string="BAD"/></xsl:character-map>`, `<r xmlns="` + ns + `"><a href="cafe&#769;">é</a></r>`, `<r xmlns="` + ns + `"><a href="caf%C3%A9">BAD</a></r>`, ""},
		{"XHTML5 CDATA markup immunity", output("5", `xmlns:h="`+ns+`" cdata-section-elements="h:script"`), `<r xmlns="` + ns + `"><script>&lt;img href="café"/&gt;&#13;</script><xsl:comment>&lt;br href="café"/&gt;</xsl:comment><xsl:processing-instruction name="p">href="café"</xsl:processing-instruction></r>`, `<r xmlns="` + ns + `"><script><![CDATA[<img href="café"/>]]>&#xD;</script><!--<br href="café"/>--><?p href="café"?></r>`, ""},
		{"XHTML4 URI references", v4, `<a xmlns="` + ns + `" href="é&quot;&gt;"/>`, `<a xmlns="` + ns + `" href="%C3%A9&#34;&gt;"></a>`, ""},
		{"XHTML4 literal references", output("4.01", `escape-uri-attributes="no"`), `<a xmlns="` + ns + `" href="é&quot;&gt;"/>`, `<a xmlns="` + ns + `" href="é&#34;&gt;"></a>`, ""},
	}...)
	for i := range cases {
		test := &cases[i]
		test.check = `deep-equal(parse-xml($s),parse-xml('` + test.want + `'))`
		if strings.Contains(test.name, "empty element models") {
			test.check += ` and contains($s,'<br') and not(contains($s,'</br>')) and not(contains($s,'<p/>')) and not(contains($s,'<p />'))`
		}
		if strings.Contains(test.name, "CDATA") {
			test.check += ` and contains($s,'<![CDATA[<img href="café"/>]]>') and not(contains($s,codepoints-to-string(13)))`
		}
	}
	for _, index := range []int{1, 5, 7, 8, 9} {
		test := cases[index]
		test.name += " fallback"
		test.body = `<xsl:text disable-output-escaping="yes">X</xsl:text>` + test.body
		test.want = "X" + test.want
		test.check = `starts-with($s,'X') and ` + strings.ReplaceAll(test.check, "$s", "substring($s,2)")
		cases = append(cases, test)
	}
	return cases
}

func xhtmlSerializationExpressions() []string {
	expressions := make([]string, 0, 20)
	for _, test := range markupSerializationCases() {
		if !strings.HasPrefix(test.name, "XHTML") || strings.Contains(test.body, "<xsl:") {
			continue
		}
		// This legacy map fixture translates only the XHTML-specific subset
		// below. The complete selected-edition driver handles the boundary
		// vectors, including byte-host BOM versus fn:serialize Unicode output.
		if slices.ContainsFunc(serializationParameterBoundaryCases(), func(boundary markupSerializationCase) bool { return boundary.name == test.name }) {
			continue
		}
		version, contentType := "4.01", "false()"
		omit := "false()"
		if strings.Contains(test.declarations, `omit-xml-declaration="yes"`) {
			omit = "true()"
		}
		if strings.Contains(test.declarations, `html-version="5"`) {
			version = "5"
		}
		if strings.Contains(test.declarations, `include-content-type="yes"`) {
			contentType = "true()"
		}
		options := `'method':'xhtml','html-version':` + version + `,'include-content-type':` + contentType + `,'omit-xml-declaration':` + omit + `,'indent':false()`
		if strings.Contains(test.declarations, `escape-uri-attributes="no"`) {
			options += `,'escape-uri-attributes':false()`
		}
		if strings.Contains(test.declarations, `normalization-form="NFD"`) {
			options += `,'normalization-form':'NFD'`
		}
		if strings.Contains(test.declarations, `doctype-system="d.dtd"`) {
			options += `,'doctype-system':'d.dtd'`
		}
		if strings.Contains(test.declarations, `use-character-maps=`) {
			options += `,'use-character-maps':map{'é':'BAD'}`
		}
		expressions = append(expressions, `let $s:=serialize(parse-xml-fragment('`+strings.ReplaceAll(test.body, "'", "''")+`'),map{`+options+`}) return `+markupSerializationCheck(test))
	}
	return expressions
}

func TestSerializeXHTMLContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, expression := range xhtmlSerializationExpressions() {
		got, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if err != nil || text(t, got) != nameTrue {
			t.Fatal(expression, got, err)
		}
	}
}

func TestXHTMLSerializationPreservesInput(t *testing.T) {
	e := engine(t, transform.Config{})
	expression := `let $n:=parse-xml('<h:html xmlns:h="http://www.w3.org/1999/xhtml"><h:head><h:title>x</h:title></h:head></h:html>'), $before:=serialize($n), $s:=serialize($n,map{'method':'xhtml'}) return serialize($n) eq $before and contains($s,'<meta ') and not(contains($s,'<h:')) and serialize($n,map{'method':'xhtml'}) eq $s`
	got, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
	if err != nil || text(t, got) != nameTrue {
		t.Fatal(got, err)
	}
}

type serializationSequenceCase struct {
	name       string
	expression string
	attributes string
	options    string
	want       string
}

func serializationSequenceCases() []serializationSequenceCase {
	return []serializationSequenceCase{
		{"XML default document serialization", `parse-xml('<a/>')`, `method="xml" omit-xml-declaration="yes"`, `()`, `<a/>`},
		{"HTML detached text ignores source CDATA parent", `parse-xml('<p:r xmlns:p="urn:p">&lt;a&amp;</p:r>')/*/text()`, `method="html" xmlns:p="urn:p" cdata-section-elements="p:r"`, `map{'method':'html','cdata-section-elements':QName('urn:p','r')}`, `&lt;a&amp;`},
		{"XML declaration for element sequence", `(parse-xml('<a/>')/a,parse-xml('<b/>')/b)`, `method="xml" omit-xml-declaration="no" indent="no"`, `map{'method':'xml','omit-xml-declaration':false(),'indent':false()}`, `<?xml version="1.0" encoding="UTF-8"?><a/><b/>`},
		{"XML declaration for document sequence", `(parse-xml('<a/>'),parse-xml('<b/>'))`, `method="xml" omit-xml-declaration="no" indent="no"`, `map{'method':'xml','omit-xml-declaration':false(),'indent':false()}`, `<?xml version="1.0" encoding="UTF-8"?><a/><b/>`},
		{"XML declaration for empty sequence", `()`, `method="xml" omit-xml-declaration="no" indent="no"`, `map{'method':'xml','omit-xml-declaration':false(),'indent':false()}`, `<?xml version="1.0" encoding="UTF-8"?>`},
		{"XML text coalescence before NFC", `(parse-xml('<r>e</r>')/r/text(),codepoints-to-string(769))`, `method="xml" omit-xml-declaration="yes" normalization-form="NFC"`, `map{'method':'xml','normalization-form':'NFC'}`, "é"},
		{"HTML text coalescence before NFC", `(parse-xml('<r>e</r>')/r/text(),codepoints-to-string(769))`, `method="html" normalization-form="NFC"`, `map{'method':'html','normalization-form':'NFC'}`, "é"},
		{"XHTML text coalescence before NFC", `(parse-xml('<r>e</r>')/r/text(),codepoints-to-string(769))`, `method="xhtml" omit-xml-declaration="yes" normalization-form="NFC"`, `map{'method':'xhtml','normalization-form':'NFC'}`, "é"},
		{"XHTML trailing text newline", `concat('a',codepoints-to-string(10))`, `method="xhtml" omit-xml-declaration="yes"`, `map{'method':'xhtml'}`, "a\n"},
		{"XML item separator expansion", `('a','b')`, `method="xml" omit-xml-declaration="yes" item-separator="&amp;"`, `map{'method':'xml','item-separator':'&'}`, "a&amp;b"},
		{"XML empty document interrupts atomics", `(1,parse-xml-fragment(''),2)`, `method="xml" omit-xml-declaration="yes"`, `map{'method':'xml'}`, "12"},
		{"Text excludes comments and PIs", `parse-xml-fragment('<!--c--><?p v?><r>text</r>')/node()`, `method="text"`, `map{'method':'text'}`, "text"},
		{"XML document flattening precedes NFC", `(parse-xml-fragment('e'),parse-xml-fragment('&#769;'))`, `method="xml" omit-xml-declaration="yes" normalization-form="NFC"`, `map{'method':'xml','normalization-form':'NFC'}`, "é"},
	}
}

func serializationSequenceMarkupCases() []markupSerializationCase {
	tests := serializationSequenceCases()
	cases := make([]markupSerializationCase, 0, len(tests))
	for _, test := range tests {
		expression := strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;").Replace(test.expression)
		cases = append(cases, markupSerializationCase{test.name, `<xsl:output ` + test.attributes + `/>`, `<xsl:sequence select="` + expression + `"/>`, test.want, ""})
	}
	return cases
}

func TestSerializeSequenceContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range serializationSequenceCases() {
		t.Run(test.name, func(t *testing.T) {
			expression := `serialize(` + test.expression + `,` + test.options + `)`
			got, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			if err != nil || text(t, got) != test.want {
				t.Fatal(got, err, test.want)
			}
		})
	}
}

type valueSerializationCase struct {
	name         string
	expression   string
	declarations string
	options      string
	want         string
}

func jsonCharacterExpansionMarkupCases() []markupSerializationCase {
	cases := jsonCharacterExpansionCases()
	result := make([]markupSerializationCase, 0, len(cases))
	for _, test := range cases {
		expression := strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;").Replace(test.expression)
		result = append(result, markupSerializationCase{test.name, test.declarations, `<xsl:sequence select="` + expression + `"/>`, test.want, ""})
	}
	return result
}

func jsonCharacterExpansionCases() []valueSerializationCase {
	return []valueSerializationCase{
		{"JSON syntax is not character data", `map{'k':'a"b:c'}`, `<xsl:output method="json" indent="no" use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="&quot;" string="Q"/><xsl:output-character character=":" string="C"/><xsl:output-character character="{" string="L"/></xsl:character-map>`, `map{'method':'json','use-character-maps':map{'"':'Q',':':'C','{':'L'}}`, `{"k":"aQbCc"}`},
		{"JSON normalization introduces quote", `codepoints-to-string(65282)`, `<xsl:output method="json" indent="no" normalization-form="NFKC"/>`, `map{'method':'json','normalization-form':'NFKC'}`, `"\""`},
		{"JSON normalization introduces backslash", `codepoints-to-string(65340)`, `<xsl:output method="json" indent="no" normalization-form="NFKC"/>`, `map{'method':'json','normalization-form':'NFKC'}`, `"\\"`},
		{"JSON C1 controls", `codepoints-to-string((127,159))`, `<xsl:output method="json" indent="no"/>`, `map{'method':'json'}`, `"\u007F\u009F"`},
		{"JSON ASCII supplementary characters", `'é😀'`, `<xsl:output method="json" indent="no" encoding="US-ASCII"/>`, `map{'method':'json','encoding':'US-ASCII'}`, `"\u00E9\uD83D\uDE00"`},
		{"JSON mapped normalization immunity", `'cç'`, `<xsl:output method="json" indent="no" normalization-form="NFD" use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="c" string="#ç#"/></xsl:character-map>`, `map{'method':'json','normalization-form':'NFD','use-character-maps':map{'c':'#ç#'}}`, "\"#ç#c\u0327\""},
		{"JSON text node method excludes comments", `parse-xml('<r><!--c--></r>')/r/comment()`, `<xsl:output method="json" indent="no" json-node-output-method="text"/>`, `map{'method':'json','json-node-output-method':'text'}`, `""`},
	}
}

func TestJSONCharacterExpansion(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range jsonCharacterExpansionCases() {
		t.Run(test.name, func(t *testing.T) {
			got, err := query(t, e, `serialize(`+test.expression+`,`+test.options+`)`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			assertSerializationSequence(t, "fn:serialize", got, err, test.want, "")
			expression := strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;").Replace(test.expression)
			body := `<xsl:sequence select="` + expression + `"/>`
			compiled := stylesheet(t, e, `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0">`+test.declarations+`<xsl:template name="start">`+body+`<xsl:result-document href="secondary">`+body+`</xsl:result-document></xsl:template></xsl:stylesheet>`)
			for _, mode := range []transform.ResultMode{transform.ResultRaw, transform.ResultDefault} {
				result, err := compiled.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}, ResultMode: mode})
				if err != nil {
					t.Fatal(err)
				}
				output, err := result.Serialize(t.Context())
				assertSerializationOutput(t, "Serialize", output, err, test.want, "")
				if string(output.Secondary["secondary"]) != test.want {
					t.Fatal(string(output.Secondary["secondary"]))
				}
				var buf strings.Builder
				_, err = result.WriterTo(t.Context()).WriteTo(&buf)
				assertSerializationResult(t, "WriterTo", buf.String(), err, test.want, "")
			}
		})
	}
	got, err := query(t, e, `serialize('é😀',map{'method':'json','encoding':'UTF-16'})`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
	assertSerializationSequence(t, "UTF-16 repertoire", got, err, `"é😀"`, "")
}

func adaptiveSerializationCases() []valueSerializationCase {
	const output = `<xsl:output method="adaptive" omit-xml-declaration="yes" indent="no"/>`
	const options = `map{'method':'adaptive','omit-xml-declaration':true(),'indent':false()}`
	cases := make([]valueSerializationCase, 0, 36)
	cases = append(cases, []valueSerializationCase{
		{"empty sequence", `()`, output, options, ""},
		{"default newline separator", `(1,2)`, output, options, "1\n2"},
		{"container sequences", `[(1,2),(),map{'k':(3,4)}]`, output, options, `[(1,2),(),map{"k":(3,4)}]`},
		{"QName", `QName('urn:q','q:n')`, output, options, `Q{urn:q}n`},
		{"named function", `string#1`, output, options, `fn:string#1`},
		{"anonymous function", `function($x){$x}`, output, options, `(anonymous-function)#1`},
		{"derived string", `xs:token(' a ')`, output, options, `"a"`},
		{"double", `xs:double('12.5')`, output, options, `1.25e1`},
		{"float", `xs:float('12.5')`, output, options, `xs:float("12.5")`},
		{"date", `xs:date('2026-10-24')`, output, options, `xs:date("2026-10-24")`},
		{"primitive duration", `xs:dayTimeDuration('P1D')`, output, options, `xs:duration("P1D")`},
		{"hex binary", `xs:hexBinary('0a')`, output, options, `xs:hexBinary("0A")`},
		{"ASCII comment recovery", `parse-xml('<r><!--ª--></r>')/r/comment()`, `<xsl:output method="adaptive" omit-xml-declaration="yes" encoding="US-ASCII"/>`, `map{'method':'adaptive','omit-xml-declaration':true(),'encoding':'US-ASCII'}`, `<!--ª-->`},
		{"ASCII markup recovery", `parse-xml('<é/>')/*`, `<xsl:output method="adaptive" omit-xml-declaration="yes" encoding="US-ASCII"/>`, `map{'method':'adaptive','omit-xml-declaration':true(),'encoding':'US-ASCII'}`, `<é/>`},
		{"ASCII text node", `parse-xml('<r>ª</r>')/r/text()`, `<xsl:output method="adaptive" omit-xml-declaration="yes" encoding="US-ASCII"/>`, `map{'method':'adaptive','omit-xml-declaration':true(),'encoding':'US-ASCII'}`, `&#170;`},
		{"attribute XML escaping", `parse-xml('<r a="&amp;&quot;"/>')/r/@a`, output, options, `a="&amp;&quot;"`},
		{"namespace", `parse-xml('<r xmlns:q="urn:q"/>')/r/namespace::q`, output, options, `xmlns:q="urn:q"`},
		{"default namespace", `parse-xml('<r xmlns="urn:q"/>')/*/namespace::*[name()='']`, output, options, `xmlns="urn:q"`},
		{"mapped replacement quote", `'a'`, `<xsl:output method="adaptive" use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="a" string="&quot;"/></xsl:character-map>`, `map{'method':'adaptive','use-character-maps':map{'a':'"'}}`, `"""`},
		{"quoted text map", `'a'`, `<xsl:output method="adaptive" use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="&quot;" string="Q"/></xsl:character-map>`, `map{'method':'adaptive','use-character-maps':map{'"':'Q'}}`, `QaQ`},
		{"per-node declarations", `(parse-xml('<a/>')/a,parse-xml('<b/>')/b)`, `<xsl:output method="adaptive" omit-xml-declaration="no" indent="no"/>`, `map{'method':'adaptive','omit-xml-declaration':false(),'indent':false()}`, "<?xml version=\"1.0\" encoding=\"UTF-8\"?><a/>\n<?xml version=\"1.0\" encoding=\"UTF-8\"?><b/>"},
	}...)
	for _, parameter := range []struct {
		name   string
		value  string
		option string
	}{
		{"version", "1.1", "'1.1'"},
		{"html-version", "5", "5"},
		{"encoding", "US-ASCII", "'US-ASCII'"},
		{"indent", "yes", "true()"},
		{"cdata-section-elements", "r", "QName('','r')"},
		{"omit-xml-declaration", "no", "false()"},
		{"doctype-system", "d.dtd", "'d.dtd'"},
		{"undeclare-prefixes", "yes", "true()"},
		{"normalization-form", "NFD", "'NFD'"},
		{"media-type", "application/proof", "'application/proof'"},
		{"escape-uri-attributes", "yes", "true()"},
		{"include-content-type", "yes", "true()"},
		{"allow-duplicate-names", "yes", "true()"},
		{"json-node-output-method", "text", "'text'"},
	} {
		cases = append(cases, valueSerializationCase{"integer parameter " + parameter.name, "42", `<xsl:output method="adaptive" ` + parameter.name + `="` + parameter.value + `"/>`, `map{'method':'adaptive','` + parameter.name + `':` + parameter.option + `}`, "42"})
	}
	cases = append(cases, valueSerializationCase{"explicit item separator", "(1,2)", `<xsl:output method="adaptive" item-separator="|"/>`, `map{'method':'adaptive','item-separator':'|'}`, "1|2"})
	return cases
}

func TestAdaptiveSerializationRules(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range adaptiveSerializationCases() {
		t.Run(test.name, func(t *testing.T) {
			value, err := query(t, e, `serialize(`+test.expression+`,`+test.options+`)`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			assertSerializationSequence(t, "fn:serialize", value, err, test.want, "")
			publishedProofVector(t, test.want)
			if test.name == "empty sequence" {
				publishedProofVector(t, "0")
			}
			expression := strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;").Replace(test.expression)
			source := markupSerializationSheet(markupSerializationCase{declarations: test.declarations, body: `<xsl:sequence select="` + expression + `"/>`}, true)
			source = strings.Replace(source, `<xsl:stylesheet `, `<xsl:stylesheet xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="xs" `, 1)
			compiled := stylesheet(t, e, source)
			for _, mode := range []transform.ResultMode{transform.ResultRaw, transform.ResultDefault} {
				result, err := compiled.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}, ResultMode: mode})
				if err != nil {
					t.Fatal(err)
				}
				output, err := result.Serialize(t.Context())
				assertSerializationOutput(t, "Serialize", output, err, test.want, "")
				secondary, present := output.Secondary["secondary"]
				if !present || string(secondary) != test.want {
					t.Errorf("secondary %q (present %t), want %q", secondary, present, test.want)
				}
				var buf strings.Builder
				_, err = result.WriterTo(t.Context()).WriteTo(&buf)
				assertSerializationResult(t, "WriterTo", buf.String(), err, test.want, "")
			}
		})
	}
}

// These literal option maps are shared with the independent processor checks.
func serializationMapConversionCases() []struct {
	name    string
	options string
	want    string
} {
	return []struct {
		name    string
		options string
		want    string
	}{
		{"boolean array", `map{'method':'text','indent':[true()]}`, "x"},
		{"boolean node", `map{'method':'text','indent':parse-xml('<r>true</r>')/*}`, "x"},
		{"boolean untyped whitespace", `map{'method':'text','indent':xs:untypedAtomic(' true ')}`, "x"},
		{"boolean empty array", `map{'method':'text','indent':[]}`, "x"},
		{"boolean cardinality", `map{'method':'text','indent':[true(),false()]}`, "XPTY0004"},
		{"boolean string", `map{'method':'text','indent':'true'}`, "XPTY0004"},
		{"boolean invalid untyped", `map{'method':'text','indent':xs:untypedAtomic('yes')}`, "FORG0001"},
		{"boolean function", `map{'method':'text','indent':string#1}`, "FOTY0013"},
		{"decimal integer", `map{'method':'text','html-version':5}`, "x"},
		{"decimal array", `map{'method':'text','html-version':[5.0]}`, "x"},
		{"decimal node", `map{'method':'text','html-version':parse-xml('<r>5.0</r>')/*}`, "x"},
		{"decimal empty array", `map{'method':'text','html-version':[]}`, "x"},
		{"decimal float", `map{'method':'text','html-version':xs:float(5)}`, "XPTY0004"},
		{"decimal double", `map{'method':'text','html-version':5e0}`, "XPTY0004"},
		{"decimal string", `map{'method':'text','html-version':'5'}`, "XPTY0004"},
		{"decimal invalid untyped", `map{'method':'text','html-version':xs:untypedAtomic('5e0')}`, "FORG0001"},
		{"decimal cardinality", `map{'method':'text','html-version':[5,6]}`, "XPTY0004"},
		{"string array", `map{'method':'text','item-separator':[[],'a']}`, "x"},
		{"string node", `map{'method':'text','item-separator':parse-xml('<r>a</r>')/*}`, "x"},
		{"string URI promotion", `map{'method':'text','item-separator':xs:anyURI('a')}`, "x"},
		{"string subtype", `map{'method':'text','item-separator':xs:token('a')}`, "x"},
		{"string numeric", `map{'method':'text','item-separator':1}`, "XPTY0004"},
		{"string boolean", `map{'method':'text','item-separator':true()}`, "XPTY0004"},
		{"string QName", `map{'method':'text','media-type':QName('urn:e','e')}`, "XPTY0004"},
		{"encoding boolean", `map{'method':'text','encoding':true()}`, "XPTY0004"},
		{"normalization numeric", `map{'method':'text','normalization-form':1}`, "XPTY0004"},
		{"method subtype", `map{'method':xs:token('text')}`, "x"},
		{"method numeric", `map{'method':1}`, "XPTY0004"},
		{"method boolean", `map{'method':true()}`, "XPTY0004"},
		{"method URI union", `map{'method':xs:anyURI('text')}`, "XPTY0004"},
		{"method untyped union", `map{'method':xs:untypedAtomic('text')}`, "XPTY0117"},
		{"method invalid string", `map{'method':'bogus'}`, "SEPM0016"},
		{"method unqualified QName", `map{'method':QName('','text')}`, "SEPM0016"},
		{"node method untyped union", `map{'method':'text','json-node-output-method':xs:untypedAtomic('xml')}`, "XPTY0117"},
		{"node method invalid string", `map{'method':'text','json-node-output-method':'bogus'}`, "SEPM0016"},
		{"standalone array", `map{'method':'text','standalone':[false()]}`, "x"},
		{"standalone untyped whitespace", `map{'method':'text','standalone':xs:untypedAtomic(' false ')}`, "x"},
		{"standalone empty array", `map{'method':'text','standalone':[]}`, "x"},
		{"standalone string omit", `map{'method':'text','standalone':'omit'}`, "XPTY0004"},
		{"standalone invalid untyped", `map{'method':'text','standalone':xs:untypedAtomic('omit')}`, "FORG0001"},
		{"QName list untyped", `map{'method':'text','cdata-section-elements':xs:untypedAtomic('r')}`, "XPTY0117"},
		{"QName suppression untyped", `map{'method':'text','suppress-indentation':xs:untypedAtomic('r')}`, "XPTY0117"},
		{"QName list array", `map{'method':'text','cdata-section-elements':[QName('','r')]}`, "x"},
		{"character map key subtype", `map{'method':'text','use-character-maps':map{xs:token('x'):'y'}}`, "y"},
		{"character map value subtype", `map{'method':'text','use-character-maps':map{'x':xs:Name('y')}}`, "y"},
		{"character map untyped key", `map{'method':'text','use-character-maps':map{xs:untypedAtomic('x'):'y'}}`, "XPTY0004"},
		{"character map untyped value", `map{'method':'text','use-character-maps':map{'x':xs:untypedAtomic('y')}}`, "XPTY0004"},
		{"character map value node", `map{'method':'text','use-character-maps':map{'x':parse-xml('<r>y</r>')/*}}`, "XPTY0004"},
	}
}

func TestSerializationMapOptionConversions(t *testing.T) {
	e := engine(t, transform.Config{})
	function := evaluate(t, e, `serialize#2`, transform.XPath31)
	for _, test := range serializationMapConversionCases() {
		t.Run(test.name, func(t *testing.T) {
			want, code := test.want, ""
			if comparisonErrorCode(want) {
				want, code = "", want
			}
			for _, call := range []string{`serialize`, `(serialize#2)`, `function-lookup(QName('http://www.w3.org/2005/xpath-functions','serialize'),2)`, `$f`} {
				expression := call + `('x',` + test.options + `)`
				values, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "f"}: function}})
				assertSerializationSequence(t, expression, values, err, want, code)
			}
		})
	}
}

// These cases exercise the published method/parameter applicability table.
// Each changed parameter must preserve a concrete baseline serialization; a
// changed input must still change that serialization. SER20/30 host choices
// explicitly drop the listed non-applicable parameters after type validation.
type ignoredSerializationParameterCase struct {
	edition    string
	method     string
	name       string
	parameters [][2]string
}

func ignoredSerializationParameterCases() []ignoredSerializationParameterCase {
	common := []ignoredSerializationParameterCase{
		{"", "xml", "escape-uri-attributes", [][2]string{{"escape-uri-attributes", "yes"}}},
		{"", "xml", "include-content-type", [][2]string{{"include-content-type", "yes"}}},
		{"", "html", "cdata-section-elements", [][2]string{{"cdata-section-elements", "a"}}},
		{"", "html", "omit-xml-declaration", [][2]string{{"omit-xml-declaration", "no"}}},
		{"", "html", "standalone", [][2]string{{"standalone", "yes"}}},
		{"", "html", "undeclare-prefixes", [][2]string{{"undeclare-prefixes", "yes"}}},
		{"", "text", "version", [][2]string{{"version", "9.9"}}},
		{"", "text", "indent", [][2]string{{"indent", "yes"}}},
		{"", "text", "cdata-section-elements", [][2]string{{"cdata-section-elements", "a"}}},
		{"", "text", "omit-xml-declaration", [][2]string{{"omit-xml-declaration", "no"}}},
		{"", "text", "standalone", [][2]string{{"standalone", "yes"}}},
		{"", "text", "doctype", [][2]string{{"doctype-system", "d.dtd"}, {"doctype-public", "-//PROOF//EN"}}},
		{"", "text", "undeclare-prefixes", [][2]string{{"undeclare-prefixes", "yes"}}},
		{"", "text", "escape-uri-attributes", [][2]string{{"escape-uri-attributes", "yes"}}},
		{"", "text", "include-content-type", [][2]string{{"include-content-type", "yes"}}},
	}
	var cases []ignoredSerializationParameterCase
	for _, edition := range []string{"20", "30", "31"} {
		for _, test := range common {
			test.edition = edition
			cases = append(cases, test)
		}
		if edition != "20" {
			for _, method := range []string{"xml", "text"} {
				cases = append(cases, ignoredSerializationParameterCase{edition, method, "html-version", [][2]string{{"html-version", "5"}}})
			}
			cases = append(cases, ignoredSerializationParameterCase{edition, "text", "suppress-indentation", [][2]string{{"suppress-indentation", "a"}}})
		}
	}
	for _, method := range []string{"xml", "xhtml", "html", "text"} {
		cases = append(cases,
			ignoredSerializationParameterCase{"31", method, "allow-duplicate-names", [][2]string{{"allow-duplicate-names", "yes"}}},
			ignoredSerializationParameterCase{"31", method, "json-node-output-method", [][2]string{{"json-node-output-method", "text"}}})
	}
	cases = append(cases, []ignoredSerializationParameterCase{
		{"31", "json", "version", [][2]string{{"version", "9.9"}}},
		{"31", "json", "html-version", [][2]string{{"html-version", "5"}}},
		{"31", "json", "cdata-section-elements", [][2]string{{"cdata-section-elements", "a"}}},
		{"31", "json", "omit-xml-declaration", [][2]string{{"omit-xml-declaration", "no"}}},
		{"31", "json", "standalone", [][2]string{{"standalone", "yes"}}},
		{"31", "json", "doctype", [][2]string{{"doctype-system", "d.dtd"}, {"doctype-public", "-//PROOF//EN"}}},
		{"31", "json", "undeclare-prefixes", [][2]string{{"undeclare-prefixes", "yes"}}},
		{"31", "json", "escape-uri-attributes", [][2]string{{"escape-uri-attributes", "yes"}}},
		{"31", "json", "include-content-type", [][2]string{{"include-content-type", "yes"}}},
		{"31", "json", "item-separator", [][2]string{{"item-separator", "|"}}},
		{"31", "json", "suppress-indentation", [][2]string{{"suppress-indentation", "a"}}},
	}...)
	for _, edition := range []string{"20", "30", "31"} {
		for _, method := range []string{"xml", "xhtml", "text"} {
			cases = append(cases, ignoredSerializationParameterCase{edition, method, "media-type", [][2]string{{"media-type", "application/proof"}}})
		}
	}
	return cases
}

func ignoredSerializationParameterOutput(t *testing.T, test ignoredSerializationParameterCase, changedParameter, changedInput bool) (string, error) {
	t.Helper()
	content := "x&amp;y"
	if changedInput {
		content = "different"
	}
	body := `<r><a href="café">` + content + `</a></r>`
	parameters := [][2]string{{"method", test.method}, {"omit-xml-declaration", "yes"}, {"indent", "no"}}
	if changedParameter {
		for _, parameter := range test.parameters {
			found := false
			for index := range parameters {
				if parameters[index][0] == parameter[0] {
					parameters[index] = parameter
					found = true
					break
				}
			}
			if !found {
				parameters = append(parameters, parameter)
			}
		}
	}
	e := engine(t, transform.Config{})
	direct := ""
	if test.edition != "20" {
		var document strings.Builder
		document.WriteString(`<o:serialization-parameters xmlns:o="http://www.w3.org/2010/xslt-xquery-serialization">`)
		for _, parameter := range parameters {
			document.WriteString(`<o:` + parameter[0] + ` value="` + parameter[1] + `"/>`)
		}
		document.WriteString(`</o:serialization-parameters>`)
		version := transform.XPath30
		if test.edition == "31" {
			version = transform.XPath31
		}
		input := `parse-xml('` + body + `')`
		if test.method == "json" {
			input = `map{'x':'` + strings.ReplaceAll(content, "&amp;", "&") + `'}`
		}
		value, err := query(t, e, `serialize(`+input+`,parse-xml('`+document.String()+`')/*)`, version).Evaluate(t.Context(), nil, transform.XPathContext{})
		if err != nil {
			return "", err
		}
		direct = text(t, value)
		if test.edition == "30" {
			return direct, nil
		}
	}
	var attributes strings.Builder
	for _, parameter := range parameters {
		attributes.WriteString(` ` + parameter[0] + `="` + parameter[1] + `"`)
	}
	if test.method == "json" {
		body = `<xsl:sequence select="map{'x':'` + content + `'}"/>`
	}
	version := version30
	processor := transform.XSLT30
	if test.edition == "20" {
		version, processor = version20, transform.XSLT20
	}
	source := `<xsl:stylesheet version="` + version + `" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:output` + attributes.String() + `/><xsl:template name="start">` + body + `</xsl:template></xsl:stylesheet>`
	compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: processor})
	if err != nil {
		return "", err
	}
	result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
	if err != nil {
		return "", err
	}
	if test.edition == "31" && string(result.Primary) != direct {
		t.Fatal("XPath31 and XSLT30 serialization disagree", direct, string(result.Primary))
	}
	return string(result.Primary), nil
}

func ignoredSerializationParameterWant(test ignoredSerializationParameterCase, changed bool) string {
	content := "x&amp;y"
	if changed {
		content = "different"
	}
	switch test.method {
	case "text":
		return strings.ReplaceAll(content, "&amp;", "&")
	case "json":
		return `{"x":"` + strings.ReplaceAll(content, "&amp;", "&") + `"}`
	case "html":
		return `<r><a href="caf%C3%A9">` + content + `</a></r>`
	default:
		return `<r><a href="café">` + content + `</a></r>`
	}
}

func TestSerializationIgnoredParameters(t *testing.T) {
	for _, test := range ignoredSerializationParameterCases() {
		t.Run("SER"+test.edition+"/"+test.method+"/"+test.name, func(t *testing.T) {
			for _, control := range []struct {
				name      string
				parameter bool
				input     bool
			}{
				{"baseline", false, false}, {"ignored", true, false}, {"changed_input", true, true},
			} {
				t.Run(control.name, func(t *testing.T) {
					got, err := ignoredSerializationParameterOutput(t, test, control.parameter, control.input)
					want := ignoredSerializationParameterWant(test, control.input)
					if err != nil || got != want {
						t.Fatal(got, err, "want", want)
					}
					// The exact expected byte vector follows the published method
					// applicability table and the elementary markup/text/JSON rules.
					publishedProofVector(t, want)
				})
			}
		})
	}
}

func TestSerializationSelectedEditionVectors(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, edition := range []string{"20", "30", "31"} {
		for _, test := range markupSerializationCases() {
			if !serializationVectorAdmitted(edition, test) {
				continue
			}
			t.Run("SER"+edition+"/"+test.name, func(t *testing.T) {
				constructor := stylesheet(t, e, markupSerializationSheet(markupSerializationCase{body: test.body}, false))
				result, err := constructor.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: transform.ResultRaw})
				if err != nil {
					t.Fatal(err)
				}
				got, err := selectedSerializationVector(t, edition, test, result.Primary())
				if err != nil {
					t.Fatal(err)
				}
				want := test.want
				if edition == "30" {
					want = strings.TrimPrefix(want, "\uFEFF")
				}
				if got != want {
					if strings.HasPrefix(test.want, "\uFEFF") {
						t.Fatal("selected BOM contract", got, want)
					}
					check, err := query(t, e, markupSerializationCheck(test), transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "s"}: transform.Values(transform.String(got))}})
					if err != nil || text(t, check) != nameTrue {
						t.Fatal("selected serialization vector", got, "want", test.want, "permitted-output check", check, err)
					}
				}
				publishedProofVector(t, want)
				if edition == "31" {
					publishedProofVector(t, strings.TrimPrefix(want, "\uFEFF"))
				}
			})
		}
	}
}

func TestSerializationSelectedEditionErrors(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, edition := range []string{"20", "30", "31"} {
		for _, test := range markupSerializationErrorCases() {
			if strings.Contains(test.attributes, `method="json"`) || strings.Contains(test.attributes, `method="adaptive"`) {
				continue
			}
			if edition == "20" && (strings.Contains(test.attributes, "html-version=") || strings.Contains(test.attributes, "item-separator=")) {
				continue
			}
			t.Run("SER"+edition+"/"+test.name, func(t *testing.T) {
				input, err := query(t, e, test.expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
				if err != nil {
					t.Fatal(err)
				}
				vector := markupSerializationCase{name: test.name, declarations: `<xsl:output ` + test.attributes + `/>`}
				got, err := selectedSerializationVector(t, edition, vector, input)
				var detail *transform.Error
				want := test.code
				if edition == "30" {
					// The published node-parameter schema rejects these values
					// before serialization; the map/stylesheet paths differ.
					if strings.Contains(test.name, "invalid public identifier") || strings.Contains(test.name, "invalid system identifier") {
						want = "SEPM0017"
					}
					// fn:serialize admits four Unicode normalization forms;
					// fully-normalized is an optional XSLT-host capability.
					if test.name == "XML composing start" {
						want = "SESU0011"
					}
				}
				if !errors.As(err, &detail) || detail.Code != want {
					t.Fatal(got, err, "want", want)
				}
				publishedProofVector(t, want)
			})
		}
	}
}

// The finite cells below are copied from the published REC tables, not from
// the serializer's implementation: SER20 Appendix C; SER30/31 Appendix D.
type serializationURICell struct {
	element   string
	attribute string
	legacy    bool
}

func publishedSerializationURICells() []serializationURICell {
	return []serializationURICell{
		{"form", "action", true},
		{"object", "archive", true},
		{"body", "background", true},
		{"blockquote", "cite", true},
		{"del", "cite", true},
		{"ins", "cite", true},
		{"q", "cite", true},
		{"object", "classid", true},
		{"applet", "codebase", true},
		{"object", "codebase", true},
		{"object", "data", true},
		{"button", "datasrc", true},
		{"div", "datasrc", true},
		{"input", "datasrc", true},
		{"object", "datasrc", true},
		{"select", "datasrc", true},
		{"span", "datasrc", true},
		{"table", "datasrc", true},
		{"textarea", "datasrc", true},
		{"script", "for", true},
		{"button", "formaction", false},
		{"input", "formaction", false},
		{"a", "href", true},
		{"area", "href", true},
		{"base", "href", true},
		{"link", "href", true},
		{"command", "icon", false},
		{"frame", "longdesc", true},
		{"iframe", "longdesc", true},
		{"img", "longdesc", true},
		{"html", "manifest", false},
		{"a", "name", true},
		{"video", "poster", false},
		{"head", "profile", true},
		{"audio", "src", false},
		{"embed", "src", false},
		{"frame", "src", true},
		{"iframe", "src", true},
		{"img", "src", true},
		{"input", "src", true},
		{"script", "src", true},
		{"source", "src", false},
		{"track", "src", false},
		{"video", "src", false},
		{"img", "usemap", true},
		{"input", "usemap", true},
		{"object", "usemap", true},
		{"input", "value", false},
	}
}

func TestSerializationURIAttributeTables(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, edition := range []string{"20", "30", "31"} {
		for _, method := range []string{"html", "xhtml"} {
			for _, cell := range publishedSerializationURICells() {
				t.Run("SER"+edition+"/"+method+"/"+cell.element+"/"+cell.attribute, func(t *testing.T) {
					tag := cell.element
					namespaces := ` xmlns:p="urn:ordinary"`
					if method == "xhtml" {
						tag = "h:" + tag
						namespaces += ` xmlns:h="http://www.w3.org/1999/xhtml"`
					}
					body := `<r><` + tag + namespaces + ` ` + cell.attribute + `="café" p:` + cell.attribute + `="café" not-uri="café"/></r>`
					constructor := stylesheet(t, e, markupSerializationSheet(markupSerializationCase{body: body}, false))
					input, err := constructor.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: transform.ResultRaw})
					if err != nil {
						t.Fatal(err)
					}
					declaration := `<xsl:output method="` + method + `" omit-xml-declaration="yes" indent="no" escape-uri-attributes="yes"`
					if edition != "20" {
						declaration += ` html-version="5"`
					} else if method == "html" {
						declaration += ` version="4.01"`
					}
					declaration += `/>`
					vector := markupSerializationCase{declarations: declaration}
					actual, err := selectedSerializationVector(t, edition, vector, input.Primary())
					if err != nil {
						t.Fatal(err)
					}
					want := "caf%C3%A9"
					if edition == "20" && !cell.legacy {
						want = "café"
					}
					if !strings.Contains(actual, ` `+cell.attribute+`="`+want+`"`) {
						t.Fatal("published URI cell", actual, want)
					}
					if !strings.Contains(actual, ` p:`+cell.attribute+`="café"`) || !strings.Contains(actual, ` not-uri="café"`) {
						t.Fatal("ordinary and namespace-qualified attributes must retain their values", actual)
					}
					vector.declarations = strings.ReplaceAll(vector.declarations, `escape-uri-attributes="yes"`, `escape-uri-attributes="no"`)
					plain, err := selectedSerializationVector(t, edition, vector, input.Primary())
					if err != nil || !strings.Contains(plain, ` `+cell.attribute+`="café"`) {
						t.Fatal("explicit URI escaping=no", plain, err)
					}
					publishedProofVector(t, want)
					publishedProofVector(t, "café")
				})
			}
		}
	}
}

func serializationURICellVector(edition, method, element, attribute string) markupSerializationCase {
	tag := element
	namespaces := ` xmlns:p="urn:ordinary"`
	if method == "xhtml" {
		tag = "h:" + tag
		namespaces += ` xmlns:h="http://www.w3.org/1999/xhtml"`
	}
	body := `<r><` + tag + namespaces + ` ` + attribute + `="café" p:` + attribute + `="café" not-uri="café"/></r>`
	declaration := `<xsl:output method="` + method + `" omit-xml-declaration="yes" indent="no" escape-uri-attributes="yes"`
	if edition != "20" {
		declaration += ` html-version="5"`
	} else if method == "html" {
		declaration += ` version="4.01"`
	}
	return markupSerializationCase{declarations: declaration + `/>`, body: body}
}

func serializationURICellValid(actual, edition, attribute string, legacy, escaped bool) bool {
	want := "café"
	if escaped && (edition != "20" || legacy) {
		want = "caf%C3%A9"
	}
	return strings.Contains(actual, ` `+attribute+`="`+want+`"`) && strings.Contains(actual, ` p:`+attribute+`="café"`) && strings.Contains(actual, ` not-uri="café"`)
}

func serializationContainerParameterExpressions() []struct {
	name       string
	expression string
	want       string
} {
	cases := make([]struct {
		name       string
		expression string
		want       string
	}, 0, 9)
	cases = append(cases, []struct {
		name       string
		expression string
		want       string
	}{
		{"JSON duplicate names allowed", `let $s:=serialize(map{1:'a','1':'b'},map{'method':'json','allow-duplicate-names':true(),'indent':false()}) return contains($s,'"1":"a"') and contains($s,'"1":"b"') and string-length($s) eq 17`, nameTrue},
		{"JSON duplicate names rejected", `serialize(map{1:'a','1':'b'},map{'method':'json','allow-duplicate-names':false()})`, "SERE0022"},
		{"JSON indent no", `serialize(map{'a':[1,2]},map{'method':'json','indent':false()}) eq '{"a":[1,2]}'`, nameTrue},
		{"JSON indent yes preserves data", `deep-equal(parse-json(serialize(map{'a':[1,2]},map{'method':'json','indent':true()})),map{'a':[1,2]})`, nameTrue},
		{"JSON media type has no character content", `serialize('x',map{'method':'json','media-type':'application/proof'}) eq '"x"'`, nameTrue},
		{"JSON UTF8 function excludes BOM", `serialize(1,map{'method':'json','byte-order-mark':true()}) eq '1'`, nameTrue},
		{"Adaptive UTF8 function excludes BOM", `serialize((1,2),map{'method':'adaptive','byte-order-mark':true(),'item-separator':'|'}) eq '1|2'`, nameTrue},
	}...)
	for _, method := range []string{"json", "adaptive"} {
		source := serializationContainerBOMStylesheet(method, true)
		expression := `let $s:=transform(map{'stylesheet-text':'` + source + `','initial-template':QName('','start'),'delivery-format':'serialized'})?output return starts-with($s,codepoints-to-string(65279)) and count(string-to-codepoints($s)[.=65279]) eq 1`
		cases = append(cases, struct {
			name       string
			expression string
			want       string
		}{strings.ToUpper(method) + " byte BOM once", expression, nameTrue})
	}
	return cases
}

func TestSerializationContainerParameters(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range serializationContainerParameterExpressions() {
		t.Run(test.name, func(t *testing.T) {
			value, err := query(t, e, test.expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			code := ""
			if test.want == "SERE0022" {
				code = test.want
			}
			assertSerializationSequence(t, "container parameters", value, err, test.want, code)
			publishedProofVector(t, test.want)
		})
	}
}

func serializationContainerBOMStylesheet(method string, bom bool) string {
	value := "no"
	if bom {
		value = "yes"
	}
	body := `<xsl:sequence select="[1,2]"/>`
	if method == "adaptive" {
		body = `<a/><b/>`
	}
	return `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0"><xsl:output method="` + method + `" byte-order-mark="` + value + `"/><xsl:template name="start">` + body + `</xsl:template></xsl:stylesheet>`
}

func TestSerializationContainerByteBOM(t *testing.T) {
	const xmlDeclaration = `<?xml version="1.0" encoding="UTF-8"?>`
	e := engine(t, transform.Config{})
	for _, test := range []struct{ method, want string }{
		{"json", `[1,2]`},
		{"adaptive", xmlDeclaration + "<a/>\n" + xmlDeclaration + "<b/>"},
	} {
		for _, bom := range []bool{false, true} {
			t.Run(test.method+"/"+strconv.FormatBool(bom), func(t *testing.T) {
				source := serializationContainerBOMStylesheet(test.method, bom)
				const startTag = `<xsl:template name="start">`
				_, body, _ := strings.Cut(source, startTag)
				body = strings.TrimSuffix(body, `</xsl:template></xsl:stylesheet>`)
				source = strings.Replace(source, body+`</xsl:template>`, body+`<xsl:result-document href="secondary">`+body+`</xsl:result-document></xsl:template>`, 1)
				compiled := stylesheet(t, e, source)
				result, err := compiled.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: transform.ResultRaw})
				if err != nil {
					t.Fatal(err)
				}
				output, err := result.Serialize(t.Context())
				want, markCount := test.want, "0"
				if bom {
					want, markCount = "\uFEFF"+want, "1"
				}
				assertSerializationOutput(t, "primary output", output, err, want, "")
				secondary, present := output.Secondary["secondary"]
				if !present || string(secondary) != want {
					t.Errorf("secondary %q (present %t), want %q", secondary, present, want)
				}
				publishedProofVector(t, markCount)
				var writer bytes.Buffer
				_, err = result.WriterTo(t.Context()).WriteTo(&writer)
				assertSerializationResult(t, "primary writer", writer.String(), err, want, "")
			})
		}
	}
}

// HTML4 DTD one-value attributes and the published SER30 7.2 HTML5 table.
// The hidden row represents its all-HTML-elements scope; namespace exclusions
// below exercise its contrasting non-HTML branch.
func publishedSerializationBooleanCells() []serializationURICell {
	return []serializationURICell{
		{"area", "nohref", true},
		{"audio", "autoplay", false},
		{"audio", "controls", false},
		{"audio", "loop", false},
		{"audio", "muted", false},
		{"button", "autofocus", false},
		{"button", "disabled", true},
		{"button", "formnovalidate", false},
		{"details", "open", false},
		{"dialog", "open", false},
		{"dir", "compact", true},
		{"div", "hidden", false},
		{"dl", "compact", true},
		{"fieldset", "disabled", false},
		{"form", "novalidate", false},
		{"frame", "noresize", true},
		{"hr", "noshade", true},
		{"iframe", "seamless", false},
		{"img", "ismap", true},
		{"input", "autofocus", false},
		{"input", "checked", true},
		{"input", "disabled", true},
		{"input", "formnovalidate", false},
		{"input", "multiple", false},
		{"input", "readonly", true},
		{"input", "required", false},
		{"keygen", "autofocus", false},
		{"keygen", "disabled", false},
		{"menu", "compact", true},
		{"object", "declare", true},
		{"object", "typemustmatch", false},
		{"ol", "compact", true},
		{"ol", "reversed", false},
		{"optgroup", "disabled", true},
		{"option", "disabled", true},
		{"option", "selected", true},
		{"script", "async", false},
		{"script", "defer", true},
		{"select", "autofocus", false},
		{"select", "disabled", true},
		{"select", "multiple", true},
		{"select", "required", false},
		{"style", "scoped", false},
		{"td", "nowrap", true},
		{"textarea", "autofocus", false},
		{"textarea", "disabled", true},
		{"textarea", "readonly", true},
		{"textarea", "required", false},
		{"th", "nowrap", true},
		{"track", "default", false},
		{"ul", "compact", true},
		{"video", "autoplay", false},
		{"video", "controls", false},
		{"video", "loop", false},
		{"video", "muted", false},
	}
}

func serializationBooleanCellVector(htmlVersion string, cell serializationURICell, value string) markupSerializationCase {
	declarations := `<xsl:output method="html" version="` + htmlVersion + `" indent="no" include-content-type="no"/>`
	body := `<r><` + cell.element + ` xmlns:p="urn:ordinary" ` + cell.attribute + `="` + value + `" p:` + cell.attribute + `="` + value + `"/><foreign xmlns="urn:foreign" ` + cell.attribute + `="` + value + `"/><wrong-parent ` + cell.attribute + `="` + value + `"/></r>`
	return markupSerializationCase{declarations: declarations, body: body}
}

func TestSerializationBooleanAttributeTables(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, edition := range []string{"20", "30", "31"} {
		for _, htmlVersion := range []string{"4.01", "5"} {
			if edition == "20" && htmlVersion == "5" {
				continue
			}
			for _, cell := range publishedSerializationBooleanCells() {
				t.Run("SER"+edition+"/HTML"+htmlVersion+"/"+cell.element+"/"+cell.attribute, func(t *testing.T) {
					for _, value := range []string{strings.ToUpper(cell.attribute), "other", ""} {
						vector := serializationBooleanCellVector(htmlVersion, cell, value)
						constructor := stylesheet(t, e, markupSerializationSheet(markupSerializationCase{body: vector.body}, false))
						input, err := constructor.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: transform.ResultRaw})
						if err != nil {
							t.Fatal(err)
						}
						actual, err := selectedSerializationVector(t, edition, vector, input.Primary())
						if err != nil {
							t.Fatal(err)
						}
						minimize := (edition != "20" || cell.legacy) && strings.EqualFold(value, cell.attribute)
						expected := ` ` + cell.attribute + `="` + value + `"`
						if minimize {
							expected = ` ` + cell.attribute + ` p:`
						}
						if !strings.Contains(actual, expected) || !strings.Contains(actual, ` p:`+cell.attribute+`="`+value+`"`) || !strings.Contains(actual, `<foreign xmlns="urn:foreign" `+cell.attribute+`="`+value+`"`) {
							t.Fatal("boolean cell/namespace/unequal value", actual, expected)
						}
						if cell.attribute != "hidden" && !strings.Contains(actual, `<wrong-parent `+cell.attribute+`="`+value+`"`) {
							t.Fatal("boolean attribute requires its declared parent", actual)
						}
						publishedProofVector(t, expected)
					}
				})
			}
		}
	}
}

func TestSerializationXMLVersionProfiles(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, processor := range []transform.XSLTVersion{transform.XSLT20, transform.XSLT30} {
		for _, sourceVersion := range []string{"1.0", "2.0", "3.0"} {
			if processor == transform.XSLT20 && sourceVersion == "3.0" {
				continue
			}
			for _, method := range []string{"xml", "xhtml", "text"} {
				t.Run(fmt.Sprintf("%d/%s/%s", processor, sourceVersion, method), func(t *testing.T) {
					source := `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="` + sourceVersion + `"><xsl:output method="` + method + `" version="1.2"/><xsl:template name="start"><r>text</r></xsl:template></xsl:stylesheet>`
					compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: processor})
					if err != nil {
						t.Fatal(err)
					}
					result, err := compiled.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: transform.ResultRaw})
					if err != nil {
						t.Fatal(err)
					}
					output, err := result.Serialize(t.Context())
					if method == "text" {
						assertSerializationOutput(t, "version inapplicable", output, err, "text", "")
						publishedProofVector(t, "text")
						return
					}
					assertSerializationOutput(t, "unsupported XML version", output, err, "", "SESU0013")
					publishedProofVector(t, "SESU0013")
				})
			}
		}
	}
}

// Literal published SER20/SER30/SER31 empty/void lists. The HTML5 legacy
// basefont/frame/isindex result records this host's explicit permitted choice.
func serializationVoidElementNames() []string {
	return []string{"area", "base", "basefont", "br", "BR", "Br", "col", "embed", "frame", "hr", "img", "input", "isindex", "keygen", "link", "meta", "param", "source", "track", "wbr", "bgsound", "unknown-void"}
}

func serializationVoidExpected(edition, method, htmlVersion, name string) bool {
	if method == "xhtml" && name != strings.ToLower(name) {
		return false
	}
	name = strings.ToLower(name)
	if name == "bgsound" || name == "unknown-void" {
		return false
	}
	if htmlVersion == "5" {
		if name == "basefont" || name == "frame" || name == "isindex" {
			return method == "html"
		}
		return true
	}
	if name == "keygen" || name == "source" || name == "track" || name == "wbr" {
		return false
	}
	return name != "embed" || edition != "20"
}

func serializationVoidNamespaceCases(method, htmlVersion, name string) []bool {
	if method == "xhtml" && htmlVersion == "5" && strings.EqualFold(name, "br") {
		return []bool{false, true}
	}

	return []bool{false}
}

func serializationVoidLabel(name string, nullNamespace bool) string {
	if nullNamespace {
		return name + " null namespace"
	}

	return name
}

func serializationVoidVector(edition, method, htmlVersion, name string, nullNamespace bool) markupSerializationCase {
	tag := name
	namespace := ""
	if method == "xhtml" && !nullNamespace {
		namespace = ` xmlns="http://www.w3.org/1999/xhtml"`
	}
	declarations := `<xsl:output method="` + method + `" omit-xml-declaration="yes" indent="no" include-content-type="no"`
	if method == "html" {
		declarations += ` version="` + htmlVersion + `"`
	} else if edition != "20" {
		declarations += ` html-version="` + htmlVersion + `"`
	}
	return markupSerializationCase{declarations: declarations + `/>`, body: `<r><` + tag + namespace + `/><f:` + name + ` xmlns:f="urn:foreign">foreign</f:` + name + `></r>`}
}

func serializationVoidOutputValid(output, edition, method, htmlVersion, name string) bool {
	tag := name

	opened := strings.Contains(output, "<"+tag+">") || strings.Contains(output, "<"+tag+" ") || strings.Contains(output, "<"+tag+"/>")
	closed := strings.Contains(output, "</"+tag+">")
	want := serializationVoidExpected(edition, method, htmlVersion, name)
	if !opened || closed == want || !strings.Contains(output, ">foreign</f:"+name+">") {
		return false
	}
	if method == "xhtml" && want {
		pattern := `<` + regexp.QuoteMeta(tag) + `(?:\s[^<>]*)? />`
		if htmlVersion == "5" {
			pattern = `<` + regexp.QuoteMeta(tag) + `(?:\s[^<>]*)?/>`
		}
		return regexp.MustCompile(pattern).MatchString(output)
	}
	return true
}

func TestSerializationVoidElementTables(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, edition := range []string{"20", "30", "31"} {
		for _, method := range []string{"html", "xhtml"} {
			for _, htmlVersion := range []string{"4.01", "5"} {
				if edition == "20" && htmlVersion == "5" {
					continue
				}
				for _, name := range serializationVoidElementNames() {
					for _, nullNamespace := range serializationVoidNamespaceCases(method, htmlVersion, name) {
						t.Run("SER"+edition+"/"+method+"/HTML"+htmlVersion+"/"+serializationVoidLabel(name, nullNamespace), func(t *testing.T) {
							vector := serializationVoidVector(edition, method, htmlVersion, name, nullNamespace)
							constructor := stylesheet(t, e, markupSerializationSheet(markupSerializationCase{body: vector.body}, false))
							input, err := constructor.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: transform.ResultRaw})
							if err != nil {
								t.Fatal(err)
							}
							actual, err := selectedSerializationVector(t, edition, vector, input.Primary())
							if err != nil || !serializationVoidOutputValid(actual, edition, method, htmlVersion, name) {
								t.Fatal("published void table", actual, err)
							}
							publishedProofVector(t, strconv.FormatBool(serializationVoidExpected(edition, method, htmlVersion, name)))
							publishedProofVector(t, "foreign")
						})
					}
				}
			}
		}
	}
}

func TestSerializationXMLCharacterErrors(t *testing.T) {
	for _, edition := range []string{"20", "30", "31"} {
		for _, method := range []string{"xml", "xhtml", "text"} {
			for _, version := range []string{"1.0", "1.1"} {
				for _, point := range []rune{0, 1} {
					t.Run(fmt.Sprintf("SER%s/%s/XML%s/U+%04X", edition, method, version, point), func(t *testing.T) {
						vector := markupSerializationCase{name: "raw control", declarations: `<xsl:output method="` + method + `" version="` + version + `" omit-xml-declaration="yes"/>`}
						output, err := selectedSerializationVector(t, edition, vector, transform.Values(transform.String(string(point))))
						if method != "text" && (point == 0 || version == "1.0") {
							var detail *transform.Error
							if !errors.As(err, &detail) || detail.Code != "SERE0006" {
								t.Fatal("XML character error", output, err)
							}
							publishedProofVector(t, "SERE0006")
							return
						}
						if err != nil {
							t.Fatal(err)
						}
						if method == "text" {
							if output != string(point) {
								t.Fatal("text character content", output)
							}
							publishedProofVector(t, strconv.Itoa(int(point)))
							return
						}
						if !regexp.MustCompile(`^&#(?:0*1|x0*1);$`).MatchString(output) {
							t.Fatal("XML11 control reference", output)
						}
						publishedProofVector(t, "XML11 reference U+0001")
					})
				}
			}
		}
	}
}

func namedOutputCharacterMapCases() []struct {
	name         string
	declarations string
	attributes   string
	want         string
} {
	const ms = `<xsl:character-map name="d"><xsl:output-character character="x" string="D"/></xsl:character-map><xsl:character-map name="b"><xsl:output-character character="x" string="B"/></xsl:character-map><xsl:character-map name="c"><xsl:output-character character="x" string="C"/></xsl:character-map>`
	const format = `<xsl:output name="n" method="xml" omit-xml-declaration="yes"`
	return []struct {
		name         string
		declarations string
		attributes   string
		want         string
	}{
		{"named map overrides unnamed output", `<xsl:output method="text"/>` + format + ` use-character-maps="b"/>` + ms, "", `<p>B</p>`},
		{"empty named map excludes default map", `<xsl:output method="text" use-character-maps="d"/>` + format + `/>` + ms, "", `<p>x</p>`},
		{"local map overrides named map", `<xsl:output method="text" use-character-maps="d"/>` + format + ` use-character-maps="b"/>` + ms, `use-character-maps="c"`, `<p>C</p>`},
		{"merged named map order", `<xsl:output method="text"/><xsl:output name="n" use-character-maps="d"/>` + format + ` use-character-maps="b"/>` + ms, "", `<p>B</p>`},
	}
}

func namedOutputCharacterMapSheet(version, declarations, attributes string) string {
	return sheetStart + version + `" exclude-result-prefixes="xs">` + declarations + `<xsl:template name="start"><xsl:result-document format="n" ` + attributes + `><p>x</p></xsl:result-document></xsl:template></xsl:stylesheet>`
}

func TestNamedOutputCharacterMaps(t *testing.T) {
	for _, version := range []transform.XSLTVersion{transform.XSLT20, transform.XSLT30} {
		for _, test := range namedOutputCharacterMapCases() {
			t.Run(strconv.Itoa(int(version))+"/"+test.name, func(t *testing.T) {
				publishedProofVector(t, test.want)
				source := namedOutputCharacterMapSheet(strconv.Itoa(int(version)/10)+".0", test.declarations, test.attributes)
				e := engine(t, transform.Config{})
				compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: version})
				if err != nil {
					t.Fatal(err)
				}
				out, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
				if err != nil || string(out.Primary) != test.want {
					t.Fatal(out, err, test.want)
				}
			})
		}
	}
}

// BenchmarkSpecialSerialization reuses complete results so temporary serializer
// storage is measured separately from the required input/result XDM trees.
func BenchmarkSpecialSerialization(b *testing.B) { benchmarkSpecialSerialization(b, false) }

func BenchmarkSpecialSerializationCollect(b *testing.B) { benchmarkSpecialSerialization(b, true) }

func TestAdaptiveLargeWriterOwnership(t *testing.T) {
	e := engine(t, transform.Config{})
	style := stylesheet(t, e, sheetStart+version30+`"><xsl:param name="data"/><xsl:output method="adaptive"/><xsl:template name="start"><xsl:sequence select="$data"/></xsl:template></xsl:stylesheet>`)
	for _, size := range []int{4095, 4096, 4097, 8192} {
		for _, pattern := range []string{"é\"/雪", "é/雪"} {
			input := strings.Repeat(pattern, size/len(pattern)) + strings.Repeat("x", size%len(pattern))
			if len(input) != size {
				t.Fatalf("input has %d bytes, want %d", len(input), size)
			}

			want := `"` + strings.ReplaceAll(input, `"`, `""`) + `"`
			result, err := style.CallTemplate(t.Context(), nil, transform.Name{Local: nameStart}, transform.XSLTContext{Parameters: transform.Bindings{{Local: "data"}: transform.Values(transform.String(input))}})
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				var got bytes.Buffer
				if _, err := result.WriterTo(t.Context()).WriteTo(&got); err != nil || got.String() != want {
					t.Fatal("streamed quoting", err)
				}
			}
			prefix := min(4097, len(want)-1)
			cut := &markupCutWriter{remaining: prefix}
			if n, err := result.WriterTo(t.Context()).WriteTo(cut); !errors.Is(err, io.ErrClosedPipe) || n != int64(prefix) || cut.String() != want[:prefix] {
				t.Fatal("late writer failure", n, err)
			}
		}
	}
}

func TestXHTMLWriterPreservesResultNodes(t *testing.T) {
	e := engine(t, transform.Config{})
	style := stylesheet(t, e, sheetStart+version30+`"><xsl:output method="xhtml" html-version="5" omit-xml-declaration="yes"/><xsl:template match="/"><h:html xmlns:h="http://www.w3.org/1999/xhtml"><h:head/><h:body><h:p>text</h:p></h:body></h:html></xsl:template></xsl:stylesheet>`)
	input, err := e.Parse(t.Context(), []byte(`<r/>`))
	if err != nil {
		t.Fatal(err)
	}
	result, err := style.Execute(t.Context(), input, transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}
	names := query(t, e, `string-join((name(/*),count(//Q{http://www.w3.org/1999/xhtml}meta)) ! string(.), '|')`, transform.XPath31)
	snapshot := func() string {
		doc, err := result.Document(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		value, err := names.Evaluate(t.Context(), doc, transform.XPathContext{})
		if err != nil {
			t.Fatal(err)
		}
		return text(t, value)
	}
	before := snapshot()
	t.Run("parallel serialization", func(t *testing.T) {
		for range 8 {
			t.Run("writer", func(t *testing.T) {
				t.Parallel()
				if _, err := result.WriterTo(t.Context()).WriteTo(io.Discard); err != nil {
					t.Fatal(err)
				}
			})
		}
	})
	if after := snapshot(); after != before {
		t.Fatalf("XHTML serialization mutated reusable result: %q -> %q", before, after)
	}
}

type markupCutWriter struct {
	bytes.Buffer
	remaining int
}

func (w *markupCutWriter) WriteString(data string) (int, error) {
	return w.Write([]byte(data))
}

func (w *markupCutWriter) Write(data []byte) (int, error) {
	n := min(w.remaining, len(data))
	w.remaining -= n
	_, _ = w.Buffer.Write(data[:n])
	if n != len(data) {
		return n, io.ErrClosedPipe
	}
	return n, nil
}

func fullyNormalizedSerializationSource(version string, test fullyNormalizedSerializationCase) string {
	return sheetStart + version + `" exclude-result-prefixes="xs"><xsl:output normalization-form="fully-normalized" omit-xml-declaration="yes" ` + test.declarations + `<xsl:template name="start">` + test.body + `</xsl:template></xsl:stylesheet>`
}

func assertSerializationSequence(t *testing.T, path string, value transform.Sequence, err error, want, code string) {
	t.Helper()

	got := ""
	if err == nil {
		got = text(t, value)
	}

	assertSerializationResult(t, path, got, err, want, code)
}

func assertSerializationOutput(t *testing.T, path string, output *transform.Output, err error, want, code string) {
	t.Helper()

	if code == "" && output == nil {
		t.Fatalf("%s: nil output (%v), want %q", path, err, want)
	}

	got := ""
	if output != nil {
		got = string(output.Primary)
	}

	assertSerializationResult(t, path, got, err, want, code)
}

func assertSerializationResult(t *testing.T, path, got string, err error, want, code string) {
	t.Helper()

	if code != "" {
		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != code {
			t.Errorf("%s: %q, %v; want %s", path, got, err, code)
		}
	} else if err != nil || got != want {
		t.Errorf("%s: %q, %v; want %q", path, got, err, want)
	}
}

type markupSerializationErrorCase struct {
	name       string
	attributes string
	expression string
	options    string
	code       string
}

func markupSerializationErrorCases() []markupSerializationErrorCase {
	cases := make([]markupSerializationErrorCase, 0, 42)
	cases = append(cases, []markupSerializationErrorCase{
		{"XML standalone attribute", `method="xml"`, `parse-xml('<r a="x"/>')/r/@a`, `map{'method':'xml'}`, "SENR0001"},
		{"XHTML standalone attribute", `method="xhtml"`, `parse-xml('<r a="x"/>')/r/@a`, `map{'method':'xhtml'}`, "SENR0001"},

		{"XML unsupported valid VersionNum", `method="xml" version="1.2"`, `parse-xml('<r/>')`, `map{'method':'xml','version':'1.2'}`, "SESU0013"},
		{"XHTML unsupported valid VersionNum", `method="xhtml" version="1.2"`, `parse-xml('<r/>')`, `map{'method':'xhtml','version':'1.2'}`, "SESU0013"},

		{"XML unsupported output version", `method="xml" version="0.0"`, `parse-xml('<r/>')`, `map{'method':'xml','version':'0.0'}`, "SESU0013"},
		{"XHTML unsupported output version", `method="xhtml" version="0.0"`, `parse-xml('<r/>')`, `map{'method':'xhtml','version':'0.0'}`, "SESU0013"},
		{"XML standalone declaration conflict", `method="xml" standalone="yes" omit-xml-declaration="yes"`, `parse-xml('<r/>')`, `map{'method':'xml','standalone':true(),'omit-xml-declaration':true()}`, "SEPM0009"},
		{"XHTML standalone declaration conflict", `method="xhtml" standalone="yes" omit-xml-declaration="yes"`, `parse-xml('<r/>')`, `map{'method':'xhtml','standalone':true(),'omit-xml-declaration':true()}`, "SEPM0009"},

		{"HTML PI", `method="html"`, `parse-xml('<r><?p a>b?></r>')/r/processing-instruction()`, `map{'method':'html'}`, "SERE0015"},
		{"HTML nested PI", `method="html"`, `parse-xml('<r><?p a>b?></r>')/r`, `map{'method':'html'}`, "SERE0015"},
		{"HTML4 control", `method="html" html-version="4.01"`, `codepoints-to-string(127)`, `map{'method':'html','html-version':4.01}`, "SERE0014"},
		{"HTML4 NEL", `method="html" html-version="4.01"`, `codepoints-to-string(133)`, `map{'method':'html','html-version':4.01}`, "SERE0014"},
		{"HTML4 attribute", `method="html" html-version="4.01"`, `parse-xml('<r a="&#127;"/>')/r`, `map{'method':'html','html-version':4.01}`, "SERE0014"},
		{"HTML4 version parameter", `method="html" version="4.01"`, `codepoints-to-string(127)`, ``, "SERE0014"},
		{"HTML4 separator", `method="html" html-version="4.01" item-separator="&#127;"`, `('a','b')`, `map{'method':'html','html-version':4.01,'item-separator':codepoints-to-string(127)}`, "SERE0014"},
		{"unavailable HTML version", `method="html" version="0.0"`, `'text'`, ``, "SESU0013"},
		{"XML default prefix undeclaration", `method="xml" undeclare-prefixes="yes"`, `parse-xml('<r/>')`, `map{'method':'xml','undeclare-prefixes':true()}`, "SEPM0010"},
		{"unsupported HTML6", `method="html" html-version="6"`, `'text'`, `map{'method':'html','html-version':6}`, "SESU0013"},
		{"XML ASCII name", `method="xml" encoding="US-ASCII" omit-xml-declaration="yes"`, `parse-xml('<é/>')`, `map{'method':'xml','encoding':'US-ASCII'}`, "SERE0008"},
		{"XML ASCII comment", `method="xml" encoding="US-ASCII" omit-xml-declaration="yes"`, `parse-xml('<!--é--><r/>')/comment()`, `map{'method':'xml','encoding':'US-ASCII'}`, "SERE0008"},
		{"XML ASCII PI", `method="xml" encoding="US-ASCII" omit-xml-declaration="yes"`, `parse-xml('<?é v?><r/>')/processing-instruction()`, `map{'method':'xml','encoding':'US-ASCII'}`, "SERE0008"},
		{"XHTML ASCII name", `method="xhtml" encoding="US-ASCII" omit-xml-declaration="yes"`, `parse-xml('<é/>')`, `map{'method':'xhtml','encoding':'US-ASCII'}`, "SERE0008"},
		{"XHTML ASCII comment", `method="xhtml" encoding="US-ASCII" omit-xml-declaration="yes"`, `parse-xml('<!--é--><r/>')/comment()`, `map{'method':'xhtml','encoding':'US-ASCII'}`, "SERE0008"},
		{"XHTML ASCII PI", `method="xhtml" encoding="US-ASCII" omit-xml-declaration="yes"`, `parse-xml('<?é v?><r/>')/processing-instruction()`, `map{'method':'xhtml','encoding':'US-ASCII'}`, "SERE0008"},
		{"HTML ASCII island name", `method="html" encoding="US-ASCII"`, `parse-xml('<p:é xmlns:p="urn:p"/>')`, `map{'method':'html','encoding':'US-ASCII'}`, "SERE0008"},
		{"HTML ASCII attribute name", `method="html" encoding="US-ASCII"`, `parse-xml('<r é="x"/>')`, `map{'method':'html','encoding':'US-ASCII'}`, "SERE0008"},
		{"HTML detached island PI", `method="html"`, `parse-xml('<p:r xmlns:p="urn:p"><?p a>b?></p:r>')/*/processing-instruction()`, `map{'method':'html'}`, "SERE0015"},
		{"XML doctype fragment shape", `method="xml" omit-xml-declaration="yes" doctype-system="d.dtd"`, `(parse-xml('<a/>'),parse-xml('<b/>'))`, `map{'method':'xml','doctype-system':'d.dtd'}`, "SEPM0004"},
		{"XHTML doctype fragment shape", `method="xhtml" omit-xml-declaration="yes" doctype-system="d.dtd"`, `(parse-xml('<a/>'),parse-xml('<b/>'))`, `map{'method':'xhtml','doctype-system':'d.dtd'}`, "SEPM0004"},
		{"XML composing start", `method="xml" normalization-form="fully-normalized" omit-xml-declaration="yes"`, `codepoints-to-string(769)`, ``, "SERE0012"},
	}...)
	for _, method := range []string{"xml", "xhtml", "html", "text", "json", "adaptive"} {
		cases = append(cases,
			markupSerializationErrorCase{method + " invalid public identifier", `method="` + method + `" doctype-public="é"`, `parse-xml('<r>x</r>')`, `map{'method':'` + method + `','doctype-public':'é'}`, "SEPM0016"},
			markupSerializationErrorCase{method + " invalid system identifier", `method="` + method + `" doctype-system="&quot;&apos;"`, `parse-xml('<r>x</r>')`, `map{'method':'` + method + `','doctype-system':concat(codepoints-to-string(34),codepoints-to-string(39))}`, "SEPM0016"},
		)
	}
	return cases
}

// selectedSerializationVector passes the same already constructed XDM value
// through each selected host API. SER30 uses its required parameter document,
// rather than silently exercising the newer map-option signature.
type serializationMetadataNode struct {
	XMLName    xml.Name
	Attributes []xml.Attr                  `xml:",any,attr"`
	Children   []serializationMetadataNode `xml:",any"`
}

func serializationMetadataAttribute(node serializationMetadataNode, name string) string {
	for _, attribute := range node.Attributes {
		if attribute.Name.Space == "" && attribute.Name.Local == name {
			return attribute.Value
		}
	}
	return ""
}

func serializationParameterDocumentFromOutput(t *testing.T, declarations string) string {
	t.Helper()
	var root serializationMetadataNode
	if err := xml.Unmarshal([]byte(`<root xmlns:xsl="http://www.w3.org/1999/XSL/Transform">`+declarations+`</root>`), &root); err != nil {
		t.Fatal(err)
	}
	values := map[string]string{}
	prefixes := map[string]string{}
	characterMaps := map[string]map[string]string{}
	for _, node := range root.Children {
		if node.XMLName.Local != "character-map" {
			continue
		}
		characters := map[string]string{}
		for _, entry := range node.Children {
			if entry.XMLName.Local == "output-character" {
				characters[serializationMetadataAttribute(entry, "character")] = serializationMetadataAttribute(entry, "string")
			}
		}
		characterMaps[serializationMetadataAttribute(node, "name")] = characters
	}
	for _, node := range root.Children {
		if node.XMLName.Local != "output" {
			continue
		}
		namespaces := map[string]string{}
		for _, attribute := range node.Attributes {
			if attribute.Name.Space == "xmlns" {
				namespaces[attribute.Name.Local] = attribute.Value
			} else if attribute.Name.Space == "" && attribute.Name.Local == "xmlns" {
				namespaces[""] = attribute.Value
			}
		}
		for _, attribute := range node.Attributes {
			if attribute.Name.Space != "" || attribute.Name.Local == "xmlns" || attribute.Name.Local == "name" {
				continue
			}
			value := attribute.Value
			if attribute.Name.Local == "cdata-section-elements" || attribute.Name.Local == "suppress-indentation" {
				fields := strings.Fields(value)
				names := make([]string, 0, len(fields))
				for _, name := range fields {
					prefix, local, qualified := strings.Cut(name, ":")
					if !qualified {
						local, prefix = prefix, ""
					}
					uri := namespaces[prefix]
					if uri != "" {
						stable := "p" + strconv.Itoa(len(prefixes))
						prefixes[stable] = uri
						local = stable + ":" + local
					}
					names = append(names, local)
				}
				value = strings.TrimSpace(values[attribute.Name.Local] + " " + strings.Join(names, " "))
			}
			values[attribute.Name.Local] = value
		}
	}
	if values["method"] == "" {
		values["method"] = "xml"
	}
	if _, present := values["omit-xml-declaration"]; !present && (values["method"] == "xml" || values["method"] == "xhtml") {
		values["omit-xml-declaration"] = "no"
	}
	var document strings.Builder
	document.WriteString(`<o:serialization-parameters xmlns:o="http://www.w3.org/2010/xslt-xquery-serialization"`)
	keys := make([]string, 0, len(prefixes))
	for prefix := range prefixes {
		keys = append(keys, prefix)
	}
	slices.Sort(keys)
	for _, prefix := range keys {
		document.WriteString(` xmlns:` + prefix + `="`)
		if err := xml.EscapeText(&document, []byte(prefixes[prefix])); err != nil {
			t.Fatal(err)
		}
		document.WriteString(`"`)
	}
	document.WriteString(`>`)
	keys = keys[:0]
	for name := range values {
		keys = append(keys, name)
	}
	slices.Sort(keys)
	for _, name := range keys {
		if name == "use-character-maps" {
			characters := map[string]string{}
			for mapName := range strings.FieldsSeq(values[name]) {
				mapping, found := characterMaps[mapName]
				if !found {
					t.Fatal("missing literal character map", mapName)
				}
				maps.Copy(characters, mapping)
			}
			document.WriteString(`<o:use-character-maps>`)
			chars := make([]string, 0, len(characters))
			for character := range characters {
				chars = append(chars, character)
			}
			slices.Sort(chars)
			for _, character := range chars {
				document.WriteString(`<o:character-map character="`)
				if err := xml.EscapeText(&document, []byte(character)); err != nil {
					t.Fatal(err)
				}
				document.WriteString(`" map-string="`)
				if err := xml.EscapeText(&document, []byte(characters[character])); err != nil {
					t.Fatal(err)
				}
				document.WriteString(`"/>`)
			}
			document.WriteString(`</o:use-character-maps>`)
			continue
		}
		document.WriteString(`<o:` + name + ` value="`)
		if err := xml.EscapeText(&document, []byte(values[name])); err != nil {
			t.Fatal(err)
		}
		document.WriteString(`"/>`)
	}
	document.WriteString(`</o:serialization-parameters>`)
	return document.String()
}

func selectedSerializationXPath(t *testing.T, e *transform.Engine, version transform.XPathVersion, test markupSerializationCase, input transform.Sequence) (string, error) {
	t.Helper()
	parameters := serializationParameterDocumentFromOutput(t, test.declarations)
	value, err := query(t, e, `serialize($input,parse-xml($parameters)/*)`, version).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "input"}: input, {Local: "parameters"}: transform.Values(transform.String(parameters))}})
	if err != nil {
		return "", err
	}
	return text(t, value), nil
}

func selectedSerializationXPathError(t *testing.T, test markupSerializationCase, hostErr, fnErr error) {
	t.Helper()
	var host, fn *transform.Error
	if !errors.As(hostErr, &host) || !errors.As(fnErr, &fn) {
		t.Fatal("selected host/parameter-document errors", hostErr, fnErr)
	}
	expected := host.Code
	// Published parameter documents validate lexical domains before extraction;
	// fn:serialize only admits its four Unicode normalization forms.
	if strings.Contains(test.name, "invalid public identifier") || strings.Contains(test.name, "invalid system identifier") {
		expected = "SEPM0017"
	}
	if test.name == "XML composing start" {
		expected = "SESU0011"
	}
	if fn.Code != expected {
		t.Fatal("selected XPath31 parameter-document contract", fnErr, expected)
	}
	publishedProofVector(t, expected)
}

func selectedSerializationVector(t *testing.T, edition string, test markupSerializationCase, input transform.Sequence) (string, error) {
	t.Helper()
	e := engine(t, transform.Config{})
	if edition == "30" {
		return selectedSerializationXPath(t, e, transform.XPath30, test, input)
	}
	version, processor := version30, transform.XSLT30
	if edition == "20" {
		version, processor = version20, transform.XSLT20
	}
	source := `<xsl:stylesheet version="` + version + `" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:param name="input"/>` + test.declarations + `<xsl:template name="start"><xsl:sequence select="$input"/></xsl:template></xsl:stylesheet>`
	compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: processor})
	if err != nil {
		return "", err
	}
	result, err := compiled.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: transform.ResultRaw, Parameters: transform.Bindings{{Local: "input"}: input}})
	if err != nil {
		return "", err
	}
	output, err := result.Serialize(t.Context())
	if edition == "31" && test.name != "HTML auto method version" && test.name != "HTML empty output declaration" {
		value, fnErr := selectedSerializationXPath(t, e, transform.XPath31, test, input)
		if err != nil {
			selectedSerializationXPathError(t, test, err, fnErr)
			return "", err
		}
		expected := strings.TrimPrefix(string(output.Primary), "\uFEFF")
		// HTML permits whitespace between the generated DOCTYPE and its root.
		// Compare only that specific lexical freedom; content whitespace is exact.
		matchedValue := value
		if strings.Contains(expected, "<!DOCTYPE html><") {
			matchedValue = strings.Replace(matchedValue, "<!DOCTYPE html>\n<", "<!DOCTYPE html><", 1)
		}
		if fnErr != nil || matchedValue != expected {
			t.Fatal("selected XPath31/XSLT30 host contract", value, fnErr, expected)
		}
	}
	if err != nil {
		return "", err
	}
	return string(output.Primary), nil
}

func serializationVectorAdmitted(edition string, test markupSerializationCase) bool {
	if strings.Contains(test.body, "disable-output-escaping") || strings.Contains(test.declarations, "Q{") {
		return false
	}
	// fn:serialize has an explicit default method, whereas these two vectors
	// test the XSLT host's automatic method selection from its result element.
	if edition == "30" && (test.name == "HTML auto method version" || test.name == "HTML empty output declaration") {
		return false
	}
	if edition == "20" && (strings.Contains(test.declarations, "html-version=") || strings.Contains(test.declarations, "item-separator=") || strings.Contains(test.declarations, "suppress-indentation=")) {
		return false
	}
	return true
}

func benchmarkSpecialSerialization(b *testing.B, collect bool) {
	for _, tc := range []struct {
		name   string
		method string
		body   string
		extra  string
	}{
		{"JSONNode", "json", `<xsl:sequence select="."/>`, ""},
		{"XHTML", "xhtml", `<xsl:copy-of select="."/>`, ` include-content-type="no"`},
		{"XHTMLManyNodes", "xhtml", `<xsl:copy-of select="."/>`, ` include-content-type="no"`},
		{"JSONMapNorm", "json", `<xsl:sequence select="."/>`, ` normalization-form="NFC" use-character-maps="m"`},
		{"Adaptive", "adaptive", `<xsl:sequence select="string(.)"/>`, ""},
		{"AdaptiveASCII", "adaptive", `<xsl:sequence select="string(.)"/>`, ""},
		{"TextASCIINorm", "text", `<xsl:sequence select="string(.)"/>`, ` normalization-form="NFC"`},
		{"AdaptiveMapNorm", "adaptive", `<xsl:sequence select="string(.)"/>`, ` normalization-form="NFC" use-character-maps="m"`},
	} {
		for _, size := range []int{64, 1 << 20} {
			b.Run(tc.name+"/"+strconv.Itoa(size), func(b *testing.B) {
				e := engine(b, transform.Config{})
				payload := strings.Repeat(`hello &quot;é e&#x301; | `, max(1, size/16))
				if tc.name == "AdaptiveASCII" || tc.name == "TextASCIINorm" {
					payload = strings.Repeat("hello world ", max(1, size/12))
				}
				if tc.name == "XHTMLManyNodes" {
					payload = strings.Repeat(`<p>hello é</p>`, max(1, size/128))
				}
				input := `<html xmlns="http://www.w3.org/1999/xhtml"><body>` + payload + `</body></html>`
				d, err := e.Parse(b.Context(), []byte(input))
				if err != nil {
					b.Fatal(err)
				}
				source := `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0"><xsl:character-map name="m"><xsl:output-character character="|" string="&amp;marker;"/></xsl:character-map><xsl:output method="` + tc.method + `" omit-xml-declaration="yes" indent="no"` + tc.extra + `/><xsl:template match="/">` + tc.body + `</xsl:template></xsl:stylesheet>`
				s, err := e.CompileXSLT(b.Context(), []byte(source), transform.XSLTOptions{})
				if err != nil {
					b.Fatal(err)
				}
				result, err := s.Execute(b.Context(), d, transform.XSLTContext{})
				if err != nil {
					b.Fatal(err)
				}
				b.ReportAllocs()
				b.SetBytes(int64(len(input)))
				for b.Loop() {
					if collect {
						if _, err := result.Serialize(b.Context()); err != nil {
							b.Fatal(err)
						}
						continue
					}
					if _, err := result.WriterTo(b.Context()).WriteTo(io.Discard); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func TestSerializationIBM1141EscapesUnrepresentableCharacters(t *testing.T) {
	e := engine(t, transform.Config{})
	expression := `serialize(parse-xml('<r a="中">中€</r>'), map{'encoding':'ibm1141', 'omit-xml-declaration':true()})`
	got := text(t, evaluate(t, e, expression, transform.XPath31))
	want := `<r a="&#20013;">&#20013;€</r>`
	if got != want {
		t.Fatalf("serialized %q; want %q", got, want)
	}
}

func TestTextFunctionsRejectMalformedLegacyEncoding(t *testing.T) {
	for _, test := range []struct{ name, invalid string }{
		{"euc-jp", "\xff"},
		{"shift-jis", "\xff"},
		{"iso-2022-jp", "\x1b"},
		{"big5", "\xff"},
		{"euc-kr", "\xff"},
		{"hz-gb-2312", "\xff"},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(test.invalid)), nil
			})})
			for _, function := range []string{"unparsed-text", "unparsed-text-lines"} {
				expression := function + `('urn:malformed','` + test.name + `')`
				_, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != "FOUT1190" {
					t.Fatalf("%s: %v; want FOUT1190", function, err)
				}
			}
			expression := `unparsed-text-available('urn:malformed','` + test.name + `')`
			if got := text(t, evaluate(t, e, expression, transform.XPath31)); got != nameFalse {
				t.Fatal("malformed encoded text reported available", got)
			}
		})
	}
}

func TestXPathHTMLMappedMalformedUTF8Bindings(t *testing.T) {
	t.Parallel()

	e, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, source, form, mapping, want string
	}{
		{"one malformed byte", "\xff", "NFC", `map{codepoints-to-string(65533):'x'}`, "x"},
		{"two malformed bytes", "\xff\xfe", "NFC", `map{codepoints-to-string(65533):'x'}`, "xx"},
		{"malformed middle", "A\xffB", "NFC", `map{codepoints-to-string(65533):'x'}`, "AxB"},
		{"encoded replacement", "\uFFFD", "NFC", `map{codepoints-to-string(65533):'x'}`, "x"},
		{"without map", "\xff", "NFC", `map{}`, "\xff"},
		{"unrelated map", "\xff", "NFC", `map{'Q':'y'}`, "\xff"},
		{"without normalization", "\xff", "none", `map{codepoints-to-string(65533):'x'}`, "x"},
		{"valid composition", "A\u030A", "NFC", `map{codepoints-to-string(65533):'x'}`, "Å"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if p := recover(); p != nil {
					t.Errorf("public HTML serialization must not panic for a String binding: %v", p)
				}
			}()

			expression := `serialize($v,map{'method':'html','include-content-type':false(),'normalization-form':'` + tc.form + `','use-character-maps':` + tc.mapping + `})`
			query, err := e.CompileXPath(context.Background(), expression, transform.XPathOptions{})
			if err != nil {
				t.Fatal(err)
			}

			result, err := query.Evaluate(context.Background(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "v"}: transform.Values(transform.String(tc.source))}})
			if err != nil {
				t.Fatal(err)
			}

			got, err := result.Text()
			if err != nil {
				t.Fatal(err)
			}

			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestXPathHTMLMappedMalformedUTF8Cancellation(t *testing.T) {
	t.Parallel()

	e, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}

	query, err := e.CompileXPath(context.Background(), `serialize($v,map{'method':'html','normalization-form':'NFC','use-character-maps':map{codepoints-to-string(65533):'x'}})`, transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result, err := query.Evaluate(ctx, nil, transform.XPathContext{Variables: transform.Bindings{{Local: "v"}: transform.Values(transform.String("\xff"))}})
	if !errors.Is(err, context.Canceled) || result != (transform.Sequence{}) {
		t.Fatalf("got result %+v, error %v; want empty result and cancellation", result, err)
	}
}

func TestHTMLSerializationEscapesNamespaceValues(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, source := range []string{
		`<p:r xmlns:p="urn:a&amp;b"/>`,
		`<r xmlns="urn:a&amp;b"/>`,
		`<r xmlns:p="urn:a&amp;b" p:a="value"/>`,
	} {
		expression := `let $s := serialize(parse-xml($source),map{'method':'html','indent':false()}) return namespace-uri(parse-xml($s)/*) = namespace-uri(parse-xml($source)/*) and contains($s,'urn:a&amp;b')`
		value, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{
			{Local: sourceName}: transform.Values(transform.String(source)),
		}})
		if err != nil || text(t, value) != nameTrue {
			t.Fatal("HTML namespace serialization changed namespace identity", source, value, err)
		}
	}
}

func TestXSLTTextCharacterMapPreservesTrailingText(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	compiled := stylesheet(t, e, sheet(version30, `<xsl:output use-character-maps="m"/><xsl:character-map name="m"><xsl:output-character character="&#xfffd;" string="x"/></xsl:character-map><xsl:param name="v"/><xsl:template name="start"><xsl:sequence select="$v"/></xsl:template>`))
	for _, input := range []string{"A\uFFFDBCD", "A\xffBCD"} {
		result, err := compiled.Execute(t.Context(), nil, transform.XSLTContext{
			Template:   transform.Name{Local: nameStart},
			ResultMode: transform.ResultRaw,
			Parameters: transform.Bindings{{Local: "v"}: transform.Values(transform.String(input))},
		})
		if err != nil {
			t.Fatal(err)
		}
		output, err := result.Serialize(t.Context())
		assertSerializationOutput(t, fmt.Sprintf("buffered %q", input), output, err, "AxBCD", "")
		var streamed bytes.Buffer
		_, err = result.WriterTo(t.Context()).WriteTo(&streamed)
		assertSerializationResult(t, fmt.Sprintf("streamed %q", input), streamed.String(), err, "AxBCD", "")
	}
}

func TestXPathSerializationMalformedUTF8Bindings(t *testing.T) {
	t.Parallel()
	e, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}
	type fixture struct{ name, source, options, want string }
	cases := make([]fixture, 0, 34)
	for _, method := range []string{"text", "json"} {
		for _, form := range []string{"none", "NFC"} {
			for _, v := range []struct{ name, source, want string }{
				{"one invalid byte", "\xff", "x"},
				{"two invalid bytes", "\xff\xfe", "xx"},
				{"invalid middle", "A\xffB", "AxB"},
				{"valid encoded replacement", "\uFFFD", "x"},
				{"valid ASCII", "ABC", "ABC"},
			} {
				want := v.want
				if method == "json" {
					want = `"` + want + `"`
				}
				cases = append(cases, fixture{method + "/" + form + "/" + v.name, v.source, `map{'method':'` + method + `','normalization-form':'` + form + `','use-character-maps':map{codepoints-to-string(65533):'x'}}`, want})
			}
		}
	}
	for _, form := range []string{"none", "NFC"} {
		for _, v := range []struct{ name, source, want string }{
			{"one invalid byte", "\xff", `"\uFFFD"`},
			{"two invalid bytes", "\xff\xfe", `"\uFFFD\uFFFD"`},
			{"invalid middle", "A\xffB", `"A\uFFFDB"`},
			{"valid encoded replacement", "\uFFFD", `"\uFFFD"`},
			{"valid ASCII", "ABC", `"ABC"`},
		} {
			cases = append(cases, fixture{"JSON ASCII/" + form + "/" + v.name, v.source, `map{'method':'json','encoding':'US-ASCII','normalization-form':'` + form + `'}`, v.want})
		}
	}
	for _, method := range []string{"text", "json"} {
		for _, mapping := range []string{`map{}`, `map{'Q':'y'}`} {
			want := "\xff"
			if method == "json" {
				want = `"` + want + `"`
			}
			cases = append(cases, fixture{method + "/unmapped/" + mapping, "\xff", `map{'method':'` + method + `','normalization-form':'NFC','use-character-maps':` + mapping + `}`, want})
		}
	}
	if len(cases) != 34 {
		t.Fatalf("fixture count %d", len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			defer func() {
				if p := recover(); p != nil {
					t.Errorf("public serialization panic for source %x: %v", tc.source, p)
				}
			}()
			q, err := e.CompileXPath(t.Context(), `serialize($v,`+tc.options+`)`, transform.XPathOptions{})
			if err != nil {
				t.Fatal(err)
			}
			result, err := q.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "v"}: transform.Values(transform.String(tc.source))}})
			if err != nil {
				t.Fatal(err)
			}
			actual, err := result.Text()
			if err != nil {
				t.Fatal(err)
			}
			if actual != tc.want {
				t.Errorf("actual %q bytes %x; want %q bytes %x", actual, actual, tc.want, tc.want)
			}
		})
	}
}

func TestXPathSerializationMalformedUTF8Cancellation(t *testing.T) {
	t.Parallel()
	e, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, options := range []string{
		`map{'method':'text','use-character-maps':map{codepoints-to-string(65533):'x'}}`,
		`map{'method':'json','use-character-maps':map{codepoints-to-string(65533):'x'}}`,
		`map{'method':'json','encoding':'US-ASCII'}`,
	} {
		t.Run(options, func(t *testing.T) {
			t.Parallel()
			q, err := e.CompileXPath(t.Context(), `serialize($v,`+options+`)`, transform.XPathOptions{})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			result, err := q.Evaluate(ctx, nil, transform.XPathContext{Variables: transform.Bindings{{Local: "v"}: transform.Values(transform.String("\xff"))}})
			if !errors.Is(err, context.Canceled) || result != (transform.Sequence{}) {
				t.Fatalf("result %+v/error %v; want empty and context.Canceled", result, err)
			}
		})
	}
}
