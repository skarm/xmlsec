package transform_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/transform"
)

const (
	styleNS10 = `xmlns:xsl="http://www.w3.org/1999/XSL/Transform"`
	start10   = `<xsl:stylesheet ` + styleNS10 + ` version="1.0">`
	end10     = `</xsl:stylesheet>`
	import10  = `<xsl:import href="base.xsl"/>`
)

func module10() map[string]string {
	return map[string]string{
		"base.xsl":  start10 + `<xsl:template match="n">B</xsl:template><xsl:template name="named">N</xsl:template>` + end10,
		"embed.xml": `<doc><xsl:stylesheet ` + styleNS10 + ` version="1.0" xml:id="sheet" id="sheet"><xsl:template name="embedded">E</xsl:template></xsl:stylesheet></doc>`,
		"other.xml": `<other k="7"/>`,
	}
}

func xslt10Input(id string, external bool) string {
	switch id {
	case "3.3":
		return `<!DOCTYPE r [<!NOTATION image SYSTEM "img"><!ENTITY logo SYSTEM "urn:logo" NDATA image>]><r/>`
	case "3.4":
		return `<r> <n> </n> </r>`
	case "E38", "E39":
		return xml11Input(external)
	}
	return `<?pi top?><r><n k="2">A</n><n k="1">B</n><!--C--></r>`
}

func template10(body string) string { return `<xsl:template match="/">` + body + `</xsl:template>` }
func value10(expr string) string    { return `<xsl:value-of select="` + expr + `"/>` }
func output10(method, body string) string {
	return start10 + `<xsl:output method="` + method + `" omit-xml-declaration="yes"/>` + template10(body) + end10
}
func xml10(body string) string    { return output10("xml", body) }
func text10(body string) string   { return xslt10(template10(body)) }
func select10(expr string) string { return text10(value10(expr)) }
func rules10(sel, rules string) string {
	return xslt10(template10(`<xsl:apply-templates select="`+sel+`"/>`) + rules)
}

func extension10(body string) string {
	return strings.Replace(text10(body), styleNS10, styleNS10+` xmlns:e="urn:e" extension-element-prefixes="e"`, 1)
}

func xslt10Cases() []language10Case {
	const inc = `<xsl:include href="base.xsl"/>`
	const call = `<xsl:call-template name="named"/>`
	const next = `<xsl:apply-imports/>`
	const match = `<xsl:template match="n">X</xsl:template>`
	const matchFirst = `<xsl:template match="n[1]">F</xsl:template>`
	const param = `<xsl:param name="v" select="'D'"/>`
	const local = `<xsl:variable name="v" select="'L'"/>`
	const global = `<xsl:variable name="v" select="'G'"/>`
	const fragment = `<xsl:variable name="v"><n>2</n></xsl:variable>`
	const named = `<xsl:template name="named">` + param + `<xsl:value-of select="$v"/></xsl:template>`
	const pass = `<xsl:call-template name="named"><xsl:with-param name="v" select="'P'"/></xsl:call-template>`
	const keys = `<xsl:key name="byK" match="n" use="@k"/>`
	const mode = `<xsl:template match="n" mode="m">M</xsl:template>`
	const applyMode = `<xsl:apply-templates select="r/n" mode="m"/>`
	const apply = `<xsl:apply-templates select="r/n"/>`
	const sortStart = `<xsl:for-each select="/r/n">`
	const sortEnd = `<xsl:value-of select="."/></xsl:for-each>`
	const choose = `<xsl:choose><xsl:when test="r">Y</xsl:when><xsl:otherwise>N</xsl:otherwise></xsl:choose>`
	const attr = `<xsl:attribute name="k">V</xsl:attribute>`
	const fallback = `<xsl:fallback>F</xsl:fallback>`
	const ext = `<e:run>`
	const future = `<xsl:future>`
	const msg = `<xsl:message>notice</xsl:message>`
	const raw = `&lt;b/&gt;`
	const val = `<xsl:value-of select="$v"/>`
	const copyV = `<xsl:copy-of select="$v"/>`
	const n1 = "r/n[1]"
	const n2 = "r/n[2]"
	const all = "r/n"
	const out = "<o/>"
	const empty = "<o/>\n"
	imported := func(body string) string {
		return start10 + import10 + `<xsl:output method="text"/>` + template10(apply) + body + end10
	}
	simple := func(body string) string { return `<o ` + styleNS10 + ` xsl:version="1.0">` + body + `</o>` }
	const decl = "<?xml version=\"1.0\"?>\n"
	return []language10Case{
		{"BASIC", select10("system-property('xsl:version') = 1"), "true", select10("function-available('matches')"), "false"},
		{"COMPILATION", xslt10(inc + template10(call)), "N", xslt10(named + template10(call)), "D"},
		{"2", text10("ok"), "ok", simple("s"), decl + "<o>s</o>\n"},
		{"2.1", strings.ReplaceAll(strings.ReplaceAll(text10("T"), "xsl:", "t:"), "xmlns:xsl", "xmlns:t"), "T", xml10(`<t:value-of xmlns:t="urn:t"/>`), "<t:value-of xmlns:t=\"urn:t\"/>\n"},
		{"2.2", strings.ReplaceAll(text10("A"), "xsl:stylesheet", "xsl:transform"), "A", text10("B"), "B"},
		{"2.3", simple(value10(n1)), decl + "<o>A</o>\n", simple(value10("r/z")), decl + empty},
		{"2.4", text10(`<xsl:variable xmlns:a="urn:a" name="a:v" select="1"/><xsl:value-of xmlns:b="urn:a" select="$b:v"/>`), "1", text10(local + val), "L"},
		{"2.5", strings.Replace(text10(future+fallback+"</xsl:future>"), `version="1.0"`, `version="0.9"`, 1), "F", strings.Replace(text10(`<xsl:if test="false()"><xsl:future/></xsl:if>ok`), `version="1.0"`, `version="2.0"`, 1), "ok"},
		{"2.6", imported(match), "XX", imported(""), "BB"},
		{"2.6.1", xslt10(inc + template10(apply)), "BB", xslt10(inc + template10(call)), "N"},
		{"2.6.2", imported(matchFirst), "FB", imported(match), "XX"},
		{"2.7", xslt10(`<xsl:include href="embed.xml#sheet"/>` + template10(`<xsl:call-template name="embedded"/>`)), "E", xslt10(inc + template10(call)), "N"},
		{"3", select10("string(/)"), "AB", select10("count(/node())"), "2"},
		{"3.1", select10("name(/node()[1])"), "pi", select10("name(/*[1])"), "r"},
		{"3.2", select10("document('./other.xml')/other/@k"), "7", select10("count(document('other.xml')/r)"), "0"},
		{"3.3", select10("unparsed-entity-uri('logo')"), "urn:logo", select10("unparsed-entity-uri('missing')"), ""},
		{"3.4", xslt10(`<xsl:strip-space elements="*"/>` + template10(value10("count(//text())"))), "0", xslt10(`<xsl:strip-space elements="*"/><xsl:preserve-space elements="n"/>` + template10(value10("count(//text())"))), "1"},
		{"4", select10("count(r/./n)"), "2", select10("count(r/n/../n)"), "2"},
		{"5", rules10(all, match), "XX", rules10(all, ""), "AB"},
		{"5.1", rules10("r", matchFirst), "FB", rules10(n2, matchFirst), "B"},
		{"5.2", rules10(all, `<xsl:template match="r/n[@k='1']">K</xsl:template>`), "AK", rules10(all, `<xsl:template match="x/n">Z</xsl:template>`), "AB"},
		{"5.3", rules10(all, matchFirst), "FB", rules10("r/n/text()", match), "AB"},
		{"5.4", rules10(n1, match), "X", rules10("r/z", match), ""},
		{"5.5", rules10(all, matchFirst+match), "FX", rules10(all, matchFirst+`<xsl:template match="n" priority="3">P</xsl:template>`), "PP"},
		{"5.6", imported(`<xsl:template match="n">X` + next + `</xsl:template>`), "XBXB", imported(match), "XX"},
		{"5.7", xslt10(template10(applyMode) + match + mode), "MM", xslt10(template10(apply) + match + mode), "XX"},
		{"5.8", rules10("r", ""), "AB", rules10("r/comment() | processing-instruction()", ""), ""},
		{"6", xslt10(named + template10(call)), "D", xslt10(named + template10(pass)), "P"},
		{"7", xml10("<o>" + value10(all) + "</o>"), "<o>A</o>\n", xml10(out), empty},
		{"7.1", xml10("<o>" + attr + "</o>"), "<o k=\"V\"/>\n", xml10(out), empty},
		{"7.1.1", strings.Replace(xml10(out), styleNS10, styleNS10+` xmlns:p="urn:p" exclude-result-prefixes="p"`, 1), empty, xml10(`<o xmlns:p="urn:p"/>`), "<o xmlns:p=\"urn:p\"/>\n"},
		{"7.1.2", xml10(`<xsl:element name="{name(r)}"/>`), "<r/>\n", xml10(`<xsl:element name="o"/>`), empty},
		{"7.1.3", xml10(`<o k="old">` + attr + "</o>"), "<o k=\"V\"/>\n", xml10(`<o k="old"/>`), "<o k=\"old\"/>\n"},
		{"7.1.4", start10 + `<xsl:output omit-xml-declaration="yes"/><xsl:attribute-set name="s">` + attr + `</xsl:attribute-set>` + template10(`<o xsl:use-attribute-sets="s"/>`) + end10, "<o k=\"V\"/>\n", xml10(out), empty},
		{"7.2", text10("<xsl:text> </xsl:text>"), " ", text10(" "), ""},
		{"7.3", xml10(`<xsl:processing-instruction name="p">ok</xsl:processing-instruction>` + out), "<?p ok?><o/>\n", xml10(out), empty},
		{"7.4", xml10("<o><xsl:comment>C</xsl:comment></o>"), "<o><!--C--></o>\n", text10("<xsl:comment>C</xsl:comment>"), ""},
		{"7.5", xml10(`<xsl:for-each select="r/n[1]"><xsl:copy/></xsl:for-each>`), "<n/>\n", xml10(`<xsl:copy-of select="r/n[1]"/>`), "<n k=\"2\">A</n>\n"},
		{"7.6", text10(value10(n1) + value10(n2)), "AB", select10(all), "A"},
		{"7.6.1", select10(all), "A", select10("r/z"), ""},
		{"7.6.2", xml10(`<o k="{r/n/@k}"/>`), "<o k=\"2\"/>\n", xml10(`<o k="{{r}}"/>`), "<o k=\"{r}\"/>\n"},
		{"7.7", text10(sortStart + "<xsl:number/></xsl:for-each>"), "12", text10(sortStart + `<xsl:number count="z"/></xsl:for-each>`), ""},
		{"7.7.1", text10(`<xsl:number value="27" format="A"/>`), "AA", text10(`<xsl:number value="27" format="001"/>`), "027"},
		{"8", text10(sortStart + sortEnd), "AB", text10(`<xsl:for-each select="r/z">` + sortEnd), ""},
		{"9", text10(choose), "Y", text10(strings.Replace(choose, `test="r"`, `test="z"`, 1)), "N"},
		{"9.1", text10(`<xsl:if test="r">Y</xsl:if>`), "Y", text10(`<xsl:if test="r/z">N</xsl:if>`), ""},
		{"9.2", text10(strings.Replace(choose, "<xsl:otherwise>", `<xsl:when test="true()">Z</xsl:when><xsl:otherwise>`, 1)), "Y", text10(strings.Replace(choose, `test="r"`, `test="false()"`, 1)), "N"},
		{"10", text10(sortStart + `<xsl:sort select="@k" data-type="number"/>` + sortEnd), "BA", text10(sortStart + `<xsl:sort select="'same'"/>` + sortEnd), "AB"},
		{"11", xslt10(global + template10(val)), "G", xslt10(global + template10(local+val)), "L"},
		{"11.1", text10(fragment + value10("boolean($v)")), "true", text10(`<xsl:variable name="v"/>` + value10("boolean($v)")), "false"},
		{"11.2", text10(fragment + value10("r/n[$v]")), "A", text10(`<xsl:variable name="v" select="2"/>` + value10("r/n[$v]")), "B"},
		{"11.3", xml10(fragment + copyV), "<n>2</n>\n", text10(fragment + val), "2"},
		{"11.4", xslt10(`<xsl:variable name="w" select="$v"/>` + global + template10(value10("$w"))), "G", xslt10(param + template10(val)), "D"},
		{"11.5", xslt10(global + template10(`<xsl:if test="true()">`+local+val+`</xsl:if>`+val)), "LG", text10(local + val), "L"},
		{"11.6", xslt10(named + template10(pass)), "P", xslt10(named + template10(call)), "D"},
		{"12", select10("generate-id()=generate-id(.) and generate-id(r/n)=generate-id(r/n[1])"), "true", select10("generate-id(r/n[1])=generate-id(r/n[2])"), "false"},
		{"12.1", select10("count(document('other.xml')/other | document('./other.xml')/other)"), "1", select10("count(document('other.xml')/other | /r)"), "2"},
		{"12.2", xslt10(keys + template10(value10("key('byK','2')"))), "A", xslt10(keys + template10(value10("count(key('byK','9'))"))), "0"},
		{"12.3", select10("format-number(0.125,'0.0%')"), "12.5%", select10("format-number(-12,'000;(000)')"), "(012)"},
		{"12.4", select10("element-available('xsl:choose') and string-length(system-property('xsl:vendor')) > 0"), "true", select10("element-available('xsl:iterate') or boolean(system-property('xsl:product-name'))"), "false"},
		{"13", text10(msg + "ok"), "notice|ok", text10(`<xsl:if test="false()">` + msg + "</xsl:if>ok"), "ok"},
		{"14", extension10(ext + fallback + "</e:run>"), "F", text10(`<e:run xmlns:e="urn:e">literal</e:run>`), "literal"},
		{"14.1", extension10(ext + fallback + fallback + "</e:run>"), "FF", extension10(ext + "ignored" + fallback + "</e:run>"), "F"},
		{"14.2", text10(`<xsl:value-of xmlns:e="urn:e" select="function-available('e:missing')"/>`), "false", select10("function-available('count')"), "true"},
		{"15", extension10(ext + fallback + "</e:run>"), "F", text10(`<xsl:if test="true()">` + fallback + "</xsl:if>"), ""},
		{"16", xml10("<o>txt</o>"), "<o>txt</o>\n", text10("<o>txt</o>"), "txt"},
		{"16.1", xml10("<o>&amp;</o>"), "<o>&amp;</o>\n", xml10(out), empty},
		{"16.2", output10("html", "<br/>"), "<br>\n", xml10("<br/>"), "<br/>\n"},
		{"16.3", text10("<o>&amp;</o>"), "&", text10("<o><!--ignore--></o>"), ""},
		{"16.4", xml10(`<xsl:text disable-output-escaping="yes">` + raw + "</xsl:text>"), "<b/>\n", xml10("<xsl:text>" + raw + "</xsl:text>"), "&lt;b/&gt;\n"},
		{"17", xml10("<o>" + value10("r/n[1]") + "</o>"), "<o>A</o>\n", xml10("<o>" + value10("r/absent") + "</o>"), empty},
		{"B", text10(`<xsl:choose><xsl:when test="r"><xsl:text>Y</xsl:text></xsl:when></xsl:choose>`), "Y", text10(`<xsl:choose><xsl:when test="z">Y</xsl:when></xsl:choose>`), ""},
		{"E39", select10("substring(r,2,1) = '&#10;'"), "true", select10("contains(r, '&#133;')"), "false"},
		{"E38", select10("string(r)"), "a\nb", select10("normalize-space(r)"), "a b"},
		{"E3", start10 + template10(out) + end10, decl + empty, start10 + `<xsl:output standalone="yes"/>` + template10(out) + end10, "<?xml version=\"1.0\" standalone=\"yes\"?>\n" + empty},
	}
}

func normalizeOutput10(style, result string) string {
	if strings.Contains(style, `method="text"`) {
		return result
	}
	// XML and HTML serializers may terminate a document with a newline.
	if !strings.HasSuffix(result, "\n") {
		result += "\n"
	}
	if strings.HasPrefix(result, "<?xml ") {
		declaration, body, ok := strings.Cut(result, "?>")
		if ok {
			declaration = strings.TrimSuffix(declaration, ` encoding="UTF-8"`)
			declaration = strings.Replace(declaration, ` encoding="UTF-8" standalone=`, ` standalone=`, 1)
			return declaration + "?>\n" + strings.TrimPrefix(body, "\n")
		}
	}
	return result
}

func TestXSLT10Clauses(t *testing.T) {
	checkLanguage10(t, xslt10Cases(), xslt10Runner(t))
}

func xslt10Runner(t *testing.T) language10Runner {
	t.Helper()
	files := module10()
	const base = "https://example.test/"
	e := engine(t, transform.Config{AllowXML11: true, Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
		data, ok := files[strings.TrimPrefix(uri, base)]
		if !ok {
			return nil, fmt.Errorf("unknown resource %s", uri)
		}
		return io.NopCloser(strings.NewReader(data)), nil
	})})
	return func(t *testing.T, id, style string) string {
		ctx := t.Context()
		options := document.ParseOptions{Profile: document.XML11DTDProfile}
		src, err := options.Parse(ctx, []byte(xslt10Input(id, false)))
		if err != nil {
			t.Fatal(err)
		}
		d, err := e.Import(ctx, src)
		if err != nil {
			t.Fatal(err)
		}
		sheet, err := e.CompileXSLT(ctx, []byte(style), transform.XSLTOptions{BaseURI: base + "main.xsl", ProcessorVersion: transform.XSLT10})
		if err != nil {
			t.Fatal(err)
		}
		result, err := sheet.Transform(ctx, d, transform.XSLTContext{})
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		for _, message := range result.Messages {
			out.WriteString(message.Text)
			out.WriteByte('|')
		}
		out.Write(result.Primary)
		if id == "E3" && !strings.Contains(style, "standalone=") && !strings.HasPrefix(out.String(), `<?xml version="1.0" encoding="UTF-8"?>`) {
			t.Errorf("invalid text declaration: %q", out.String())
		}
		return normalizeOutput10(style, out.String())
	}
}

func TestXSLT10RequiredErrors(t *testing.T) {
	e := engine(t, transform.Config{})
	d, err := e.Parse(t.Context(), []byte("<r/>"))
	if err != nil {
		t.Fatal(err)
	}
	// The codes are the engine's diagnostics for the XSLT 1.0 errors.
	for _, test := range []struct{ name, code, style string }{
		{"template without name or match", "XTSE0500", xslt10("<xsl:template/>")},
		{"undefined named template", "XTSE0650", text10(`<xsl:call-template name="missing"/>`)},
		{"unbound QName", "XTDE0830", text10(`<xsl:element name="bad:o"/>`)},
		{"reserved attribute", "XTDE0855", text10(`<xsl:attribute name="xmlns"/>`)},
		{"conflicting bindings", "XTSE0010", text10(`<xsl:variable name="v" select="1"/><xsl:variable name="v" select="2"/>`)},
		{"parameter shadowing", "XTSE0010", text10(`<xsl:param name="v"/><xsl:variable name="v"/>`)},
		{"same expanded name", "XTSE0010", text10(`<xsl:variable xmlns:a="urn:s" name="a:v"/><xsl:variable xmlns:b="urn:s" name="b:v"/>`)},
		{"fragment apply", "XTTE0520", text10(`<xsl:variable name="v"><n/></xsl:variable><xsl:apply-templates select="$v"/>`)},
		{"fragment loop", "XPTY0004", text10(`<xsl:variable name="v"><n/></xsl:variable><xsl:for-each select="$v">x</xsl:for-each>`)},
		{"nested shadowing", "XTSE0010", text10(`<xsl:variable name="v" select="1"/><xsl:if test="true()"><xsl:variable name="v" select="2"/></xsl:if>`)},
		{"select with body", "XTSE0620", text10(`<xsl:variable name="v" select="1">2</xsl:variable>`)},
		{"invalid attribute template", "XTSE0370", xml10(`<o x="}"/>`)},
		{"missing when", "XTSE0010", text10(`<xsl:choose><xsl:otherwise>N</xsl:otherwise></xsl:choose>`)},
		{"variable in key", "XTSE1205", xslt10(`<xsl:variable name="x" select="1"/><xsl:key name="k" match="r" use="$x"/>` + template10(value10("count(key('k','1'))")))},
		{"recursive key use", "XTSE1205", xslt10(`<xsl:key name="k" match="r" use="key('k','1')"/>` + template10("x"))},
		{"missing extension fallback", "XTDE1450", extension10("<e:missing/>")},
		{"unknown function", "XTDE1425", text10(`<xsl:value-of xmlns:e="urn:e" select="e:missing()"/>`)},
		{"terminate", "XTMM9000", text10(`<xsl:message terminate="yes">stop</xsl:message>after`)},
		{"non node-set apply", "XTTE0520", text10(`<xsl:apply-templates select="1"/>`)},
		{"non node-set loop", "XPTY0004", text10(`<xsl:for-each select="'abc'">wrong</xsl:for-each>`)},
		{"sort after body", "XTSE0010", text10(`<xsl:for-each select="r">text<xsl:sort/></xsl:for-each>`)},
		{"top-level duplicate", "XTSE0630", xslt10(`<xsl:variable name="a"/><xsl:variable name="a"/>` + template10("x"))},
	} {
		t.Run(test.name, func(t *testing.T) {
			sheet, err := e.CompileXSLT(t.Context(), []byte(test.style), transform.XSLTOptions{ProcessorVersion: transform.XSLT10})
			static := strings.HasPrefix(test.code, "XTSE")
			if !static {
				if err != nil {
					t.Fatalf("unexpected compilation failure: %v", err)
				}
				_, err = sheet.Transform(t.Context(), d, transform.XSLTContext{})
			}
			if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != test.code {
				t.Errorf("got %v, want %s", err, test.code)
			}
		})
	}
}
