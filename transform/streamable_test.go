package transform_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/transform"
)

const forwardStreamStylesheet = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:f="urn:feed">
  <xsl:output method="text"/>
  <xsl:mode streamable="yes"/>
  <xsl:mode name="render" on-no-match="fail"/>
  <xsl:template match="/">
    <xsl:text>[</xsl:text>
    <xsl:for-each select="/f:feed/f:row">
      <xsl:apply-templates select="copy-of(.)" mode="render"/>
    </xsl:for-each>
    <xsl:text>]</xsl:text>
  </xsl:template>
  <xsl:template match="f:row" mode="render">
    <xsl:value-of select="concat(@label, '=', string-join(f:n, ','))"/><xsl:text>;</xsl:text>
  </xsl:template>
</xsl:stylesheet>`

func TestXSLTStaticStreamability(t *testing.T) {
	t.Parallel()

	const start = `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:f="urn:fn" xmlns:lib="http://www.w3.org/2005/xpath-functions" version="3.0">`
	e := engine(t, transform.Config{})
	for _, tc := range []struct {
		name, declarations string
		invalid            bool
	}{
		{"fork transmits after prefix", `<xsl:mode streamable="yes"/><xsl:template match="r"><out><xsl:fork><xsl:sequence select="42"/><xsl:sequence select="a"/></xsl:fork></out></xsl:template>`, true},
		{"fork transmits streamed nodes", `<xsl:mode streamable="yes"/><xsl:template match="r"><out><xsl:fork><xsl:sequence select="a"/><xsl:sequence select="42"/></xsl:fork></out></xsl:template>`, true},
		{"fork grounded branches", `<xsl:mode streamable="yes"/><xsl:template match="r"><out><xsl:fork><xsl:sequence select="copy-of(a)"/><xsl:sequence select="count(b)"/></xsl:fork></out></xsl:template>`, false},
		{"atomic fold", `<xsl:mode streamable="yes"/><xsl:template match="r"><out><xsl:sequence select="fold-left(a, 0, function($x, $y as xs:decimal){$x+$y})"/></out></xsl:template>`, false},
		{"reverse fold", `<xsl:mode streamable="yes"/><xsl:template match="r"><out><xsl:sequence select="fold-right(a, 0, function($x as xs:decimal, $y){$x+$y})"/></out></xsl:template>`, true},
		{"atomic for each", `<xsl:mode streamable="yes"/><xsl:template match="r"><out><xsl:sequence select="for-each(a, function($x as xs:decimal){abs($x)})"/></out></xsl:template>`, false},
		{"atomic pair", `<xsl:mode streamable="yes"/><xsl:template match="r"><out><xsl:sequence select="for-each-pair(1, a, function($x, $y as xs:decimal){$x+$y})"/></out></xsl:template>`, false},
		{"pair double read", `<xsl:mode streamable="yes"/><xsl:template match="r"><out><xsl:sequence select="for-each-pair(a, b, function($x as xs:decimal, $y as xs:decimal){$x+$y})"/></out></xsl:template>`, true},
		{"qualified closure captures streaming parameter", `<xsl:function name="f:g" streamability="absorbing"><xsl:param name="f:n" as="element()"/><xsl:sequence select="function(){name($f:n)}"/></xsl:function>`, true},
		{"merge consumes items", `<xsl:mode streamable="yes"/><xsl:template match="r"><xsl:merge><xsl:merge-source for-each-item="copy-of(a)" select="."><xsl:merge-key select="@id"/></xsl:merge-source><xsl:merge-action/></xsl:merge></xsl:template>`, true},
		{"closure captures streaming parameter", `<xsl:function name="f:g" streamability="absorbing"><xsl:param name="n" as="element()"/><xsl:sequence select="function(){name($n)}"/></xsl:function>`, true},
		{"inline parameter shadows streaming parameter", `<xsl:function name="f:g" streamability="absorbing"><xsl:param name="n" as="element()"/><xsl:sequence select="function($n){name($n)}"/></xsl:function>`, false},
		{"merge consuming grounded select", `<xsl:mode streamable="yes"/><xsl:template match="r"><xsl:merge><xsl:merge-source select="copy-of(a)"><xsl:merge-key select="@id"/></xsl:merge-source><xsl:merge-action/></xsl:merge></xsl:template>`, true},
		{"merge grounded items change focus", `<xsl:mode streamable="yes"/><xsl:template match="r"><xsl:merge><xsl:merge-source for-each-item="1 to 3" select="."><xsl:merge-key select="."/></xsl:merge-source><xsl:merge-action/></xsl:merge></xsl:template>`, false},
		{"alternative reads", `<xsl:mode streamable="yes"/><xsl:template match="r"><xsl:sequence select="if (@x) then lib:count(a) else count(b)"/></xsl:template>`, false},
		{"double read", `<xsl:mode streamable="yes"/><xsl:template match="r"><xsl:value-of select="lib:count(a)+count(b)"/></xsl:template>`, true},
		{"navigation after grounding", `<xsl:mode streamable="yes"/><xsl:template match="r"><xsl:sequence select="copy-of(a)/b/following-sibling::*"/></xsl:template>`, false},
		{"positional match", `<xsl:mode streamable="yes"/><xsl:template match="r/a[1]"/>`, true},
		{"XSLT 1.0 instruction", `<xsl:mode streamable="yes"/><xsl:template match="r"><xsl:apply-templates version="1.0"/></xsl:template>`, true},
		{"element predicate", `<xsl:mode streamable="yes"/><xsl:template match="r/a[@id='valid']"/>`, false},
		{"string predicate", `<xsl:mode streamable="yes"/><xsl:template match="item[string(@id)]"/>`, false},
		{"normalized string predicate", `<xsl:mode streamable="yes"/><xsl:template match="item[normalize-space(@id)]"/>`, false},
		{"numeric function predicate", `<xsl:mode streamable="yes"/><xsl:template match="item[string-length(@id)]"/>`, true},
		{"pattern bottom-up navigation", `<xsl:mode streamable="yes"/><xsl:template match="r/a[b]"/>`, true},
		{"source escape", `<xsl:template name="main"><xsl:source-document href="doc.xml" streamable="yes"><xsl:sequence select="r/a"/></xsl:source-document></xsl:template>`, true},
		{"bad filter function", `<xsl:function name="f:bad" as="element()*" streamability="filter"><xsl:param name="input" as="element()"/><xsl:sequence select="$input/child::*"/></xsl:function>`, true},
		{"grounded ascent", `<xsl:function name="f:up" as="xs:string" streamability="ascent"><xsl:param name="input" as="element()"/><xsl:sequence select="'a'"/></xsl:function>`, false},
		{"climbing ascent", `<xsl:function name="f:up" as="element()?" streamability="ascent"><xsl:param name="input" as="element()"/><xsl:sequence select="$input/parent::*"/></xsl:function>`, false},
		{"downward ascent", `<xsl:function name="f:up" as="element()*" streamability="ascent"><xsl:param name="input" as="element()"/><xsl:sequence select="$input/child::*"/></xsl:function>`, true},
		{"consuming ascent argument", `<xsl:mode streamable="yes"/><xsl:function name="f:up" as="element()?" streamability="ascent"><xsl:param name="input" as="element()?"/><xsl:sequence select="$input/parent::*"/></xsl:function><xsl:template match="r"><xsl:sequence select="exists(f:up(child::*[1]))"/></xsl:template>`, true},
		{"motionless ascent argument", `<xsl:mode streamable="yes"/><xsl:function name="f:up" as="element()?" streamability="ascent"><xsl:param name="input" as="element()"/><xsl:sequence select="$input/parent::*"/></xsl:function><xsl:template match="r"><xsl:sequence select="exists(f:up(.))"/></xsl:template>`, false},
		{"ascent returns a streamed ancestor", `<xsl:mode streamable="yes"/><xsl:function name="f:up" as="element()?" streamability="ascent"><xsl:param name="input" as="element()"/><xsl:sequence select="$input/parent::*"/></xsl:function><xsl:template match="r"><xsl:sequence select="f:up(.)"/></xsl:template>`, true},
		{"untyped ascent result stays climbing", `<xsl:mode streamable="yes"/><xsl:function name="f:up" streamability="ascent"><xsl:param name="input" as="element()"/><xsl:sequence select="$input/parent::*"/></xsl:function><xsl:template match="r"><out><xsl:sequence select="f:up(.)"/></out></xsl:template>`, true},
		{"descendant text after positional child", `<xsl:template name="main"><xsl:source-document href="doc.xml" streamable="yes"><xsl:sequence select="count(/r/item[1]//text())"/></xsl:source-document></xsl:template>`, false},
		{"positional descendant selection stays per parent", `<xsl:template name="main"><xsl:source-document href="doc.xml" streamable="yes"><xsl:sequence select="count(/r/item[1]//a[1])"/></xsl:source-document></xsl:template>`, true},
		{"copy cannot consume the outer streamed parameter", `<xsl:function name="f:g" streamability="absorbing"><xsl:param name="n" as="element()"/><xsl:for-each select="$n/a"><xsl:copy select="b"><xsl:copy-of select="$n"/></xsl:copy></xsl:for-each></xsl:function>`, true},
		{"quantification inspects streamed attributes", `<xsl:mode streamable="yes"/><xsl:template match="r"><xsl:sequence select="some $n in a satisfies $n/@id = 'target'"/></xsl:template>`, false},
		{"quantification cannot revisit streamed ancestor content", `<xsl:mode streamable="yes"/><xsl:template match="r"><xsl:sequence select="some $n in a satisfies string($n/..) = 'target'"/></xsl:template>`, true},
		{"current mode in streamed source", `<xsl:mode name="m" streamable="yes"/><xsl:template match="r" mode="m"><xsl:source-document href="doc.xml" streamable="yes"><xsl:apply-templates select="r/item" mode="#current"/></xsl:source-document></xsl:template><xsl:template match="item" mode="m"/>`, false},
		{"named nonstreamable mode in streamed source", `<xsl:mode name="m"/><xsl:template name="main"><xsl:source-document href="doc.xml" streamable="yes"><xsl:apply-templates select="r/item" mode="m"/></xsl:source-document></xsl:template>`, true},
		{"motionless attribute set", `<xsl:attribute-set name="a" streamable="yes"><xsl:attribute name="x" select="string(@a)"/></xsl:attribute-set>`, false},
		{"consuming attribute set", `<xsl:attribute-set name="a" streamable="yes"><xsl:attribute name="x" select="count(child::*)"/></xsl:attribute-set>`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			source := []byte(start + tc.declarations + `</xsl:stylesheet>`)
			sheet, err := e.CompileXSLT(t.Context(), source, transform.XSLTOptions{CheckStreamability: true})
			if tc.invalid {
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTSE3430" || sheet != nil {
					t.Fatalf("checked compile = %v, %v; want XTSE3430", sheet, err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if _, err := e.CompileXSLT(t.Context(), source, transform.XSLTOptions{}); err != nil {
				t.Fatalf("materialized compile: %v", err)
			}
		})
	}
}

func TestXSLTStreamedForkMotionlessPrefix(t *testing.T) {
	t.Parallel()

	const source = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:mode streamable="yes"/>
		<xsl:template match="/"><out><xsl:for-each select="/r/item"><v><xsl:fork>
			<xsl:sequence><xsl:attribute name="id" select="@id"/></xsl:sequence>
			<xsl:sequence select="title"/>
		</xsl:fork></v></xsl:for-each></out></xsl:template>
	</xsl:stylesheet>`
	e := engine(t, transform.Config{})
	_, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{CheckStreamability: true})
	if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTSE3430" {
		t.Fatalf("checked fork = %v, want XTSE3430", err)
	}

	if _, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{Streaming: true}); err != nil {
		t.Fatal(err)
	}
}

func TestXSLTStaticMergeAccumulators(t *testing.T) {
	t.Parallel()

	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:p="urn:acc">
		<xsl:accumulator name="p:ok" streamable="yes" initial-value="0"><xsl:accumulator-rule match="*" select="1"/></xsl:accumulator>
		<xsl:accumulator name="plain" streamable="yes" initial-value="0"><xsl:accumulator-rule match="*" select="1"/></xsl:accumulator>
		<xsl:accumulator name="ordinary" initial-value="0"><xsl:accumulator-rule match="*" select="1"/></xsl:accumulator>
		<xsl:template name="start"><xsl:merge><xsl:merge-source select="r/i" %s>
			<xsl:merge-key select="@id"/>
		</xsl:merge-source><xsl:merge-action/></xsl:merge></xsl:template>
	</xsl:stylesheet>`
	const streamed = `for-each-source="'input.xml'" streamable="yes" use-accumulators=`

	e := engine(t, transform.Config{})
	for _, test := range []struct{ name, attributes, code string }{
		{"qualified name", streamed + `"p:ok"`, ""},
		{"unprefixed name", streamed + `"plain"`, ""},
		{"empty namespace name", streamed + `"Q{}plain"`, ""},
		{"URI qualified name", streamed + `"Q{urn:acc}ok"`, ""},
		{"all", streamed + `"#all"`, ""},
		{"empty list", streamed + `""`, ""},
		{"missing declaration", streamed + `"missing"`, "XTSE3300"},
		{"non-streamable declaration", streamed + `"ordinary"`, "XTSE3300"},
		{"unknown prefix", streamed + `"q:ok"`, "XTSE3300"},
		{"invalid lexical form", streamed + `"{urn:acc}ok"`, "XTSE3300"},
		{"duplicate token", streamed + `"p:ok p:ok"`, "XTSE3300"},
		{"all with a name", streamed + `"p:ok #all"`, "XTSE3300"},
		{"empty streamability attribute", `for-each-source="'input.xml'" streamable=""`, "XTSE0020"},
		{"non-XML whitespace around boolean", `for-each-source="'input.xml'" streamable="&#xA0;yes"`, "XTSE0020"},
		{"streamable no with items", `for-each-item="()" streamable="no"`, "XTSE3195"},
		{"empty list with items", `for-each-item="()" use-accumulators=""`, "XTSE3195"},
		{"accumulator list without URIs", `use-accumulators="ordinary"`, "XTSE3195"},
		{"ordinary source with named non-streamable accumulator", `for-each-source="'input.xml'" use-accumulators="ordinary"`, "XTSE3300"},
		{"ordinary source with all", `for-each-source="'input.xml'" use-accumulators="#all"`, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			style := []byte(fmt.Sprintf(start, test.attributes))
			_, err := e.CompileXSLT(t.Context(), style, transform.XSLTOptions{CheckStreamability: true})
			if test.code == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != test.code {
				t.Fatalf("checked compile = %v; want %s", err, test.code)
			}
		})
	}
}

func TestXSLTSourceAppliesBoundedMode(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:apply-templates select="items/item" mode="m"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="item" mode="m"><xsl:if test="@label = 'end'"><xsl:value-of select="@label"/></xsl:if></xsl:template>
	</xsl:stylesheet>`
	const n = 500
	resolver := transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(io.MultiReader(strings.NewReader("<items>"), strings.NewReader(strings.Repeat(`<item label="a"/>`, n)), strings.NewReader(`<item label="end"/></items>`))), nil
	})
	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 128}, Resolver: resolver})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}
	opt := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true}
	output, err := sheet.Transform(t.Context(), nil, opt)
	if err != nil {
		t.Fatal(err)
	}
	if string(output.Primary) != "end" {
		t.Errorf("rendered result = %q, want end", output.Primary)
	}
}

func TestXSLTSourceAppliesBoundedModeToCopies(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:mode name="m"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:for-each select="items/item">
					<xsl:apply-templates select="copy-of(.)" mode="m"/>
				</xsl:for-each>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="item" mode="m"><xsl:value-of select="base-uri(.)"/><xsl:text>|</xsl:text></xsl:template>
	</xsl:stylesheet>`
	const input = `<items><item xml:base="relative/"/><item/></items>`
	const expected = "https://example.test/data/relative/|https://example.test/data/items.xml|"
	resolver := transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(input)), nil
	})
	e := engine(t, transform.Config{Resolver: resolver})
	options := transform.XSLTOptions{BaseURI: "https://example.test/data/stylesheet.xsl", CheckStreamability: true}
	opt := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true}

	for _, streamed := range []bool{false, true} {
		source := style
		opt.RequireStreamedSourceDocuments = streamed
		if !streamed {
			source = strings.ReplaceAll(source, `streamable="yes"`, `streamable="no"`)
		}

		sheet, err := e.CompileXSLT(t.Context(), []byte(source), options)
		if err != nil {
			t.Fatal(err)
		}

		output, err := sheet.Transform(t.Context(), nil, opt)
		if err != nil {
			t.Fatal(err)
		}
		if string(output.Primary) != expected {
			t.Errorf("streamed %t result = %q, want %q", streamed, output.Primary, expected)
		}
	}
}

func TestXSLTStreamedConditionalProjection(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:param name="skip" select="false()"/>
		<xsl:template name="start">
			<xsl:source-document streamable="yes" href="input.xml">
				<out><xsl:value-of select="if ($skip) then () else data(/r/item/value)"/></out>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`

	for _, check := range []struct {
		name, tail, want string
		skip             bool
	}{
		{"selected", "</r>", "<out>1 2</out>", false},
		{"empty branch", "</r>", "<out/>", true},
		{"malformed tail in empty branch", "</broken>", "", true},
	} {
		t.Run(check.name, func(t *testing.T) {
			t.Parallel()

			input := "<r><item><value>1</value></item>" + strings.Repeat("<ignored/>", 128) +
				"<item><value>2</value></item>" + check.tail
			e := engine(t, transform.Config{
				Limits: transform.Limits{MaxNodes: 64},
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(input)), nil
				}),
			})
			sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
				Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
				Parameters: transform.Bindings{{Local: "skip"}: transform.Values(transform.Boolean(check.skip))},
			})
			if check.want == "" {
				detail, ok := errors.AsType[*transform.Error](err)
				if !ok || detail.Code != "FODC0002" {
					t.Fatalf("malformed input returned %v", err)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			output, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			if !result.StreamedSourceDocument() || string(output.Primary) != check.want {
				t.Errorf("streamed=%t output=%s, want %s", result.StreamedSourceDocument(), output.Primary, check.want)
			}
		})
	}
}

func TestXSLTStreamedConditionalAggregatesAndLoops(t *testing.T) {
	t.Parallel()

	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:f="urn:fn" xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="f xs">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:function name="f:parent-mark" streamability="absorbing" as="xs:string">
			<xsl:param name="node" as="node()"/>
			<xsl:sequence select="string($node/ancestor::g/@mark)"/>
		</xsl:function>
		<xsl:function name="f:digit" as="xs:double">
			<xsl:param name="acc" as="xs:double"/>
			<xsl:param name="digit" as="xs:double"/>
			<xsl:sequence select="10 * $acc + $digit"/>
		</xsl:function>
		<xsl:function name="f:count-nodes" streamability="absorbing" as="xs:integer">
			<xsl:param name="nodes" as="node()*"/>
			<xsl:sequence select="count($nodes)"/>
		</xsl:function>
		<xsl:param name="take" select="true()"/>
		<xsl:variable name="f:fixed" as="element()"><n>8</n></xsl:variable>
		<xsl:variable name="fixed" as="element()"><n>4</n></xsl:variable>
		<xsl:variable name="twice" as="element()*" select="($fixed, $fixed)"/>
		<xsl:mode name="forward" streamable="yes"/>
		<xsl:template match="n" mode="forward"><n><xsl:value-of select="."/></n></xsl:template>
		<xsl:template name="start">
			<xsl:source-document streamable="yes" href="input.xml"><out>`
	const end = `</out></xsl:source-document></xsl:template></xsl:stylesheet>`
	const records = `<r><g><n>1</n></g><g mark="yes"><n>2</n><n>3</n></g><bad>invalid</bad></r>`

	for _, trial := range []struct {
		name, body, input, want, errCode string
	}{
		{"boolean leading node ignores atomic tail", `<xsl:value-of select="boolean((/r/g/n, $take))"/>`, records, "<out>true</out>", ""},
		{"boolean leading atomic raises a type error", `<xsl:value-of select="boolean(($take, /r/g/n))"/>`, records, "", "FORG0006"},
		{"not with absent nodes evaluates the atomic member", `<xsl:value-of select="not((/r/g[8], $take))"/>`, records, "<out>false</out>", ""},
		{"not preserves ancestor inspection", `<xsl:value-of select="r/g/n ! not(ancestor::g/@mark)"/>`, records, "<out>true false false</out>", ""},
		{"unordered preserves duplicates", `<xsl:value-of select="sum(unordered((/r/g/n, 1, 1)))"/>`, records, "<out>8</out>", ""},
		{"iterate keeps ancestor names after a window", `<xsl:iterate select="subsequence(r/g/n, 2, 2)"><xsl:sequence select="name(ancestor::*[1])"/></xsl:iterate>`, records, "<out>g g</out>", ""},
		{"iterate excludes nested matches", `<xsl:iterate select="outermost(.//n)"><xsl:value-of select="@id"/></xsl:iterate>`, `<r><n id="1"><n id="2"/></n><n id="3"/></r>`, "<out>13</out>", ""},
		{"inline fold atomizes records", `<xsl:value-of select="fold-left(/r/g/n, 5, function($sum, $n as xs:decimal){$sum+$n})"/>`, records, "<out>11</out>", ""},
		{"for-each-pair streams first population", `<xsl:value-of select="for-each-pair(/r/g/n, (4,5), f:digit#2)"/>`, records, "<out>14 25</out>", ""},
		{"fold-left atomizes records", `<xsl:value-of select="fold-left(/r/g/n, 4, f:digit#2)"/>`, records, "<out>4123</out>", ""},
		{"for-each atomizes records", `<xsl:value-of select="for-each(/r/g/n, function($x as xs:decimal){$x+1})"/>`, records, "<out>2 3 4</out>", ""},
		{"for-each-pair atomizes records", `<xsl:value-of select="for-each-pair((4,5), /r/g/n, f:digit#2)"/>`, records, "<out>41 52</out>", ""},
		{"fold-left respects order and seed", `<xsl:value-of select="fold-left(/r/g/n/number(), 4, f:digit#2)"/>`, records, "<out>4123</out>", ""},
		{"fold-left on empty input returns seed", `<xsl:value-of select="fold-left(/r/missing/number(), 4, f:digit#2)"/>`, records, "<out>4</out>", ""},
		{"absorbing function preserves ancestor attributes", `<xsl:value-of select="/r/g/n ! f:parent-mark(.)" separator="|"/>`, records, "<out>|yes|yes</out>", ""},
		{"absorbing function sees an empty population", `<xsl:value-of select="f:count-nodes(/r/missing)"/>`, records, "<out>0</out>", ""},
		{"conditional selection maps the chosen sequence", `<xsl:value-of select="if ($take) then /r/g[2]/* ! (.+1) else /r/bad ! (.+1)"/>`, records, "<out>3 4</out>", ""},
		{"conditional text predicate sees the whole sequence", `<xsl:value-of select="if ((/r/g[2]//text())[position() = 2]) then 10 else 20"/>`, records, "<out>10</out>", ""},
		{"attribute combines nested text in document order", `<xsl:attribute name="a" select="0, //text(), 4" separator="|"/>`, "<r>1<g>2</g>3</r>", `<out a="0|123|4"/>`, ""},
		{"snapshot window preserves attribute parents", `<xsl:for-each select="snapshot(subsequence(r/g/@mark, 1, 1))"><v p="{name(..)}" a="{.}"/></xsl:for-each>`, records, `<out><v p="g" a="yes"/></out>`, ""},
		{"snapshot document includes outer comments", `<xsl:sequence select="snapshot(.)"/>`, "<!--a--><r><n/></r><!--b-->", "<out><!--a--><r><n/></r><!--b--></out>", ""},
		{"general comparison has local sequence members", `<xsl:value-of select="(0, /r/g/n/number()) = (6, 3)"/>`, records, "<out>true</out>", ""},
		{"general comparison preserves operand direction", `<xsl:value-of select="5 &lt; (0, /r/g/n/number())"/>`, records, "<out>false</out>", ""},
		{"typed elements retain node names", `<xsl:value-of select="(/r/g/n treat as element(n)+) ! name()"/>`, records, "<out>n n n</out>", ""},
		{"deep equal preserves sequence order", `<xsl:value-of select="deep-equal((1,2,3), /r/g/n ! number(.))"/>`, records, "<out>true</out>", ""},
		{"literal result attribute uses projected values", `<v a="{/r/g/n}"/>`, records, `<out><v a="1 2 3"/></out>`, ""},
		{"document with typed value", `<xsl:document><xsl:value-of select="/r/g/n treat as element()+"/></xsl:document>`, records, "<out>1 2 3</out>", ""},
		{"catch typed select failure", `<xsl:try select="/r/g/n treat as element()"><xsl:catch errors="*" select="'caught'"/></xsl:try>`, records, "<out>caught</out>", ""},
		{"all descendants are elements", `<xsl:value-of select=".//node() instance of element()*"/>`, "<r><g/></r>", "<out>true</out>", ""},
		{"document comment participates in instance check", `<xsl:value-of select=".//node() instance of element()*"/>`, "<!--a--><r/>", "<out>false</out>", ""},
		{"instance mismatch drains input", `<xsl:value-of select=".//node() instance of element()*"/>`, "<r>text<n/></wrong>", "", "FODC0002"},
		{"subsequence after ancestor deduplication", `<xsl:value-of select="subsequence(/r/g/n/ancestor::*, 2, 2) ! name()"/>`, records, "<out>g g</out>", ""},
		{"apply templates to dynamic subsequence", `<xsl:apply-templates select="subsequence(/r/g/n, $fixed - 2, 1)" mode="forward"/>`, records, "<out><n>2</n></out>", ""},
		{"array members retain sequence boundaries", `<xsl:value-of select="[0, /r/g/n/data(), 4]?2" separator="|"/>`, records, "<out>1|2|3</out>", ""},
		{"array maps retain ancestor metadata", `<xsl:value-of select="[0, /r/g/n/ancestor::*/name()]?*" separator="|"/>`, records, "<out>0|r|g|g</out>", ""},
		{"computed element from text parent", `<xsl:for-each select="/r/g/n/text()"><xsl:element name="{name(..)}"><xsl:value-of select="."/></xsl:element></xsl:for-each>`, records, "<out><n>1</n><n>2</n><n>3</n></out>", ""},
		{"computed element with first text", `<xsl:element name="v"><xsl:sequence select="1, 2, head(//text())"/></xsl:element>`, "<r><g/><g><n>ok</n></g>later</r>", "<out><v>1 2ok</v></out>", ""},
		{"nested shallow copy", `<xsl:copy select="r"><xsl:copy select="g[1]"><xsl:copy select="n[1]"/></xsl:copy></xsl:copy>`, records, "<out><r><g><n/></g></r></out>", ""},
		{"copy second comment", `<xsl:copy select="r/comment()[2]"/>`, "<r><!--a--><g/><!--b--><!--c--></r>", "<out><!--b--></out>", ""},
		{"nonempty projected root loop", `<xsl:for-each select="r"><xsl:sequence select="data(@a)"/><xsl:on-non-empty>!</xsl:on-non-empty><xsl:sequence select="g/n"/></xsl:for-each>`, records, "<out>!<n>1</n><n>2</n><n>3</n></out>", ""},
		{"empty projected root loop", `<xsl:for-each select="r"><xsl:sequence select="data(@a)"/><xsl:on-non-empty>!</xsl:on-non-empty><xsl:sequence select="g/n"/></xsl:for-each>`, "<r><g/></r>", "<out/>", ""},
		{"sum skips invalid branch", `<xsl:value-of select="sum(if ($take) then /r/g/n else /r/bad)"/>`, records, "<out>6</out>", ""},
		{"count of empty branch", `<xsl:copy-of select="count(if ($take) then () else //n)"/>`, records, "<out>0</out>", ""},
		{"presence selects a grounded sequence", `<xsl:copy-of select="count(if (empty(//n)) then () else (1, 2))"/>`, records, "<out>2</out>", ""},
		{"position in filtered population", `<xsl:value-of select="if ($take) then (/r/g/n)[position() mod 2 = 0] else ()"/>`, records, "<out>2</out>", ""},
		{"selected loop arm", `<xsl:for-each select="if ($take) then /r/g/n else /r/bad"><n><xsl:value-of select="."/></n></xsl:for-each>`, records, "<out><n>1</n><n>2</n><n>3</n></out>", ""},
		{"selected mode arm", `<xsl:apply-templates select="if ($take) then /r/g/n else /r/bad" mode="forward"/>`, records, "<out><n>1</n><n>2</n><n>3</n></out>", ""},
		{"node-valued simple map", `<xsl:copy-of select="/r/g[1] ! (if ($take) then * else ())"/>`, records, "<out><n>1</n></out>", ""},
		{"general comparison of filtered records", `<xsl:sequence select="2 &lt; /r/g[@mark]/n"/>`, records, "<out>true</out>", ""},
		{"path predicate positions reset for each parent", `<xsl:value-of select="/r/g/n[position() = 2] = 3"/>`, records, "<out>true</out>", ""},
		{"general comparison of an empty path", `<xsl:copy-of select="/r/missing = (1, 2)"/>`, records, "<out>false</out>", ""},
		{"general comparison stops inside a descendant record", `<xsl:value-of select="//n = 'foobar'"/>`, "<r><n>foo<n>bar</n></n></r>", "<out>true</out>", ""},
		{"some over streamed string values", `<xsl:sequence select="some $v in /r/g/n/string() satisfies $v = '3' and position() = 1"/>`, records, "<out>true</out>", ""},
		{"every over streamed typed values", `<xsl:value-of select="every $v in //n/data() satisfies number($v) lt 3"/>`, records, "<out>false</out>", ""},
		{"every with an empty domain skips its test", `<xsl:value-of select="every $v in //absent/string() satisfies number($v) lt 3"/>`, records, "<out>true</out>", ""},
		{"some validates XML after a decisive result", `<xsl:value-of select="some $v in //n/string() satisfies $v = '1'"/>`, "<r><n>1</n></wrong>", "", "FODC0002"},
		{"comma preserves duplicate nodes", `<xsl:value-of select="(/r/g/n, $twice)"/>`, records, "<out>1 2 3 4 4</out>", ""},
		{"insert namespaced variable", `<xsl:value-of xmlns:v="urn:fn" select="insert-before(/r/g/n, 2, $v:fixed)"/>`, records, "<out>1 8 2 3</out>", ""},
		{"insert stream into namespaced variable", `<xsl:value-of select="insert-before($f:fixed, 1, /r/g/n)"/>`, records, "<out>1 2 3 8</out>", ""},
		{"insert between repeated nodes", `<xsl:value-of select="insert-before($twice, 2, /r/g/n)"/>`, records, "<out>4 1 2 3 4</out>", ""},
		{"insert between ancestor attributes after deduplication", `<xsl:value-of select="insert-before($twice, 2, //n/ancestor::*/data(@a))"/>`, `<r a="root"><g a="x"><n/><n/></g></r>`, "<out>4 root x 4</out>", ""},
		{"comma keeps stream first", `<xsl:value-of select="(/r/g/n, $fixed)"/>`, records, "<out>1 2 3 4</out>", ""},
		{"comma keeps variable first", `<xsl:value-of select="($fixed, /r/g/n)"/>`, records, "<out>4 1 2 3</out>", ""},
		{"insert before stream position", `<xsl:value-of select="insert-before(/r/g/n, 2, $fixed)"/>`, records, "<out>1 4 2 3</out>", ""},
		{"insert after short stream", `<xsl:value-of select="insert-before(/r/g/n, 9, $fixed)"/>`, records, "<out>1 2 3 4</out>", ""},
		{"insert before negative position", `<xsl:value-of select="insert-before(/r/g/n, -2, $fixed)"/>`, records, "<out>4 1 2 3</out>", ""},
		{"insert in empty stream", `<xsl:value-of select="insert-before(/r/absent, 2, $fixed)"/>`, records, "<out>4</out>", ""},
		{"insert empty stream", `<xsl:value-of select="insert-before($fixed, 1, /r/absent)"/>`, records, "<out>4</out>", ""},
		{"insert before text with combined positions", `<xsl:copy-of select="insert-before(/r/g//text(), 2, $fixed)[position() lt 4]"/>`, records, "<out>1<n>4</n>2</out>", ""},
		{"insert before shared ancestor names", `<xsl:copy-of select="insert-before(//n/ancestor::*, 2, $fixed) ! name()"/>`, records, "<out>r n g g</out>", ""},
		{"insert among atomized ancestor attributes", `<xsl:value-of select="insert-before(//n/ancestor::*/data(@a), 2, $fixed)" separator="|"/>`, `<r a="root"><g a="x"><n/><n/></g></r>`, "<out>root|4|x</out>", ""},
		{"insert in loop", `<xsl:for-each select="insert-before(/r/g/n, 3, $fixed)"><xsl:value-of select="position() || ."/></xsl:for-each>`, records, "<out>11223443</out>", ""},
		{"comma dispatches both operands", `<xsl:apply-templates select="($fixed, /r/g/n)" mode="forward"/>`, records, "<out><n>4</n><n>1</n><n>2</n><n>3</n></out>", ""},
		{"insert validates remaining XML", `<xsl:value-of select="insert-before(/r/n, 1, $fixed)"/>`, "<r><n>1</n></wrong>", "", "FODC0002"},
		{"set with independent variable sums each node once", `<xsl:value-of select="sum($fixed union /r/g/n)"/>`, records, "<out>10</out>", ""},
		{"set subtraction preserves equal values in different trees", `<xsl:value-of select="/r/n except $fixed"/>`, "<r><n>4</n></r>", "<out>4</out>", ""},
		{"set intersection with independent variable is empty", `<xsl:value-of select="/r/n intersect $fixed"/>`, "<r><n>4</n></r>", "<out/>", ""},
		{"text union deduplicates nested matches", `<xsl:value-of select="count(//g//text() union //n/text())"/>`, "<r><g>a<n>b</n>c<g>d</g></g><n>e</n></r>", "<out>5</out>", ""},
		{"text difference uses node identity", `<xsl:copy-of select="/r/g//text() except //n/text()"/>`, "<r><g>a<n>a</n>b</g></r>", "<out>ab</out>", ""},
		{"text intersection preserves position", `<xsl:copy-of select="(/r/g//text() intersect //n/text())[position() lt 3]"/>`, records, "<out>12</out>", ""},
		{"ancestor intersection recognizes shared shells", `<xsl:copy-of select="(/r/g[1]/n/ancestor::* intersect /r/g[2]/n/ancestor::*) ! name()"/>`, records, "<out>r</out>", ""},
		{"ancestor difference eliminates shared attribute", `<xsl:value-of select="//n/ancestor::*/@a except //m/ancestor::*/@a"/>`, `<r a="root"><g a="x"><n/><n/></g><g a="x"><m/></g></r>`, "<out>x</out>", ""},
		{"ancestor union follows opening tag order", `<xsl:copy-of select="(//n/ancestor::* union //m/ancestor::*) ! name()"/>`, "<r><g><n/><n/></g><h><m/></h></r>", "<out>r g h</out>", ""},
		{"loop uses combined position", `<xsl:for-each select="/r/g/n union /r/g[2]/n"><xsl:value-of select="position() || ."/></xsl:for-each>`, records, "<out>112233</out>", ""},
		{"templates receive set members", `<xsl:apply-templates select="(/r/g[2]/n except $fixed)" mode="forward"/>`, records, "<out><n>2</n><n>3</n></out>", ""},
		{"loop validates trailing XML", `<xsl:for-each select="/r/n union /r/m"><xsl:value-of select="."/></xsl:for-each>`, "<r><n>1</n></broken>", "", "FODC0002"},
		{"set mapped to children", `<xsl:copy-of select="(/r/g union $fixed)/n"/>`, records, "<out><n>1</n><n>2</n><n>3</n></out>", ""},
		{"set inside a map", `<xsl:copy-of select="/r/g[2] ! (n except n[1])"/>`, records, "<out><n>3</n></out>", ""},
		{"outermost loop compares ancestor attributes", `<xsl:for-each select="outermost(//n)"><v><xsl:value-of select="ancestor::*/@mark intersect ../@*"/></v></xsl:for-each>`, records, "<out><v/><v>yes</v><v>yes</v></out>", ""},
		{"union counts overlapping paths once", `<xsl:value-of select="count(//n union /r/g/n)"/>`, records, "<out>3</out>", ""},
		{"intersection counts shared input nodes", `<xsl:sequence select="count(//n intersect /r/g/n)"/>`, "<r><g><n><n/></n><n/></g></r>", "<out>2</out>", ""},
		{"except tests node membership rather than value", `<xsl:copy-of select="empty(//n except /r/g/n)"/>`, "<r><g><n>same</n></g><n>same</n></r>", "<out>false</out>", ""},
		{"set existence validates XML after a match", `<xsl:value-of select="exists(//n intersect /r/n)"/>`, "<r><n/><n/></wrong>", "", "FODC0002"},
		{"set copy keeps nested members in document order", `<xsl:copy-of select="/r/g union //n"/>`, "<r><n/><g><m><n/></m></g></r>", "<out><n/><g><m><n/></m></g><n/></out>", ""},
		{"set subtraction uses identity at equal string values", `<xsl:value-of select="sum(//n except /r/g/n)"/>`, "<r><n>2</n><g><n>2</n></g><n>3</n></r>", "<out>5</out>", ""},
		{"set union with copied records preserves node order", `<xsl:copy-of select="($fixed, $fixed) union copy-of(/r/n)"/>`, "<r><n>1</n><n>2</n></r>", "<out><n>4</n><n>1</n><n>2</n></out>", ""},
		{"set filter observes the size and order of both operands", `<xsl:copy-of select="($fixed union copy-of(/r/n))[last()]"/>`, "<r><n>1</n><n>2</n></r>", "<out><n>2</n></out>", ""},
		{"set simple map observes its complete focus", `<xsl:sequence select="(copy-of(/r/n) union $fixed) ! (number(.) + position() + last())"/>`, "<r><n>1</n><n>2</n></r>", "<out>5 7 10</out>", ""},
		{"set union with copied records deduplicates before sum", `<xsl:sequence select="sum(copy-of(//n) union ($fixed, $fixed))"/>`, "<r><n>1</n><n>2</n></r>", "<out>7</out>", ""},
		{"set intersection compares copied node identities", `<xsl:value-of select="exists(copy-of(//n) intersect $fixed)"/>`, "<r><n>4</n></r>", "<out>false</out>", ""},
		{"set difference validates node operands", `<xsl:copy-of select="copy-of(//n) except (42, $fixed)"/>`, "<r><n>1</n></r>", "", "XPTY0004"},
		{"data atomizes both sides of a set union", `<xsl:sequence select="data(/r/n union /r/m)"/>`, "<r><n>1</n><m>2</m></r>", "<out>1 2</out>", ""},
		{"raw set union counts detached nodes after deduplication", `<xsl:value-of select="count(($fixed, $fixed) union /r/n)"/>`, "<r><n>4</n><n>5</n></r>", "<out>3</out>", ""},
		{"raw difference subtracts without confusing equal values", `<xsl:value-of select="count(/r/n except $fixed)"/>`, "<r><n>4</n><n>5</n></r>", "<out>2</out>", ""},
		{"grounded left difference keeps unique members", `<xsl:value-of select="count(($fixed, $fixed) except /r/n)"/>`, records, "<out>1</out>", ""},
		{"raw intersection validates the grounded operand", `<xsl:value-of select="empty(//n intersect 7)"/>`, records, "", "XPTY0004"},
		{"computed element name uses a streamed count", `<xsl:element name="n{count(/r/g/n)}"><xsl:attribute name="a" select="'kept'"/></xsl:element>`, records, `<out><n3 a="kept"/></out>`, ""},
		{"computed attribute projects values with its separator", `<xsl:attribute name="a" select="/r/g/n" separator="-"/>`, records, `<out a="1-2-3"/>`, ""},
		{"computed attribute filters records before projecting child values", `<xsl:attribute name="a" select="./r/g[@mark]/n" separator="-"/>`, records, `<out a="2-3"/>`, ""},
		{"computed element namespace keeps a projected name", `<xsl:element name="{/r/name}" namespace="urn:test"/>`, "<r><name>p:result</name></r>", `<out><p:result xmlns:p="urn:test"/></out>`, ""},
		{"computed namespace uses stream contents", `<xsl:namespace name="p" select="/r/uri"/>`, "<r><uri>urn:test</uri></r>", `<out xmlns:p="urn:test"/>`, ""},
		{"constructed document contains a streamed subtree", `<xsl:document><xsl:copy-of select="/r/g[1]"/></xsl:document>`, records, "<out><g><n>1</n></g></out>", ""},
		{"computed PI name reads the source", `<xsl:processing-instruction name="{/r/name}" select="'ok'"/>`, "<r><name>test</name></r>", "<out><?test ok?></out>", ""},
		{"comment uses ordinary punctuation handling", `<xsl:comment select="/r/n"/>`, "<r><n>a--</n><n>b</n></r>", "<out><!--a- - b--></out>", ""},
		{"one document is constructed for each selected record", `<xsl:for-each select="/r/g/n"><xsl:document><xsl:copy-of select="."/></xsl:document></xsl:for-each>`, records, "<out><n>1</n><n>2</n><n>3</n></out>", ""},
		{"one document wraps the complete forward loop", `<xsl:document><xsl:for-each select="/r/g/n"><xsl:copy-of select="."/></xsl:for-each></xsl:document>`, records, "<out><n>1</n><n>2</n><n>3</n></out>", ""},
		{"computed element wraps an outermost forward loop", `<xsl:element name="items"><xsl:for-each select="outermost(//n)"><xsl:copy-of select="."/></xsl:for-each></xsl:element>`, "<r><n><n/></n><n/></r>", "<out><items><n><n/></n><n/></items></out>", ""},
		{"invalid tail takes precedence over loop error", `<xsl:for-each select="if ($take) then /r/n else ()"><xsl:value-of select="number(.) treat as xs:integer" xmlns:xs="http://www.w3.org/2001/XMLSchema"/></xsl:for-each>`, "<r><n>bad</n></wrong>", "", "FODC0002"},
		{"sequence inside constructor", `<xsl:sequence select="sum(if ($take) then /r/g/n else /r/bad)"/>`, records, "<out>6</out>", ""},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(trial.input)), nil
			})})

			for _, streamed := range []bool{false, true} {
				style := start + trial.body + end
				if !streamed {
					style = strings.ReplaceAll(style, `streamable="yes"`, `streamable="no"`)
				}

				sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
					BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
				})
				if err != nil {
					t.Fatal(err)
				}

				result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
					Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed,
				})
				if trial.errCode != "" {
					detail, ok := errors.AsType[*transform.Error](err)
					if !ok || detail.Code != trial.errCode {
						t.Errorf("streamed=%t returned %v, want %s", streamed, err, trial.errCode)
					}

					continue
				}

				if err != nil {
					t.Fatal(err)
				}

				output, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				if result.StreamedSourceDocument() != streamed || string(output.Primary) != trial.want {
					t.Errorf("streamed=%t output=%s, want streamed=%t output=%s",
						result.StreamedSourceDocument(), output.Primary, streamed, trial.want)
				}
			}
		})
	}
}

func TestXSLTStreamedComparisonStopsGroundingAfterMatch(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:source-document streamable="yes" href="input.xml">
				<xsl:value-of select="/r/n = 9"/>
			</xsl:source-document>
		</xsl:template></xsl:stylesheet>`

	for _, malformed := range []bool{false, true} {
		input := "<r><n>9</n><n>" + strings.Repeat("<ignored/>", 256) + "</n>"
		if malformed {
			input += "</wrong>"
		} else {
			input += "</r>"
		}

		e := engine(t, transform.Config{
			Limits: transform.Limits{MaxNodes: 64},
			Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(input)), nil
			}),
		})
		sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
			BaseURI: "https://example.test/style.xsl", CheckStreamability: true,
		})
		if err != nil {
			t.Fatal(err)
		}

		result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
			Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
		})
		if malformed {
			detail, ok := errors.AsType[*transform.Error](err)
			if !ok || detail.Code != "FODC0002" {
				t.Fatalf("malformed tail returned %v", err)
			}

			continue
		}

		if err != nil {
			t.Fatal(err)
		}

		output, err := result.Serialize(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		if !result.StreamedSourceDocument() || string(output.Primary) != "true" {
			t.Errorf("streamed=%t output=%s", result.StreamedSourceDocument(), output.Primary)
		}
	}
}

func TestXSLTStreamedConstructorsPreserveMalformedInputPriority(t *testing.T) {
	t.Parallel()

	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template match="v" mode="m"><xsl:processing-instruction name="{@name}" select="."/></xsl:template>
		<xsl:template name="start">
			<xsl:source-document streamable="yes" href="input.xml">`
	const end = `</xsl:source-document></xsl:template></xsl:stylesheet>`
	const apply = `<xsl:apply-templates select="/r/v" mode="m"/>`
	const choice = `<xsl:choose><xsl:when test="1 idiv 0"><yes/></xsl:when><xsl:otherwise><no/></xsl:otherwise></xsl:choose>`
	const caught = `<xsl:try>` + choice + `<xsl:catch><caught/></xsl:catch></xsl:try>`

	for _, trial := range []struct {
		name, input, body, code string
	}{
		{"choice error", "<r/>", choice, "FOAR0001"},
		{"caught choice error", "<r/>", caught, ""},
		{"malformed before choice", "<r></wrong>", caught, "FODC0002"},
		{"secondary output before malformed tail", "<r><n>one</n></wrong>", `<xsl:result-document href="urn:result"><out><xsl:copy-of select="r/n"/></out></xsl:result-document>`, "FODC0002"},
		{"direct application", "<r><v name='xml'>text</v><v></wrong>", apply, "FODC0002"},
		{"application in a computed wrapper", "<r><v name='xml'>text</v><v></wrong>", `<xsl:element name="out">` + apply + "</xsl:element>", "FODC0002"},
		{"valid input replays the constructor error", "<r><v name='xml'>text</v></r>", apply, "XTDE0890"},
		{"constructor error caught after completed parse", "<r><v name='xml'>text</v></r>", `<xsl:try>` + apply + `<xsl:catch><caught/></xsl:catch></xsl:try>`, ""},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(trial.input)), nil
			})})

			for _, streamed := range []bool{false, true} {
				style := start + trial.body + end
				if !streamed {
					style = strings.ReplaceAll(style, `streamable="yes"`, `streamable="no"`)
				}

				sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
					BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
				})
				if err != nil {
					t.Fatal(err)
				}

				result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
					Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed,
				})
				if trial.code == "" {
					if err != nil {
						t.Fatalf("streamed=%t returned %v", streamed, err)
					}

					data, err := result.Serialize(t.Context())
					if err != nil || !strings.Contains(string(data.Primary), "<caught/>") {
						t.Errorf("streamed=%t catch output %q, %v", streamed, data.Primary, err)
					}

					continue
				}

				detail, ok := errors.AsType[*transform.Error](err)
				if !ok || detail.Code != trial.code {
					t.Errorf("streamed=%t returned %v, want %s", streamed, err, trial.code)
				}
			}
		})
	}
}

func TestXSLTStreamedSetDoesNotAssumeCachedSourceIsDisjoint(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:variable name="fixed" select="doc('input.xml')/r/n"/>
		<xsl:template name="start">
			<xsl:source-document streamable="yes" href="input.xml">
				<xsl:value-of select="count(/r/n intersect $fixed)"/>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`

	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("<r><n/><n/></r>")), nil
	})})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
		BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	cfg := transform.XSLTContext{Template: transform.Name{Local: "start"}}
	result, err := sheet.Execute(t.Context(), nil, cfg)
	if err != nil {
		t.Fatal(err)
	}

	output, err := result.Serialize(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if result.StreamedSourceDocument() || string(output.Primary) != "2" {
		t.Fatalf("cached source must retain its node identity, got streamed=%t and %q", result.StreamedSourceDocument(), output.Primary)
	}

	cfg.RequireStreamedSourceDocuments = true
	if _, err := sheet.Execute(t.Context(), nil, cfg); !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
		t.Fatalf("requiring a stream with a shared cached source returned %v", err)
	}
}

func TestXSLTStreamedRawNodeProjectionPreservesInheritedBase(t *testing.T) {
	t.Parallel()

	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:param name="take" select="true()"/>
		<xsl:template name="start">
			<xsl:variable name="copied" as="element()*">
				<xsl:source-document streamable="yes" href="input.xml"><xsl:copy-of select="`
	const end = `"/></xsl:source-document>
			</xsl:variable><xsl:value-of select="base-uri($copied)"/>
		</xsl:template></xsl:stylesheet>`
	const input = `<r xml:base="outer/"><a xml:base="inner/"><v/></a></r>`

	for _, selection := range []string{"/r/a ! *", "if ($take) then /r/a/v else ()"} {
		t.Run(selection, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(input)), nil
			})})
			sheet, err := e.CompileXSLT(t.Context(), []byte(start+selection+end), transform.XSLTOptions{
				BaseURI: "https://example.test/style.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
				Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			output, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			if got := string(output.Primary); got != "https://example.test/outer/inner/" {
				t.Errorf("copied node base URI = %q", got)
			}
		})
	}
}

func TestXSLTStreamedConditionalCopyAndSimpleMap(t *testing.T) {
	t.Parallel()

	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:param name="skip" select="false()"/>
		<xsl:template name="start">
			<xsl:source-document streamable="yes" href="input.xml"><out>`
	const end = `</out></xsl:source-document></xsl:template></xsl:stylesheet>`

	for _, trial := range []struct {
		name, body, input, want string
		skip                    bool
	}{
		{
			name:  "copy retains inherited namespaces",
			body:  `<xsl:copy-of select="if ($skip) then () else copy-of(/r/item)"/>`,
			input: `<r xmlns:p="urn:record"><item p:name="one"/><item p:name="two"/></r>`,
			want:  `<out><item xmlns:p="urn:record" p:name="one"/><item xmlns:p="urn:record" p:name="two"/></out>`,
		},
		{
			name:  "copy is skipped in unselected branch",
			body:  `<xsl:copy-of select="if ($skip) then () else copy-of(/r/item)"/>`,
			input: `<r><item/></r>`, want: "<out/>", skip: true,
		},
		{
			name:  "map uses focus and position for each record",
			body:  `<xsl:value-of select="/r/item ! (if ($skip) then () else (position(), tokenize(., ' ')))"/>`,
			input: "<r><item>one two</item><other/><item>three</item></r>",
			want:  "<out>1 one two 2 three</out>",
		},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(trial.input)), nil
			})})
			options := transform.XSLTContext{
				Template:   transform.Name{Local: "start"},
				Parameters: transform.Bindings{{Local: "skip"}: transform.Values(transform.Boolean(trial.skip))},
			}
			for _, streamed := range []bool{false, true} {
				style := start + trial.body + end
				if !streamed {
					style = strings.ReplaceAll(style, `streamable="yes"`, `streamable="no"`)
				}

				sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
					BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
				})
				if err != nil {
					t.Fatal(err)
				}

				options.RequireStreamedSourceDocuments = streamed
				result, err := sheet.Execute(t.Context(), nil, options)
				if err != nil {
					t.Fatal(err)
				}

				output, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				if result.StreamedSourceDocument() != streamed || string(output.Primary) != trial.want {
					t.Errorf("streamed=%t output=%s, want streamed=%t output=%s",
						result.StreamedSourceDocument(), output.Primary, streamed, trial.want)
				}
			}
		})
	}
}

func TestXSLTStreamedProjectionAndFilteredCopy(t *testing.T) {
	t.Parallel()

	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">`
	const end = `</xsl:stylesheet>`
	const nested = `<root><item code="a">A<item code="b">B</item>C</item><item code="c">D</item></root>`
	for _, trial := range []struct {
		name, style, value, expected string
	}{
		{
			name:  "overlapping atomized selection",
			value: strings.Replace(nested, "<root>", `<root xml:base="http://[">`, 1), expected: "ABC B D",
			style: `<xsl:output method="text"/><xsl:template name="start">
				<xsl:source-document href="items.xml" streamable="yes">
					<xsl:sequence select="//item/Q{http://www.w3.org/2005/xpath-functions}data(.)"/>
				</xsl:source-document>
			</xsl:template>`,
		},
		{
			name: "overlapping copied selection with a parameter", value: nested, expected: "a!b!c!",
			style: `<xsl:output method="text"/><xsl:template match="/" name="start">
				<xsl:variable name="suffix" select="'!'"/>
				<xsl:source-document href="items.xml" streamable="yes">
					<xsl:apply-templates select="//item/copy-of(.)"><xsl:with-param name="suffix" select="$suffix"/></xsl:apply-templates>
				</xsl:source-document>
			</xsl:template>
			<xsl:template match="item"><xsl:param name="suffix"/><xsl:value-of select="concat(@code, $suffix)"/></xsl:template>`,
		},
		{
			name:     "predicate evaluated once per open ancestor",
			value:    `<root><group type="yes">` + strings.Repeat("<item/>", 1_000) + `</group><group type="no"><item/></group></root>`,
			expected: "1000",
			style: `<xsl:output method="text"/><xsl:template name="start">
				<xsl:variable name="types" select="(for $i in 1 to 100 return 'miss', 'yes')"/>
				<xsl:source-document href="items.xml" streamable="yes">
					<xsl:sequence select="count(root/group[@type=$types]/item)"/>
				</xsl:source-document>
			</xsl:template>`,
		},
		{
			name: "ancestor predicate preserves inherited xml:space",
			value: `<root xml:space="preserve">` + strings.Repeat(`<item><leaf>skip</leaf></item>`, 200) +
				`<item xml:id="  key  "><leaf><keep> </keep><strip xml:space="default"> </strip></leaf></item></root>`,
			expected: `<leaf><keep> </keep><strip xml:space="default"/></leaf>!`,
			style: `<xsl:output omit-xml-declaration="yes"/><xsl:strip-space elements="*"/><xsl:template name="start">
				<xsl:variable name="key" select="'key'"/>
				<xsl:source-document href="items.xml" streamable="yes">
					<xsl:copy-of select="root/item[@xml:id=$key]/leaf"/><xsl:text>!</xsl:text>
				</xsl:source-document>
			</xsl:template>`,
		},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			resolve := transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(trial.value)), nil
			})
			e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 128, MaxOperations: 20_000}, Resolver: resolve})
			sheet, err := e.CompileXSLT(t.Context(), []byte(start+trial.style+end), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			output, err := sheet.Transform(t.Context(), nil, transform.XSLTContext{
				Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if string(output.Primary) != trial.expected {
				t.Errorf("rendered result = %q, want %q", output.Primary, trial.expected)
			}
		})
	}
}

func TestXSLTStreamedConstructorCopiesSequenceContent(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="xs">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">%s</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	const item = `<row ok="yes"><value xmlns:p="urn:p" p:a="A">one</value><target>one</target></row>`
	input := `<root>` + item + strings.Repeat("<row><value>skip</value></row>", 256) + `</root>`
	for _, trial := range []struct {
		name, body, expected string
	}{
		{"relative child path", `<out><xsl:sequence select="./root/row[1]/value"/></out>`, `<out><value xmlns:p="urn:p" p:a="A">one</value></out>`},
		{"intermediate attribute predicate", `<xsl:element name="out"><xsl:sequence select="root/row[@ok='yes']/value"/></xsl:element>`, `<out><value xmlns:p="urn:p" p:a="A">one</value></out>`},
		{"intermediate positional predicate", `<out><xsl:sequence select="/root/row[position() eq 1]/value"/></out>`, `<out><value xmlns:p="urn:p" p:a="A">one</value></out>`},
		{"empty selection in document", `<xsl:document><out><xsl:sequence select="root/absent/value"/></out></xsl:document>`, `<out/>`},
		{"empty selection in where-populated", `<out><xsl:where-populated><inner><xsl:sequence select="root/absent/value"/></inner></xsl:where-populated></out>`, `<out/>`},
		{"empty conditional output inside a record", `<xsl:for-each select="/root/row[1]"><out>
			<xsl:where-populated><inner><xsl:sequence select="absent"/></inner></xsl:where-populated>
			<xsl:on-non-empty><extra/></xsl:on-non-empty><xsl:on-empty><empty/></xsl:on-empty>
		</out></xsl:for-each>`, `<out><empty/></out>`},
		{"nonempty conditional output inside a record", `<xsl:for-each select="/root/row[1]"><out>
			<xsl:where-populated><inner><xsl:sequence select="value"/></inner></xsl:where-populated>
			<xsl:on-non-empty><extra/></xsl:on-non-empty><xsl:on-empty><empty/></xsl:on-empty>
		</out></xsl:for-each>`, `<out><inner><value xmlns:p="urn:p" p:a="A">one</value></inner><extra/></out>`},
		{"loop over a mixed grounded population", `<xsl:for-each select="[copy-of(root/row[1]/value), 7]?*">
			<item at="{position()}" total="{last()}"><xsl:sequence select="."/></item>
		</xsl:for-each>`, `<item at="1" total="2"><value xmlns:p="urn:p" p:a="A">one</value></item><item at="2" total="2">7</item>`},
		{"attribute projection into a constructor", `<out><xsl:sequence select="/root/row[1]/@ok"/></out>`, `<out ok="yes"/>`},
		{"text loop", `<out><xsl:for-each select="/root/row/target/text()"><xsl:copy/></xsl:for-each></out>`, `<out>one</out>`},
		{"conditional text loop", `<out><xsl:for-each select="if (1) then /root/row/target/text() else ()"><xsl:copy/></xsl:for-each></out>`, `<out>one</out>`},
		{"head in a conditional loop", `<out><xsl:for-each select="if (1) then head(/root/row) else ()">
			<item at="{position()}"><xsl:copy-of select="target"/></item>
		</xsl:for-each></out>`, `<out><item at="1"><target>one</target></item></out>`},
		{"attribute loop with atomic copy", `<out><xsl:for-each select="/root/row[@ok='yes']/@ok"><xsl:copy select="data(.)"/></xsl:for-each></out>`, `<out>yes</out>`},
		{"caught type assertion rolls back output", `<out><xsl:try><wrong/>
			<xsl:value-of select="data(/root/row[1]/@ok) treat as xs:integer"/>
			<xsl:catch errors="*:XPDY0050"><recovered/></xsl:catch>
		</xsl:try></out>`, `<out><recovered/></out>`},
		{"grounded streamed variable", `<xsl:variable name="labels" select="data(/root/row/@ok)"/>
			<out count="{count($labels)}"><xsl:value-of select="string-join($labels, ',')"/></out>`, `<out count="1">yes</out>`},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			resolve := transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(input)), nil
			})
			e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 48}, Resolver: resolve})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.body)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
				Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			output, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !result.StreamedSourceDocument() || string(output.Primary) != trial.expected {
				t.Errorf("streamed=%t output=%s, want %s", result.StreamedSourceDocument(), output.Primary, trial.expected)
			}
		})
	}
}

func TestXSLTStreamedLoopPreservesConstructionBase(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:variable name="result" as="element()*">
				<xsl:source-document href="items.xml" streamable="yes">
					<xsl:for-each select="/root/row"><out><xsl:on-empty select="value"/></out></xsl:for-each>
				</xsl:source-document>
			</xsl:variable>
			<xsl:value-of select="$result/descendant-or-self::* ! base-uri(.)"/>
		</xsl:template>
	</xsl:stylesheet>`
	const base = "https://example.test/stylesheet.xsl"
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`<root xml:base="data/"><row><value/></row></root>`)), nil
	})})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{BaseURI: base, CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}

	result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
		Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	output, err := result.Serialize(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !result.StreamedSourceDocument() || string(output.Primary) != base+" "+base {
		t.Fatalf("streamed=%t output=%s", result.StreamedSourceDocument(), output.Primary)
	}
}

func TestXSLTStreamedConstructorComposesGroundedProjections(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:a="http://www.w3.org/2005/xpath-functions/array" xmlns:xs="http://www.w3.org/2001/XMLSchema"
		exclude-result-prefixes="a xs">
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes"><out><xsl:value-of select="%s"/></out></xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	input := `<root>` + strings.Repeat("<ignored/>", 256) + `<row>2</row><row>3</row></root>`
	for _, trial := range []struct{ expr, expected string }{
		{`('head', data(/root/row), 'tail')`, "head 2 3 tail"},
		{`a:size([data(/root/row), ()])`, "2"},
		{`[data(/root/row), 'tail']?*`, "2 3 tail"},
		{`[data(/root/row), 'tail']?*[last()]`, "tail"},
		{`[data(/root/row), 'tail']?* ! last()`, "3 3 3"},
		{`data(/root/row) ! last()`, "2 2"},
		{`sum((data(/root/row), 10))`, "15"},
		{`(/root/row/number()[. &gt; 2], 8)`, "3 8"},
		{`[(/root/row)/(number(.) * 2), 8]?*`, "4 6 8"},
		{`[sum(data(/root/row)),5]?*`, "5 5"},
		{`[count(/root/row),5]?*`, "2 5"},
		{`insert-before(data(/root/row/text()), 2, 'extra')`, "2 extra 3"},
		{`deep-equal(data(/root/row/text()) ! number(.), (2, 3))`, "true"},
		{`data(/root/row) instance of xs:untypedAtomic+`, "true"},
		{`/root/row instance of element(row)+`, "true"},
		{`/root/row instance of element(row)?`, "false"},
		{`/root/row instance of element(ignored)*`, "false"},
		{`/root/absent instance of empty-sequence()`, "true"},
		{`[/root/row instance of element(row)+, 'checked']?*`, "true checked"},
		{`head(data(/root/row)) cast as xs:integer`, "2"},
		{`data(/root/row) castable as xs:integer`, "false"},
		{`[(data(/root/row) ! position()),()]?1`, "1 2"},
	} {
		t.Run(trial.expr, func(t *testing.T) {
			t.Parallel()

			resolve := transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(input)), nil
			})
			e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 48}, Resolver: resolve})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.expr)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
				Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			output, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !result.StreamedSourceDocument() || string(output.Primary) != trial.expected {
				t.Errorf("streamed=%t output=%s, want %s", result.StreamedSourceDocument(), output.Primary, trial.expected)
			}
		})
	}
}

func TestXSLTStreamedExtrema(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes"><out><xsl:value-of select="%s"/></out></xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	input := `<root><row selected="yes"><n>-0</n></row><row selected="yes"><n>0</n></row>
		<row selected="yes"><n>-2.25</n><n>8.6</n></row>` + strings.Repeat("<row><n>90</n></row>", 256) +
		`<other>NaN</other><other>7</other><invalid>NaN</invalid><invalid>garbage</invalid>
		<badrow ok="yes"><n p="2">garbage</n></badrow><badrow ok="yes"><n p="0">9</n></badrow></root>`
	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 48}, Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(input)), nil
	})})
	for _, trial := range []struct{ expr, expected, code string }{
		{`max(/root/row/n)`, "90", ""},
		{`min(/root/row/none)`, "", ""},
		{`round(max(/root/row[@selected='yes']/n))`, "9", ""},
		{`min(/root/row[@selected='yes']/n)`, "-2.25", ""},
		{`max(/root/other)`, "NaN", ""},
		{`max(/root/invalid)`, "", "FORG0001"},
		{`max(/root/badrow[@ok='yes']/n[(1 idiv xs:integer(@p)) ge 0])`, "", "FOAR0001"},
	} {
		t.Run(trial.expr, func(t *testing.T) {
			t.Parallel()

			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.expr)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
				Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
			})
			if trial.code != "" {
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.code || !detail.StreamedSourceDocument() {
					t.Fatalf("streamed error = %v, want %s and a completed read", err, trial.code)
				}

				return
			}
			if err != nil {
				t.Fatal(err)
			}
			output, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !result.StreamedSourceDocument() || string(output.Primary) != trial.expected {
				t.Errorf("streamed=%t output=%s, want %s", result.StreamedSourceDocument(), output.Primary, trial.expected)
			}
		})
	}
}

func TestXSLTStreamedSelectionWindows(t *testing.T) {
	t.Parallel()

	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes"><out><xsl:value-of select="%s"/></out></xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	const prefix = `<root><n>8</n><n>3</n><n>12</n>`
	big := "<n>" + strings.Repeat("<a/>", 256) + "</n>"
	for _, trial := range []struct{ expr, input, expected, code string }{
		{`head(/root/n)`, prefix + strings.Repeat("<n>99</n>", 256) + "</root>", "8", ""},
		{`head(data(/root/n))`, prefix + strings.Repeat("<n>99</n>", 256) + "</root>", "8", ""},
		{`sum(head(/root/n))`, prefix + strings.Repeat("<n>99</n>", 256) + "</root>", "8", ""},
		{`subsequence(/root/n, 2, 2)`, prefix + strings.Repeat("<n>99</n>", 256) + "</root>", "3 12", ""},
		{`count(subsequence(/root/n, 2, 1))`, prefix + "</root>", "1", ""},
		{`tail(/root/n)`, prefix + "</root>", "3 12", ""},
		{`remove(/root/n, 2)`, prefix + "</root>", "8 12", ""},
		{`subsequence(/root/n, 2, 1)`, "<root>" + big + "<n>8</n></root>", "8", ""},
		{`tail(/root/n)`, "<root>" + big + "<n>8</n></root>", "8", ""},
		{`remove(/root/n, 2)`, "<root><n>8</n>" + big + "<n>3</n></root>", "8 3", ""},
		{`boolean(head(/root/n))`, prefix + "</root>", "true", ""},
		{`not(head(/root/none))`, prefix + "</root>", "true", ""},
		{`not(head(data(/root/n)))`, "<root><n>0</n></root>", "false", ""},
		{`count(/root/n[position() mod 2 = 1])`, prefix + "</root>", "2", ""},
		{`boolean(/root/n[@keep='yes'])`, "<root><n/><n keep=\"yes\"/></root>", "true", ""},
		{`head(/root/n)`, prefix + "<bad></root>", "", "FODC0002"},
	} {
		t.Run(trial.expr+trial.code, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 48}, Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(trial.input)), nil
			})})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(start, trial.expr)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
				Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
			})
			if trial.code != "" {
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.code || detail.StreamedSourceDocument() {
					t.Fatalf("streamed error = %v, want %s without a completed read", err, trial.code)
				}

				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !result.StreamedSourceDocument() || string(out.Primary) != trial.expected {
				t.Errorf("streamed=%t output=%s, want %s", result.StreamedSourceDocument(), out.Primary, trial.expected)
			}
		})
	}
}

func TestXSLTStreamedNonEmptySelections(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="xs">
		<xsl:output method="%s" omit-xml-declaration="yes"/>
		<xsl:param name="window-length" select="2"/>
		<xsl:mode name="selected" streamable="yes"/>
		<xsl:template match="n" mode="selected"><xsl:value-of select="position() || ':' || ."/></xsl:template>
		<xsl:mode name="parent" streamable="yes" on-no-match="deep-skip"/>
		<xsl:template match="chosen/*" mode="parent"><xsl:value-of select="position() || ':' || ."/></xsl:template>
		<xsl:template name="start"><xsl:param name="invalid-separator" select="function() { 1 }"/>
			<xsl:source-document href="items.xml" streamable="yes">%s</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	const rows = `<r><n>8</n><n>3</n></r>`
	const empty = `<r><x/></r>`
	const bindings = `<r xmlns:z="urn:z" xmlns:a="urn:a"><g xmlns:a="urn:inner"><n keep="yes"/><n/><n keep="yes"/></g><n keep="yes"/></r>`
	const xmlNamespace = "http://www.w3.org/XML/1998/namespace"
	const loop = `<xsl:for-each select="one-or-more(/r/n)"><xsl:value-of select="position() || ':' || ."/></xsl:for-each>`
	const apply = `<xsl:apply-templates select="one-or-more(/r/n)" mode="selected"/>`
	const families = `<r>
		<family><skip/><chosen><n>8</n><n>3</n></chosen><chosen><n>98</n></chosen></family>
		<family><chosen><n>5</n></chosen><chosen><n>99</n></chosen></family>
	</r>`
	const applyWithParent = `<xsl:apply-templates select="one-or-more(/r/family/chosen[1]/*)" mode="parent"/>`
	for _, trial := range []struct{ name, body, input, output, code string }{
		{"value", `<xsl:value-of select="one-or-more(/r/n)" separator="|"/>`, rows, "8|3", ""},
		{"copy", `<xsl:copy-of select="one-or-more(/r/n)"/>`, rows, "<out><n>8</n><n>3</n></out>", ""},
		{"map", `<xsl:value-of select="/r/n ! one-or-more(tokenize(., ' '))"/>`, `<r><n>8 3</n><n>4 2</n></r>`, "8 3 4 2", ""},
		{"map checks each record", `<xsl:value-of select="/r/n ! one-or-more(tokenize(., ' '))"/>`, `<r><n>8 3</n><n/></r>`, "", "FORG0004"},
		{"maps selected nodes", `<xsl:value-of select="one-or-more(/r/n) ! (.+1)"/>`, rows, "9 4", ""},
		{"map after intermediate position", `<xsl:value-of select="one-or-more(/r/family/chosen[1]/*) ! (.+1)"/>`, families, "9 4 6", ""},
		{"positions at three depths", `<xsl:value-of select="one-or-more(/r/family[1]/chosen[1]/n[2])"/>`, families, "3", ""},
		{"selected parent has no children", `<xsl:value-of select="one-or-more(/r/family/chosen[1]/n)"/>`, `<r><family><chosen/><chosen><n>9</n></chosen></family></r>`, "", "FORG0004"},
		{"filters selected nodes", `<xsl:value-of select="one-or-more(/r/n)[position() mod 2 = 0]"/>`, rows, "3", ""},
		{"filter drops all matches", `<xsl:value-of select="one-or-more(/r/n)[false()]"/>`, rows, "", ""},
		{"filter cannot hide a missing match", `<xsl:value-of select="one-or-more(/r/n)[false()]"/>`, empty, "", "FORG0004"},
		{"sum", `<xsl:value-of select="sum(one-or-more(/r/n))"/>`, rows, "11", ""},
		{"count nested matches", `<xsl:value-of select="count(one-or-more(//n))"/>`, `<r><n>` + strings.Repeat(`<n/>`, 128) + `</n></r>`, "129", ""},
		{"count text after an intermediate position", `<xsl:value-of select="count(one-or-more(/r/n[1]//text()))"/>`, `<r><n>a<!-- split -->b<i>c</i>d</n><n>ignored</n></r>`, "4", ""},
		{"global positions across text selections", `<xsl:copy-of select="one-or-more(/r/n//text())[position() lt 4]"/>`, `<r><n>a<i>b</i></n><n>c<i>d</i></n></r>`, "abc", ""},
		{"nested text in source order", `<xsl:value-of select="one-or-more(//n/text()) ! (.+1)"/>`, `<r><n>1<n>2</n>3</n><n>4</n></r>`, "2 3 4 5", ""},
		{"ancestors discovered out of order", `<xsl:value-of select="one-or-more(//n/ancestor::*[1]) ! name()"/>`, `<r><g><a><n/><n/></a><n/></g></r>`, "g a", ""},
		{"distinct ancestors with equal names", `<xsl:value-of select="//n/parent::* ! name()"/>`, `<r><g><n/></g><g><n/></g></r>`, "g g", ""},
		{"attributes ordered by owner and position", `<xsl:value-of select="one-or-more(//n/../@*)" separator="|"/>`, `<r><g z="first" b="same" a="same"><a k="last"><n/><n/></a><n/></g></r>`, "first|same|same|last", ""},
		{"head uses ancestor document order", `<xsl:value-of select="head(//n/../@*)"/>`, `<r><g a="first"><a b="last"><n/></a><n/></g></r>`, "first", ""},
		{"tail skips only the first distinct attribute", `<xsl:value-of select="tail(//n/../@*)" separator="|"/>`, `<r><g a="first" b="second"><n/><n/></g><g a="third"><n/></g></r>`, "second|third", ""},
		{"remove uses sorted distinct positions", `<xsl:value-of select="remove(//n/../@*, 2)" separator="|"/>`, `<r><g a="first" b="second"><a c="third"><n/><n/></a><n/></g></r>`, "first|third", ""},
		{"subsequence with a variable length", `<xsl:value-of select="subsequence(//n/../@*, 2, $window-length)" separator="|"/>`, `<r><g a="first" b="second"><a c="third"><n/><n/></a><n/></g></r>`, "second|third", ""},
		{"subsequence can count distinct ancestors", `<xsl:value-of select="count(subsequence(//n/ancestor::*, 2, 1))"/>`, `<r><g><a><n/><n/></a><n/></g></r>`, "1", ""},
		{"ancestor window preserves empty operand error", `<xsl:value-of select="tail(one-or-more(//n/../@missing))"/>`, rows, "", "FORG0004"},
		{"self and nested descendants", `<xsl:value-of select="one-or-more(//n/ancestor-or-self::*/@a)" separator="|"/>`, `<r a="root"><n a="outer"><n a="inner"/></n></r>`, "root|outer|inner", ""},
		{"expanded-name ancestor and attribute tests", `<xsl:value-of select="one-or-more(//n/ancestor::Q{urn:owner}g/@Q{urn:attr}a)" separator="|"/>`, `<r xmlns:p="urn:owner" xmlns:q="urn:attr"><p:g q:a="outer"><g q:a="ignored"><p:g xmlns:s="urn:attr" s:a="inner"><n/><n/></p:g></g></p:g></r>`, "outer|inner", ""},
		{"count distinct ancestor nodes", `<xsl:value-of select="count(one-or-more(//n/ancestor::*))"/>`, `<r><g><a><n/><n/></a><n/></g></r>`, "3", ""},
		{"ancestor namespace order and identity", `<xsl:value-of select="/r/g/n/ancestor::*/namespace::*" separator="|"/>`, bindings, xmlNamespace + "|urn:a|urn:z|" + xmlNamespace + "|urn:inner|urn:z", ""},
		{"standalone namespace axis", `<xsl:value-of select="/r/namespace::*" separator="|"/>`, bindings, xmlNamespace + "|urn:a|urn:z", ""},
		{"default namespace has no node name", `<xsl:value-of select="/*/namespace::* ! node-name()"/>`, `<r xmlns="urn:d" xmlns:p="urn:p"/>`, "xml p", ""},
		{"namespace owners are distinct", `<xsl:value-of select="count(/r/g/n/ancestor::*/namespace::z)"/>`, bindings, "2", ""},
		{"count for every filtered anchor", `<xsl:value-of select="/r/g/n[@keep] ! count(ancestor-or-self::*/namespace::*)"/>`, bindings, "9 9", ""},
		{"existence for every filtered anchor", `<xsl:value-of select="/r/g/n[@keep] ! exists(ancestor-or-self::*/@keep)"/>`, bindings, "true true", ""},
		{"empty namespace test for every anchor", `<xsl:value-of select="//* ! empty(namespace::p)"/>`, `<r><g xmlns:p="urn:p"><n/></g><n/></r>`, "true false false true", ""},
		{"namespace URI predicate for each anchor", `<xsl:value-of select="/r/g/n[@keep] ! exists(namespace::*[. = 'urn:inner'])"/>`, bindings, "true true", ""},
		{"reverse predicate has its own last position", `<xsl:value-of select="//* ! count(ancestor-or-self::node()[last()])"/>`, `<r><n><n/></n><n/></r>`, "1 1 1 1", ""},
		{"nonempty inspected population uses the filter", `<xsl:value-of select="one-or-more(/r/g/n[@keep]) ! count(namespace::*)"/>`, bindings, "3 3", ""},
		{"empty inspected population uses the filter", `<xsl:value-of select="one-or-more(/r/g/n[@missing]) ! count(namespace::*)"/>`, bindings, "", "FORG0004"},
		{"namespace step as the anchor predicate", `<xsl:value-of select="/r/g/n[namespace::a] ! count(namespace::*)"/>`, bindings, "3 3 3", ""},
		{"filtered overlapping descendants", `<xsl:value-of select="//n[@keep] ! count(ancestor-or-self::*)"/>`, `<r><n keep="yes"><n/><n keep="yes"/></n><n keep="yes"/></r>`, "2 3 2", ""},
		{"late selection error precedes first inspection error", `<xsl:value-of select="/r/n[xs:integer(@keep) gt 0] ! count(namespace::*[1 idiv 0 eq 1])"/>`, `<r><n keep="1"/><n keep="bad"/></r>`, "", "FORG0001"},
		{"filtered nonempty selection retains inspection error", `<xsl:value-of select="one-or-more(/r/n[@keep]) ! count(namespace::*[1 idiv 0 eq 1])"/>`, `<r><n keep="yes"/></r>`, "", "FOAR0001"},
		{"malformed XML precedes deferred inspection error", `<xsl:value-of select="/r/n[@keep] ! count(namespace::*[1 idiv 0 eq 1])"/>`, `<r><n keep="yes"/><broken></r>`, "", "FODC0002"},
		{"count nested descendant anchors", `<xsl:value-of select="//* ! count(ancestor-or-self::*)"/>`, `<r><n><n/></n><n/></r>`, "1 2 3 2", ""},
		{"namespace undeclaration per anchor", `<xsl:value-of select="//* ! count(namespace::*)"/>`, `<r xmlns="urn:d" xmlns:p="urn:p"><g xmlns=""><n/></g></r>`, "3 2 2", ""},
		{"anchor inspection leaves subtree ungrounded", `<xsl:value-of select="/r/n[@keep] ! count(ancestor-or-self::*/namespace::*)"/>`, `<r xmlns:p="urn:p"><n keep="yes">` + strings.Repeat(`<x/>`, 128) + `</n></r>`, "4", ""},
		{"malformed input after namespace inspection", `<xsl:value-of select="//* ! exists(namespace::*)"/>`, `<r><n/><broken></r>`, "", "FODC0002"},
		{"missing ancestor attributes", `<xsl:value-of select="one-or-more(//n/../@missing)"/>`, rows, "", "FORG0004"},
		{"root has no element ancestor", `<xsl:value-of select="one-or-more(/r/ancestor::*) ! name()"/>`, rows, "", "FORG0004"},
		{"malformed input before ancestor cardinality error", `<xsl:value-of select="one-or-more(//n/../@missing)"/>`, `<r><n/><broken></r>`, "", "FODC0002"},
		{"ancestor metadata without grounding anchor contents", `<xsl:value-of select="one-or-more(/r/n/ancestor::*/@a)"/>`, `<r a="available"><n>` + strings.Repeat(`<x/>`, 128) + `</n></r>`, "available", ""},
		{"overlapping parents do not duplicate text", `<xsl:value-of select="count(one-or-more(//n//text()))"/>`, `<r><n>1<n>2</n>3</n><n>4</n></r>`, "4", ""},
		{"empty descendant text", `<xsl:value-of select="count(one-or-more(/r/n//text()))"/>`, `<r><n><i/></n></r>`, "", "FORG0004"},
		{"filter cannot hide missing text", `<xsl:copy-of select="one-or-more(/r/n/text())[false()]"/>`, `<r><n/></r>`, "", "FORG0004"},
		{"empty value", `<xsl:value-of select="one-or-more(/r/n)"/>`, empty, "", "FORG0004"},
		{"empty sum", `<xsl:value-of select="sum(one-or-more(/r/n))"/>`, empty, "", "FORG0004"},
		{"empty count", `<xsl:value-of select="count(one-or-more(/r/n))"/>`, empty, "", "FORG0004"},
		{"loop focus", loop, rows, "1:82:3", ""},
		{"empty loop", loop, empty, "", "FORG0004"},
		{"conditional loop", `<xsl:for-each select="if (1) then one-or-more(/r/n) else ()"><xsl:value-of select="."/></xsl:for-each>`, empty, "", "FORG0004"},
		{"local child selection", `<xsl:for-each select="/r[1]"><xsl:copy-of select="one-or-more(*)"/></xsl:for-each>`, rows, "83", ""},
		{"apply focus", apply, rows, "1:82:3", ""},
		{"template parent pattern", applyWithParent, families, "1:82:33:5", ""},
		{"direct template parent pattern", applyWithParent, families, "1:82:33:5", ""},
		{"conditional template parent pattern", `<xsl:apply-templates select="if (1) then one-or-more(/r/family/chosen[1]/*) else ()" mode="parent"/>`, families, "1:82:33:5", ""},
		{"empty apply", apply, empty, "", "FORG0004"},
		{"conditional apply", `<xsl:apply-templates select="if (1) then one-or-more(/r/n) else ()" mode="selected"/>`, empty, "", "FORG0004"},
		{"malformed input before empty apply", apply, `<r><x></r>`, "", "FODC0002"},
		{"direct apply", apply, rows, "1:82:3", ""},
		{"direct empty apply", apply, empty, "", "FORG0004"},
		{"separator error before cardinality", `<xsl:value-of select="one-or-more(/r/n)" separator="{$invalid-separator}"/>`, empty, "", "FOTY0013"},
		{"ordinary aggregate still evaluates separator", `<xsl:value-of select="count(/r/n)" separator="{$invalid-separator}"/>`, rows, "", "FOTY0013"},
		{"caught", `<xsl:try><xsl:copy-of select="one-or-more(/r/n)"/><xsl:catch errors="*:FORG0004" select="'caught'"/></xsl:try>`, empty, "caught", ""},
		{"malformed input before empty error", `<xsl:value-of select="count(one-or-more(/r/n))"/>`, `<r><x></r>`, "", "FODC0002"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 48}, Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(trial.input)), nil
			})})
			method := "text"
			if trial.name == "copy" {
				method = "xml"
			}

			body := trial.body
			if !strings.HasPrefix(trial.name, "direct ") {
				body = "<out>" + body + "</out>"
			}

			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, method, body)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
				Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
			})
			if trial.code != "" {
				detail, ok := errors.AsType[*transform.Error](err)
				if !ok || detail.Code != trial.code || detail.StreamedSourceDocument() != (trial.code != "FODC0002") {
					t.Fatalf("streamed error = %v, want %s and matching read evidence", err, trial.code)
				}

				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !result.StreamedSourceDocument() || string(out.Primary) != trial.output {
				t.Errorf("streamed=%t output=%s, want %s", result.StreamedSourceDocument(), out.Primary, trial.output)
			}
		})
	}
}

func TestXSLTStreamedNonEmptySelectionKeepsSourceParseErrorOutsideBody(t *testing.T) {
	t.Parallel()

	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:mode name="selected" streamable="yes"/>
		<xsl:template match="n" mode="selected"><xsl:value-of select="."/></xsl:template>
		<xsl:mode name="side-effect" streamable="yes"/>
		<xsl:template match="r/n" mode="side-effect">
			<xsl:for-each-group select="item" group-adjacent="name()">
				<xsl:result-document href="other.xml"><leak/></xsl:result-document>
			</xsl:for-each-group>
		</xsl:template>
		<xsl:mode name="positioned-side-effect" streamable="yes"/>
		<xsl:template match="n" mode="positioned-side-effect">
			<xsl:for-each-group select="item" group-adjacent="name()">
				<xsl:result-document href="other.xml"><leak/></xsl:result-document>
			</xsl:for-each-group>
		</xsl:template>
		<xsl:template name="start">%s</xsl:template>
	</xsl:stylesheet>`
	const source = `<xsl:source-document href="items.xml" streamable="yes">%s</xsl:source-document>`
	const apply = `<xsl:apply-templates mode="selected" select="one-or-more(/r/n)"/>`
	const outermost = `<xsl:apply-templates mode="selected" select="outermost(//n)"/>`
	const conditionalOutermost = `<xsl:apply-templates mode="selected" select="if (true()) then outermost(//n) else /r/n"/>`
	const loop = `<xsl:for-each select="one-or-more(/r/n)"><xsl:value-of select="."/></xsl:for-each>`
	const catchParseError = `<xsl:try rollback-output="no">%s<xsl:catch errors="*:FODC0002" select="'caught'"/></xsl:try>`
	const catchInside = `<xsl:try>%s<xsl:catch errors="*" select="'wrong catch'"/></xsl:try>`
	const catchParent = `<xsl:try>%s<xsl:catch errors="*:FODC0002" select="'caught'"/></xsl:try>`
	const parentApply = `<xsl:apply-templates mode="side-effect" select="one-or-more(/r/n)"/>`
	const positionedApply = `<xsl:apply-templates mode="positioned-side-effect" select="one-or-more(/r/w[1]/n)"/>`
	const malformed = `<r><n><item>1</item></n><broken></r>`
	for _, trial := range []struct {
		name, body, input string
		outermost         bool
	}{
		{"direct application", fmt.Sprintf(catchParseError, fmt.Sprintf(source, apply)), malformed, false},
		{"outermost application", fmt.Sprintf(catchParseError, fmt.Sprintf(source, outermost)), malformed, true},
		{"outermost application in literal constructor", fmt.Sprintf(catchParseError, fmt.Sprintf(source, "<out>"+outermost+"</out>")), malformed, true},
		{"conditional outermost application", fmt.Sprintf(catchParseError, fmt.Sprintf(source, conditionalOutermost)), malformed, true},
		{"loop", fmt.Sprintf(catchParseError, fmt.Sprintf(source, loop)), malformed, false},
		{"catch inside source", fmt.Sprintf(catchParseError, fmt.Sprintf(source, fmt.Sprintf(catchInside, loop))), malformed, false},
		{"secondary result from parent match", fmt.Sprintf(catchParent, fmt.Sprintf(source, parentApply)), malformed, false},
		{"secondary result after intermediate position", fmt.Sprintf(catchParent, fmt.Sprintf(source, positionedApply)), `<r><w><n><item>1</item></n></w><broken></r>`, false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(trial.input)), nil
			})})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(start, trial.body)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			opt := transform.XSLTContext{Template: transform.Name{Local: "start"}}
			result, err := sheet.Execute(t.Context(), nil, opt)
			if err != nil {
				t.Fatal(err)
			}

			out, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			if string(out.Primary) != "caught" || len(out.Secondary) != 0 {
				t.Errorf("primary output = %q, secondary outputs = %d, want caught and no secondary outputs", out.Primary, len(out.Secondary))
			}

			if trial.outermost {
				opt.RequireStreamedSourceDocuments = true
				if _, err := sheet.Execute(t.Context(), nil, opt); !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
					t.Fatalf("guarded execution returned %v, want ErrSourceStreamingUnavailable", err)
				}
			}
		})
	}
}

func TestXSLTStreamedProjectionReadsAncestorMetadata(t *testing.T) {
	t.Parallel()

	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes"><out><xsl:value-of select="%s"/></out></xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	input := `<root xml:base="ancestor/" code="root"><group xml:base="inner/" code="group">` +
		strings.Repeat("<ignored/>", 256) + `<row/></group></root>`
	for _, trial := range []struct{ expr, expected string }{
		{`/root/group/row ! name(..)`, "group"},
		{`/root/group/row/base-uri(..)`, "https://example.test/ancestor/inner/"},
		{`/root/group/row ! string-join(ancestor::* ! name(), '/')`, "root/group"},
		{`/root/group/row ! string-join(data(ancestor::*/@code), '/')`, "root/group"},
	} {
		t.Run(trial.expr, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 48}, Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(input)), nil
			})})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(start, trial.expr)), transform.XSLTOptions{
				BaseURI: "https://example.test/style.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
				Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			out, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !result.StreamedSourceDocument() || string(out.Primary) != trial.expected {
				t.Errorf("streamed=%t output=%s, want %s", result.StreamedSourceDocument(), out.Primary, trial.expected)
			}
		})
	}
}

func TestXSLTStreamedGuardedConstructor(t *testing.T) {
	t.Parallel()

	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes"><out>
				<xsl:if test="true()"><xsl:text>start</xsl:text></xsl:if>
				<xsl:if test="%s">%s</xsl:if>
				<xsl:text>end</xsl:text>
			</out></xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	const invalid = "<root><row>bad</row></root>"
	const malformed = "<root><row>bad</root>"
	const projectedValue = `<xsl:value-of select="/root/row/xs:integer(.)"/>`
	const countedName = `<xsl:element name="count-{count(/root/row)}"><xsl:text>counted</xsl:text></xsl:element>`
	for _, trial := range []struct{ name, test, body, input, expected, code string }{
		{"skipped projection", "false()", projectedValue, invalid, "startend", ""},
		{"selected projection", "true()", projectedValue, "<root><row>7</row></root>", "start7end", ""},
		{"projection error", "true()", projectedValue, invalid, "", "FORG0001"},
		{"malformed skipped input", "false()", projectedValue, malformed, "", "FODC0002"},
		{"malformed input before guard error", "1 idiv 0", projectedValue, malformed, "", "FODC0002"},
		{"guard error", "1 idiv 0", projectedValue, invalid, "", "FOAR0001"},
		{"selected aggregate", "true()", countedName, invalid, "startcountedend", ""},
		{"skipped aggregate", "false()", countedName, invalid, "startend", ""},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 48}, Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(trial.input)), nil
			})})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(start, trial.test, trial.body)), transform.XSLTOptions{
				BaseURI: "https://example.test/style.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
				Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
			})
			if trial.code != "" {
				detail, ok := errors.AsType[*transform.Error](err)
				if !ok || detail.Code != trial.code || detail.StreamedSourceDocument() != (trial.code != "FODC0002") {
					t.Fatalf("streamed error = %v, want %s and matching read evidence", err, trial.code)
				}

				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !result.StreamedSourceDocument() || string(out.Primary) != trial.expected {
				t.Errorf("streamed=%t output=%s, want %s", result.StreamedSourceDocument(), out.Primary, trial.expected)
			}
		})
	}
}

func TestXSLTStreamedProjectionPreservesCallerFocus(t *testing.T) {
	t.Parallel()

	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:template match="row" mode="render"><xsl:param name="p"/><xsl:value-of select="$p"/></xsl:template>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes"><out>%s</out></xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`<root><row>3</row><row>2</row></root>`)), nil
	})})
	for _, trial := range []struct{ name, body, expected string }{
		{"sort options", `<xsl:for-each select="data(/root/row)">
			<xsl:sort select="number(.)" data-type="number" order="{if (count(/root/row) = 2) then 'ascending' else 'descending'}"/>
			<xsl:value-of select="."/>
		</xsl:for-each>`, "23"},
		{"template arguments", `<xsl:apply-templates select="copy-of(/root/row)" mode="render">
			<xsl:with-param name="p" select="count(/root/row)"/>
		</xsl:apply-templates>`, "22"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(start, trial.body)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl",
			})
			if err != nil {
				t.Fatal(err)
			}

			invocation := transform.XSLTContext{Template: transform.Name{Local: "start"}}
			result, err := sheet.Transform(t.Context(), nil, invocation)
			if err != nil {
				t.Fatal(err)
			}
			if string(result.Primary) != trial.expected {
				t.Fatalf("ordinary result = %q, want %q", result.Primary, trial.expected)
			}

			invocation.RequireStreamedSourceDocuments = true
			if _, err := sheet.Execute(t.Context(), nil, invocation); !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
				t.Fatalf("guarded execution returned %v, want ErrSourceStreamingUnavailable", err)
			}
		})
	}
}

func TestXSLTStreamedConstructorMakesNumericComparisonInOrdinaryMode(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:template name="start">
			<xsl:variable name="v" select="1"/>
			<xsl:source-document href="items.xml" streamable="yes"><result n="{count(/r/i[@n=$v])}"/></xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	resolve := transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`<r><i n="01"/><i n="2"/></r>`)), nil
	})
	e := engine(t, transform.Config{Resolver: resolve})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{BaseURI: "https://example.test/stylesheet.xsl"})
	if err != nil {
		t.Fatal(err)
	}

	opt := transform.XSLTContext{Template: transform.Name{Local: "start"}}
	output, err := sheet.Transform(t.Context(), nil, opt)
	if err != nil {
		t.Fatal(err)
	}
	if string(output.Primary) != `<result n="1"/>` {
		t.Errorf("rendered result = %q, want one numeric match", output.Primary)
	}

	opt.RequireStreamedSourceDocuments = true
	if _, err := sheet.Transform(t.Context(), nil, opt); !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
		t.Errorf("guarded execution = %v, want unsupported streaming", err)
	}
}

func TestXSLTStreamedConstructorKeepsEscapingAttributeOwnerInOrdinaryMode(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes"><xsl:for-each select="/r/item">
				<xsl:variable name="v" select="@id"/>
				<xsl:source-document href="target.xml" streamable="yes">
					<xsl:apply-templates select="/s/i/copy-of(.)"><xsl:with-param name="saved" select="$v"/></xsl:apply-templates>
				</xsl:source-document>
			</xsl:for-each></xsl:source-document>
		</xsl:template>
		<xsl:template match="i"><xsl:param name="saved"/><xsl:value-of select="count($saved/../child)"/></xsl:template>
	</xsl:stylesheet>`
	resolve := transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
		if strings.HasSuffix(uri, "/items.xml") {
			return io.NopCloser(strings.NewReader(`<r><item id="abc"><child/></item></r>`)), nil
		}

		return io.NopCloser(strings.NewReader(`<s><i/></s>`)), nil
	})
	e := engine(t, transform.Config{Resolver: resolve})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{BaseURI: "https://example.test/stylesheet.xsl"})
	if err != nil {
		t.Fatal(err)
	}

	output, err := sheet.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
	if err != nil {
		t.Fatal(err)
	}
	if string(output.Primary) != "1" {
		t.Errorf("rendered result = %q, want one child of the attribute's owner", output.Primary)
	}
}

func TestXSLTStreamedTemplateAncestorMetadata(t *testing.T) {
	t.Parallel()

	const uri = "https://example.test/items.xml"
	const source = `<?before-root test?><r version="outer" xml:lang="EN-us"><g version="inner"><n/></g><g version="clear" xml:lang=""><n/></g></r>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:mode streamable="yes"/>
		<xsl:param name="read-attributes" select="true()"/>
		<xsl:template match="r">
			<xsl:value-of select="lang('en', .)"/><xsl:text>:</xsl:text>
			<xsl:for-each select="ancestor-or-self::node()">
				<xsl:value-of select="name()"/>
				<xsl:if test="position() != last()"><xsl:text>/</xsl:text></xsl:if>
			</xsl:for-each>
			<xsl:apply-templates/>
		</xsl:template>
		<xsl:template match="n">
			<xsl:text>|</xsl:text>
			<xsl:for-each select="ancestor::*">
				<xsl:value-of select="name()"/>
				<xsl:if test="$read-attributes">
					<xsl:for-each select="@version"><xsl:value-of select="concat('=', .)"/></xsl:for-each>
				</xsl:if>
				<xsl:if test="position() != last()"><xsl:text>/</xsl:text></xsl:if>
			</xsl:for-each>
			<xsl:text>:</xsl:text><xsl:value-of select="lang('en')"/>
		</xsl:template>
	</xsl:stylesheet>`
	const expected = "true:/r|r=outer/g=inner:true|r=outer/g=clear:false"
	e := engine(t, transform.Config{})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}

	result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(source), uri, transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}

	output, err := result.Serialize(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if string(output.Primary) != expected {
		t.Fatalf("streamed result = %q, want %q", output.Primary, expected)
	}
}

func TestXSLTStreamedTryPreservesPrincipalInputErrors(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:mode streamable="yes" on-no-match="shallow-copy"/>
		<xsl:template match="/">
			<xsl:try><xsl:apply-templates/><xsl:catch/></xsl:try>
		</xsl:template>
	</xsl:stylesheet>`
	e := engine(t, transform.Config{})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if _, err = sheet.ExecuteStream(t.Context(), strings.NewReader("<r><n/></r>"), "urn:input", transform.XSLTContext{}); err != nil {
		t.Fatalf("valid input: %v", err)
	}
	_, err = sheet.ExecuteStream(t.Context(), strings.NewReader("<r><n/></wrong>"), "", transform.XSLTContext{})
	if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "FODC0002" {
		t.Fatalf("malformed principal input returned %v, want FODC0002", err)
	}
}

func TestXSLTStreamedTemplateRejectsUnavailableAncestorContent(t *testing.T) {
	t.Parallel()

	const uri = "https://example.test/items.xml"
	const source = `<?before-root test?><r xml:lang="content">content<n/></r>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:mode streamable="yes"/>
		%s
	</xsl:stylesheet>`
	e := engine(t, transform.Config{})
	for _, trial := range []struct{ name, rule, expected, code string }{
		{"ancestor string value", `<xsl:template match="n"><xsl:for-each select="ancestor::*">
			<xsl:value-of select="."/></xsl:for-each></xsl:template>`, "contentcontent", "XTSE3430"},
		{"selection tests absent document element", `<xsl:template match="processing-instruction()">
			<xsl:for-each select="ancestor::document-node(element(r))"><xsl:text>found</xsl:text></xsl:for-each>
		</xsl:template>`, "foundcontent", ""},
		{"body tests absent document element", `<xsl:template match="processing-instruction()">
			<xsl:for-each select="ancestor::node()"><xsl:value-of select="exists(self::document-node(element(r)))"/></xsl:for-each>
		</xsl:template>`, "truecontent", ""},
		{"template pattern tests absent document element", `<xsl:template match="document-node(element(r))">
			<xsl:for-each select="ancestor-or-self::node()"><xsl:text>found</xsl:text></xsl:for-each>
		</xsl:template>`, "found", ""},
		{"language argument needs envelope content", `<xsl:template match="r">
			<xsl:value-of select="lang(string(.))"/>
		</xsl:template>`, "true", ""},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.rule)), transform.XSLTOptions{})
			if err != nil {
				t.Fatal(err)
			}

			opt := transform.XSLTContext{}
			_, err = sheet.ExecuteStream(t.Context(), strings.NewReader(source), uri, opt)
			if trial.code != "" {
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.code {
					t.Fatalf("streamed execution returned %v, want %s", err, trial.code)
				}
			} else if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
				t.Fatalf("streamed execution returned %v, want ErrSourceStreamingUnavailable", err)
			}

			doc, err := e.Parse(t.Context(), []byte(source))
			if err != nil {
				t.Fatal(err)
			}

			result, err := sheet.Execute(t.Context(), doc, opt)
			if err != nil {
				t.Fatal(err)
			}

			output, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			if string(output.Primary) != trial.expected {
				t.Errorf("fallback result = %q, want %q", output.Primary, trial.expected)
			}
		})
	}
}

func TestXSLTStreamedTextDispatchChangesMode(t *testing.T) {
	t.Parallel()

	const source = `<r version="v1"><c>first<!--split-->second</c></r>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:mode streamable="yes"/>
		<xsl:mode name="path" streamable="%s"/>
		<xsl:template match="c">
			<xsl:apply-templates select="%s" mode="path"/>
		</xsl:template>
		<xsl:template match="text()" mode="path" priority="2">
			<xsl:text>[</xsl:text>
			<xsl:value-of select="%s"/>
			<xsl:next-match><xsl:with-param name="prefix" select="'parent='"/></xsl:next-match>
			<xsl:text>]</xsl:text>
		</xsl:template>
		<xsl:template match="text()" mode="path" priority="1">
			<xsl:param name="prefix"/>
			<xsl:value-of select="$prefix"/>
			<xsl:for-each select="ancestor::r/@version"><xsl:value-of select="."/></xsl:for-each>
			<xsl:text>:</xsl:text><xsl:next-match/>
		</xsl:template>
	</xsl:stylesheet>`
	e := engine(t, transform.Config{})
	for _, trial := range []struct{ name, streamable, selection, focus, expected string }{
		{"streamable target", "yes", "text()", `concat(position(), ':')`, "[1:parent=v1:first][2:parent=v1:second]"},
		{"grounded target", "no", "text() ! snapshot(.)", `concat(position(), '/', last(), ':')`, "[1/2:parent=v1:first][2/2:parent=v1:second]"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.streamable, trial.selection, trial.focus)), transform.XSLTOptions{})
			if err != nil {
				t.Fatal(err)
			}

			result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(source), "", transform.XSLTContext{})
			if err != nil {
				t.Fatal(err)
			}

			output, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			if string(output.Primary) != trial.expected {
				t.Fatalf("streamed result = %q, want %q", output.Primary, trial.expected)
			}

			const root = "<c>text</c>"
			if _, err := sheet.ExecuteStream(t.Context(), strings.NewReader(root), "", transform.XSLTContext{}); !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
				t.Fatalf("streamed execution on the root returned %v, want ErrSourceStreamingUnavailable", err)
			}
		})
	}
}

func TestXSLTStreamedTextDispatchRejectsRulesThatReadAncestorContent(t *testing.T) {
	t.Parallel()

	const source = `<r><c>first</c><c>second</c></r>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:mode streamable="yes"/>
		<xsl:mode name="path"/>
		<xsl:template match="c">
			<xsl:apply-templates select="text() ! snapshot(.)" mode="path"/>
		</xsl:template>
		<xsl:template match="text()" mode="path" priority="2"><xsl:next-match/></xsl:template>
		<xsl:template match="text()" mode="path" priority="1">
			<xsl:value-of select="string(ancestor::r)"/>
		</xsl:template>
	</xsl:stylesheet>`
	e := engine(t, transform.Config{})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := sheet.ExecuteStream(t.Context(), strings.NewReader(source), "", transform.XSLTContext{}); !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
		t.Fatalf("streamed execution returned %v, want ErrSourceStreamingUnavailable", err)
	}
}

func TestXSLTStreamedTemplateConstructsConditionalElementContent(t *testing.T) {
	t.Parallel()

	const source = `<r version="root"><row active="yes"><child xml:lang="en">value</child></row></r>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:mode streamable="yes"/>
		<xsl:template match="row">
			<xsl:choose>
				<xsl:when test="@active = 'yes'">
					<out version="{ancestor::r/@version}">
						<xsl:sequence select="if (@active) then child else ()"/>
					</out>
				</xsl:when>
				<xsl:otherwise><inactive/></xsl:otherwise>
			</xsl:choose>
		</xsl:template>
	</xsl:stylesheet>`
	e := engine(t, transform.Config{})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	opt := transform.XSLTContext{ResultMode: transform.ResultRaw}
	result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(source), "", opt)
	if err != nil {
		t.Fatal(err)
	}

	item, err := result.Primary().Single()
	if err != nil {
		t.Fatal(err)
	}

	expr, err := e.CompileXPath(t.Context(), "concat(name(child/parent::*), ':', @version, ':', string(child), ':', exists(child/ancestor::r))", transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}

	value, err := expr.Evaluate(t.Context(), nil, transform.XPathContext{ContextItem: item})
	if err != nil {
		t.Fatal(err)
	}

	if text, err := value.Text(); err != nil || text != "out:root:value:false" {
		t.Fatalf("constructed result = %q, %v", text, err)
	}

	const root = `<row active="yes"><child>value</child></row>`
	if _, err := sheet.ExecuteStream(t.Context(), strings.NewReader(root), "", opt); !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
		t.Fatalf("streamed execution on the root returned %v, want ErrSourceStreamingUnavailable", err)
	}
}

func TestXSLTStreamedTemplateCannotCaptureUncopiedRecordNodes(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:mode streamable="yes"/>
		<xsl:template match="row">
			<out>
				<xsl:variable name="children" as="element()*"><xsl:sequence select="child"/></xsl:variable>
				<xsl:value-of select="count($children)"/>
			</out>
		</xsl:template>
	</xsl:stylesheet>`
	const source = `<r><row><child/></row></r>`
	e := engine(t, transform.Config{})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	_, err = sheet.ExecuteStream(t.Context(), strings.NewReader(source), "", transform.XSLTContext{})
	if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTSE3430" {
		t.Fatalf("streamed execution returned %v, want XTSE3430", err)
	}
}

func TestXSLTStreamedEnvelopeAppliesTemplatesToChildPath(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
			xpath-default-namespace="urn:book">
		<xsl:output method="text"/>
		<xsl:mode streamable="yes"/>
		<xsl:template match="book">
			<xsl:apply-templates select="chapter/title"/>
		</xsl:template>
		<xsl:template match="title">
			<xsl:value-of select="concat('[', position(), ':', ., ']')"/>
		</xsl:template>
	</xsl:stylesheet>`
	source := `<book xmlns="urn:book">
		<chapter><title>A</title><title>B</title></chapter>
		<chapter><other><title>hidden</title></other></chapter>
		<chapter xmlns=""><title>wrong namespace</title></chapter>
		<title>wrong depth</title>
		<chapter><title>C</title></chapter><skip/>` + strings.Repeat("<ignored/>", 128) + "</book>"
	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 64}})
	if _, err := e.Parse(t.Context(), []byte(source)); !errors.Is(err, transform.ErrLimit) {
		t.Fatalf("whole-tree parsing returned %v, want ErrLimit", err)
	}

	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	opt := transform.XSLTContext{}
	result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(source), "", opt)
	if err != nil {
		t.Fatal(err)
	}

	output, err := result.Serialize(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if string(output.Primary) != "[1:A][2:B][3:C]" {
		t.Errorf("streamed result = %q, want [1:A][2:B][3:C]", output.Primary)
	}

	for _, trial := range []struct{ selection, expected string }{
		{"chapter[3]/title[1]", "[1:C]"},
		{"chapter/title[2]", "[1:B]"},
		{"chapter/title[position() = 1]", ""},
	} {
		t.Run(trial.selection, func(t *testing.T) {
			t.Parallel()

			selected := strings.Replace(style, "chapter/title", trial.selection, 1)
			compiled, err := e.CompileXSLT(t.Context(), []byte(selected), transform.XSLTOptions{})
			if err != nil {
				t.Fatal(err)
			}

			selectedResult, err := compiled.ExecuteStream(t.Context(), strings.NewReader(source), "", opt)
			if trial.expected == "" {
				if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
					t.Fatalf("streamed execution returned %v, want ErrSourceStreamingUnavailable", err)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			output, err := selectedResult.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			if string(output.Primary) != trial.expected {
				t.Errorf("streamed result = %q, want %q", output.Primary, trial.expected)
			}
		})
	}

	malformed := strings.Replace(source, "<skip/>", "<skip><broken></skip>", 1)
	_, err = sheet.ExecuteStream(t.Context(), strings.NewReader(malformed), "", opt)
	if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "FODC0002" {
		t.Fatalf("streamed execution returned %v, want FODC0002", err)
	}

	documentRule := strings.Replace(style, `match="book"`, `match="document-node()"`, 1)
	sheet, err = e.CompileXSLT(t.Context(), []byte(documentRule), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := sheet.ExecuteStream(t.Context(), strings.NewReader(source), "", opt); !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
		t.Fatalf("streamed execution on the document shell returned %v, want ErrSourceStreamingUnavailable", err)
	}
}

func TestXSLTStreamedOutermostTemplateSelection(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
			xmlns:t="urn:items">
		<xsl:output method="text"/>
		<xsl:mode streamable="yes"/>
		<xsl:variable name="header" select="('outermost', 'titles')"/>
		<xsl:template match="/">
			<xsl:value-of select="$header" separator="-"/>
			<xsl:apply-templates select="outermost(//t:item)"/>
		</xsl:template>
		<xsl:template match="t:item">
			<xsl:value-of select="position()"/>
			<xsl:apply-templates select="outermost(.//t:title)"/>
		</xsl:template>
		<xsl:template match="t:title">
			<xsl:value-of select="concat('[', tokenize(text()[1], '\s+')[last()], ']')"/>
		</xsl:template>
	</xsl:stylesheet>`
	const expected = "outermost-titles1[three][values]2[five]"
	source := `<doc xmlns:t="urn:items">
		<t:item>
			<t:title>one two three<t:title>nested title</t:title></t:title>
			<t:item><t:title>inner item values</t:title></t:item>
		</t:item>
		<item><t:title>wrong namespace</t:title></item>
		<t:item><t:title>four five</t:title></t:item>` + strings.Repeat("<ignored/>", 128) + "</doc>"
	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 64}})
	if _, err := e.Parse(t.Context(), []byte(source)); !errors.Is(err, transform.ErrLimit) {
		t.Fatalf("whole-tree parsing returned %v, want ErrLimit", err)
	}

	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	opt := transform.XSLTContext{}
	result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(source), "", opt)
	if err != nil {
		t.Fatal(err)
	}

	output, err := result.Serialize(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if string(output.Primary) != expected {
		t.Errorf("streamed result = %q, want %q", output.Primary, expected)
	}

	outerLast := strings.Replace(style, `select="position()"`, `select="last()"`, 1)
	sheet, err = e.CompileXSLT(t.Context(), []byte(outerLast), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	_, err = sheet.ExecuteStream(t.Context(), strings.NewReader(source), "", opt)
	if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTSE3430" {
		t.Fatalf("streamed execution returned %v, want XTSE3430 for the outer last()", err)
	}
}

func TestXSLTStreamedOutermostPreservesCachedSourceIdentity(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:mode name="selected" streamable="yes"/>
		<xsl:variable name="fixed" select="doc('input.xml')/r/n"/>
		<xsl:template name="start">
			<xsl:source-document streamable="yes" href="input.xml">
				<xsl:apply-templates select="outermost(//n)" mode="selected"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="n" mode="selected"><xsl:value-of select=". is $fixed"/></xsl:template>
	</xsl:stylesheet>`
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("<r><n/></r>")), nil
	})})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
		BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	opt := transform.XSLTContext{Template: transform.Name{Local: "start"}}
	result, err := sheet.Transform(t.Context(), nil, opt)
	if err != nil {
		t.Fatal(err)
	}

	if string(result.Primary) != "true" {
		t.Fatalf("cached source identity result = %q, want true", result.Primary)
	}

	opt.RequireStreamedSourceDocuments = true
	if _, err := sheet.Execute(t.Context(), nil, opt); !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
		t.Fatalf("guarded execution returned %v, want ErrSourceStreamingUnavailable", err)
	}
}

func TestXSLTStreamedOutermostPreservesCachedSourceContent(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:mode name="selected" streamable="yes"/>
		<xsl:template name="start">
			<xsl:value-of select="doc('input.xml')/r/n"/>
			<xsl:source-document streamable="yes" href="input.xml">
				<xsl:apply-templates select="outermost(//n)" mode="selected"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="n" mode="selected"><xsl:value-of select="."/></xsl:template>
	</xsl:stylesheet>`
	opens := 0
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		opens++

		return io.NopCloser(strings.NewReader(fmt.Sprintf("<r><n>%d</n></r>", opens))), nil
	})})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
		BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	opt := transform.XSLTContext{Template: transform.Name{Local: "start"}}
	result, err := sheet.Transform(t.Context(), nil, opt)
	if err != nil {
		t.Fatal(err)
	}

	if string(result.Primary) != "11" || opens != 1 {
		t.Fatalf("cached source result = %q after %d opens, want 11 after one open", result.Primary, opens)
	}

	opens = 0
	opt.RequireStreamedSourceDocuments = true
	if _, err := sheet.Execute(t.Context(), nil, opt); !errors.Is(err, transform.ErrSourceStreamingUnavailable) || opens != 1 {
		t.Fatalf("guarded execution returned %v after %d opens, want ErrSourceStreamingUnavailable after one open", err, opens)
	}
}

func TestXSLTStreamedStrictSourceValidatesAndAnnotatesTemplateRecords(t *testing.T) {
	t.Parallel()

	const schema = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xs:simpleType name="numbers"><xs:list itemType="xs:integer"/></xs:simpleType>
		<xs:element name="r"><xs:complexType>
			<xs:sequence><xs:element ref="n" maxOccurs="unbounded"/></xs:sequence>
			<xs:attribute name="nr" type="xs:integer" use="required"/>
		</xs:complexType></xs:element>
		<xs:element name="n"><xs:complexType>
			<xs:attribute name="v" type="numbers" use="required"/>
			<xs:attribute name="when" type="xs:date"/>
			<xs:attribute name="flag" type="xs:string" default="d"/>
			<xs:attribute name="id" type="xs:ID"/>
			<xs:attribute name="ref" type="xs:IDREF"/>
		</xs:complexType></xs:element>
	</xs:schema>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
			xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="xs" default-validation="preserve">
		<xsl:output method="text"/>
		<xsl:import-schema schema-location="input.xsd"/>
		<xsl:mode name="read" streamable="yes"/>
		<xsl:mode name="skip" streamable="yes"/>
		<xsl:mode name="filter" streamable="yes"/>
		<xsl:mode name="cross" streamable="yes"/>
		<xsl:mode name="other" streamable="yes" on-no-match="deep-copy"/>
		<xsl:template name="start">
			<xsl:variable name="saved" as="element(out)">
				<xsl:source-document streamable="yes" href="input.xml" validation="strict">
					<xsl:apply-templates select="." mode="read"/>
				</xsl:source-document>
			</xsl:variable>
			<xsl:value-of select="concat($saved/@typed, ':', count($saved/n/@v/data()), ':', sum($saved/n/@v), ':', string($saved/n[1]/@flag), ':', $saved/n[1])"/>
		</xsl:template>
		<xsl:template name="skip">
			<xsl:try>
				<xsl:source-document streamable="yes" href="input.xml" validation="strict">
					<xsl:apply-templates select="." mode="skip"/>
				</xsl:source-document>
				<xsl:catch errors="*:XTTE1510" select="'caught'"/>
			</xsl:try>
		</xsl:template>
		<xsl:template name="filter">
			<xsl:source-document streamable="yes" href="input.xml" validation="strict">
				<xsl:apply-templates select="." mode="filter"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="r" mode="filter">
			<xsl:apply-templates select="n[@when ge xs:date('2024-01-02')]" mode="#current"/>
		</xsl:template>
		<xsl:template match="n" mode="filter">
			<xsl:value-of select="concat('[', position(), ':', @v, ']')"/>
		</xsl:template>
		<xsl:template name="cross">
			<xsl:source-document streamable="yes" href="input.xml" validation="strict">
				<xsl:apply-templates select="." mode="cross"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="/" mode="cross"><xsl:apply-templates select="r" mode="other"/></xsl:template>
		<xsl:template match="r" mode="read">
			<out typed="{data(@nr) instance of xs:integer}"><xsl:apply-templates mode="read"/></out>
		</xsl:template>
		<xsl:template match="n" mode="read">
			<n>
				<xsl:copy-of select="@*" validation="preserve"/>
				<xsl:for-each select="ancestor::r/@nr">
					<xsl:value-of select=". instance of attribute(*, xs:integer)"/>
				</xsl:for-each>
			</n>
		</xsl:template>
		<xsl:template match="r" mode="skip"><xsl:text>incomplete</xsl:text></xsl:template>
	</xsl:stylesheet>`
	const valid = `<r nr="8"><n v="1 2" id="a" ref="b"/><n v="3" id="b"/></r>`
	large := `<r nr="8">` + strings.Repeat(`<n v="1"/>`, 256) + `</r>`
	for _, trial := range []struct{ name, input, template, output, errorCode string }{
		{"typed values survive copying", valid, "start", "true:3:6:d:true", ""},
		{"skipped records fit under the tree limit", large, "skip", "incomplete", ""},
		{"typed filter and output positions", `<r nr="8"><n v="1" when="2024-01-01"/><n v="2" when="2024-01-02"/><n v="3" when="2024-01-03"/></r>`, "filter", "[1:2][2:3]", ""},
		{"filtered record still validates", `<r nr="8"><n v="invalid" when="2024-01-01"/><n v="2" when="2024-01-02"/></r>`, "filter", "", "XTTE1510"},
		{"root envelope cannot change modes", valid, "cross", "", "unavailable"},
		{"invalid root attribute", `<r nr="invalid"><n v="1"/></r>`, "start", "", "XTTE1510"},
		{"missing required child", `<r nr="8"/>`, "start", "", "XTTE1510"},
		{"invalid skipped child rolls back output", `<r nr="8"><n v="1"/><n v="invalid"/></r>`, "skip", "caught", ""},
		{"invalid skipped text rolls back output", `<r nr="8"><n v="1"/>invalid</r>`, "skip", "caught", ""},
		{"unresolved reference across records", `<r nr="8"><n v="1" id="a" ref="missing"/><n v="2" id="b"/></r>`, "start", "", "XTTE1555"},
		{"duplicate ID across records", `<r nr="8"><n v="1" id="a"/><n v="2" id="a"/></r>`, "start", "", "XTTE1555"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{EnableXSLTSchemaImports: true, Limits: transform.Limits{MaxNodes: 128}, Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
				switch uri {
				case "https://example.test/input.xsd":
					return io.NopCloser(strings.NewReader(schema)), nil
				case "https://example.test/input.xml":
					return io.NopCloser(strings.NewReader(trial.input)), nil
				default:
					return nil, fmt.Errorf("unexpected URI %q", uri)
				}
			})})
			sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			opt := transform.XSLTContext{Template: transform.Name{Local: trial.template}, RequireStreamedSourceDocuments: true}
			result, err := sheet.Execute(t.Context(), nil, opt)
			if trial.errorCode == "unavailable" {
				if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
					t.Fatalf("streamed execution returned %v, want ErrSourceStreamingUnavailable", err)
				}

				return
			}

			if trial.errorCode != "" {
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.errorCode {
					t.Fatalf("streamed validation returned %v, want %s", err, trial.errorCode)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			output, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			if !result.StreamedSourceDocument() || string(output.Primary) != trial.output {
				t.Fatalf("streamed = %t, output = %q, want streamed %q", result.StreamedSourceDocument(), output.Primary, trial.output)
			}
		})
	}
}

func TestXSLTPrincipalStreamReopensSameURI(t *testing.T) {
	t.Parallel()

	const uri = "https://example.test/score.xml"
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode streamable="yes"/>
		<xsl:template match="/">
			<summary uri="{document-uri(.)}" base="{base-uri(.)}">
				<xsl:for-each select="/*/parts/part">
					<xsl:variable name="id" select="string(@id)"/>
					<xsl:variable name="partName" select="string(name[1])"/>
					<xsl:source-document href="score.xml" streamable="yes">
						<part id="{$id}" name="{$partName}" measures="{count(//measure[parent::group/@id=$id])}"/>
					</xsl:source-document>
				</xsl:for-each>
			</summary>
		</xsl:template>
	</xsl:stylesheet>`
	const expected = `<summary uri="` + uri + `" base="` + uri + `"><part id="a" name="First" measures="2"/><part id="b" name="Second" measures="1"/></summary>`
	xml := `<score><parts><part id="a"><name>First</name></part><part id="b"><name>Second</name></part></parts>` +
		strings.Repeat("<ignored>padding</ignored>", 500) + `<group id="a"><measure/><measure/></group><group id="b"><measure/></group></score>`
	principal := strings.NewReader(xml)
	opens := 0
	resolve := transform.ResolverFunc(func(_ context.Context, requested string) (io.ReadCloser, error) {
		if requested != uri {
			t.Errorf("resource URI = %q, want %q", requested, uri)
		}
		if opens == 0 && principal.Len() == 0 {
			t.Error("principal input was fully read before reopening the URI")
		}

		opens++

		return io.NopCloser(strings.NewReader(xml)), nil
	})
	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 64}, Resolver: resolve})
	if _, err := e.Parse(t.Context(), []byte(xml)); !errors.Is(err, transform.ErrLimit) {
		t.Fatalf("whole-tree parsing = %v, want ErrLimit", err)
	}

	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{BaseURI: "https://example.test/style.xsl"})
	if err != nil {
		t.Fatal(err)
	}

	result, err := sheet.ExecuteStream(t.Context(), principal, uri, transform.XSLTContext{RequireStreamedSourceDocuments: true})
	if err != nil {
		t.Fatal(err)
	}

	output, err := result.Serialize(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if string(output.Primary) != expected || opens != 2 || principal.Len() != 0 {
		t.Errorf("principal result = %q, resource opens = %d, unread bytes = %d", output.Primary, opens, principal.Len())
	}
}

func TestXSLTPrincipalStreamPreservesInheritedBaseURI(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:mode streamable="yes"/>
		<xsl:template match="/">
			<xsl:for-each select="/r/a/i"><xsl:copy-of select="."/></xsl:for-each>
		</xsl:template>
	</xsl:stylesheet>`
	const xml = `<r xml:base="p//q/"><a xml:base=""><i/></a></r>`
	const uri = "https://example.test/path/stream.xml"
	e := engine(t, transform.Config{})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(xml), uri, transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}
	item, err := result.Primary().Single()
	if err != nil {
		t.Fatal(err)
	}

	expr, err := e.CompileXPath(t.Context(), "string(base-uri(.))", transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}
	value, err := expr.Evaluate(t.Context(), nil, transform.XPathContext{ContextItem: item})
	if err != nil {
		t.Fatal(err)
	}
	if base, err := value.Text(); err != nil || base != "https://example.test/path/p//q/" {
		t.Fatalf("base-uri(result) = %q, %v", base, err)
	}
}

func TestXSLTPrincipalStreamHasIndependentGlobalContext(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:variable name="label" select="string(.)"/>
		<xsl:template match="/" mode="m">
			<out label="{$label}"><xsl:for-each select="/r/i"><xsl:value-of select="."/></xsl:for-each></out>
		</xsl:template>
	</xsl:stylesheet>`
	e := engine(t, transform.Config{})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	const xml = `<r><i>body</i></r>`
	opt := transform.XSLTContext{Mode: transform.Name{Local: "m"}}
	if _, err := sheet.ExecuteStream(t.Context(), strings.NewReader(xml), "", opt); err == nil {
		t.Fatal("global context unexpectedly inherited the principal source")
	} else if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XPDY0002" {
		t.Fatalf("missing global context = %v, want XPDY0002", err)
	}

	label := transform.String("independent")
	opt.ContextItem = &label
	result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(xml), "", opt)
	if err != nil {
		t.Fatal(err)
	}

	out, err := result.Serialize(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if string(out.Primary) != `<out label="independent">body</out>` {
		t.Errorf("rendered result = %q", out.Primary)
	}

	opt.RequireStreamedSourceDocuments = true
	if _, err := sheet.ExecuteStream(t.Context(), strings.NewReader(xml), "", opt); !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
		t.Fatalf("principal input incorrectly satisfied the secondary requirement: %v", err)
	}
}

func TestXSLTPrincipalStreamChecksAdmissionAndCompleteInput(t *testing.T) {
	t.Parallel()

	const mode = `<xsl:mode streamable="yes"/>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">` + mode + `
		<xsl:template match="/"><out><xsl:for-each select="/r/i"><xsl:value-of select="."/></xsl:for-each></out></xsl:template>
	</xsl:stylesheet>`
	e := engine(t, transform.Config{Limits: transform.Limits{MaxInputBytes: 512}})

	unstreamed, err := e.CompileXSLT(t.Context(), []byte(strings.Replace(style, mode, "", 1)), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	reader := strings.NewReader("<r/>")
	if _, err := unstreamed.ExecuteStream(t.Context(), reader, "", transform.XSLTContext{}); !errors.Is(err, transform.ErrSourceStreamingUnavailable) || reader.Len() != len("<r/>") {
		t.Fatalf("unsupported mode = %v, unread bytes = %d", err, reader.Len())
	}

	streamed, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	for _, trial := range []struct {
		name, xml string
		expected  error
	}{
		{"late malformed input", "<r><i>body</i><tail></r>", nil},
		{"input byte limit", "<r><i>body</i>" + strings.Repeat("<skip/>", 200) + "</r>", transform.ErrLimit},
		{"document type declaration", "<!DOCTYPE r [<!ELEMENT r ANY>]><r/>", transform.ErrSourceStreamingUnavailable},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			_, err := streamed.ExecuteStream(t.Context(), strings.NewReader(trial.xml), "", transform.XSLTContext{})
			if trial.expected != nil {
				if !errors.Is(err, trial.expected) {
					t.Fatalf("execute stream = %v, want %v", err, trial.expected)
				}
			} else if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "FODC0002" {
				t.Fatalf("malformed input = %v, want FODC0002", err)
			}

			if detail, ok := errors.AsType[*transform.Error](err); ok && detail.StreamedPrincipal() {
				t.Fatal("incomplete principal input reported as consumed")
			}
		})
	}
}

func TestGuaranteedStreamableChildSelection(t *testing.T) {
	t.Parallel()

	const input = `<feed xmlns="urn:feed" xml:lang="en"><row label="a"><n>1</n><n>2</n></row><ignored/><row label="b"/></feed>`
	const expected = "[a=1,2;b=;]"
	e, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}

	src := []byte(forwardStreamStylesheet)
	compiled, err := e.CompileStreamableXSLT(t.Context(), src, transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	size, err := compiled.Write(t.Context(), &out, strings.NewReader(input), transform.StreamableOptions{})
	if err != nil || size != int64(len(expected)) || out.String() != expected {
		t.Fatalf("streamed = %q, %d, %v; want %q", out.String(), size, err, expected)
	}

	normal, err := e.CompileXSLT(t.Context(), src, transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	doc, err := e.Parse(t.Context(), []byte(input))
	if err != nil {
		t.Fatal(err)
	}

	tree, err := normal.Transform(t.Context(), doc, transform.XSLTContext{})
	if err != nil || !bytes.Equal(tree.Primary, out.Bytes()) {
		t.Fatalf("tree output = %v, %v; want the same bytes", tree, err)
	}

	out.Reset()
	prefix, err := compiled.Write(t.Context(), &out, strings.NewReader(input), transform.StreamableOptions{MaxOutputBytes: 4})
	if prefix != 1 || !errors.Is(err, transform.ErrLimit) || out.String() != expected[:1] {
		t.Fatalf("output budget = %q, %d, %v", out.String(), prefix, err)
	}
}

func TestGuaranteedStreamableSelectionPreflight(t *testing.T) {
	t.Parallel()

	e, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct{ name, old, change string }{
		{"descendant-path", "/f:feed/f:row", "//f:row"},
		{"last-filter", "/f:feed/f:row", "/f:feed/f:row[last()]"},
		{"zero-modulus", "/f:feed/f:row", "/f:feed/f:row[position() mod 0 = 1]"},
		{"range-value-comparison", "/f:feed/f:row", "/f:feed/f:row[position() eq 1 to 3]"},
		{"numeric-filter", "/f:feed/f:row", "/f:feed/f:row[@label=1]"},
		{"inherited-xml-filter", "/f:feed/f:row", "/f:feed/f:row[@xml:lang]"},
		{"nested-inherited-attribute", "/f:feed/f:row", "/f:feed/f:row[@label or not(@xml:lang)]"},
		{"nested-positional-filter", "/f:feed/f:row", "/f:feed/f:row[@label and last()]"},
		{"empty-boolean", "/f:feed/f:row", "/f:feed/f:row[empty(@label='x')]"},
		{"foreign-function", "/f:feed/f:row", "/f:feed/f:row[f:not(@label)]"},
		{"ancestor-last", "/f:feed/f:row", "/f:feed/f:g[last()]/f:row"},
		{"foreign-last", "/f:feed/f:row", "copy-of(/f:feed/f:row)[f:last()]"},
		{"unbounded-offset", "/f:feed/f:row", "copy-of(/f:feed/f:row)[last()-8]"},
		{"ancestor-element-filter", "/f:feed/f:row", "/f:feed[f:row]/f:row"},
		{"ancestor-xml-filter", "/f:feed/f:row", "/f:feed[@xml:lang]/f:row"},
		{"foreign-position", "/f:feed/f:row", "/f:feed/f:row[f:position() eq 1]"},
		{"wildcard-parent", "/f:feed/f:row", "/*:feed/f:row"},
		{"position-in-node-function", "/f:feed/f:row", "/f:feed/f:row[empty(position() eq 2)]"},
		{"position-context-size", "/f:feed/f:row", "/f:feed/f:row[position() eq last()]"},
		{"second-consumption", "copy-of(.)", "(copy-of(.), copy-of(.))"},
		{"all-attributes", "@label", "@*"},
		{"inherited-xml-attribute", "@label", "@xml:lang"},
		{"base-uri", "@label", "base-uri(.)"},
		{"unplanned-literal-output", "<xsl:text>[</xsl:text>", "unplanned literal output"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			src := strings.Replace(forwardStreamStylesheet, test.old, test.change, 1)
			if compiled, err := e.CompileStreamableXSLT(t.Context(), []byte(src), transform.XSLTOptions{}); compiled != nil || !errors.Is(err, transform.ErrUnsupported) {
				t.Fatalf("compile = %v, %v", compiled, err)
			}
		})
	}
}

func TestGuaranteedStreamableAttributePredicates(t *testing.T) {
	t.Parallel()

	const input = `<feed xmlns="urn:feed" xmlns:a="urn:feed" xml:lang="en">
  <row label="first" a:kind="yes"><n>1</n></row>
  <row label="wrong-namespace" kind="yes"><n>2</n></row>
  <row a:kind="yes"><n>3</n></row>
  <row label="" a:kind="yes"><n>4</n></row>
  <row label="last" a:kind="no"><n>5</n></row>
</feed>`
	const expected = "[first=1;=4;]"
	e := engine(t, transform.Config{})
	src := []byte(strings.Replace(forwardStreamStylesheet, "/f:feed/f:row", "/f:feed/f:row[@label][@f:kind eq 'yes']", 1))
	streamed, err := e.CompileStreamableXSLT(t.Context(), src, transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	var output bytes.Buffer
	count, err := streamed.Write(t.Context(), &output, strings.NewReader(input), transform.StreamableOptions{})
	if err != nil || count != int64(len(expected)) || output.String() != expected {
		t.Fatalf("streamed = %q, %d, %v; want %q", output.String(), count, err, expected)
	}

	style, err := e.CompileXSLT(t.Context(), src, transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := e.Parse(t.Context(), []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	result, err := style.Transform(t.Context(), doc, transform.XSLTContext{})
	if err != nil || !bytes.Equal(result.Primary, output.Bytes()) {
		t.Fatalf("tree output = %q, %v; want the same bytes", result.Primary, err)
	}

	output.Reset()
	count, err = streamed.Write(t.Context(), &output, strings.NewReader(input), transform.StreamableOptions{MaxRecords: 3})
	if !errors.Is(err, transform.ErrLimit) || output.String() != "[first=1;" || count != int64(output.Len()) {
		t.Fatalf("streamed with candidate budget = %q, %d, %v", output.String(), count, err)
	}
}

const compoundStreamInput = `<feed xmlns="urn:feed" xmlns:a="urn:feed">
  <row label="A" a:kind="yes"><n>1</n></row>
  <row label="B" kind="yes"><n>2</n></row>
  <row label="" a:kind=""><n>3</n></row>
  <row a:kind="no"><n>4</n></row>
</feed>`

func TestGuaranteedStreamableBooleanPredicates(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	for _, tc := range []struct{ test, want string }{
		{"@f:kind != 'yes'", "[=3;=4;]"},
		{"'yes' ne @f:kind", "[=3;=4;]"},
		{"not(@f:kind eq 'yes')", "[B=2;=3;=4;]"},
		{"empty(@f:kind) or ('no' = @f:kind and not(@label))", "[B=2;=4;]"},
		{"exists(@label) and (@f:kind eq '' or @kind)", "[B=2;=3;]"},
		{"lib:exists(@label) and lib:not(@kind)", "[A=1;=3;]"},
		{"not(not(@label))][@f:kind", "[A=1;=3;]"},
	} {
		t.Run(tc.test, func(t *testing.T) {
			t.Parallel()
			styleSource := strings.Replace(forwardStreamStylesheet, "<xsl:stylesheet ", `<xsl:stylesheet xmlns:lib="http://www.w3.org/2005/xpath-functions" `, 1)
			src := []byte(strings.Replace(styleSource, "/f:feed/f:row", "/f:feed/f:row["+tc.test+"]", 1))
			streamed, err := e.CompileStreamableXSLT(t.Context(), src, transform.XSLTOptions{})
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			count, err := streamed.Write(t.Context(), &out, strings.NewReader(compoundStreamInput), transform.StreamableOptions{})
			if err != nil || count != int64(len(tc.want)) || out.String() != tc.want {
				t.Fatalf("streamed = %q, %d, %v; want %q", out.String(), count, err, tc.want)
			}
			style, err := e.CompileXSLT(t.Context(), src, transform.XSLTOptions{})
			if err != nil {
				t.Fatal(err)
			}
			doc, err := e.Parse(t.Context(), []byte(compoundStreamInput))
			if err != nil {
				t.Fatal(err)
			}
			result, err := style.Transform(t.Context(), doc, transform.XSLTContext{})
			if err != nil || !bytes.Equal(result.Primary, out.Bytes()) {
				t.Fatalf("tree output = %q, %v; want %q", result.Primary, err, tc.want)
			}
		})
	}
}

func TestGuaranteedStreamableDeclarationsMayFollowTemplates(t *testing.T) {
	t.Parallel()

	const output = `<xsl:output method="text"/>`
	const closingTag = `</xsl:stylesheet>`
	src := strings.Replace(forwardStreamStylesheet, output, "", 1)
	src = strings.Replace(src, closingTag, output+closingTag, 1)

	compiled, err := engine(t, transform.Config{}).CompileStreamableXSLT(t.Context(), []byte(src), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	var result bytes.Buffer
	if _, err := compiled.Write(t.Context(), &result, strings.NewReader(`<feed xmlns="urn:feed"/>`), transform.StreamableOptions{}); err != nil || result.String() != "[]" {
		t.Fatalf("reordered stylesheet output = %q, %v", result.String(), err)
	}
}

func TestGuaranteedStreamableWritesBeforeReadingRest(t *testing.T) {
	t.Parallel()

	e, err := transform.NewEngine(transform.Config{Limits: transform.Limits{MaxNodes: 64, Timeout: time.Minute}})
	if err != nil {
		t.Fatal(err)
	}

	compiled, err := e.CompileStreamableXSLT(t.Context(), []byte(forwardStreamStylesheet), transform.XSLTOptions{Version: transform.XSLT30})
	if err != nil {
		t.Fatal(err)
	}

	src := &streamProgressReader{prefix: strings.NewReader(`<feed xmlns="urn:feed"><row label="a"><n>1</n></row>`)}
	src.rest = io.MultiReader(strings.NewReader(strings.Repeat(`<row label="b"/>`, 2000)), strings.NewReader("</feed>"))
	size, err := compiled.Write(t.Context(), src, src, transform.StreamableOptions{})
	if err != nil || size != int64(len("[a=1;]")+len("b=;")*2000) {
		t.Fatalf("streamed = %d, %v", size, err)
	}
}

type streamProgressReader struct {
	prefix  io.Reader
	rest    io.Reader
	written int
}

func (s *streamProgressReader) Read(p []byte) (int, error) {
	if s.prefix != nil {
		n, err := s.prefix.Read(p)
		if !errors.Is(err, io.EOF) || n != 0 {
			return n, err
		}

		s.prefix = nil
	}

	if s.written < len("[a=1;") {
		return 0, errors.New("source read ahead of first streamed row")
	}

	return s.rest.Read(p)
}

func (s *streamProgressReader) Write(p []byte) (int, error) {
	s.written += len(p)
	return len(p), nil
}

func TestXSLTPrincipalStreamDispatchesDocumentAndElementRules(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template match="/" mode="m"><out><xsl:apply-templates mode="#current"/></out></xsl:template>
		<xsl:template match="r" mode="m"><rows id="{@id}"><xsl:apply-templates mode="#current"/></rows></xsl:template>
		<xsl:template match="i" mode="m"><xsl:if test="@keep"><row position="{position()}"><xsl:apply-templates mode="#current"/></row></xsl:if></xsl:template>
	</xsl:stylesheet>`
	const expected = `<out><rows id="batch"><row position="401">selected</row></rows></out>`
	source := `<r id="batch">` + strings.Repeat("<i>skip</i>", 400) + `<i keep="1">selected</i></r>`
	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 64}})
	if _, err := e.Parse(t.Context(), []byte(source)); !errors.Is(err, transform.ErrLimit) {
		t.Fatalf("whole-tree parsing = %v, want ErrLimit", err)
	}

	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(source), "https://example.test/source.xml", transform.XSLTContext{Mode: transform.Name{Local: "m"}})
	if err != nil {
		t.Fatal(err)
	}

	output, err := result.Serialize(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if string(output.Primary) != expected {
		t.Errorf("streamed result = %s, want %s", output.Primary, expected)
	}
}

func TestXSLTStreamedSelectionSharesIterationWithPrimaryInput(t *testing.T) {
	t.Parallel()

	const iterate = `<xsl:iterate select="r/i[@use = 'yes']">
		<xsl:param name="sum" as="xs:integer" select="0"/>
		<xsl:on-completion><total><xsl:value-of select="$sum"/></total></xsl:on-completion>
		<xsl:next-iteration><xsl:with-param name="sum" select="$sum + xs:integer(.)"/></xsl:next-iteration>
	</xsl:iterate>`
	const stylesheet = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="xs">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode streamable="yes"/>
		<xsl:template match="/"><out>` + iterate + `</out></xsl:template>
		<xsl:template name="start">
			<xsl:source-document streamable="yes" href="source.xml"><out>` + iterate + `</out></xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	const expected = `<out><total>800</total></out>`
	source := "<r>" + strings.Repeat(`<i use="yes">2</i><i use="no">100</i>`, 400) + "</r>"
	e := engine(t, transform.Config{
		Limits: transform.Limits{MaxNodes: 64},
		Resolver: transform.ResolverFunc(func(_ context.Context, _ string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(source)), nil
		}),
	})

	sheet, err := e.CompileXSLT(t.Context(), []byte(stylesheet), transform.XSLTOptions{BaseURI: "https://example.test/style.xsl"})
	if err != nil {
		t.Fatal(err)
	}

	primary, err := sheet.ExecuteStream(t.Context(), strings.NewReader(source), "https://example.test/source.xml", transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}

	secondary, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
		Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, result := range []*transform.Result{primary, secondary} {
		output, err := result.Serialize(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		if string(output.Primary) != expected {
			t.Errorf("streamed iteration result = %s, want %s", output.Primary, expected)
		}
	}
}

func TestXSLTStreamedGroupingClosesEachGroup(t *testing.T) {
	t.Parallel()

	const groupBody = `<xsl:value-of select="concat(position(), ':', string-join(current-group()/@v, ','), ';')"/>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:mode streamable="yes"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template match="/">
			<xsl:for-each-group select="r/row[@use]" group-adjacent="(@a, @b)" composite="yes">
				` + groupBody + `
			</xsl:for-each-group>
		</xsl:template>
		<xsl:template name="start">
			<xsl:source-document streamable="yes" href="source.xml">
				<xsl:apply-templates select="r" mode="m"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="r" mode="m">
			<xsl:for-each-group select="row[@use]" group-ending-with="row[@end]">
				` + groupBody + `
			</xsl:for-each-group>
		</xsl:template>
	</xsl:stylesheet>`
	const pair = `<row use="1" a="x" b="y" v="first"/><row a="other"/><row use="1" end="1" a="x" b="y" v="second"/><row use="1" end="1" a="x" b="z" v="third"/>`
	source := "<r>" + strings.Repeat(pair, 40) + `<row use="1" a="x" b="y" v="tail"/></r>`
	e := engine(t, transform.Config{
		Limits: transform.Limits{MaxNodes: 128},
		Resolver: transform.ResolverFunc(func(_ context.Context, _ string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(source)), nil
		}),
	})

	if _, err := e.Parse(t.Context(), []byte(source)); !errors.Is(err, transform.ErrLimit) {
		t.Fatalf("whole-tree parsing = %v, want ErrLimit", err)
	}

	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{BaseURI: "https://example.test/style.xsl", CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}

	direct, err := sheet.ExecuteStream(t.Context(), strings.NewReader(source), "https://example.test/source.xml", transform.XSLTContext{})
	if err != nil {
		t.Fatalf("group directly from the principal input: %v", err)
	}

	selected, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
		Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
	})
	if err != nil {
		t.Fatalf("group in a streamed root rule: %v", err)
	}

	var expected strings.Builder
	for i := range 40 {
		fmt.Fprintf(&expected, "%d:first,second;%d:third;", 2*i+1, 2*i+2)
	}
	expected.WriteString("81:tail;")

	for _, result := range []*transform.Result{direct, selected} {
		output, err := result.Serialize(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		if string(output.Primary) != expected.String() {
			t.Errorf("streamed groups = %s, want %s", output.Primary, expected.String())
		}
	}
}

func TestXSLTStreamedGroupingHonorsInputAndGroupLimits(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:mode streamable="yes"/>
		<xsl:template match="/">
			<xsl:for-each-group select="r/i" group-adjacent="@key">
				<xsl:value-of select="count(current-group())"/>
			</xsl:for-each-group>
		</xsl:template>
	</xsl:stylesheet>`
	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 64}})

	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("large-group", func(t *testing.T) {
		t.Parallel()

		input := `<r>` + strings.Repeat(`<i key="a"><leaf/></i>`, 40) + `</r>`
		_, err := sheet.ExecuteStream(t.Context(), strings.NewReader(input), "", transform.XSLTContext{})
		if !errors.Is(err, transform.ErrLimit) {
			t.Fatalf("group beyond the node limit = %v, want ErrLimit", err)
		}
	})

	t.Run("malformed-tail", func(t *testing.T) {
		t.Parallel()

		const input = `<r><i key="a"/><i key="b"/></r><extra/>`
		_, err := sheet.ExecuteStream(t.Context(), strings.NewReader(input), "", transform.XSLTContext{})
		if err == nil || !strings.Contains(err.Error(), "FODC0002") {
			t.Fatalf("malformed XML after a completed group = %v, want FODC0002", err)
		}
	})

	t.Run("missing-key", func(t *testing.T) {
		t.Parallel()

		const input = `<r><i key="a"/><i/></r>`
		_, err := sheet.ExecuteStream(t.Context(), strings.NewReader(input), "", transform.XSLTContext{})
		if err == nil || !strings.Contains(err.Error(), "XTTE1100") {
			t.Fatalf("empty adjacent key = %v, want XTTE1100", err)
		}
	})
}

func TestXSLTStreamedBufferedGroupingOrdersGroups(t *testing.T) {
	t.Parallel()

	const stylesheet = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:mode streamable="yes"/>
		<xsl:template match="/">
			<xsl:fork>
				<xsl:for-each-group select="r/i" group-by="tokenize(@key, ' ')">
					<xsl:sort select="count(current-group())" order="descending"/>
					<xsl:sort select="current-grouping-key()"/>
					<xsl:value-of select="concat(position(), ':', current-grouping-key(), '=', string-join(current-group()/@v, ','), ';')"/>
				</xsl:for-each-group>
			</xsl:fork>
		</xsl:template>
	</xsl:stylesheet>`
	const input = `<r><i key="z z a" v="1"/><i key="b" v="2"/><i key="a" v="3"/><i key="z" v="4"/><i/></r>`
	const want = "1:a=1,3;2:z=1,4;3:b=2;"

	e := engine(t, transform.Config{})
	sheet, err := e.CompileXSLT(t.Context(), []byte(stylesheet), transform.XSLTOptions{CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}

	output, err := sheet.ExecuteStream(t.Context(), strings.NewReader(input), "", transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}

	serialized, err := output.Serialize(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if string(serialized.Primary) != want {
		t.Errorf("sorted groups = %q, want %q", serialized.Primary, want)
	}
}

func TestXSLTPrincipalStreamReportsReadBeforeGroupFailure(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:mode streamable="yes"/>
		<xsl:template match="r">
			<xsl:fork>
				<xsl:for-each-group select="i" group-by="@key">
					<xsl:map>
						<xsl:map-entry key="1" select="current-grouping-key()"/>
						<xsl:map-entry key="1" select="count(current-group())"/>
					</xsl:map>
				</xsl:for-each-group>
			</xsl:fork>
		</xsl:template>
	</xsl:stylesheet>`
	const input = `<r><i key="a"/><i key="a"/></r>`

	sheet, err := engine(t, transform.Config{}).CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}

	_, err = sheet.ExecuteStream(t.Context(), strings.NewReader(input), "", transform.XSLTContext{})
	if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTDE3365" || !detail.StreamedPrincipal() {
		t.Fatalf("group failure = %v, want XTDE3365 after reading the principal element", err)
	}
}

func TestXSLTStreamedGroupingWithOtherTreesAndTemplateArguments(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:variable name="before" as="element()"><i id="before"/></xsl:variable>
		<xsl:variable name="after" as="element()"><i id="after"/></xsl:variable>
		<xsl:template name="start">
			<xsl:source-document streamable="yes" href="source.xml">
				<xsl:fork>
					<xsl:for-each-group select="($before, /r/i, $after)" group-by="1">
						<xsl:value-of select="current-group()/@id" separator=","/>
						<xsl:call-template name="callee">
							<xsl:with-param name="key" select="current-grouping-key()"/>
						</xsl:call-template>
						<xsl:value-of select="current-grouping-key()"/>
					</xsl:for-each-group>
				</xsl:fork>
			</xsl:source-document>
		</xsl:template>
		<xsl:template name="callee">
			<xsl:context-item use="absent"/>
			<xsl:param name="key"/>
			<xsl:try>
				<xsl:value-of select="current-grouping-key()"/>
				<xsl:catch errors="*:XTDE1071">
					<xsl:value-of select="concat(';absent:', $key, ';')"/>
				</xsl:catch>
			</xsl:try>
		</xsl:template>
	</xsl:stylesheet>`
	const input = `<r><i id="one"/><i id="two"/></r>`
	const want = "one,two,before,after;absent:1;1"

	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(input)), nil
	})})

	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
		BaseURI: "https://example.test/style.xsl", CheckStreamability: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
		Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	output, err := result.Serialize(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if string(output.Primary) != want {
		t.Errorf("streamed mixed group = %q, want %q", output.Primary, want)
	}
}

func TestXSLTStreamedAncestorGroupingRetainsDynamicError(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:template name="main">
			<xsl:source-document streamable="yes" href="source.xml">
				<xsl:for-each-group select="outermost(descendant::entry)" group-adjacent="xs:integer(@key)">
					<xsl:for-each-group select="ancestor::*" group-adjacent="position()">
						<xsl:copy><xsl:copy-of select="current-group()/@*"/></xsl:copy>
					</xsl:for-each-group>
				</xsl:for-each-group>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`<entry key="bad"><entry key="1"/></entry>`)), nil
	})})

	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
		BaseURI: "https://example.test/style.xsl", CheckStreamability: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = sheet.Execute(t.Context(), nil, transform.XSLTContext{
		Template: transform.Name{Local: "main"}, RequireStreamedSourceDocuments: true,
	})
	if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "FORG0001" {
		t.Fatalf("invalid key on the root record = %v, want FORG0001", err)
	}
}

func TestXSLTStreamedCopyGroupingRejectsSortOptionsThatReadInput(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:template name="main">
			<xsl:source-document streamable="yes" href="source.xml">
				<xsl:for-each-group select="copy-of(r/i)" group-by="@key">
					<xsl:sort select="current-grouping-key()" order="{if (exists(r/i)) then 'descending' else 'ascending'}"/>
					<xsl:value-of select="current-grouping-key()"/>
				</xsl:for-each-group>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`<r><i key="a"/><i key="b"/></r>`)), nil
	})})

	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{BaseURI: "https://example.test/style.xsl"})
	if err != nil {
		t.Fatal(err)
	}

	_, err = sheet.Execute(t.Context(), nil, transform.XSLTContext{
		Template: transform.Name{Local: "main"}, RequireStreamedSourceDocuments: true,
	})
	if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
		t.Fatalf("sort order requiring source navigation = %v, want ErrSourceStreamingUnavailable", err)
	}
}

func TestXSLTForkUsesDeclaredStreamableGroupingScope(t *testing.T) {
	t.Parallel()

	const source = `<root><row id="one"/></root>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:mode streamable="yes"/>
		<xsl:output method="text"/>
		<xsl:template match="root">
			<xsl:fork>
				<xsl:for-each-group select="row" group-by="@id">
					<xsl:call-template name="label"/>
				</xsl:for-each-group>
			</xsl:fork>
		</xsl:template>
		<xsl:template name="start">
			<xsl:analyze-string select="'abc'" regex="(abc)"><xsl:matching-substring>
				<xsl:source-document streamable="yes" href="source.xml">
					<xsl:fork>
						<xsl:for-each-group select="/root/row" group-by="@id">
							<xsl:call-template name="label"/>
						</xsl:for-each-group>
					</xsl:fork>
				</xsl:source-document>
			</xsl:matching-substring></xsl:analyze-string>
		</xsl:template>
		<xsl:template name="label">
			<xsl:context-item use="absent"/>
			<xsl:value-of select="regex-group(1)"/>
			<xsl:try select="current-grouping-key()"><xsl:catch errors="*:XTDE1071">absent</xsl:catch></xsl:try>
		</xsl:template>
	</xsl:stylesheet>`

	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(source)), nil
	})})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
		BaseURI: "https://example.test/style.xsl", CheckStreamability: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	doc, err := e.Parse(t.Context(), []byte(source))
	if err != nil {
		t.Fatal(err)
	}

	ordinary, err := sheet.Execute(t.Context(), doc, transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}

	streamed, err := sheet.ExecuteStream(t.Context(), strings.NewReader(source), "", transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}

	secondary, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
		Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, check := range []struct {
		result *transform.Result
		want   string
	}{{ordinary, "absent"}, {streamed, "absent"}, {secondary, "abcabsent"}} {
		output, err := check.result.Serialize(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		if string(output.Primary) != check.want {
			t.Errorf("fork group scope output = %q, want %q", output.Primary, check.want)
		}
	}
}

func TestXSLTStreamedForkCopiesAccumulatorSnapshots(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="xs">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode streamable="yes" use-accumulators="c"/>
		<xsl:accumulator name="c" initial-value="0" as="xs:integer" streamable="yes">
			<xsl:accumulator-rule match="skip" select="$value + 1"/>
			<xsl:accumulator-rule match="row" phase="end" select="$value + 1"/>
		</xsl:accumulator>
		<xsl:template match="/*">
			<out><xsl:fork>
				<xsl:for-each-group select="copy-of(row)" group-by="accumulator-before('c')">
					<n before="{current-grouping-key()}" after="{accumulator-after('c')}"/>
				</xsl:for-each-group>
			</xsl:fork></out>
		</xsl:template>
	</xsl:stylesheet>`

	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 64}})
	input := "<root><row/>" + strings.Repeat("<skip/>", 100) + "<row/></root>"
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}

	result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(input), "", transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}

	output, err := result.Serialize(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if want := `<out><n before="0" after="1"/><n before="101" after="102"/></out>`; string(output.Primary) != want {
		t.Errorf("fork accumulator output = %s, want %s", output.Primary, want)
	}
}

func TestXSLTStreamedAccumulatorSelection(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
        xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="#all">
        <xsl:output omit-xml-declaration="yes"/>
        <xsl:mode streamable="yes" use-accumulators="c"/>
        <xsl:accumulator name="c" initial-value="0" as="xs:integer" streamable="yes">
            <xsl:accumulator-rule match="skip" select="$value + 1"/>
            <xsl:accumulator-rule match="row" phase="end" select="$value + 1"/>
        </xsl:accumulator>
        <xsl:template match="root">
            <out><xsl:apply-templates select="row"/><end n="{accumulator-after('c')}"/></out>
        </xsl:template>
        <xsl:template match="row">
            <n before="{accumulator-before('c')}" after="{accumulator-after('c')}"/>
        </xsl:template>
    </xsl:stylesheet>`
	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 64}})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}
	input := "<root><row/>" + strings.Repeat("<skip/>", 100) + "<row/><skip/></root>"
	result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(input), "", transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}
	output, err := result.Serialize(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	const want = `<out><n before="0" after="1"/><n before="101" after="102"/><end n="103"/></out>`
	if string(output.Primary) != want {
		t.Errorf("output=%s, want %s", output.Primary, want)
	}
}

func TestXSLTStreamedAccumulatorRejectsRetainedSourceNodes(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
        <xsl:mode streamable="no" use-accumulators="saved"/>
        <xsl:accumulator name="saved" initial-value="()">
            <xsl:accumulator-rule match="row" select="($value, .)"/>
        </xsl:accumulator>
        <xsl:template match="/"><xsl:value-of select="accumulator-after('saved')"/></xsl:template>
    </xsl:stylesheet>`
	e := engine(t, transform.Config{})
	options := transform.XSLTOptions{CheckStreamability: true}
	_, err := e.CompileXSLT(t.Context(), []byte(style), options)
	if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTSE3300" {
		t.Fatalf("explicit non-streamable accumulator: got %v, want XTSE3300", err)
	}

	// #all permits the grounded declaration. Bounded execution must still
	// reject retention of the input nodes before consuming any bytes.
	all := strings.Replace(style, `use-accumulators="saved"`, `use-accumulators="#all"`, 1)
	sheet, err := e.CompileXSLT(t.Context(), []byte(all), options)
	if err != nil {
		t.Fatal(err)
	}

	input := strings.NewReader("<root><row>1</row></root>")
	before := input.Len()
	_, err = sheet.ExecuteStream(t.Context(), input, "", transform.XSLTContext{})
	if !errors.Is(err, transform.ErrSourceStreamingUnavailable) || input.Len() != before {
		t.Fatalf("expected rejection before reading input, read %d bytes, err=%v", before-input.Len(), err)
	}
}

func TestXSLTStreamedForkSharesOneInput(t *testing.T) {
	t.Parallel()

	const fork = `<xsl:fork>
		<xsl:sequence select="count(/r)"/>
		<xsl:sequence>
			<xsl:for-each select="/r/row[@show]">
				<xsl:value-of select="concat('row-', position(), ':', price)"/>
			</xsl:for-each>
		</xsl:sequence>
		<xsl:sequence select="sum(/r/row/price)"/>
		<xsl:sequence>
			<xsl:iterate select="/r/row/price">
				<xsl:param name="total" as="xs:integer" select="0"/>
				<xsl:on-completion><xsl:value-of select="concat('total-', $total)"/></xsl:on-completion>
				<xsl:next-iteration>
					<xsl:with-param name="total" select="$total + xs:integer(.)"/>
				</xsl:next-iteration>
			</xsl:iterate>
		</xsl:sequence>
	</xsl:fork>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="xs">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode streamable="yes"/>
		<xsl:template match="/"><out>` + fork + `</out></xsl:template>
		<xsl:template name="start">
			<xsl:source-document streamable="yes" href="source.xml"><out>` + fork + `</out></xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`

	const uri = "https://example.test/source.xml"
	input := "<r>" + strings.Repeat("<row><price>2</price></row>", 160) + `<row show="yes"><price>3</price></row></r>`
	opens := 0

	e := engine(t, transform.Config{
		Limits: transform.Limits{MaxNodes: 128},
		Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
			opens++

			return io.NopCloser(strings.NewReader(input)), nil
		}),
	})

	if _, err := e.Parse(t.Context(), []byte(input)); !errors.Is(err, transform.ErrLimit) {
		t.Fatalf("whole-tree parsing = %v, want ErrLimit", err)
	}

	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{BaseURI: "https://example.test/style.xsl", CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}

	principal, err := sheet.ExecuteStream(t.Context(), strings.NewReader(input), uri, transform.XSLTContext{})
	if err != nil {
		t.Fatalf("fork on the principal input: %v", err)
	}

	secondary, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
		Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
	})
	if err != nil {
		t.Fatalf("fork on xsl:source-document: %v", err)
	}

	if opens != 1 || !secondary.StreamedSourceDocument() {
		t.Fatalf("secondary input opens = %d, streamed = %v", opens, secondary.StreamedSourceDocument())
	}

	for _, result := range []*transform.Result{principal, secondary} {
		output, err := result.Serialize(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		if want := "<out>1row-1:3323total-323</out>"; string(output.Primary) != want {
			t.Errorf("fork output = %s, want %s", output.Primary, want)
		}
	}
}

func TestXSLTStreamedEnvelopePassesGroundedTemplateParameters(t *testing.T) {
	t.Parallel()

	const input = `<root><a>text<c/></a><b/></root>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
			xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="xs">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:apply-templates select="." mode="m">
					<xsl:with-param name="depth" select="1 + 1"/>
				</xsl:apply-templates>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="*" mode="m">
			<xsl:param name="depth" as="xs:integer" required="yes"/>
			<xsl:param name="step" as="xs:integer" select="1 + 2"/>
			<xsl:copy>
				<xsl:attribute name="level" select="$depth"/>
				<xsl:apply-templates mode="#current">
					<xsl:with-param name="depth" select="$depth + $step"/>
				</xsl:apply-templates>
			</xsl:copy>
		</xsl:template>
	</xsl:stylesheet>`

	e := engine(t, transform.Config{
		Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(input)), nil
		}),
	})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
		BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, streamed := range []bool{false, true} {
		opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
		result, err := sheet.Execute(t.Context(), nil, opts)
		if err != nil {
			t.Fatalf("guarded = %t: %v", streamed, err)
		}

		out, err := result.Serialize(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		const expected = `<root level="2"><a level="5">text<c level="8"/></a><b level="5"/></root>`
		if result.StreamedSourceDocument() != streamed || string(out.Primary) != expected {
			t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), out.Primary, expected)
		}
	}
}

func TestXSLTStreamedParameterErrorFollowsSourceParsing(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:param name="denominator" select="0"/>
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:apply-templates select="." mode="m">
					<xsl:with-param name="p" select="1 idiv $denominator"/>
				</xsl:apply-templates>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="r" mode="m"><xsl:param name="p"/><out value="{$p}"/></xsl:template>
	</xsl:stylesheet>`

	for _, trial := range []struct {
		name, input, code     string
		caught, validArgument bool
	}{
		{"valid source", `<r/>`, "FOAR0001", false, false},
		{"malformed source", `<r/><bad>`, "FODC0002", false, false},
		{"caught parameter error", `<r/>`, "", true, false},
		{"caught parse failure", `<r/><bad>`, "", true, true},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(trial.input)), nil
				}),
			})
			source := style
			if trial.validArgument {
				source = strings.Replace(source, `name="denominator" select="0"`, `name="denominator" select="1"`, 1)
			}

			if trial.caught {
				source = strings.Replace(source, "<xsl:source-document ", "<xsl:try><xsl:source-document ", 1)
				source = strings.Replace(source, "</xsl:source-document>",
					`</xsl:source-document><xsl:catch errors="*"><caught/></xsl:catch></xsl:try>`, 1)
			}

			sheet, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
				result, err := sheet.Execute(t.Context(), nil, opts)
				if streamed && trial.validArgument {
					if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
						t.Fatalf("got %v, want ErrSourceStreamingUnavailable after the caught parse failure", err)
					}

					continue
				}

				if trial.caught {
					if err != nil {
						t.Fatalf("guarded = %t: %v", streamed, err)
					}

					out, err := result.Serialize(t.Context())
					if err != nil {
						t.Fatal(err)
					}

					if string(out.Primary) != "<caught/>" || result.StreamedSourceDocument() != streamed {
						t.Fatalf("guarded = %t: output = %q, streamed = %t", streamed, out.Primary, result.StreamedSourceDocument())
					}

					continue
				}

				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.code {
					t.Fatalf("guarded = %t: got %v, want %s", streamed, err, trial.code)
				}
			}
		})
	}
}

func TestXSLTStreamedEnvelopeConstructsDescendantResults(t *testing.T) {
	t.Parallel()

	const input = `<r><a n="1"><status>a</status><status>b</status><a n="inner"><status>i</status></a></a><group><a n="2"><status>c</status></a><a n="3"/></group></r>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:apply-templates select="." mode="m"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="r" mode="m">
			<out>
				<xsl:for-each select="%s">
					<item n="{@n}" p="{position()}">
						%s
					</item>
				</xsl:for-each>
			</out>
		</xsl:template>
	</xsl:stylesheet>`

	const statuses = `<xsl:attribute name="statuses">
							<xsl:for-each select="status">
								<xsl:if test="position() ne 1"><xsl:text>|</xsl:text></xsl:if>
								<xsl:value-of select="upper-case(.)"/>
							</xsl:for-each>
						</xsl:attribute>`

	for _, trial := range []struct{ name, selectExpr, body, output string }{
		{"all descendants", ".//a", `<xsl:attribute name="statuses" select="''"/>`, `<out><item n="1" p="1" statuses=""/><item n="inner" p="2" statuses=""/><item n="2" p="3" statuses=""/><item n="3" p="4" statuses=""/></out>`},
		{"outermost descendants", "outermost(.//a)", statuses, `<out><item n="1" p="1" statuses="A|B"/><item n="2" p="2" statuses="C"/><item n="3" p="3" statuses=""/></out>`},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(input)), nil
				}),
			})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.selectExpr, trial.body)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
				result, err := sheet.Execute(t.Context(), nil, opts)
				if err != nil {
					t.Fatalf("guarded = %t: %v", streamed, err)
				}

				out, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				if result.StreamedSourceDocument() != streamed || string(out.Primary) != trial.output {
					t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), out.Primary, trial.output)
				}
			}
		})
	}
}

func TestXSLTStreamedEnvelopeGeneralComparisons(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:s="http://www.w3.org/2001/XMLSchema" xpath-default-namespace="urn:orders">
		<xsl:output method="text"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:apply-templates select="." mode="m"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="r" mode="m"><xsl:value-of select="%s"/></xsl:template>
	</xsl:stylesheet>`

	const decimals = `transaction/@value/s:decimal(.) > 9007199254740992`
	const dates = `current-date() = transaction/s:date(@date)`

	for _, trial := range []struct{ name, selectExpr, input, output, errorCode string }{
		{"exact decimal", decimals, `<r xmlns="urn:orders"><transaction value="9007199254740992"/><transaction value="9007199254740992.1"/></r>`, "true", ""},
		{"empty path", decimals, `<r xmlns="urn:orders"><transaction/><transaction xmlns="" value="9007199254740993"/></r>`, "false", ""},
		{"date and timezone", dates, `<r xmlns="urn:orders"><transaction date="2000-01-02"/><transaction date="2000-01-02+05:00"/><transaction date="2000-01-01Z"/></r>`, "true", ""},
		{"late invalid cast", decimals, `<r xmlns="urn:orders"><transaction value="9007199254740993"/><transaction value="bad"/></r>`, "", "FORG0001"},
		{"malformed XML takes precedence", decimals, `<r xmlns="urn:orders"><transaction value="bad"/><broken></r>`, "", "FODC0002"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(trial.input)), nil
				}),
			})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.selectExpr)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				opts := transform.XSLTContext{
					Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed,
					Context: transform.DynamicContext{CurrentTime: time.Date(2000, time.January, 2, 1, 0, 0, 0, time.FixedZone("", 5*60*60))},
				}
				result, err := sheet.Execute(t.Context(), nil, opts)
				if trial.errorCode != "" {
					if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.errorCode {
						t.Fatalf("guarded = %t: got %v, want %s", streamed, err, trial.errorCode)
					}

					continue
				}

				if err != nil {
					t.Fatalf("guarded = %t: %v", streamed, err)
				}

				out, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				if result.StreamedSourceDocument() != streamed || string(out.Primary) != trial.output {
					t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), out.Primary, trial.output)
				}
			}
		})
	}
}

func TestXSLTStreamedEnvelopeMatchOnChildPresence(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:strip-space elements="*"/>
		<xsl:mode streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:apply-templates select="."/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="r[has-children(.)]"><full><xsl:apply-templates/></full></xsl:template>
		<xsl:template match="r[not(has-children())]" mode="#all"><empty/></xsl:template>
		<xsl:template match="a"><a/></xsl:template>
		<xsl:template match="comment()|processing-instruction()"><xsl:copy/></xsl:template>
	</xsl:stylesheet>`

	for _, trial := range []struct{ name, input, output, errorCode string }{
		{"empty", `<r/>`, `<empty/>`, ""},
		{"document siblings", `<?before p?><r/><?after p?>`, `<?before p?><empty/><?after p?>`, ""},
		{"first element once", `<r><a/><a/></r>`, `<full><a/><a/></full>`, ""},
		{"text", `<r>one</r>`, `<full>one</full>`, ""},
		{"stripped space then close", `<r> </r>`, `<empty/>`, ""},
		{"stripped space then comment", `<r> <!--first--><a/></r>`, `<full><!--first--><a/></full>`, ""},
		{"processing instruction", `<r><?p a?></r>`, `<full><?p a?></full>`, ""},
		{"preserved space", `<r xml:space="preserve"> </r>`, `<full> </full>`, ""},
		{"malformed first child", `<r><broken></r>`, "", "FODC0002"},
		{"malformed later child", `<r><!--first--><broken></r>`, "", "FODC0002"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(trial.input)), nil
				}),
			})
			sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
				result, err := sheet.Execute(t.Context(), nil, opts)
				if trial.errorCode != "" {
					if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.errorCode {
						t.Fatalf("guarded = %t: got %v, want %s", streamed, err, trial.errorCode)
					}

					continue
				}

				if err != nil {
					t.Fatalf("guarded = %t: %v", streamed, err)
				}

				out, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				if result.StreamedSourceDocument() != streamed || string(out.Primary) != trial.output {
					t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), out.Primary, trial.output)
				}
			}
		})
	}
}

func TestXSLTStreamedTemplatesDispatchGroundedMaps(t *testing.T) {
	t.Parallel()

	const input = `<r><group><reading n="1.25"/></group><group><reading n="2.5"/></group></r>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:s="http://www.w3.org/2001/XMLSchema" xmlns:m="http://www.w3.org/2005/xpath-functions/map" exclude-result-prefixes="#all">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode streamable="yes" on-no-match="shallow-copy"/>
		<xsl:template match="reading">
			<xsl:copy><xsl:apply-templates select="map{'value': %s}"/></xsl:copy>
		</xsl:template>
		%s
	</xsl:stylesheet>`

	const mapRule = `<xsl:template match=".[. instance of map(*)]" mode="#all">
		<value preserved="{m:get(., 'value')}"><xsl:value-of select="m:get(., 'value')"/></value>
	</xsl:template>`

	const competingRule = `<xsl:template match=".[. instance of map(s:string, s:decimal)]" priority="3">
		<decimal><xsl:value-of select="m:get(., 'value')"/></decimal>
	</xsl:template>`

	const typedOutput = `<r><group><reading><decimal>1.25</decimal></reading></group><group><reading><decimal>2.5</decimal></reading></group></r>`
	const untypedOutput = `<r><group><reading><value preserved="1.25">1.25</value></reading></group><group><reading><value preserved="2.5">2.5</value></reading></group></r>`

	for _, trial := range []struct {
		name, value, rules, want, staticError string
		stream                                bool
	}{
		{"typed rule wins", "s:decimal(@n)", competingRule + mapRule, typedOutput, "", true},
		{"all modes fallback", "s:decimal(@n)", mapRule, untypedOutput, "", true},
		{"source node value", "@n", mapRule, untypedOutput, "XTSE3430", false},
		{"unplanned atomic value", "data(@n)", mapRule, untypedOutput, "", false},
		{"additional predicate", "s:decimal(@n)", strings.Replace(mapRule, "map(*)]", "map(*)][true()]", 1), untypedOutput, "", false},
		{"typed template result", "s:decimal(@n)", strings.Replace(mapRule, `mode="#all"`, `mode="#all" as="element()"`, 1), untypedOutput, "", false},
		{"preserve inherited from another rule", "s:decimal(@n)", mapRule + `<xsl:template match="r"><r xsl:default-validation="preserve"><xsl:apply-templates/></r></xsl:template>`, untypedOutput, "", false},
		{"preserve inherited from a parameter", "s:decimal(@n)", mapRule + `<xsl:template match="group">
			<xsl:param name="p"><tmp xsl:default-validation="preserve">
				<xsl:apply-templates select="map{'value': 1}"/>
			</tmp></xsl:param>
			<group><xsl:value-of select="$p"/><xsl:apply-templates/></group>
		</xsl:template>`, strings.ReplaceAll(untypedOutput, "<group>", "<group>1"), "", false},
		{"unbounded rule body", "s:decimal(@n)", strings.Replace(mapRule, "<value", `<xsl:message select="'visited'"/><value`, 1), untypedOutput, "", false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{EnableXSLTSchemaImports: true})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.value, trial.rules)), transform.XSLTOptions{
				CheckStreamability: trial.staticError == "",
			})
			if err != nil {
				t.Fatal(err)
			}

			doc, err := e.Parse(t.Context(), []byte(input))
			if err != nil {
				t.Fatal(err)
			}

			out, err := sheet.Transform(t.Context(), doc, transform.XSLTContext{})
			if err != nil || string(out.Primary) != trial.want {
				t.Fatalf("ordinary output = %q, err = %v, want %q", out.Primary, err, trial.want)
			}

			result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(input), "https://example.test/items.xml", transform.XSLTContext{})
			if trial.staticError != "" {
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.staticError {
					t.Fatalf("got %v, want %s", err, trial.staticError)
				}

				return
			}

			if !trial.stream {
				if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
					t.Fatalf("got %v, want ErrSourceStreamingUnavailable", err)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			out, err = result.Serialize(t.Context())
			if err != nil || string(out.Primary) != trial.want {
				t.Fatalf("stream output = %q, err = %v, want %q", out.Primary, err, trial.want)
			}
		})
	}
}

func TestXSLTStreamedRecordAppliesOtherModesToCopiesAndChildren(t *testing.T) {
	t.Parallel()

	const input = `<r secret="outside"><record xmlns:p="urn:attr" p:n="a" n="b">one<!--note--><?lab data?><nested>two</nested>three</record></r>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode name="main" streamable="yes"/>
		<xsl:mode name="children" streamable="yes"/>
		%s
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:apply-templates select="." mode="main"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="r" mode="main"><xsl:apply-templates mode="#current"/></xsl:template>
		<xsl:template match="record" mode="main">
			<out>
				<xsl:apply-templates select="copy-of(@*)"/>
				<xsl:apply-templates mode="children"/>
			</out>
		</xsl:template>
		<xsl:template match="@*">
			<a name="{name()}" value="{.}">
				<xsl:if test="namespace-uri() ne ''">
					<xsl:namespace name="{substring-before(name(), ':')}" select="namespace-uri()"/>
				</xsl:if>
			</a>
		</xsl:template>
		<xsl:template match="text()" mode="children"><t><xsl:value-of select="%s"/></t></xsl:template>
		<xsl:template match="comment()|processing-instruction()" mode="children"><xsl:copy/></xsl:template>
		<xsl:template match="nested" mode="children"><nested><xsl:apply-templates mode="#current"/></nested></xsl:template>
	</xsl:stylesheet>`

	const expected = `<out><a xmlns:p="urn:attr" name="p:n" value="a"/><a name="n" value="b"/><t>one</t><!--note--><?lab data?><nested><t>two</t></nested><t>three</t></out>`

	for _, trial := range []struct {
		name, declarations, expression, expected string
		stream                                   bool
	}{
		{"local record and copied attributes", "", ".", expected, true},
		{"ancestor navigation", "", "string(ancestor::r/@secret)", strings.NewReplacer(">one<", ">outside<", ">two<", ">outside<", ">three<", ">outside<").Replace(expected), false},
		{"ungranted accumulator", `<xsl:accumulator name="a" initial-value="0" streamable="yes"><xsl:accumulator-rule match="nested" select="$value + 1"/></xsl:accumulator>`, ".", expected, false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(input)), nil
				}),
			})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.declarations, trial.expression)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
				result, err := sheet.Execute(t.Context(), nil, opts)
				if streamed && !trial.stream {
					if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
						t.Fatalf("got %v, want ErrSourceStreamingUnavailable", err)
					}

					continue
				}

				if err != nil {
					t.Fatalf("guarded = %t: %v", streamed, err)
				}

				out, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				if result.StreamedSourceDocument() != streamed || string(out.Primary) != trial.expected {
					t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), out.Primary, trial.expected)
				}
			}
		})
	}
}

func TestXSLTStreamedRecordDispatchesPrivateCopies(t *testing.T) {
	t.Parallel()

	const input = `<r><loan><amount>001.20</amount><amount>003.40</amount></loan><loan><amount>005.60</amount></loan></r>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="#all">
		<xsl:import-schema>
			<xs:schema>
				<xs:element name="r"><xs:complexType><xs:sequence>
					<xs:element ref="loan" maxOccurs="unbounded"/>
				</xs:sequence></xs:complexType></xs:element>
				<xs:element name="loan"><xs:complexType><xs:sequence>
					<xs:element name="amount" type="xs:decimal" maxOccurs="unbounded"/>
				</xs:sequence></xs:complexType></xs:element>
			</xs:schema>
		</xsl:import-schema>
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<out><xsl:source-document href="items.xml" streamable="yes" validation="%s">
				<xsl:apply-templates select="." mode="m"/>
			</xsl:source-document></out>
		</xsl:template>
		<xsl:template match="loan" mode="m">
			<xsl:variable name="prefix" select="if (true()) then '#' else ''"/>
			<xsl:variable name="saved"><xsl:copy-of select="." validation="%s"/></xsl:variable>
			<copy prefix="{$prefix}"><xsl:apply-templates select="$saved/loan/amount"/></copy>
		</xsl:template>
		<xsl:template match="amount">%s</xsl:template>
	</xsl:stylesheet>`

	const body = `<v p="{position()}" size="{last()}"><xsl:value-of select="data(.)"/></v>`
	const typed = `<out><copy prefix="#"><v p="1" size="2">1.2</v><v p="2" size="2">3.4</v></copy><copy prefix="#"><v p="1" size="1">5.6</v></copy></out>`
	const untyped = `<out><copy prefix="#"><v p="1" size="2">001.20</v><v p="2" size="2">003.40</v></copy><copy prefix="#"><v p="1" size="1">005.60</v></copy></out>`

	for _, trial := range []struct {
		name, source, copy, body, expected string
		qualified                          bool
		stream                             bool
	}{
		{"preserve type and focus", "strict", "preserve", body, typed, false, true},
		{"qualified record variable", "strict", "preserve", body, typed, true, true},
		{"strip copy types", "strict", "strip", body, untyped, false, true},
		{"unvalidated source", "strip", "strip", body, untyped, false, true},
		{"raw return from destination", "strict", "preserve", `<xsl:try select="."><xsl:catch/></xsl:try>`, "", false, false},
		{"preserving destination constructor", "strict", "preserve", strings.Replace(body, "<v ", `<v xsl:validation="preserve" `, 1), typed, false, false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				EnableXSLTSchemaImports: true,
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(input)), nil
				}),
			})
			source := fmt.Sprintf(style, trial.source, trial.copy, trial.body)
			if trial.qualified {
				source = strings.NewReplacer(
					`name="saved"`, `xmlns:p="urn:record" name="p:saved"`,
					`select="$saved/`, `xmlns:q="urn:record" select="$q:saved/`,
				).Replace(source)
			}
			sheet, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
				result, err := sheet.Execute(t.Context(), nil, opts)
				if streamed && !trial.stream {
					if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
						t.Fatalf("got %v, want ErrSourceStreamingUnavailable", err)
					}

					continue
				}

				if err != nil {
					t.Fatalf("guarded = %t: %v", streamed, err)
				}

				out, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				if result.StreamedSourceDocument() != streamed || trial.expected != "" && string(out.Primary) != trial.expected {
					t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), out.Primary, trial.expected)
				}
			}
		})
	}
}

func TestXSLTValidatedSourceWhitespacePositions(t *testing.T) {
	t.Parallel()

	const input = "<r>  <item>  <v> </v>  <v>two</v>  </item>  <item>  <v>three</v> </item>  </r>"
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="#all">
		<xsl:import-schema><xs:schema>
			<xs:element name="r"><xs:complexType mixed="%s"><xs:sequence>
				<xs:element ref="item" maxOccurs="unbounded"/>
			</xs:sequence></xs:complexType></xs:element>
			<xs:element name="item"><xs:complexType mixed="%s"><xs:sequence>
				<xs:element name="v" type="xs:string" maxOccurs="unbounded"/>
			</xs:sequence></xs:complexType></xs:element>
		</xs:schema></xsl:import-schema>
		<xsl:preserve-space elements="*"/>
		<xsl:output method="text"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes" validation="strict">
				<xsl:apply-templates select="." mode="m"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="item" mode="m">[<xsl:value-of select="position()"/><xsl:apply-templates mode="m"/>]</xsl:template>
		<xsl:template match="v" mode="m">(<xsl:value-of select="position()"/>:<xsl:value-of select="."/>)</xsl:template>
	</xsl:stylesheet>`

	e := engine(t, transform.Config{
		EnableXSLTSchemaImports: true,
		Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(input)), nil
		}),
	})

	for _, test := range []struct{ root, item, want string }{
		{"false", "false", "[1(1: )(2:two)][2(1:three)]"},
		{"true", "false", "  [2(1: )(2:two)]  [4(1:three)]  "},
		{"false", "true", "[1  (2: )  (4:two)  ][2  (2:three) ]"},
	} {
		sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, test.root, test.item)), transform.XSLTOptions{
			BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
		})
		if err != nil {
			t.Fatal(err)
		}

		for _, streamed := range []bool{false, true} {
			result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed})
			if err != nil {
				t.Fatalf("mixed=%s/%s streamed=%t: %v", test.root, test.item, streamed, err)
			}

			out, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			if result.StreamedSourceDocument() != streamed || string(out.Primary) != test.want {
				t.Errorf("mixed=%s/%s streamed=%t: got %q (streamed=%t), want %q", test.root, test.item, streamed, out.Primary, result.StreamedSourceDocument(), test.want)
			}
		}
	}
}

func TestXSLTStreamedValidatedAncestorInspectionKeepsLogicalIdentity(t *testing.T) {
	t.Parallel()

	const input = `<r version="007"><item><leaf><v/></leaf><leaf/></item><item><leaf/><leaf><v/></leaf></item></r>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="#all">
		<xsl:import-schema>
			<xs:schema>
				<xs:element name="r"><xs:complexType><xs:sequence>
					<xs:element ref="item" maxOccurs="unbounded"/>
				</xs:sequence><xs:attribute name="version" type="xs:integer" use="required"/></xs:complexType></xs:element>
				<xs:element name="item"><xs:complexType><xs:sequence>
					<xs:element name="leaf" minOccurs="0" maxOccurs="unbounded"><xs:complexType><xs:sequence>
						<xs:element name="v" type="xs:string" minOccurs="0"/>
					</xs:sequence></xs:complexType></xs:element>
				</xs:sequence></xs:complexType></xs:element>
			</xs:schema>
		</xsl:import-schema>
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<out><xsl:source-document href="items.xml" streamable="yes" validation="strict">
				<xsl:apply-templates select="." mode="m"/>
			</xsl:source-document></out>
		</xsl:template>
		<xsl:template match="leaf" mode="m">
			<xsl:variable name="children"><xsl:copy-of select="child::node()"/></xsl:variable>
			<seen root="{generate-id(ancestor::r)}" rootAttr="{generate-id(ancestor::r/@version)}"
				rootDoc="{generate-id(ancestor::document-node())}" parent="{generate-id(..)}"
				typed="{ancestor::r/@version instance of attribute(version, xs:integer)}"
				value="{ancestor::r/@version}" parentName="{name(..)}"
				nil="{nilled(..)}" hasRoot="{exists(ancestor::r)}" children="{count($children/*)}"/>
		</xsl:template>
	</xsl:stylesheet>`

	type observation struct {
		Root       string `xml:"root,attr"`
		RootAttr   string `xml:"rootAttr,attr"`
		RootDoc    string `xml:"rootDoc,attr"`
		Parent     string `xml:"parent,attr"`
		Value      string `xml:"value,attr"`
		ParentName string `xml:"parentName,attr"`
		Nil        string `xml:"nil,attr"`
		Children   int    `xml:"children,attr"`
		Typed      bool   `xml:"typed,attr"`
		HasRoot    bool   `xml:"hasRoot,attr"`
	}

	e := engine(t, transform.Config{
		EnableXSLTSchemaImports: true,
		Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(input)), nil
		}),
	})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
		BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, streamed := range []bool{false, true} {
		opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
		result, err := sheet.Execute(t.Context(), nil, opts)
		if err != nil {
			t.Fatalf("guarded = %t: %v", streamed, err)
		}

		out, err := result.Serialize(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		var observed struct {
			Seen []observation `xml:"seen"`
		}
		if err := xml.Unmarshal(out.Primary, &observed); err != nil {
			t.Fatal(err)
		}

		if result.StreamedSourceDocument() != streamed || len(observed.Seen) != 4 {
			t.Fatalf("guarded = %t: streamed = %t, output = %s", streamed, result.StreamedSourceDocument(), out.Primary)
		}

		ref := observed.Seen[0]
		if ref.Root == "" || ref.RootAttr == "" || ref.RootDoc == "" || ref.Parent == "" ||
			ref.Root == ref.RootAttr || ref.Root == ref.RootDoc || ref.RootAttr == ref.RootDoc {
			t.Fatalf("guarded = %t: invalid identities %+v", streamed, ref)
		}

		for idx, item := range observed.Seen {
			if item.Root != ref.Root || item.RootAttr != ref.RootAttr || item.RootDoc != ref.RootDoc ||
				!item.Typed || item.Value != "7" || item.ParentName != "item" || item.Nil != "false" || !item.HasRoot ||
				item.Children != [4]int{1, 0, 0, 1}[idx] || item.Parent == "" ||
				item.Parent != observed.Seen[idx/2*2].Parent || item.Parent == observed.Seen[(1-idx/2)*2].Parent {
				t.Fatalf("guarded = %t: record %d: %+v, all observations %+v", streamed, idx, item, observed.Seen)
			}
		}
	}
}

type trackedStreamTestReader struct {
	io.Reader
	close func()
}

func (r trackedStreamTestReader) Close() error {
	r.close()

	return nil
}

func TestXSLTStreamedTunnelsCarryIndependentSourceElements(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="#all">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode streamable="yes"/>
		<xsl:mode name="secondary" streamable="%s"/>
		<xsl:template name="start">
			<out><xsl:source-document href="items.xml" streamable="yes">
				<xsl:apply-templates select="." xml:base="https://example.test/other/">
					<xsl:with-param name="p" tunnel="yes" select="17"/>
				</xsl:apply-templates>
			</xsl:source-document></out>
		</xsl:template>
		<xsl:template match="/">
			<xsl:variable name="titles" as="element()*">%s</xsl:variable>
			<xsl:apply-templates><xsl:with-param name="q" select="$titles" tunnel="yes"/></xsl:apply-templates>
		</xsl:template>
		<xsl:template match="title"/>
		<xsl:template match="title" mode="secondary"><xsl:copy-of select="."/></xsl:template>
		<xsl:template match="text()|skip" mode="secondary"/>
		<xsl:template match="item">
			<xsl:param name="p" as="xs:integer" required="yes" tunnel="yes"/>
			<xsl:param name="q" as="element(title)*" required="yes" tunnel="yes"/>
			<item p="{$p}" value="{.}"><xsl:sequence select="$q"/></item>
		</xsl:template>
	</xsl:stylesheet>`

	testStreamBindings(t, style, checkStreamedTunnelElements, "titles", "q")
}

func checkStreamedTunnelElements(t *testing.T, style string) {
	t.Helper()

	const nested = `<xsl:source-document href="sections.xml" streamable="yes">
		<xsl:apply-templates select="." mode="secondary"/>
	</xsl:source-document>`
	const loaded = `<xsl:apply-templates select="doc('sections.xml')" mode="secondary"/>`
	const input = `<r><item>a</item><item>b</item></r>`
	const sections = `<sections><title>One</title><title>Two</title></sections>`
	const want = `<out><item p="17" value="a"><title>One</title><title>Two</title></item><item p="17" value="b"><title>One</title><title>Two</title></item></out>`

	for _, trial := range []struct {
		name, mode, source, input, secondary, malformed string
		bounded, sameSource                             bool
	}{
		{"loaded independent document", "no", loaded, input, sections, "", false, false},
		{"nested streamed document", "yes", nested, input, sections, "", false, false},
		{"doc references the open source", "no", strings.Replace(loaded, "sections.xml", "items.xml", 1), strings.Replace(input, "<r>", "<r><title>One</title><title>Two</title>", 1), "", "", false, true},
		{"nested document exceeds tree limit", "yes", nested, input, strings.Replace(sections, "<title>Two", strings.Repeat("<skip/>", 300)+"<title>Two", 1), "", true, false},
		{"malformed loaded document", "no", loaded, input, "<sections><wrong></sections>", "sections.xml", false, false},
		{"malformed nested document", "yes", nested, input, "<sections><wrong></sections>", "sections.xml", false, false},
		{"malformed outer document takes priority", "yes", nested, "<r><item>a</item><wrong></r>", "<sections><wrong></sections>", "items.xml", false, false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			for _, streamed := range []bool{false, true} {
				opened, closed := 0, 0
				resolver := transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
					var input string

					switch uri {
					case "https://example.test/plan/items.xml":
						input = trial.input
					case "https://example.test/plan/sections.xml":
						input = trial.secondary
					default:
						return nil, fmt.Errorf("unexpected URI %q", uri)
					}

					opened++

					return trackedStreamTestReader{Reader: strings.NewReader(input), close: func() { closed++ }}, nil
				})
				e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 128}, Resolver: resolver})
				sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.mode, trial.source)), transform.XSLTOptions{
					BaseURI: "https://example.test/plan/main.xsl", CheckStreamability: true,
				})
				if err != nil {
					t.Fatal(err)
				}

				opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
				result, err := sheet.Execute(t.Context(), nil, opts)
				if opened != closed {
					t.Fatalf("guarded = %t: opened %d readers, closed %d", streamed, opened, closed)
				}

				if streamed && trial.sameSource {
					if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
						t.Fatalf("got %v, want ErrSourceStreamingUnavailable", err)
					}

					continue
				}

				if trial.malformed != "" {
					if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "FODC0002" || !strings.Contains(err.Error(), trial.malformed) {
						t.Fatalf("guarded = %t: got %v, want FODC0002 on %s", streamed, err, trial.malformed)
					}

					continue
				}

				if !streamed && trial.bounded {
					if err == nil {
						t.Fatal("ordinary execution passed the secondary tree limit")
					}

					continue
				}

				if err != nil {
					t.Fatalf("guarded = %t: %v", streamed, err)
				}

				out, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				expectedReads := 2
				if trial.sameSource {
					expectedReads = 1
				}

				if opened != expectedReads || result.StreamedSourceDocument() != streamed || string(out.Primary) != want {
					t.Fatalf("guarded = %t: reads = %d, streamed = %t, output = %q, want %q", streamed, opened, result.StreamedSourceDocument(), out.Primary, want)
				}
			}
		})
	}
}

func TestXSLTTemplateDispatchUsesEachDeclarationBaseURI(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:include href="../lib/helper.xsl"/>
		<xsl:output method="text"/>
		<xsl:template match="/">
			<xsl:apply-templates select="r" xml:base="caller/"/>
		</xsl:template>
		<xsl:template match="r" xml:base="matched/">
			<xsl:value-of select="static-base-uri()"/>
			<xsl:call-template name="named" xml:base="call/">
				<xsl:with-param name="site" select="static-base-uri()"/>
			</xsl:call-template>
			<xsl:apply-templates select="map{}" mode="map" xml:base="apply/"/>
			<xsl:call-template name="recursive"/>
		</xsl:template>
		<xsl:template name="named" xml:base="named/">
			<xsl:param name="site"/>
			<xsl:text>|</xsl:text><xsl:value-of select="$site"/>
			<xsl:text>|</xsl:text><xsl:value-of select="static-base-uri()"/>
		</xsl:template>
		<xsl:template match=".[. instance of map(*)]" mode="map" xml:base="map/">
			<xsl:text>|</xsl:text><xsl:value-of select="static-base-uri()"/>
		</xsl:template>
	</xsl:stylesheet>`

	const module = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:template name="recursive">
			<xsl:param name="depth" select="2"/>
			<xsl:if test="$depth gt 0">
				<xsl:call-template name="recursive"><xsl:with-param name="depth" select="$depth - 1"/></xsl:call-template>
				<xsl:value-of select="concat('|', static-base-uri())"/>
			</xsl:if>
		</xsl:template>
	</xsl:stylesheet>`

	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
		if uri != "https://example.test/lib/helper.xsl" {
			return nil, fmt.Errorf("unexpected URI %q", uri)
		}

		return io.NopCloser(strings.NewReader(module)), nil
	})})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{BaseURI: "https://example.test/plan/main.xsl"})
	if err != nil {
		t.Fatal(err)
	}

	doc, err := e.Parse(t.Context(), []byte("<r/>"))
	if err != nil {
		t.Fatal(err)
	}

	out, err := sheet.Transform(t.Context(), doc, transform.XSLTContext{})
	const expected = "https://example.test/plan/matched/|https://example.test/plan/matched/call/|https://example.test/plan/named/|https://example.test/plan/map/|https://example.test/lib/helper.xsl|https://example.test/lib/helper.xsl"

	if err != nil || string(out.Primary) != expected {
		t.Fatalf("got %q, err = %v, want %q", out.Primary, err, expected)
	}
}

func TestXSLTStreamedSetOperandsKeepSiblingPositionsAndIdentity(t *testing.T) {
	t.Parallel()

	const xml = `<r>
		<group kind="take"><item>1</item><noise/><item>2<group kind="take"><item>A</item><item>B</item></group></item></group>
		<group kind="skip"><item>3</item><item>4</item></group>
		<group kind="take" xml:id=" key "><item>5</item><item>6</item></group>
	</r>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:value-of select="%s" separator="|"/>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`

	const byKind = "/r/group[@kind='take']/item[2]"
	const union = "/r/group[2]/item[2] union " + byKind

	for _, trial := range []struct {
		name, expression, output string
		unsupported              bool
	}{
		{"union across records", union, "2AB|4|6", false},
		{"same physical node", byKind + " intersect /r/group[1]/item[2]", "2AB", false},
		{"normalized xml:id", byKind + " except /r/group[@xml:id='key']/item[2]", "2AB", false},
		{"positions of the union", "(" + union + ")[position() mod 2 = 0]", "4", false},
		{"atomic map over the union", "(" + union + ") ! string(.)", "2AB|4|6", false},
		{"modulo on the operand", "/r/group[position() mod 2 = 1]/item[2] except /r/group[position() = 3 to 4]/item[2]", "2AB", false},
		{"overlapping operand ranges", "/r/group[position() = 1 to 2]/item[2] intersect /r/group[position() = 2 to 3]/item[2]", "4", false},
		{"empty operand range", "/r/group[position() = 3 to 2]/item[2] union /r/group[2]/item[2]", "4", false},
		{"nested matching groups", "count(//group[@kind='take']/item union /r/group[2]/item[2])", "7", false},
		{"explicit descendant position", "descendant::item[2] union /r/group[2]/item[2]", "2AB|4", true},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(xml)), nil
			})})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.expression)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
					Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed,
				})
				if streamed && trial.unsupported {
					if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
						t.Fatalf("got %v, want ErrSourceStreamingUnavailable", err)
					}

					continue
				}

				if err != nil {
					t.Fatalf("guarded = %t: %v", streamed, err)
				}

				out, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				if result.StreamedSourceDocument() != streamed || string(out.Primary) != trial.output {
					t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), out.Primary, trial.output)
				}
			}
		})
	}
}

func TestXSLTStreamedSetPathsWithInternalDescendants(t *testing.T) {
	t.Parallel()

	const input = `<r><catalog><price>1<price>3</price></price><item><price>2</price><z><price>4</price></z></item><z><item><price>8</price></item></z></catalog><outside><item><price>16</price></item></outside><price>32</price></r>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes"><out>%s</out></xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`

	const path = `/r/catalog//price %s /r//item/price`

	for _, trial := range []struct{ name, body, input, output string }{
		{"sum union", `<xsl:value-of select="sum(` + fmt.Sprintf(path, "|") + `)"/>`, input, "<out>46</out>"},
		{"sum intersection", `<xsl:value-of select="sum(` + fmt.Sprintf(path, "intersect") + `)"/>`, input, "<out>10</out>"},
		{"sum difference", `<xsl:value-of select="sum(` + fmt.Sprintf(path, "except") + `)"/>`, input, "<out>20</out>"},
		{"explicit descendant axis", `<xsl:value-of select="count(/r/catalog/descendant::price | /r//item/price)"/>`, input, "<out>6</out>"},
		{"copy in source order", `<xsl:copy-of select="` + fmt.Sprintf(path, "|") + `"/>`, input, "<out><price>1<price>3</price></price><price>3</price><price>2</price><price>4</price><price>8</price><price>16</price></out>"},
		{"malformed after matches", `<xsl:value-of select="exists(` + fmt.Sprintf(path, "|") + `)"/>`, strings.Replace(input, "</r>", "<broken></r>", 1), ""},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(trial.input)), nil
				}),
			})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.body)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
				result, err := sheet.Execute(t.Context(), nil, opts)
				if trial.output == "" {
					if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "FODC0002" {
						t.Fatalf("guarded = %t: got %v, want FODC0002", streamed, err)
					}

					continue
				}

				if err != nil {
					t.Fatalf("guarded = %t: %v", streamed, err)
				}

				out, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				if result.StreamedSourceDocument() != streamed || string(out.Primary) != trial.output {
					t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), out.Primary, trial.output)
				}
			}
		})
	}
}

func TestXSLTStreamedWherePopulatedWithFirstDescendant(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="#all">
		<xsl:import-schema><xs:schema><xs:element name="value" type="xs:integer"/></xs:schema></xsl:import-schema>
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:template name="start">
			<out><xsl:source-document href="items.xml" streamable="yes">
				<xsl:where-populated>
					<xsl:for-each select="%s">
						<value xsl:validation="strict">
							<xsl:value-of select="@n"/>
							<xsl:on-empty select="%s"/>
						</value>
					</xsl:for-each>
				</xsl:where-populated>
			</xsl:source-document></out>
		</xsl:template>
	</xsl:stylesheet>`

	const head = "head(//candidate)"

	for _, trial := range []struct {
		name, input, selectExpr, fallback, output, errorCode string
		unsupported                                          bool
	}{
		{"first matching start tag", `<r><candidate n="5"><candidate n="9"/></candidate></r>`, head, "29", "<out><value>5</value></out>", "", false},
		{"valid empty fallback", `<r><candidate/><candidate n="17"/></r>`, head, "29", "<out><value>29</value></out>", "", false},
		{"no matching node", `<r><different/></r>`, head, "'bad'", "<out/>", "", false},
		{"invalid fallback", `<r><candidate/></r>`, head, "'bad'", "", "XTTE1510", false},
		{"XML error before result validation", `<r><candidate/><broken></r>`, head, "'bad'", "", "FODC0002", false},
		{"wildcard selects the document element", `<r n="5"><candidate n="9"/></r>`, "head(//*)", "29", "<out><value>5</value></out>", "", true},
		{"unbounded population", `<r><candidate n="5"/><candidate n="9"/></r>`, "//candidate", "29", "<out><value>5</value><value>9</value></out>", "", true},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				EnableXSLTSchemaImports: true,
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(trial.input)), nil
				}),
			})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.selectExpr, trial.fallback)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
				result, err := sheet.Execute(t.Context(), nil, opts)
				if streamed && trial.unsupported {
					if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
						t.Fatalf("got %v, want ErrSourceStreamingUnavailable", err)
					}

					continue
				}

				if trial.errorCode != "" {
					if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.errorCode {
						t.Fatalf("guarded = %t: got %v, want %s", streamed, err, trial.errorCode)
					}

					continue
				}

				if err != nil {
					t.Fatalf("guarded = %t: %v", streamed, err)
				}

				out, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				if result.StreamedSourceDocument() != streamed || string(out.Primary) != trial.output {
					t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), out.Primary, trial.output)
				}
			}
		})
	}
}

func TestXSLTStreamedWherePopulatedPreservesCatchBoundaries(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:err="http://www.w3.org/2005/xqt-errors" exclude-result-prefixes="#all">
		<xsl:import-schema><xs:schema><xs:element name="value" type="xs:integer"/></xs:schema></xsl:import-schema>
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:variable name="skip" select="false()"/>
		<xsl:template name="start">
			<xsl:source-document href="control.xml" streamable="yes"/>
			<xsl:try>
				<xsl:source-document href="items.xml" streamable="yes">
					<xsl:try>
						<xsl:where-populated>
							<xsl:for-each select="head(//candidate)">
								<value xsl:validation="strict"><xsl:on-empty select="'bad'"/></value>
							</xsl:for-each>
						</xsl:where-populated>
						<xsl:catch errors="err:FODC0002 err:XTTE1510 err:FOAR0001"><inner/></xsl:catch>
					</xsl:try>
				</xsl:source-document>
				<xsl:catch errors="err:FODC0002"><outer/></xsl:catch>
			</xsl:try>
		</xsl:template>
	</xsl:stylesheet>`

	for _, trial := range []struct {
		name, input, want, selection string
		nonRollback                  bool
	}{
		{"result validation is caught inside", `<r><candidate/></r>`, "<inner/>", "", false},
		{"input parse is caught outside", `<r><candidate/><broken></r>`, "<outer/>", "", false},
		{"input parse is caught outside a plain loop", `<r><candidate/><broken></r>`, "<outer/>", "head(//candidate)", false},
		{"input parse precedes an empty conditional arm", `<r><candidate/><broken></r>`, "<outer/>", "if ($skip) then head(//candidate) else ()", false},
		{"input parse precedes the other conditional arm", `<r><candidate/><broken></r>`, "<outer/>", "if ($skip) then head(//candidate) else head(/r/candidate)", false},
		{"predicate failure remains inside", `<r><candidate/></r>`, "<inner/>", "if ($skip) then head(//candidate) else /r/candidate[1 idiv 0 eq 0]", false},
		{"input parse precedes predicate failure", `<r><candidate/><broken></r>`, "<outer/>", "if ($skip) then head(//candidate) else /r/candidate[1 idiv 0 eq 0]", false},
		{"outer non-rollback try defers to the tree path", `<r><candidate/><broken></r>`, "<outer/>", "", true},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				EnableXSLTSchemaImports: true,
				Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
					if strings.HasSuffix(uri, "/control.xml") {
						return io.NopCloser(strings.NewReader("<r/>")), nil
					}

					return io.NopCloser(strings.NewReader(trial.input)), nil
				}),
			})
			source := style
			if trial.selection != "" {
				source = strings.NewReplacer("<xsl:where-populated>", "", "</xsl:where-populated>", "", "head(//candidate)", trial.selection).Replace(source)
			}

			if trial.nonRollback {
				source = strings.Replace(source, "<xsl:try>", `<xsl:try rollback-output="no">`, 1)
				source = strings.Replace(source, `href="items.xml" streamable="yes">`, `href="items.xml" streamable="yes"><before/>`, 1)
			}

			sheet, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
				result, err := sheet.Execute(t.Context(), nil, opts)
				if streamed && trial.nonRollback {
					if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
						t.Fatalf("got %v, want ErrSourceStreamingUnavailable", err)
					}

					continue
				}

				if err != nil {
					t.Fatalf("guarded = %t: %v", streamed, err)
				}

				out, err := result.Serialize(t.Context())
				if err != nil || result.StreamedSourceDocument() != streamed || string(out.Primary) != trial.want {
					t.Fatalf("guarded = %t: output = %q, err = %v, want %q", streamed, out.Primary, err, trial.want)
				}
			}
		})
	}
}

func TestXSLTStreamedContinuationKeepsEarlierOperandErrors(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:variable name="prefix" as="map(*)" select="map{'k': 1}"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:value-of select="%s"/>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`

	const path = "data(one-or-more(/r/item))"

	for _, trial := range []struct {
		name, expression, input, errorCode string
	}{
		{"comma prefix", "(-$prefix, " + path + ")", "<r/>", "FOTY0013"},
		{"array prefix", "[-$prefix, " + path + "]", "<r/>", "FOTY0013"},
		{"insertion prefix", "insert-before(-$prefix, 1, " + path + ")", "<r/>", "FOTY0013"},
		{"stream expression error", "('a', " + path + ")", "<r/>", "FORG0004"},
		{"XML error wins", "(-$prefix, " + path + ")", "<r><broken></r>", "FODC0002"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(trial.input)), nil
			})})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.expression)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				_, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
					Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed,
				})
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.errorCode {
					t.Fatalf("guarded = %t: got %v, want %s", streamed, err, trial.errorCode)
				}
			}
		})
	}
}

func TestXSLTStreamedMapConstructsDetachedSequenceValues(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:variable name="extra" as="element()"><g>G</g></xsl:variable>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:value-of select="/r/item ! %s" separator="|"/>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`

	const source = `<r><item>a b</item><item>c d</item></r>`

	for _, trial := range []struct {
		name, expression, input, output, errorCode string
	}{
		{"comma", `(tokenize(., ' '), $extra)`, source, "a|b|G|c|d|G", ""},
		{"insert-before", `insert-before($extra, 1, tokenize(., ' '))`, source, "a|b|G|c|d|G", ""},
		{"square array", `[$extra, (), tokenize(., ' ')]`, source, "G|a|b|G|c|d", ""},
		{"invalid regex", `[$extra, tokenize(., '[')]`, source, "", "FORX0002"},
		{"XML error wins", `[$extra, tokenize(., '[')]`, `<r><item>a</item><trailing></r>`, "", "FODC0002"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(trial.input)), nil
			})})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.expression)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
				result, err := sheet.Execute(t.Context(), nil, opts)
				if trial.errorCode != "" {
					if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.errorCode {
						t.Fatalf("guarded = %t: got %v, want %s", streamed, err, trial.errorCode)
					}

					continue
				}

				if err != nil {
					t.Fatalf("guarded = %t: %v", streamed, err)
				}

				out, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				if result.StreamedSourceDocument() != streamed || string(out.Primary) != trial.output {
					t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), out.Primary, trial.output)
				}
			}
		})
	}
}

func TestXSLTStreamedComparisonsSelectLocalLeafValuesBeforeComparing(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes"><xsl:value-of select="%s"/></xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`

	const comparison = `/r/p/text()[if (string(.) eq 'boom') then (1 idiv 0 eq 0) else true()] = 42`

	for _, trial := range []struct{ name, selectExpr, input, output, errorCode string }{
		{"filtered data", `/r/p/data()[. &lt; 1000][. &gt; 0] = 42`, `<r><p>1234</p><p>42</p></r>`, "true", ""},
		{"filtered text", `/r/p/text()[. &lt; 1000][. &gt; 0] > 45`, `<r><p>1234</p><p>42</p></r>`, "false", ""},
		{"filtered number on the right", `42 = /r/p/number()[. &gt; 0]`, `<r><p>non-numeric</p><p>42</p></r>`, "true", ""},
		{"filtered attributes", `/r/p/@value[xs:decimal(.) gt 0] = 42`, `<r><p value="-1"/><p value="042.0"/></r>`, "true", ""},
		{"atomic computation on the right", `42 = /r/p/(abs(@value) * 2)`, `<r><p value="-21"/><p value="1"/></r>`, "true", ""},
		{"predicate position resets for each parent", `/r/g/p[position() eq 2]/text() = 42`, `<r><g><p>42</p><p>0</p></g><g><p>0</p><p>42</p></g></r>`, "true", ""},
		{"no matching parents", comparison, `<r><other>42</other></r>`, "false", ""},
		{"selection error after match", comparison, `<r><p>42</p><p>boom</p></r>`, "", "FOAR0001"},
		{"selection error after failed comparison", comparison, `<r><p>oops</p><p>boom</p></r>`, "", "FOAR0001"},
		{"late leaf failure with a parent filter", strings.Replace(comparison, "/r/p/", "/r/p[@keep = 'yes']/", 1), `<r><p keep="yes">42</p><p keep="yes">boom</p></r>`, "", "FOAR0001"},
		{"parent filter failures precede leaf failures", `/r/p[if (@flag eq 'boom') then (1 idiv 0 eq 0) else true()]/text()[xs:decimal(.) gt 0] = 42`, `<r><p>oops</p><p flag="boom">4</p></r>`, "", "FOAR0001"},
		{"comparison error without selection error", comparison, `<r><p>oops</p></r>`, "", "FORG0001"},
		{"XML error before XPath errors", comparison, `<r><p>oops</p><p>boom</p><broken></r>`, "", "FODC0002"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(trial.input)), nil
				}),
			})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.selectExpr)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
				result, err := sheet.Execute(t.Context(), nil, opts)
				if trial.errorCode != "" {
					if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.errorCode {
						t.Fatalf("guarded = %t: got %v, want %s", streamed, err, trial.errorCode)
					}

					continue
				}

				if err != nil {
					t.Fatalf("guarded = %t: %v", streamed, err)
				}

				out, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				if result.StreamedSourceDocument() != streamed || string(out.Primary) != trial.output {
					t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), out.Primary, trial.output)
				}
			}
		})
	}
}

func TestXSLTStreamedEnvelopeCopyLoopPreservesDescendantOrder(t *testing.T) {
	t.Parallel()

	const input = `<root><a id="A"><b link="B">nested</b></a><c id="C"/></root>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:apply-templates select="." mode="m"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="root" mode="m">
			<xsl:variable name="copies" as="node()*">
				<xsl:for-each select=".//*">
					<xsl:copy select="."/>
					<xsl:copy-of select="@*"/>
				</xsl:for-each>
			</xsl:variable>
			<out count="{count($copies)}"
			     order="{$copies[1] instance of element(a) and $copies[2] instance of attribute(id) and
			             $copies[3] instance of element(b) and $copies[4] instance of attribute(link) and
			             $copies[5] instance of element(c) and $copies[6] instance of attribute(id)}"
			     shallow="{string($copies[1]) = ''}" last="{$copies[6]}"/>
		</xsl:template>
	</xsl:stylesheet>`

	e := engine(t, transform.Config{
		Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(input)), nil
		}),
	})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
		BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, streamed := range []bool{false, true} {
		opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
		result, err := sheet.Execute(t.Context(), nil, opts)
		if err != nil {
			t.Fatalf("guarded = %t: %v", streamed, err)
		}

		out, err := result.Serialize(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		const expected = `<out count="6" order="true" shallow="true" last="C"/>`
		if result.StreamedSourceDocument() != streamed || string(out.Primary) != expected {
			t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), out.Primary, expected)
		}
	}
}

func TestXSLTStreamedUntypedEnvelopeScalarProjection(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:strip-space elements="*"/>
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:apply-templates select="." mode="m"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="r" mode="m"><out value="{%s}"/></xsl:template>
	</xsl:stylesheet>`
	const overlap = `<r><section><n>1<section><n>2</n></section>5</n></section></r>`

	for _, trial := range []struct {
		name, input, expr, value, code string
		nonRollback                    bool
	}{
		{"overlapping descendant sum", overlap, "sum(.//section/n)", "127", "", false},
		{"overlapping descendant mean", overlap, "avg(.//section/n)", "63.5", "", false},
		{"folds in document order", `<r><n>1e16</n><n>-1e16</n><n>1</n></r>`, "sum(n)", "1", "", false},
		{"empty sum", `<r/>`, "sum(n)", "0", "", false},
		{"empty mean", `<r/>`, "avg(n)", "", "", false},
		{"single prefix", `<r><n>0123</n></r>`, "starts-with(n, '0')", "true", "", false},
		{"empty selection", `<r/>`, "starts-with(n, '0')", "false", "", false},
		{"empty prefix", `<r/>`, "starts-with(n, '')", "true", "", false},
		{"duplicate singleton", `<r><n>01</n><n>02</n></r>`, "starts-with(n, '0')", "", "XPTY0004", false},
		{"malformed trailing XML", `<r><n>01</n><n>02</n></r><bad>`, "starts-with(n, '0')", "", "FODC0002", false},
		{"non-rollback try", `<r><n>01</n></r><bad>`, "starts-with(n, '0')", "", "", true},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(trial.input)), nil
				}),
			})
			source := fmt.Sprintf(style, trial.expr)
			if trial.nonRollback {
				source = strings.Replace(source, "<xsl:source-document ", `<xsl:try rollback-output="no"><xsl:source-document `, 1)
				source = strings.Replace(source, "</xsl:source-document>",
					`</xsl:source-document><xsl:catch errors="*"><caught/></xsl:catch></xsl:try>`, 1)
			}

			sheet, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
				result, err := sheet.Execute(t.Context(), nil, opts)
				if streamed && trial.nonRollback {
					if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
						t.Fatalf("got %v, want ErrSourceStreamingUnavailable", err)
					}

					continue
				}

				if trial.code != "" {
					if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.code {
						t.Fatalf("guarded = %t: got %v, want %s", streamed, err, trial.code)
					}

					continue
				}

				if err != nil {
					t.Fatalf("guarded = %t: %v", streamed, err)
				}

				out, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				expected := `<out value="` + trial.value + `"/>`
				if trial.nonRollback {
					expected = "<caught/>"
				}

				if result.StreamedSourceDocument() != streamed || string(out.Primary) != expected {
					t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), out.Primary, expected)
				}
			}
		})
	}
}

func TestXSLTStreamedEnvelopeScalarProjectionWithActiveAccumulator(t *testing.T) {
	t.Parallel()

	const input = `<r>first<n>1</n>second<n>2</n>third</r><?tail done?>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
			xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="#all">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode streamable="yes" use-accumulators="a"/>
		<xsl:accumulator name="a" streamable="yes" as="xs:integer" initial-value="0">
			<xsl:accumulator-rule match="r/text()" select="$value + 1"/>
		</xsl:accumulator>
		<xsl:template match="/"><doc><xsl:apply-templates/></doc></xsl:template>
		<xsl:template match="r"><out value="{sum(n)}"/></xsl:template>
		<xsl:template match="processing-instruction('tail')"><count><xsl:value-of select="accumulator-before('a')"/></count></xsl:template>
	</xsl:stylesheet>`

	e := engine(t, transform.Config{})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}

	doc, err := e.Parse(t.Context(), []byte(input))
	if err != nil {
		t.Fatal(err)
	}

	out, err := sheet.Transform(t.Context(), doc, transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}

	const expected = `<doc><out value="3"/><count>3</count></doc>`
	if string(out.Primary) != expected {
		t.Fatalf("ordinary output = %q, want %q", out.Primary, expected)
	}

	_, err = sheet.ExecuteStream(t.Context(), strings.NewReader(input), "https://example.test/items.xml", transform.XSLTContext{})
	if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
		t.Fatalf("got %v, want ErrSourceStreamingUnavailable", err)
	}
}

func TestXSLTStreamedEnvelopeCopiesAttributeSets(t *testing.T) {
	t.Parallel()

	const input = `<root b="B" a="A" drop="x"><record a="nested" drop="y"/></root>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:apply-templates select="." mode="m"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="*" mode="m">
			<xsl:copy>
				<xsl:copy-of select="((@a | @a | @*) intersect @*) except @drop"/>
				<xsl:apply-templates mode="#current"/>
			</xsl:copy>
		</xsl:template>
	</xsl:stylesheet>`

	e := engine(t, transform.Config{
		Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(input)), nil
		}),
	})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
		BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
		Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	out, err := result.Serialize(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	const expected = `<root b="B" a="A"><record a="nested"/></root>`
	if !result.StreamedSourceDocument() || string(out.Primary) != expected {
		t.Fatalf("streamed = %t, output = %q, want %q", result.StreamedSourceDocument(), out.Primary, expected)
	}
}

func TestXSLTStreamedModeGeneratesStableRecordIDs(t *testing.T) {
	t.Parallel()

	const input = `<root><record/><record/></root>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:apply-templates select="." mode="m"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="root" mode="m"><xsl:apply-templates mode="#current"/></xsl:template>
		<xsl:template match="record" mode="m">
			<xsl:element name="copy-{local-name()}" namespace="{namespace-uri(.)}">
				<xsl:value-of select="concat(generate-id(), '|', %s, ';')"/>
			</xsl:element>
		</xsl:template>
	</xsl:stylesheet>`

	for _, trial := range []struct {
		name, expression string
		available        bool
	}{
		{"current record", "generate-id(.)", true},
		{"ancestor shell", "generate-id(..)", false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(input)), nil
				}),
			})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.expression)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true}
			result, err := sheet.Execute(t.Context(), nil, opts)
			if !trial.available {
				if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
					t.Fatalf("got %v, want ErrSourceStreamingUnavailable", err)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			out, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			records := strings.Split(strings.TrimSuffix(string(out.Primary), ";"), ";")
			if !result.StreamedSourceDocument() || len(records) != 2 || records[0] == records[1] {
				t.Fatalf("streamed = %t, records = %v, want two different record IDs", result.StreamedSourceDocument(), records)
			}

			for _, record := range records {
				implicit, explicit, found := strings.Cut(record, "|")
				if !found || implicit == "" || implicit != explicit {
					t.Errorf("record = %q, want the same nonempty ID from both expressions", record)
				}
			}
		})
	}
}

func TestXSLTStreamedNestedForkSharesNodeIdentity(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:mode streamable="yes"/>
		<xsl:mode name="index" streamable="yes"/>
		<xsl:template match="body">
			<xsl:fork>
				<xsl:sequence><xsl:apply-templates select="row[@show]" mode="index"/></xsl:sequence>
				<xsl:sequence><xsl:apply-templates select="row[@show]"/></xsl:sequence>
				<xsl:sequence>
					<xsl:for-each-group select="copy-of(summary)" group-by="@key">
						<xsl:value-of select="concat('group=', count(current-group()), ';')"/>
					</xsl:for-each-group>
				</xsl:sequence>
			</xsl:fork>
		</xsl:template>
		<xsl:template match="row" mode="index"><xsl:value-of select="concat('index=', generate-id(), ';')"/></xsl:template>
		<xsl:template match="row"><xsl:value-of select="concat('body=', generate-id(), ';')"/></xsl:template>
	</xsl:stylesheet>`
	input := "<doc><body>" + strings.Repeat("<row/>", 256) + `<row show="yes"/><summary key="a"/><summary key="a"/></body></doc>`
	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 64}})

	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}

	result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(input), "", transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}

	serialized, err := result.Serialize(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	index, body, ok := strings.Cut(string(serialized.Primary), ";body=")
	id := strings.TrimPrefix(index, "index=")
	if !ok || id == "" || index == id || strings.TrimSuffix(body, ";group=2;") != id {
		t.Fatalf("fork branches lost order or node identity: %s", serialized.Primary)
	}
}

func TestXSLTStreamedForkPreservesTryAfterPartialOutput(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:mode streamable="yes"/>
		<xsl:template match="/">
			<out>
				<xsl:fork>
					<xsl:sequence>
						<xsl:try rollback-output="no">
							<xsl:for-each select="/r/i"><xsl:value-of select="xs:integer(@n)"/></xsl:for-each>
							<xsl:catch errors="*">caught</xsl:catch>
						</xsl:try>
					</xsl:sequence>
					<xsl:sequence select="count(/r/i)"/>
				</xsl:fork>
			</out>
		</xsl:template>
	</xsl:stylesheet>`
	const input = `<r><i n="1"/><i n="bad"/></r>`
	e := engine(t, transform.Config{})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}

	_, err = sheet.ExecuteStream(t.Context(), strings.NewReader(input), "", transform.XSLTContext{})
	if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTDE3530" {
		t.Fatalf("fork error after partial output = %v, want XTDE3530", err)
	}
}

func TestXSLTStreamedForkReplaysIterationTemplateResultsInBranchOrder(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:err="http://www.w3.org/2005/xqt-errors" exclude-result-prefixes="#all">
		<xsl:output method="adaptive"/>
		<xsl:mode streamable="yes"/>
		<xsl:template match="root">
			<out>
				<xsl:fork>
					<xsl:sequence>
						<xsl:result-document href="row-2" method="text"><xsl:value-of select="count(row)"/></xsl:result-document>
						<first/>
					</xsl:sequence>
					<xsl:sequence>
						<xsl:iterate select="row">
							<xsl:variable name="copy" select="copy-of()"/>
							<before/>
							<xsl:apply-templates select="map{'item':$copy}"/>
							<after/>
						</xsl:iterate>
					</xsl:sequence>
				</xsl:fork>
			</out>
		</xsl:template>
		<xsl:template match=".[. instance of map(*)]">
			<xsl:try>
				<xsl:result-document href="row-{?item/@id}" method="text"><xsl:value-of select="?item/@id"/></xsl:result-document>
				<xsl:catch errors="err:XTDE1490"><duplicate/></xsl:catch>
			</xsl:try>
			<item id="{?item/@id}"/>
		</xsl:template>
	</xsl:stylesheet>`
	const input = `<root><row id="1"/><row id="2"/></root>`
	const base = "https://results.invalid/"
	e := engine(t, transform.Config{})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}

	doc, err := e.Parse(t.Context(), []byte(input))
	if err != nil {
		t.Fatal(err)
	}

	options := transform.XSLTContext{BaseOutputURI: base}
	ordinary, err := sheet.Execute(t.Context(), doc, options)
	if err != nil {
		t.Fatal(err)
	}

	streamed, err := sheet.ExecuteStream(t.Context(), strings.NewReader(input), "", options)
	if err != nil {
		t.Fatal(err)
	}

	for _, result := range []*transform.Result{ordinary, streamed} {
		if got := result.Primary().Len(); got != 1 {
			t.Fatalf("adaptive output has %d items, want one", got)
		}

		output, err := result.Serialize(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		const want = `<out><first/><before/><item id="1"/><after/><before/><duplicate/><item id="2"/><after/></out>`
		if !strings.HasSuffix(string(output.Primary), want) {
			t.Errorf("primary output = %s, want %s", output.Primary, want)
		}

		if len(output.Secondary) != 2 || string(output.Secondary[base+"row-1"]) != "1" || string(output.Secondary[base+"row-2"]) != "2" {
			t.Errorf("secondary outputs = %q", output.Secondary)
		}
	}
}

func TestXSLTStreamedForkFiltersProjectedTextPerParent(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:mode streamable="yes"/>
		<xsl:template match="root">
			<xsl:fork>
				<xsl:for-each-group select="row/text()[contains(., 'keep')][1]" group-by="string(.)">
					<xsl:value-of select="concat(current-grouping-key(), '=', count(current-group()), ';')"/>
				</xsl:for-each-group>
			</xsl:fork>
		</xsl:template>
	</xsl:stylesheet>`
	input := "<root>" + strings.Repeat("<row>drop<mark/>ignore</row>", 128) +
		"<row>drop<mark/>keep a<mark/>keep second</row>" +
		"<row>keep b<mark/>keep second</row><row>keep a</row></root>"
	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 64}})

	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}

	result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(input), "", transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}

	serialized, err := result.Serialize(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	const want = "keep a=2;keep b=1;"
	if got := string(serialized.Primary); got != want {
		t.Fatalf("fork grouping got %q, want %q", got, want)
	}
}

func TestXSLTStreamedEnvelopeIterationBreak(t *testing.T) {
	t.Parallel()
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
 <xsl:output method="text"/>
 <xsl:mode streamable="yes"/>
 <xsl:template match="r"><v><xsl:iterate select="item">
 <xsl:choose><xsl:when test="header/id = 'yes'"><xsl:value-of select="position()"/></xsl:when>
 <xsl:otherwise><xsl:break/></xsl:otherwise></xsl:choose>
 </xsl:iterate></v></xsl:template></xsl:stylesheet>`
	const item = `<item><header><id>yes</id></header></item>`
	const input = "<r>" + item + item + "<item/>" + item
	sheet, err := engine(t, transform.Config{}).CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(input+"</r>"), "", transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}
	output, err := result.Serialize(t.Context())
	if err != nil || string(output.Primary) != "12" {
		t.Fatalf("iteration result = %q, %v", output.Primary, err)
	}
	_, err = sheet.ExecuteStream(t.Context(), strings.NewReader(input+"</wrong>"), "", transform.XSLTContext{})
	if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "FODC0002" {
		t.Fatalf("malformed tail after break returned %v", err)
	}
}

func TestXSLTStreamedTraceValues(t *testing.T) {
	t.Parallel()
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
 <xsl:output method="text"/>
 <xsl:template name="start">
 <xsl:source-document streamable="yes" href="input.xml">
 <out><xsl:value-of select="%s"/></out>
 </xsl:source-document>
 </xsl:template></xsl:stylesheet>`
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("<r><g><n>1</n><n>2</n></g></r>")), nil
	})})
	var trace bytes.Buffer
	run := func(selection string) (*transform.Result, error) {
		sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, selection)), transform.XSLTOptions{BaseURI: "https://example.test/trace.xsl", CheckStreamability: true})
		if err != nil {
			t.Fatal(err)
		}
		return sheet.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true, Context: transform.DynamicContext{TraceWriter: &trace}})
	}
	result, err := run("trace(/r/g/n, 'values')[1]")
	if err != nil {
		t.Fatal(err)
	}
	output, err := result.Serialize(t.Context())
	if err != nil || !result.StreamedSourceDocument() || string(output.Primary) != "1" || trace.String() != "[trace] values: 1, 2\n" {
		t.Fatalf("output %q, trace %q, err %v", output.Primary, trace.String(), err)
	}
	trace.Reset()
	_, err = run("trace(/r/g/n/ancestor::*, 'ancestors') ! name()")
	if !errors.Is(err, transform.ErrSourceStreamingUnavailable) || trace.Len() != 0 {
		t.Fatalf("incomplete ancestors produced trace %q, err %v", trace.String(), err)
	}
}

func TestValidatedPrincipalProjectionDrainsAfterMatch(t *testing.T) {
	t.Parallel()
	e, _ := newXSLTSchemaEngine(t, `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
 <xs:element name="r"><xs:complexType><xs:sequence><xs:element ref="n" maxOccurs="unbounded"/></xs:sequence></xs:complexType></xs:element>
 <xs:element name="n"><xs:complexType><xs:attribute name="x" type="xs:decimal" use="required"/></xs:complexType></xs:element>
 </xs:schema>`)
	sheet, err := e.CompileXSLT(t.Context(), []byte(`<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
 <xsl:mode streamable="yes"/><xsl:output omit-xml-declaration="yes"/>
 <xsl:template match="/"><out xmlns:xs="http://www.w3.org/2001/XMLSchema" xsl:exclude-result-prefixes="xs" test="{/*/n/@x = (xs:untypedAtomic('3.50'),4.50)}"/></xsl:template></xsl:stylesheet>`), transform.XSLTOptions{CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}
	run := func(last string) (*transform.Result, error) {
		return sheet.ExecuteStream(t.Context(), strings.NewReader(`<r><n x="3.50"/><n x="`+last+`"/></r>`), "", transform.XSLTContext{ValidateStreamedPrincipal: true})
	}
	result, err := run("1")
	if err != nil {
		t.Fatal(err)
	}
	data, err := result.Serialize(t.Context())
	if err != nil || string(data.Primary) != `<out test="true"/>` {
		t.Fatalf("validated result %q, %v", data.Primary, err)
	}
	if _, err = run("broken"); err == nil || errors.Is(err, transform.ErrSourceStreamingUnavailable) {
		t.Fatalf("validation of trailing record = %v", err)
	}
	sheet, err = e.CompileXSLT(t.Context(), []byte(`<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
 <xsl:mode streamable="yes"/><xsl:variable name="v" select="9"/>
 <xsl:template match="/"><xsl:variable name="v" select="3.5"/><out test="{/*/n/@x = $v}"/></xsl:template></xsl:stylesheet>`), transform.XSLTOptions{CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = run("1"); !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
		t.Fatalf("comparison before local binding = %v", err)
	}
}

func TestPrincipalJSONAxisTests(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	for _, path := range []string{`/descendant::node()[parent::wanted/@id='1'][1]`, `/descendant-or-self::wanted/*[@id='1']/*`} {
		sheet, err := e.CompileXSLT(t.Context(), []byte(`<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
 <xsl:mode streamable="yes"/><xsl:output method="text"/>
 <xsl:template match="/"><xsl:value-of select="xml-to-json(`+path+`)"/></xsl:template></xsl:stylesheet>`), transform.XSLTOptions{CheckStreamability: true})
		if err != nil {
			t.Fatal(err)
		}
		result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(`<other id="1"><array xmlns="http://www.w3.org/2005/xpath-functions"/></other>`), "", transform.XSLTContext{})
		if errors.Is(err, transform.ErrSourceStreamingUnavailable) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := result.Serialize(t.Context())
		if err != nil || len(data.Primary) != 0 {
			t.Errorf("%s matched unrelated element: %q, %v", path, data.Primary, err)
		}
	}
}

func TestPrincipalJSONComposite(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	sheet, err := e.CompileXSLT(t.Context(), []byte(`<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
 <xsl:mode streamable="yes"/><xsl:output method="text"/>
 <xsl:template match="/"><xsl:value-of select="xml-to-json(.)"/></xsl:template></xsl:stylesheet>`), transform.XSLTOptions{CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}
	run := func(input string) (*transform.Result, error) {
		return sheet.ExecuteStream(t.Context(), strings.NewReader(input), "", transform.XSLTContext{})
	}
	const start = `<map xmlns="http://www.w3.org/2005/xpath-functions"><number key="a">2</number>`
	result, err := run(start + `<array key="b"><boolean>true</boolean></array></map>`)
	if err != nil {
		t.Fatal(err)
	}
	data, err := result.Serialize(t.Context())
	if err != nil || string(data.Primary) != `{"a":2,"b":[true]}` {
		t.Fatalf("JSON result %q, %v", data.Primary, err)
	}
	_, err = run(start + `<null key="a"/></map>`)
	if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "FOJS0006" {
		t.Fatalf("duplicate key = %v", err)
	}
}

func TestStreamedPrincipalGlobalFocusFailure(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	sheet, err := e.CompileXSLT(t.Context(), []byte(`<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
 <xsl:mode streamable="yes"/>
 <xsl:variable name="n" select="count(//*)"/>
 <xsl:template match="/"><out n="{$n}"/></xsl:template></xsl:stylesheet>`), transform.XSLTOptions{CheckStreamability: true})
	if err != nil {
		t.Fatal(err)
	}
	input := strings.NewReader("<doc/>")
	_, err = sheet.ExecuteStream(t.Context(), input, "", transform.XSLTContext{})
	detail, ok := errors.AsType[*transform.Error](err)
	if !ok || !detail.StreamedGlobalContextFailure() || detail.StreamedPrincipal() || input.Len() != len("<doc/>") {
		t.Fatalf("global initialization error %v, unread bytes %d", err, input.Len())
	}
}

func TestXSLTStreamingProfile(t *testing.T) {
	t.Parallel()
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
 <xsl:output method="text"/>
 <xsl:template name="start">
 <xsl:text use-when="system-property('xsl:supports-streaming')='yes'">static-</xsl:text>
 <xsl:value-of select="system-property('xsl:supports-streaming')"/>
 <xsl:source-document streamable="yes" href="input.xml">
 <xsl:value-of select="count(/r/n)"/>
 </xsl:source-document>
 </xsl:template></xsl:stylesheet>`
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("<r><n/><n/></r>")), nil
	})})
	for _, tc := range []struct {
		streaming bool
		want      string
	}{{false, "no2"}, {true, "static-yes2"}} {
		sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{BaseURI: "https://example.test/profile.xsl", Streaming: tc.streaming, CheckStreamability: !tc.streaming})
		if err != nil {
			t.Fatal(err)
		}
		result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
		if err != nil {
			t.Fatal(err)
		}
		output, err := result.Serialize(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if string(output.Primary) != tc.want || (tc.streaming && !result.StreamedSourceDocument()) {
			t.Fatalf("profile %t: output %q, streamed %t", tc.streaming, output.Primary, result.StreamedSourceDocument())
		}
	}
}

func TestXSLTStreamedShallowDescentIdentity(t *testing.T) {
	t.Parallel()
	const input = `<root a="1">before<child/>after</root>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:f="urn:test" exclude-result-prefixes="f">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:function name="f:identity" streamability="shallow-descent">
			<xsl:param name="doc" as="node()"/>
			<xsl:sequence select="$doc"/>
		</xsl:function>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<out><xsl:sequence select="f:identity(.)"/></out>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(input)), nil
	})})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
		BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true, Streaming: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
		Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	output, err := result.Serialize(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !result.StreamedSourceDocument() || string(output.Primary) != "<out>"+input+"</out>" {
		t.Fatalf("streamed=%t output=%s", result.StreamedSourceDocument(), output.Primary)
	}
}

func TestGuaranteedStreamablePredicateLimits(t *testing.T) {
	t.Parallel()
	source := func(test string) []byte {
		return []byte(strings.Replace(forwardStreamStylesheet, "/f:feed/f:row", "/f:feed/f:row["+test+"]", 1))
	}
	e := engine(t, transform.Config{Limits: transform.Limits{MaxDepth: 10}})
	for _, test := range []string{strings.Repeat("@label or ", 12) + "@label", strings.Repeat("not(", 12) + "@label" + strings.Repeat(")", 12)} {
		if sheet, err := e.CompileStreamableXSLT(t.Context(), source(test), transform.XSLTOptions{}); sheet != nil || !errors.Is(err, transform.ErrLimit) {
			t.Fatalf("deep predicate = %v, %v", sheet, err)
		}
	}
	e = engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 1000}})
	sheet, err := e.CompileStreamableXSLT(t.Context(), source("@missing and @other"), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	input := `<feed xmlns="urn:feed">` + strings.Repeat("<row/>", 340) + "</feed>"
	var out bytes.Buffer
	_, err = sheet.Write(t.Context(), &out, strings.NewReader(input), transform.StreamableOptions{})
	if !errors.Is(err, transform.ErrLimit) || out.String() != "[" {
		t.Fatalf("filtered work = %q, %v", out.String(), err)
	}
}
