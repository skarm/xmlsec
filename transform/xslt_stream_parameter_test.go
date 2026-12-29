package transform_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestStreamedShallowDescentParameterQName(t *testing.T) {
	t.Parallel()
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:f="urn:function" exclude-result-prefixes="#all">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:function name="f:emit" streamability="shallow-descent">
			<xsl:param xmlns:p="urn:params" name="p:doc" as="node()"/>
			<xsl:sequence xmlns:v="urn:params" select="EXPR"/>
		</xsl:function>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<out><xsl:sequence select="f:emit(.)"/></out>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	const input = `<root><item/></root>`
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(input)), nil
	})})
	for _, tc := range []struct{ expr, want string }{
		{"$v:doc", input},
		{"(1 to 2) ! $v:doc", input + input},
		{"$Q{urn:params}doc", input},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			t.Parallel()

			sheet, err := e.CompileXSLT(t.Context(), []byte(strings.Replace(style, "EXPR", tc.expr, 1)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", Streaming: true,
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
			if !result.StreamedSourceDocument() || string(out.Primary) != "<out>"+tc.want+"</out>" {
				t.Fatalf("streamed=%t output=%s", result.StreamedSourceDocument(), out.Primary)
			}
		})
	}
}

func TestStreamedGroupingParameterQName(t *testing.T) {
	t.Parallel()
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:f="urn:function" exclude-result-prefixes="#all">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode streamable="yes" on-no-match="shallow-copy"/>
		<xsl:function name="f:emit" streamability="absorbing">
			<xsl:param xmlns:p="urn:params" name="p:items" as="TYPE"/>
			<xsl:for-each-group xmlns:v="urn:params" exclude-result-prefixes="v" select="EXPR" group-adjacent="string(@key)">
				<set size="{count(current-group())}"/>
			</xsl:for-each-group>
		</xsl:function>
		<xsl:template match="root">
			<out><xsl:sequence select="f:emit(ARG)"/></out>
		</xsl:template>
	</xsl:stylesheet>`
	const input = `<root><item key="a"/><item key="a"/><item key="b"/></root>`
	e := engine(t, transform.Config{})
	for _, tc := range []struct{ typ, expr, arg string }{
		{"node()*", "$v:items", "item"},
		{"element()", "$v:items/item", "."},
	} {
		t.Run(tc.typ, func(t *testing.T) {
			t.Parallel()

			source := strings.NewReplacer("TYPE", tc.typ, "EXPR", tc.expr, "ARG", tc.arg).Replace(style)
			sheet, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{Streaming: true})
			if err != nil {
				t.Fatal(err)
			}
			result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(input), "", transform.XSLTContext{})
			if err != nil {
				t.Fatal(err)
			}
			out, err := result.Serialize(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if string(out.Primary) != `<out><set size="2"/><set size="1"/></out>` {
				t.Fatalf("output=%s", out.Primary)
			}
		})
	}
}

func TestStreamedPrincipalFunctionParameterQName(t *testing.T) {
	t.Parallel()
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:f="urn:function" exclude-result-prefixes="#all">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode streamable="yes"/>
		<xsl:variable xmlns:g="urn:global" name="g:source"><root/></xsl:variable>
		<xsl:function name="f:emit" streamability="CATEGORY">
			<xsl:param xmlns:p="urn:params" name="p:source" as="TYPE"/>
			<xsl:INSTR xmlns:v="urn:params" select="REF/PATH"/>
		</xsl:function>
		<xsl:template match="/">
			<out><xsl:copy-of select="CALL"/></out>
		</xsl:template>
		</xsl:stylesheet>`
	const input = `<root><item id="1"/><item id="2"/></root>`
	e := engine(t, transform.Config{})
	for _, tc := range []struct {
		category, typ, inst, path, call, ref string
		unavailable                          bool
	}{
		{"absorbing", "document-node()", "copy-of", "root/item", "f:emit(.)", "$v:source", false},
		{"absorbing", "document-node(element(other))", "copy-of", "root/item", "f:emit(.)", "$v:source", true},
		{"absorbing", "document-node()", "copy-of", "root/item", "f:emit(.)", "$Q{urn:global}source", true},
		{"shallow-descent", "element()", "sequence", "item", "root/f:emit(.)", "$v:source", false},
	} {
		t.Run(tc.category+"/"+tc.typ+"/"+tc.ref, func(t *testing.T) {
			t.Parallel()
			source := strings.NewReplacer("CATEGORY", tc.category, "TYPE", tc.typ, "INSTR", tc.inst, "PATH", tc.path, "CALL", tc.call, "REF", tc.ref).Replace(style)
			sheet, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{Streaming: true})
			if err != nil {
				t.Fatal(err)
			}
			result, err := sheet.ExecuteStream(t.Context(), strings.NewReader(input), "", transform.XSLTContext{})
			if tc.unavailable {
				if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
					t.Fatalf("expected fallback for incompatible parameter or unrelated global, got %v", err)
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
			if string(out.Primary) != `<out><item id="1"/><item id="2"/></out>` {
				t.Fatalf("output=%s", out.Primary)
			}
		})
	}
}
