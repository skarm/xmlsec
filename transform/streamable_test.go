package transform_test

import (
	"bytes"
	"errors"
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
		{"numeric-filter", "/f:feed/f:row", "/f:feed/f:row[@label=1]"},
		{"inherited-xml-filter", "/f:feed/f:row", "/f:feed/f:row[@xml:lang]"},
		{"ancestor-filter", "/f:feed/f:row", "/f:feed[@label]/f:row"},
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
