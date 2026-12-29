package transform_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/transform"
	"github.com/skarm/xmlsec/xsd"
)

func TestXSLTStreamedDocumentCopyValidatesRootAndDocumentIDs(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:import-schema><xs:schema>
			<xs:complexType name="Feed"><xs:sequence>
				<xs:element name="first"><xs:complexType>
					<xs:attribute name="id" type="xs:ID" use="required"/>
				</xs:complexType></xs:element>
				<xs:element name="second"><xs:complexType>
					<xs:attribute name="ref" type="xs:IDREF" use="required"/>
					<xs:attribute name="qname" type="xs:QName" use="required"/>
				</xs:complexType></xs:element>
			</xs:sequence><xs:attribute name="key" type="xs:string" use="required"/></xs:complexType>
			<xs:element name="feed" type="Feed"/>
		</xs:schema></xsl:import-schema>
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:source-document streamable="yes" href="records.xml">
				<xsl:variable name="result" %s>%s</xsl:variable>
				<xsl:value-of select="$result/* instance of element(feed, Feed)"/>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`

	const shallow = `<xsl:copy select="." validation="strict"><xsl:copy-of select="child::node()"/></xsl:copy>`
	const deep = `<xsl:copy-of select="." validation="strict"/>`
	const xml = `<?xml version="1.1"?><?before yes?><!-- before -->
		<feed key="present" xmlns:p="urn:qualified"><first id="target"/><second ref="target" qname="p:Name"/></feed><!-- after --><?after yes?>`

	for _, trial := range []struct{ name, as, body, input, errorCode string }{
		{"implicit shallow", "", shallow, xml, ""},
		{"explicit deep", `as="node()"`, deep, xml, ""},
		{"implicit deep", "", deep, xml, ""},
		{"missing root attribute", "", shallow, strings.Replace(xml, ` key="present"`, "", 1), "XTTE1510"},
		{"dangling IDREF", "", deep, strings.Replace(xml, `ref="target"`, `ref="missing"`, 1), "XTTE1555"},
		{"malformed tail wins", "", shallow, strings.Replace(xml, ` key="present"`, "", 1) + "<extra/>", "FODC0002"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				AllowXML11: true, EnableXSLTSchemaImports: true,
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(trial.input)), nil
				}),
			})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.as, trial.body)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
					Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed,
				})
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

				if result.StreamedSourceDocument() != streamed || string(out.Primary) != "true" {
					t.Fatalf("guarded = %t: streamed = %t, output = %q, want true", streamed, result.StreamedSourceDocument(), out.Primary)
				}
			}
		})
	}
}

func TestXSLTStreamedDocumentCopyCountsEnclosingStringValues(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:source-document streamable="yes" href="records.xml">
				<xsl:variable name="result" as="node()">%s</xsl:variable>
				<xsl:value-of select="$result/* instance of element(r)"/>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`

	const deep = `<xsl:copy-of select="."/>`
	const shallow = `<xsl:copy><xsl:copy-of select="node()"/></xsl:copy>`

	for _, trial := range []struct {
		name, body string
		bytes      int
		limited    bool
	}{
		{"deep includes the document", deep, 3000, true},
		{"deep within limit", deep, 5000, false},
		{"shallow includes the root", shallow, 2800, true},
		{"shallow charges each document child", shallow, 3500, false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				Limits: transform.Limits{MaxOutputBytes: trial.bytes},
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader("<r><a>" + strings.Repeat("x", 1024) + "</a></r>")), nil
				}),
			})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.body)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
					Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed,
				})
				if trial.limited {
					if !errors.Is(err, transform.ErrLimit) {
						t.Fatalf("guarded = %t: got %v, want ErrLimit", streamed, err)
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

				if result.StreamedSourceDocument() != streamed || string(out.Primary) != "true" {
					t.Fatalf("guarded = %t: streamed = %t, output = %q, want true", streamed, result.StreamedSourceDocument(), out.Primary)
				}
			}
		})
	}
}

func TestXSLTStreamedRootConstructorPreservesCatchBoundaries(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:err="http://www.w3.org/2005/xqt-errors"
		exclude-result-prefixes="#all">
		<xsl:import-schema><xs:schema><xs:element name="entry" type="xs:integer"/></xs:schema></xsl:import-schema>
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:template name="start">
			<xsl:variable name="control" as="xs:integer">
				<xsl:source-document streamable="yes" href="control.xml"><xsl:sequence select="count(/empty/n)"/></xsl:source-document>
			</xsl:variable>
			<out>
				<xsl:sequence select="if ($control = 0) then () else 'unexpected control data'"/>
				<xsl:try>
					<xsl:source-document streamable="yes" href="records.xml">
						<xsl:for-each select="*">
							<xsl:try>
								<entry xsl:validation="strict"><xsl:copy-of select="child::node()"/></entry>
								<xsl:catch><xsl:value-of select="%s"/></xsl:catch>
							</xsl:try>
						</xsl:for-each>
					</xsl:source-document>
					<xsl:catch><xsl:value-of select="concat('outer:', local-name-from-QName($err:code))"/></xsl:catch>
				</xsl:try>
			</out>
		</xsl:template>
	</xsl:stylesheet>`

	const catchCode = "local-name-from-QName($err:code)"

	for _, trial := range []struct{ name, input, output, catchSelect string }{
		{"result", `<feed>1</feed>`, "<out><entry>1</entry></out>", catchCode},
		{"result validation", `<feed>invalid</feed>`, "<out>XTTE1510</out>", catchCode},
		{"malformed record", `<feed><broken></feed>`, "<out>outer:FODC0002</out>", catchCode},
		{"malformed tail rolls back valid output", `<feed>1</feed><extra/>`, "<out>outer:FODC0002</out>", catchCode},
		{"malformed tail skips inner catch", `<feed>invalid</feed><extra/>`, "<out>outer:FODC0002</out>", "1 to 100000"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				EnableXSLTSchemaImports: true,
				Limits:                  transform.Limits{MaxOperations: 2000},
				Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
					if strings.HasSuffix(uri, "/control.xml") {
						return io.NopCloser(strings.NewReader("<empty/>")), nil
					}

					return io.NopCloser(strings.NewReader(trial.input)), nil
				}),
			})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.catchSelect)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
					Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed,
				})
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

// Use different prefixes at declaration and reference sites to exercise
// expanded-name matching in streaming plans.
func testStreamBindings(t *testing.T, style string, check func(*testing.T, string), names ...string) {
	t.Helper()
	check(t, style)

	style = strings.Replace(style, "<xsl:stylesheet ", `<xsl:stylesheet xmlns:decl="urn:bindings" xmlns:ref="urn:bindings" `, 1)
	for _, name := range names {
		style = strings.ReplaceAll(style, `name="`+name+`"`, `name="decl:`+name+`"`)
		style = strings.ReplaceAll(style, "$"+name, "$ref:"+name)
	}
	t.Run("qualified", func(t *testing.T) {
		t.Parallel()
		check(t, style)
	})
}

func TestXSLTStreamedCopiedRecordResultChecksEveryConstructorBeforeCardinality(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:import-schema><xs:schema><xs:element name="entry" type="xs:integer"/></xs:schema></xsl:import-schema>
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:source-document streamable="yes" href="records.xml">
				<xsl:variable name="result" as="node()">%s</xsl:variable>
				<xsl:value-of select="$result instance of element(entry, xs:integer)"/>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`

	testStreamBindings(t, style, checkStreamedRecordCardinality, "result")
}

func checkStreamedRecordCardinality(t *testing.T, style string) {
	t.Helper()

	const shallow = `<xsl:for-each select="copy-of(/*/*)"><xsl:copy validation="strict">
		<xsl:copy-of select="child::node()"/>
	</xsl:copy></xsl:for-each>`
	const deep = `<xsl:copy-of select="copy-of(/*/*)" validation="strict"/>`

	for _, trial := range []struct {
		name, body, input, errorCode string
		limited                      bool
	}{
		{"shallow copy", shallow, `<r><entry>7</entry></r>`, "", false},
		{"deep copy", deep, `<r><entry>7</entry></r>`, "", false},
		{"empty", shallow, `<r/>`, "XTTE0570", false},
		{"two results", shallow, `<r><entry>1</entry><entry>2</entry></r>`, "XTTE0570", false},
		{"third result fails", shallow, `<r><entry>1</entry><entry>2</entry><entry>bad</entry></r>`, "XTTE1510", false},
		{"malformed tail wins", deep, `<r><entry>bad</entry></r><extra/>`, "FODC0002", false},
		{"later selection exhausts budget", deep, `<r><entry>bad</entry>` + strings.Repeat(`<entry>1</entry>`, 2000) + `</r>`, "", true},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				EnableXSLTSchemaImports: true,
				Limits:                  transform.Limits{MaxOperations: 2000},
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

			var cardinalityError string
			for _, streamed := range []bool{false, true} {
				result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
					Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed,
				})
				if trial.limited {
					if !errors.Is(err, transform.ErrLimit) {
						t.Fatalf("guarded = %t: got %v, want ErrLimit", streamed, err)
					}

					continue
				}

				if trial.errorCode != "" {
					if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.errorCode {
						t.Fatalf("guarded = %t: got %v, want %s", streamed, err, trial.errorCode)
					}

					if trial.errorCode == "XTTE0570" {
						if streamed && err.Error() != cardinalityError {
							t.Fatalf("streamed error = %v, want %s", err, cardinalityError)
						}

						cardinalityError = err.Error()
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

				if result.StreamedSourceDocument() != streamed || string(out.Primary) != "true" {
					t.Fatalf("guarded = %t: streamed = %t, output = %q", streamed, result.StreamedSourceDocument(), out.Primary)
				}
			}
		})
	}
}

func TestXSLTStreamedResultElementValidatesCombinedChildren(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:import-schema><xs:schema>
			<xs:complexType name="Contents" mixed="true"><xs:sequence>
				<xs:element name="first" type="xs:integer"/>
				<xs:element name="second" type="xs:string"/>
			</xs:sequence></xs:complexType>
			<xs:element name="feed" type="Contents"/>
		</xs:schema></xsl:import-schema>
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:source-document streamable="yes" href="records.xml">
				<xsl:for-each select="*">
					<xsl:variable name="copy">%s<xsl:copy-of select="child::node()"/>%s</xsl:variable>
					<xsl:value-of select="$copy/* instance of element(*, Contents)"/>
				</xsl:for-each>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`

	testStreamBindings(t, style, checkStreamedResultChildren, "copy")
}

func checkStreamedResultChildren(t *testing.T, style string) {
	t.Helper()

	const content = `<?outside no?><feed>before<?inside yes?><first>7</first><!-- between --><second>valid</second>after</feed>`

	for _, trial := range []struct {
		name, open, close, input, output, errorCode string
	}{
		{"computed strict", `<xsl:element name="{name(.)}" namespace="{namespace-uri(.)}" validation="strict">`, "</xsl:element>", content, "true", ""},
		{"prefixed computed by type", `<xsl:element name="p:feed" namespace="urn:result" type="Contents">`, "</xsl:element>", content, "true", ""},
		{"literal by type", `<other xsl:type="Contents">`, "</other>", content, "true", ""},
		{"literal strip", `<feed xsl:validation="strip">`, "</feed>", content, "false", ""},
		{"undeclared computed name", `<xsl:element name="unknown" validation="strict">`, "</xsl:element>", content, "", "XTTE1512"},
		{"ordered result children", `<feed xsl:validation="strict">`, "</feed>", `<feed><second>ok</second><first>7</first></feed>`, "", "XTTE1510"},
		{"trailing XML failure wins", `<feed xsl:validation="strict">`, "</feed>", `<feed><first>invalid</first><second>ok</second></feed><extra/>`, "", "FODC0002"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				EnableXSLTSchemaImports: true,
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(trial.input)), nil
				}),
			})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.open, trial.close)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
					Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed,
				})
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

func TestXSLTStreamedCopyValidatesOnlySelectedFragments(t *testing.T) {
	t.Parallel()
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:import-schema><xs:schema>
			<xs:element name="entry"><xs:complexType><xs:simpleContent><xs:extension base="xs:integer">
				<xs:attribute name="kind" type="xs:string" default="number"/>
			</xs:extension></xs:simpleContent></xs:complexType></xs:element>
		</xs:schema></xsl:import-schema>
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:variable name="result" as="element()">
				<xsl:source-document href="source.xml" streamable="yes">
					<xsl:copy-of select="/feed/entry[INDEX]" validation="strict"/>
				</xsl:source-document>
			</xsl:variable>
			<xsl:value-of select="(data($result) instance of xs:integer, data($result), $result/@kind, exists($result/@xml:lang))" separator="|"/>
		</xsl:template>
	</xsl:stylesheet>`
	const resource = `<feed xml:lang="en"><entry>not an integer</entry><entry>42</entry>`
	for _, index := range []int{1, 2} {
		t.Run(strconv.Itoa(index), func(t *testing.T) {
			t.Parallel()
			e := engine(t, transform.Config{
				EnableXSLTSchemaImports: true,
				Limits:                  transform.Limits{MaxNodes: 160},
				Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
					if uri != "https://example.test/source.xml" {
						return nil, fmt.Errorf("unexpected URI %q", uri)
					}
					return io.NopCloser(io.MultiReader(strings.NewReader(resource),
						strings.NewReader(strings.Repeat(`<entry>ignored</entry>`, 1000)), strings.NewReader(`</feed>`))), nil
				}),
			})
			compiled, err := e.CompileXSLT(t.Context(), []byte(strings.Replace(style, "INDEX", strconv.Itoa(index), 1)), transform.XSLTOptions{BaseURI: "https://example.test/stylesheet.xsl"})
			if err != nil {
				t.Fatal(err)
			}
			result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true})
			if index == 1 {
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTTE1510" {
					t.Fatalf("validation error = %v, want XTTE1510", err)
				}

				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(result.Primary) != "true|42|number|false" {
				t.Fatalf("streamed typed result = %q", result.Primary)
			}
		})
	}
}

func TestXSLTStreamedSourceValidatesEntireSimpleSequence(t *testing.T) {
	t.Parallel()
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:import-schema><xs:schema>
			<xs:element name="entry" type="xs:integer"/>
			<xs:complexType name="Feed"><xs:sequence><xs:element ref="entry" minOccurs="2" maxOccurs="unbounded"/></xs:sequence></xs:complexType>
			<xs:element name="feed" type="Feed"/>
		</xs:schema></xsl:import-schema>
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:variable name="result" as="element()">
				<xsl:source-document href="source.xml" streamable="yes" MODE>
					<xsl:copy-of select="/feed/entry[2]" validation="preserve"/>
				</xsl:source-document>
			</xsl:variable>
			<xsl:value-of select="(data($result) instance of xs:integer, data($result))" separator="|"/>
		</xsl:template>
	</xsl:stylesheet>`
	for _, test := range []struct{ name, mode, root, tail, expectedCode string }{
		{"strict", `validation="strict"`, "feed", "", ""},
		{"named type", `type="Feed"`, "feed", "", ""},
		{"strict validates unselected leaf", `validation="strict"`, "feed", `<entry>invalid</entry>`, "XTTE1510"},
		{"named type validates unselected leaf", `type="Feed"`, "feed", `<entry>invalid</entry>`, "XTTE1540"},
		{"strict validates envelope", `validation="strict"`, "feed", `<unexpected/>`, "XTTE1510"},
		{"strict rejects undeclared root", `validation="strict"`, "unknown", "", "XTTE1512"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			e := engine(t, transform.Config{
				EnableXSLTSchemaImports: true,
				Limits:                  transform.Limits{MaxNodes: 160},
				Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
					if uri != "https://example.test/source.xml" {
						return nil, fmt.Errorf("unexpected URI %q", uri)
					}
					return io.NopCloser(io.MultiReader(strings.NewReader("<"+test.root+`><entry>1</entry><entry>42</entry>`),
						strings.NewReader(strings.Repeat(`<entry>0</entry>`, 200)), strings.NewReader(test.tail+"</"+test.root+">"))), nil
				}),
			})
			compiled, err := e.CompileXSLT(t.Context(), []byte(strings.Replace(style, "MODE", test.mode, 1)), transform.XSLTOptions{BaseURI: "https://example.test/stylesheet.xsl"})
			if err != nil {
				t.Fatal(err)
			}
			result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true})
			if test.expectedCode != "" {
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != test.expectedCode {
					t.Fatalf("validation error = %v, want %s", err, test.expectedCode)
				}

				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(result.Primary) != "true|42" {
				t.Fatalf("streamed typed result = %q", result.Primary)
			}
		})
	}
}

func TestXSLTStreamedStrictSourceValidatesEquivalentLocalRecords(t *testing.T) {
	t.Parallel()

	const declaration = `<xs:element name="record" type="Record"/>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
			xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="xs">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:import-schema><xs:schema>
			<xs:element name="root"><xs:complexType>
				<xs:sequence><xs:element name="record" type="Record" maxOccurs="unbounded"/></xs:sequence>
			</xs:complexType></xs:element>
			%s
			<xs:element name="ignored" type="xs:integer"/>
			<xs:complexType name="Record">
				<xs:sequence><xs:any processContents="skip" minOccurs="0" maxOccurs="unbounded"/></xs:sequence>
				<xs:attribute name="link" type="xs:IDREF"/>
				<xs:attribute name="flag" type="xs:string" default="seen"/>
			</xs:complexType>
		</xs:schema></xsl:import-schema>
		<xsl:mode name="selected" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes" validation="strict">
				<xsl:apply-templates select="." mode="selected"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="root" mode="selected">
			<out><xsl:attribute name="p" select="position()"/><xsl:apply-templates mode="#current"/></out>
		</xsl:template>
		<xsl:template match="record" mode="selected">
			<seen><xsl:value-of select="concat(@flag, ':', string(ignored))"/></seen>
		</xsl:template>
	</xsl:stylesheet>`
	const valid = `<root><record link="y"><ignored xml:id="x">invalid</ignored></record><record><ignored xml:id="y">not-integer</ignored></record></root>`
	const expected = `<out p="1"><seen>seen:invalid</seen><seen>seen:not-integer</seen></out>`
	for _, trial := range []struct{ name, global, input, errorCode string }{
		{"defaults and references to skipped content", declaration, valid, ""},
		{"duplicate ID in skipped content", declaration, strings.Replace(valid, `xml:id="x"`, `xml:id="y"`, 1), "XTTE1555"},
		{"different global declaration", `<xs:element name="record" type="xs:string"/>`, valid, "unavailable"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				EnableXSLTSchemaImports: true,
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(trial.input)), nil
				}),
			})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.global)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			opt := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true}
			result, err := sheet.Execute(t.Context(), nil, opt)
			switch trial.errorCode {
			case "unavailable":
				if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
					t.Fatalf("streamed validation returned %v, want ErrSourceStreamingUnavailable", err)
				}

				opt.RequireStreamedSourceDocuments = false
				ordinary, err := sheet.Transform(t.Context(), nil, opt)
				if err != nil {
					t.Fatal(err)
				}

				if string(ordinary.Primary) != expected {
					t.Fatalf("ordinary result = %q, want %q", ordinary.Primary, expected)
				}
			case "":
				if err != nil {
					t.Fatal(err)
				}

				output, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				if !result.StreamedSourceDocument() || string(output.Primary) != expected {
					t.Fatalf("streamed = %t, output = %q, want streamed %q", result.StreamedSourceDocument(), output.Primary, expected)
				}
			default:
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.errorCode {
					t.Fatalf("streamed validation returned %v, want %s", err, trial.errorCode)
				}
			}
		})
	}
}

func TestXSLTStreamedTypedRecordAtomicSequenceAndBaseURI(t *testing.T) {
	t.Parallel()

	const input = `<root><record><block xml:base="nested/"><leaf xml:base="leaf.xml">value</leaf></block></record></root>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
			xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="xs">
		<xsl:import-schema><xs:schema>
			<xs:element name="root"><xs:complexType><xs:sequence>
				<xs:element ref="record" maxOccurs="unbounded"/>
			</xs:sequence></xs:complexType></xs:element>
			<xs:element name="record"><xs:complexType><xs:sequence>
				<xs:any processContents="skip"/>
			</xs:sequence></xs:complexType></xs:element>
		</xs:schema></xsl:import-schema>
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes" validation="strict">
				<xsl:apply-templates select="." mode="m"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="root" mode="m"><out><xsl:apply-templates mode="#current"/></out></xsl:template>
		<xsl:template match="record" mode="m"><xsl:apply-templates select="block/leaf" mode="#current"/></xsl:template>
		<xsl:template match="leaf" mode="m">
			<converted base="{base-uri(.)}">
				<xsl:attribute name="value"><xsl:sequence select="string(.)"/></xsl:attribute>
			</converted>
		</xsl:template>
	</xsl:stylesheet>`
	const expected = `<out><converted base="https://example.test/data/nested/leaf.xml" value="value"/></out>`

	e := engine(t, transform.Config{
		EnableXSLTSchemaImports: true,
		Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(input)), nil
		}),
	})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
		BaseURI: "https://example.test/data/stylesheet.xsl", CheckStreamability: true,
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

		output, err := result.Serialize(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		if result.StreamedSourceDocument() != streamed || string(output.Primary) != expected {
			t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), output.Primary, expected)
		}
	}
}

func TestXSLTStreamedTypedSourceConstructsUntypedTemporaryTree(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
			xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:err="http://www.w3.org/2005/xqt-errors"
			input-type-annotations="%s" exclude-result-prefixes="#all">
		<xsl:import-schema><xs:schema>
			<xs:element name="root"><xs:complexType><xs:sequence>
				<xs:element ref="record" maxOccurs="unbounded"/>
			</xs:sequence></xs:complexType></xs:element>
			<xs:element name="record"><xs:complexType><xs:sequence>
				<xs:element name="amount" type="xs:decimal"/>
			</xs:sequence></xs:complexType></xs:element>
		</xs:schema></xsl:import-schema>
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<xsl:try>
				<xsl:source-document href="items.xml" streamable="yes" validation="strict">
					<xsl:apply-templates select="." mode="m"/>
				</xsl:source-document>
				<xsl:catch errors="err:XTTE1510"><caught/></xsl:catch>
			</xsl:try>
		</xsl:template>
		<xsl:template match="root" mode="m"><out><xsl:apply-templates mode="#current"/></out></xsl:template>
		<xsl:template match="record" mode="m">
			<xsl:variable name="temp"><Begin/><xsl:apply-templates select="amount" mode="#current"/><End/></xsl:variable>
			<copy><xsl:copy-of select="$temp"/></copy>
			<read><xsl:value-of select="$temp/Amount"/></read>
		</xsl:template>
		<xsl:template match="amount" mode="m">
			<Amount decimal="{data(.) instance of xs:decimal}">1.5</Amount>
		</xsl:template>
	</xsl:stylesheet>`
	testStreamBindings(t, style, checkStreamedTemporaryTree, "temp")
}

func checkStreamedTemporaryTree(t *testing.T, style string) {
	t.Helper()

	const valid = `<root><record><amount>1.5</amount></record></root>`
	const invalid = `<root><record><amount>1.5</amount></record><record><amount>bad</amount></record></root>`
	const expected = `<out><copy><Begin/><Amount decimal="true">1.5</Amount><End/></copy><read>1.5</read></out>`
	for _, trial := range []struct {
		name, input, inputTypes, output, begin string
		typedRule                              bool
	}{
		{"strip package annotation", valid, "strip", expected, "", false},
		{"preserve package annotation", valid, "preserve", expected, "", false},
		{"late invalid record rolls back", invalid, "strip", `<caught/>`, "", false},
		{"typed temporary output requires tree validation", valid, "preserve", expected, `<Begin xsl:type="xs:string"/>`, false},
		{"explicit preserve records a temporary annotation", valid, "preserve", expected, `<Begin xsl:validation="preserve"/>`, false},
		{"scoped preserve records a temporary annotation", valid, "preserve", expected, `<Begin xsl:default-validation="preserve"/>`, false},
		{"typed template result", valid, "preserve", expected, "", true},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				EnableXSLTSchemaImports: true,
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(trial.input)), nil
				}),
			})
			source := fmt.Sprintf(style, trial.inputTypes)
			if trial.begin != "" {
				source = strings.Replace(source, "<Begin/>", trial.begin, 1)
			}

			if trial.typedRule {
				source = strings.Replace(source, `match="amount" mode="m"`, `match="amount" mode="m" as="element(Amount)"`, 1)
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
				if streamed && (trial.begin != "" || trial.typedRule) {
					if !errors.Is(err, transform.ErrSourceStreamingUnavailable) {
						t.Fatalf("got %v, want ErrSourceStreamingUnavailable", err)
					}

					continue
				}

				if err != nil {
					t.Fatalf("guarded = %t: %v", streamed, err)
				}

				output, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				if string(output.Primary) != trial.output || (trial.input == valid && result.StreamedSourceDocument() != streamed) {
					t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), output.Primary, trial.output)
				}
			}
		})
	}
}

func TestXSLTStreamedTypedSourceWritesSecondaryDocuments(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
			xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:err="http://www.w3.org/2005/xqt-errors"
			exclude-result-prefixes="#all">
		<xsl:import-schema><xs:schema>
			<xs:element name="root"><xs:complexType><xs:sequence>
				<xs:element ref="record" maxOccurs="unbounded"/>
			</xs:sequence></xs:complexType></xs:element>
			<xs:element name="record"><xs:complexType><xs:sequence>
				<xs:element name="amount" type="xs:decimal"/>
			</xs:sequence></xs:complexType></xs:element>
		</xs:schema></xsl:import-schema>
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			%s
			<xsl:source-document href="items.xml" streamable="yes" validation="strict">
				<xsl:apply-templates select="." mode="m"/>
			</xsl:source-document>
			%s
		</xsl:template>
		<xsl:template match="root" mode="m">
			<out>
				<xsl:result-document href="header.xml"><name><xsl:copy-of select="name()"/></name></xsl:result-document>
				<xsl:apply-templates mode="#current"/>
			</out>
		</xsl:template>
		<xsl:template match="record" mode="m">
			<xsl:result-document href="record-{position()}.xml"><value><xsl:value-of select="amount"/></value></xsl:result-document>
		</xsl:template>
	</xsl:stylesheet>`
	const valid = `<root><record><amount>1.5</amount></record><record><amount>2.5</amount></record></root>`
	const invalid = `<root><record><amount>1.5</amount></record><record><amount>bad</amount></record></root>`
	const lateInvalid = `<root><record><amount>1.5</amount></record><record><amount>2.5</amount></record><record><amount>bad</amount></record></root>`
	const base = "https://example.test/"
	wantSecondary := map[string]string{
		base + "header.xml":   `<name>root</name>`,
		base + "record-1.xml": `<value>1.5</value>`,
		base + "record-2.xml": `<value>2.5</value>`,
	}

	for _, trial := range []struct {
		name, input, before, after string
		guarded                    bool
	}{
		{"ordinary", valid, "", "", false},
		{"streamed", valid, "", "", true},
		{"ordinary catch", invalid, "<xsl:try>", `<xsl:catch errors="err:XTTE1510"><caught/></xsl:catch></xsl:try>`, false},
		{"guarded catch", invalid, "<xsl:try>", `<xsl:catch errors="err:XTTE1510"><caught/></xsl:catch></xsl:try>`, true},
		{"ordinary catch across explicit primary", invalid, `<xsl:try><xsl:result-document href="primary.xml">`, `</xsl:result-document><xsl:catch errors="err:XTTE1510"><caught/></xsl:catch></xsl:try>`, false},
		{"guarded catch across explicit primary", invalid, `<xsl:try><xsl:result-document href="primary.xml">`, `</xsl:result-document><xsl:catch errors="err:XTTE1510"><caught/></xsl:catch></xsl:try>`, true},
		{"ordinary validation precedes duplicate URI", lateInvalid, "", "", false},
		{"streamed validation precedes duplicate URI", lateInvalid, "", "", true},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				EnableXSLTSchemaImports: true,
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(trial.input)), nil
				}),
			})
			source := fmt.Sprintf(style, trial.before, trial.after)
			if trial.input == lateInvalid {
				source = strings.Replace(source, "record-{position()}.xml", "same.xml", 1)
			}

			sheet, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{
				BaseURI: base + "stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			opts := transform.XSLTContext{
				Template: transform.Name{Local: "start"}, BaseOutputURI: base + "primary.xml",
				RequireStreamedSourceDocuments: trial.guarded,
			}
			result, err := sheet.Execute(t.Context(), nil, opts)
			if trial.input == lateInvalid {
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTTE1510" {
					t.Fatalf("got %v, want XTTE1510", err)
				}

				return
			}

			if trial.guarded && trial.input == invalid {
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

			if trial.input == invalid {
				if string(out.Primary) != "<caught/>" || len(out.Secondary) != 0 {
					t.Fatalf("primary = %q, secondary = %v, want only <caught/>", out.Primary, out.Secondary)
				}

				return
			}

			if result.StreamedSourceDocument() != trial.guarded || string(out.Primary) != "<out/>" || len(out.Secondary) != len(wantSecondary) {
				t.Fatalf("streamed = %t, primary = %q, secondary = %v", result.StreamedSourceDocument(), out.Primary, out.Secondary)
			}

			for uri, expected := range wantSecondary {
				if actual := string(out.Secondary[uri]); actual != expected {
					t.Errorf("secondary %s = %q, want %q", uri, actual, expected)
				}
			}
		})
	}
}

func TestXSLTStrictSourceSchemaIDBindings(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
			xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:import-schema><xs:schema>
			<xs:simpleType name="IDRefs"><xs:list itemType="xs:IDREF"/></xs:simpleType>
			<xs:simpleType name="Ref"><xs:restriction base="xs:IDREF"/></xs:simpleType>
			<xs:element name="root"><xs:complexType><xs:sequence>
				<xs:element name="record" type="Record" maxOccurs="unbounded"/>
			</xs:sequence></xs:complexType></xs:element>
			<xs:element name="record" type="Record"/>
			<xs:complexType name="Record"><xs:sequence>
				<xs:element name="id" type="xs:ID" nillable="true" minOccurs="0" maxOccurs="unbounded"/>
			</xs:sequence>
				<xs:attribute name="refs" type="IDRefs"/>
				<xs:attribute name="ref" type="Ref"/>
			</xs:complexType>
		</xs:schema></xsl:import-schema>
		<xsl:output method="text"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes" validation="strict">
				<xsl:apply-templates select="." mode="m"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="root" mode="m"><xsl:apply-templates mode="#current"/></xsl:template>
		<xsl:template match="record" mode="m"><xsl:text>ok</xsl:text></xsl:template>
	</xsl:stylesheet>`
	const sharedOwner = `<root><record><id>same</id><id>same</id></record></root>`
	const differentOwners = `<root><record><id>same</id></record><record><id>same</id></record></root>`

	for _, trial := range []struct {
		name, input string
		version     transform.XMLSchemaVersion
		valid       bool
	}{
		{"1.1 shared owner", sharedOwner, transform.XMLSchema11, true},
		{"1.1 nilled ID", `<root xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><record><id xsi:nil="true"/></record></root>`, transform.XMLSchema11, true},
		{"1.1 distinct owners", differentOwners, transform.XMLSchema11, false},
		{"1.0 duplicate value", sharedOwner, transform.XMLSchema10, false},
		{"1.1 missing list reference", `<root><record refs="one two"><id>one</id></record></root>`, transform.XMLSchema11, false},
		{"1.1 missing derived reference", `<root><record ref="other"><id>one</id></record></root>`, transform.XMLSchema11, false},
		{"1.1 resolved custom references", `<root><record refs="one two" ref="two"><id>one</id><id>two</id></record></root>`, transform.XMLSchema11, true},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				EnableXSLTSchemaImports: true, XMLSchemaVersion: trial.version,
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
				opt := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
				result, err := sheet.Execute(t.Context(), nil, opt)
				if !trial.valid {
					if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTTE1555" {
						t.Fatalf("guarded = %t: got %v, want XTTE1555", streamed, err)
					}

					continue
				}

				if err != nil {
					t.Fatalf("guarded = %t: %v", streamed, err)
				}

				output, err := result.Serialize(t.Context())
				if err != nil {
					t.Fatal(err)
				}

				if result.StreamedSourceDocument() != streamed || string(output.Primary) != "ok" {
					t.Fatalf("guarded = %t: streamed = %t, output = %q", streamed, result.StreamedSourceDocument(), output.Primary)
				}
			}
		})
	}
}

func TestXSLTStreamedTypedRecordBindsAtomizedList(t *testing.T) {
	t.Parallel()

	const input = `<r><n>0.1 0.2</n><n>0.3 0.4</n></r>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
			xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:import-schema><xs:schema>
			<xs:simpleType name="Decimals"><xs:list itemType="xs:decimal"/></xs:simpleType>
			<xs:element name="n" type="Decimals"/>
			<xs:element name="r"><xs:complexType><xs:sequence>
				<xs:element ref="n" maxOccurs="unbounded"/>
			</xs:sequence></xs:complexType></xs:element>
		</xs:schema></xsl:import-schema>
		<xsl:output method="text"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes" validation="strict">
				<xsl:apply-templates select="." mode="m"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="r" mode="m"><xsl:apply-templates mode="#current"/></xsl:template>
		<xsl:template match="n" mode="m">
			<xsl:variable name="values" as="xs:decimal*"><xsl:sequence select="data(.)"/></xsl:variable>
			<xsl:value-of select="concat(count($values), ':', sum($values), ';')"/>
		</xsl:template>
	</xsl:stylesheet>`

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

	const expected = "2:0.3;2:0.7;"
	if !result.StreamedSourceDocument() || string(out.Primary) != expected {
		t.Fatalf("streamed = %t, output = %q, want %q", result.StreamedSourceDocument(), out.Primary, expected)
	}
}

func TestXSLTStreamedEnvelopeDistinctTypedAttributeValues(t *testing.T) {
	t.Parallel()

	const input = `<r value="3"><group><row value="1.0 3.0 2.0"/><row value="2 4"/></group><group><row value="4 5 1"/></group></r>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
			xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:import-schema><xs:schema>
			<xs:simpleType name="Decimals"><xs:list itemType="xs:decimal"/></xs:simpleType>
			<xs:element name="group"><xs:complexType><xs:sequence>
				<xs:element name="row" maxOccurs="unbounded"><xs:complexType>
					<xs:attribute name="value" type="Decimals" use="required"/>
				</xs:complexType></xs:element>
			</xs:sequence></xs:complexType></xs:element>
			<xs:element name="r"><xs:complexType>
				<xs:sequence><xs:element ref="group" maxOccurs="unbounded"/></xs:sequence>
				<xs:attribute name="value" type="xs:integer"/>
			</xs:complexType></xs:element>
		</xs:schema></xsl:import-schema>
		<xsl:param name="sep" select="'|'"/>
		<xsl:output method="text"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes" validation="strict">
				<xsl:apply-templates select="." mode="m"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="r" mode="m">
			<xsl:value-of select="distinct-values(.//@value)" separator="{$sep}"/>
		</xsl:template>
	</xsl:stylesheet>`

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

		const expected = "3|1|2|4|5"
		if result.StreamedSourceDocument() != streamed || string(out.Primary) != expected {
			t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), out.Primary, expected)
		}
	}
}

func TestXSLTStreamedEnvelopeExactTypedExtrema(t *testing.T) {
	t.Parallel()

	const input = `<r><n>9007199254740992.01 9007199254740992.02</n><n>4.5</n></r>`
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
			xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:import-schema><xs:schema>
			<xs:simpleType name="Decimals"><xs:list itemType="xs:decimal"/></xs:simpleType>
			<xs:element name="n" type="Decimals"/>
			<xs:element name="r"><xs:complexType><xs:sequence>
				<xs:element ref="n" minOccurs="0" maxOccurs="unbounded"/>
			</xs:sequence></xs:complexType></xs:element>
		</xs:schema></xsl:import-schema>
		<xsl:output method="text"/>
		<xsl:mode name="m" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes" validation="strict">
				<xsl:apply-templates select="." mode="m"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="r" mode="m"><xsl:value-of select="%s"/></xsl:template>
	</xsl:stylesheet>`

	for _, trial := range []struct{ name, input, expr, output, code string }{
		{"exact decimal max", input, "format-number(max(n), '0.00')", "9007199254740992.02", ""},
		{"literal after typed values", input, "format-number(max((n, 9007199254740992.03)), '0.00')", "9007199254740992.03", ""},
		{"typed min", input, "min(n)", "4.5", ""},
		{"empty selection", `<r/>`, "max(n)", "", ""},
		{"late invalid item", `<r><n>1.5</n><n>invalid</n></r>`, "max(n)", "", "XTTE1510"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				EnableXSLTSchemaImports: true,
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(trial.input)), nil
				}),
			})
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.expr)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, streamed := range []bool{false, true} {
				opts := transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streamed}
				result, err := sheet.Execute(t.Context(), nil, opts)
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

				if result.StreamedSourceDocument() != streamed || string(out.Primary) != trial.output {
					t.Fatalf("guarded = %t: streamed = %t, output = %q, want %q", streamed, result.StreamedSourceDocument(), out.Primary, trial.output)
				}
			}
		})
	}
}

func TestXSLTStreamedTypedAttributeAggregates(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
			xmlns:xs="http://www.w3.org/2001/XMLSchema" exclude-result-prefixes="xs">
		<xsl:output omit-xml-declaration="yes"/>
		<xsl:import-schema><xs:schema>
			<xs:simpleType name="numbers"><xs:list itemType="xs:decimal"/></xs:simpleType>
			<xs:element name="r"><xs:complexType>
				<xs:sequence><xs:element ref="n" minOccurs="0" maxOccurs="unbounded"/></xs:sequence>
				<xs:attribute name="nr" type="xs:integer" use="required"/>
			</xs:complexType></xs:element>
			<xs:element name="n"><xs:complexType>
				<xs:attribute name="v" type="numbers" default="4"/>
				<xs:attribute name="missing" type="xs:decimal"/>
				<xs:attribute name="floating" type="xs:double"/>
			</xs:complexType></xs:element>
		</xs:schema></xsl:import-schema>
		<xsl:mode name="selected" streamable="yes"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes" validation="strict">
				<xsl:apply-templates select="." mode="selected"/>
			</xsl:source-document>
		</xsl:template>
		<xsl:template match="r" mode="selected">
			<out val="prefix{%s}-{@nr}"/>
		</xsl:template>
	</xsl:stylesheet>`
	large := strings.Repeat(`<n v="1"/>`, 512)
	for _, trial := range []struct{ name, selectExpr, children, expected, errorCode string }{
		{"exact decimal sum", "sum(n/@v)", `<n v="9007199254740993.00 0.10"/><n v="-9007199254740993.00"/>`, "0.1", ""},
		{"round decimal average", "round-half-to-even(avg(n/@v), 2)", `<n v="0.01 0.02"/>`, "0.02", ""},
		{"sum empty with fallback", "sum(n/@missing, -12345)", `<n/>`, "-12345", ""},
		{"empty average", "avg(n/@v)", "", "", ""},
		{"count atoms including defaults", "count(data(n/@v))", `<n v="1 2"/><n/>`, "3", ""},
		{"stream over the tree limit", "sum(n/@v)", large, "512", ""},
		{"late invalid child", "count(data(n/@v))", `<n v="1 2"/><unexpected/>`, "", "XTTE1510"},
		{"schema error precedes unsupported arithmetic", "sum(n/@floating)", `<n floating="1"/><unexpected/>`, "", "XTTE1510"},
		{"trailing XML error precedes unsupported arithmetic", "sum(n/@floating)", `<n floating="1"/></r><unexpected/>`, "", "FODC0002"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			input := `<r nr="9">` + trial.children + "</r>"
			e := engine(t, transform.Config{
				EnableXSLTSchemaImports: true,
				Limits:                  transform.Limits{MaxNodes: 160},
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(input)), nil
				}),
			})
			if trial.children == large {
				if _, err := e.Parse(t.Context(), []byte(input)); !errors.Is(err, transform.ErrLimit) {
					t.Fatalf("whole-tree parsing returned %v, want ErrLimit", err)
				}
			}

			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.selectExpr)), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
				Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
			})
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

			expected := `<out val="prefix` + trial.expected + `-9"/>`
			if !result.StreamedSourceDocument() || string(output.Primary) != expected {
				t.Fatalf("streamed = %t, output = %q, want streamed %q", result.StreamedSourceDocument(), output.Primary, expected)
			}
		})
	}
}

func TestXSLTStreamedValidatedData(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:import-schema><xs:schema>
			<xs:element name="root"><xs:complexType><xs:sequence>
				<xs:element ref="n" maxOccurs="unbounded"/>
			</xs:sequence></xs:complexType></xs:element>
			<xs:element name="n" type="xs:decimal" nillable="true"/>
		</xs:schema></xsl:import-schema>
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:variable name="values" as="item()*">
				<xsl:source-document href="items.xml" streamable="yes" validation="strict">
					<xsl:sequence select="/root/n[2]/data()"/>
				</xsl:source-document>
			</xsl:variable>
			<xsl:value-of select="if ($values instance of xs:decimal) then $values * 2 else empty($values)"/>
		</xsl:template>
	</xsl:stylesheet>`
	const prefix = `<root xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><n>8</n>`
	for _, trial := range []struct{ name, item, tail, expected, code string }{
		{"decimal", "<n> 2.50 </n>", "", "5", ""},
		{"nilled", `<n xsi:nil="true"/>`, "", "true", ""},
		{"invalid unselected value", "<n>2</n>", "<n>bad</n>", "", "XTTE1510"},
		{"malformed XML takes precedence", "<n>2</n>", "<n>bad</n><broken>", "", "FODC0002"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			input := prefix + trial.item + strings.Repeat("<n>99</n>", 256) + trial.tail + "</root>"
			e := engine(t, transform.Config{
				EnableXSLTSchemaImports: true, Limits: transform.Limits{MaxNodes: 48},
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
			if trial.code != "" {
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != trial.code {
					t.Fatalf("streamed error = %v, want %s", err, trial.code)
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

func TestXSLTStreamedNestedSchemaTypeTestAndDocumentIDs(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:import-schema><xs:schema>
			<xs:element name="feed"><xs:complexType><xs:sequence><xs:element ref="batch"/><xs:element ref="keys"/></xs:sequence></xs:complexType></xs:element>
			<xs:element name="batch"><xs:complexType><xs:sequence><xs:element ref="row" maxOccurs="unbounded"/></xs:sequence></xs:complexType></xs:element>
			<xs:element name="row"><xs:complexType>
				<xs:sequence><xs:element name="price" type="xs:decimal"/></xs:sequence>
				<xs:attribute name="ref" type="xs:IDREF" use="required"/><xs:attribute name="id" type="xs:ID"/>
			</xs:complexType></xs:element>
			<xs:element name="keys"><xs:complexType mixed="true">
				<xs:sequence minOccurs="0" maxOccurs="unbounded"><xs:element ref="key"/></xs:sequence>
				<xs:attribute name="title" type="xs:string" use="required"/>
			</xs:complexType></xs:element>
			<xs:element name="key" type="xs:ID"/>
		</xs:schema></xsl:import-schema>
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes" validation="strict">
				<xsl:value-of select="//price instance of element(*, xs:decimal)+"/>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	for _, tc := range []struct {
		name, end, code string
		version         transform.XMLSchemaVersion
	}{
		{"forward reference", `</batch><keys title="ids">keys<key>name</key></keys></feed>`, "", transform.XMLSchema11},
		{"missing reference", `</batch><keys title="ids"><key>other</key></keys></feed>`, "XTTE1555", transform.XMLSchema11},
		{"duplicate ID in XSD 1.0", `</batch><keys title="ids"><key>name</key><key>name</key></keys></feed>`, "XTTE1555", transform.XMLSchema10},
		{"one ID owner in XSD 1.1", `</batch><keys title="ids"><key>name</key><key>name</key></keys></feed>`, "", transform.XMLSchema11},
		{"different ID owners in XSD 1.1", `<row ref="name" id="same"><price>2</price></row><row ref="name" id="same"><price>3</price></row></batch><keys title="ids"><key>name</key></keys></feed>`, "XTTE1555", transform.XMLSchema11},
		{"bad content", `<row ref="name"><price>wrong</price></row></batch><keys title="ids"><key>name</key></keys></feed>`, "XTTE1510", transform.XMLSchema11},
		{"missing required attribute", `</batch><keys><key>name</key></keys></feed>`, "XTTE1510", transform.XMLSchema11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := engine(t, transform.Config{
				EnableXSLTSchemaImports: true, XMLSchemaVersion: tc.version, Limits: transform.Limits{MaxNodes: 256},
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(io.MultiReader(strings.NewReader("<feed><batch>"),
						strings.NewReader(strings.Repeat(`<row ref="name"><price>1.5</price></row>`, 500)), strings.NewReader(tc.end))), nil
				}),
			})
			options := transform.XSLTOptions{BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true}
			sheet, err := e.CompileXSLT(t.Context(), []byte(style), options)
			if err != nil {
				t.Fatal(err)
			}
			out, err := sheet.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true})
			if tc.code != "" {
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != tc.code {
					t.Fatalf("error = %v, want %s", err, tc.code)
				}
			} else if err != nil || string(out.Primary) != "true" {
				t.Fatalf("output = %v, error = %v", out, err)
			}
		})
	}
}

func TestXSLTSourceValidationPreservesSimpleContentWhitespace(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:xs="http://www.w3.org/2001/XMLSchema">
		<xsl:import-schema><xs:schema>
			<xs:element name="entry" type="xs:string"/>
			<xs:element name="feed"><xs:complexType><xs:sequence><xs:element ref="entry"/></xs:sequence></xs:complexType></xs:element>
		</xs:schema></xsl:import-schema>
		<xsl:strip-space elements="*"/>
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:variable name="result" as="element()">
				<xsl:source-document href="source.xml" streamable="yes" validation="strict">
					<xsl:copy-of select="feed/entry" validation="preserve"/>
				</xsl:source-document>
			</xsl:variable>
			<xsl:value-of select="(string-length(data($result)), count($result/text()))" separator="|"/>
		</xsl:template>
	</xsl:stylesheet>`
	e := engine(t, transform.Config{
		EnableXSLTSchemaImports: true,
		Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(`<feed><entry>   </entry></feed>`)), nil
		}),
	})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{BaseURI: "https://example.test/stylesheet.xsl"})
	if err != nil {
		t.Fatal(err)
	}
	for _, requireStreaming := range []bool{false, true} {
		result, err := sheet.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: requireStreaming})
		if err != nil {
			t.Fatalf("streaming required=%t: %v", requireStreaming, err)
		}
		if string(result.Primary) != "3|1" {
			t.Errorf("streaming required=%t: result=%q, want 3|1", requireStreaming, result.Primary)
		}
	}
}

func TestXSLTSchemaImportsInlineAndResolved(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:i="urn:inline" xmlns:e="urn:external">
		<xsl:import-schema>
			<xs:schema targetNamespace="urn:inline"><xs:simpleType name="Count">
				<xs:restriction base="xs:positiveInteger"><xs:maxInclusive value="100"/></xs:restriction>
			</xs:simpleType></xs:schema>
		</xsl:import-schema>
		<xsl:import-schema xml:base="../schemas/" namespace="urn:external" schema-location="root.xsd"/>
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:variable name="a" as="element()"><xsl:element name="count" type="i:Count">4</xsl:element></xsl:variable>
			<xsl:variable name="b" as="schema-element(e:n)"><e:n xsl:validation="strict">5</e:n></xsl:variable>
			<xsl:variable name="c" as="element()"><xsl:element name="value" type="xs:integer">6</xsl:element></xsl:variable>
			<xsl:value-of select="(data($a) instance of i:Count, data($a) + data($b) + data($c))" separator="|"/>
		</xsl:template>
	</xsl:stylesheet>`

	base := transform.XSLTOptions{BaseURI: "https://schemas.example/stylesheet/main.xsl"}
	var resolved []string
	e := engine(t, transform.Config{EnableXSLTSchemaImports: true, Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
		resolved = append(resolved, uri)
		var source string
		switch uri {
		case "https://schemas.example/schemas/root.xsd":
			source = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:external">
				<xs:include schemaLocation="declarations.xsd"/>
			</xs:schema>`
		case "https://schemas.example/schemas/declarations.xsd":
			source = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
				<xs:element name="n" type="xs:positiveInteger"/>
			</xs:schema>`
		default:
			return nil, fmt.Errorf("unexpected URI %s", uri)
		}
		return io.NopCloser(strings.NewReader(source)), nil
	})})

	sheet, err := e.CompileXSLT(t.Context(), []byte(style), base)
	if err != nil {
		t.Fatal(err)
	}
	if len(resolved) != 2 {
		t.Fatalf("resolved %v, want the two explicitly referenced schemas", resolved)
	}
	out, err := sheet.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out.Primary)); got != "true|15" {
		t.Fatalf("typed result = %q; want true|15", got)
	}
}

func TestXSLTSchemaImportAuthorizationAndSyntax(t *testing.T) {
	t.Parallel()
	const head = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema">`
	const end = `</xsl:stylesheet>`
	for _, test := range []struct {
		name, declarations, code string
		optIn                    bool
	}{
		{"basic rejects schema imports", `<xsl:import-schema/>`, "XTSE1650", false},
		{"explicit location needs resolver", `<xsl:import-schema schema-location="https://schemas.example/main.xsd"/>`, "XTSE0220", true},
		{"namespace does not imply a retrieval", `<xsl:import-schema namespace="https://schemas.example/main.xsd"/>`, "", true},
		{"embedded namespace conflict", `<xsl:import-schema namespace="urn:a"><xs:schema targetNamespace="urn:b"/></xsl:import-schema>`, "XTSE0215", true},
		{"location conflicts with embedded schema", `<xsl:import-schema schema-location="main.xsd"><xs:schema/></xsl:import-schema>`, "XTSE0215", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			e := engine(t, transform.Config{EnableXSLTSchemaImports: test.optIn})
			_, err := e.CompileXSLT(t.Context(), []byte(head+test.declarations+end), transform.XSLTOptions{})
			if test.code == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != test.code {
				t.Fatalf("compile error = %v; want %s", err, test.code)
			}
		})
	}
}

func TestXSLTSchemaImportPrecedenceAndConflicts(t *testing.T) {
	t.Parallel()
	const styleHead = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:p="urn:price">`
	const styleEnd = `<xsl:output method="text"/><xsl:template name="start"><xsl:value-of select="('1' castable as p:Price, '20' castable as p:Price)" separator="|"/></xsl:template></xsl:stylesheet>`
	const low = `<xsl:import-schema namespace="urn:price" schema-location="low.xsd"/>`
	const high = `<xsl:import-schema namespace="urn:price" schema-location="high.xsd"/>`
	const schemaHead = `<s:schema xmlns:s="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:price"><s:simpleType name="Price"><s:restriction base="s:integer">`
	const schemaEnd = `</s:restriction></s:simpleType></s:schema>`

	for _, test := range []struct {
		name, declarations, code string
		readLow                  bool
	}{
		{"lower declaration is skipped", `<xsl:import href="low.xsl"/>` + high, "", false},
		{"equal precedence conflict", low + high, "XTSE0220", true},
		{"same namespace distinct schemas", high + `<xsl:import-schema schema-location="currency.xsd" namespace="urn:price"/>`, "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			lowReads := 0
			e := engine(t, transform.Config{EnableXSLTSchemaImports: true, Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
				var content string
				switch uri {
				case "https://schemas.example/low.xsl":
					content = styleHead + low + `</xsl:stylesheet>`
				case "https://schemas.example/low.xsd":
					lowReads++
					content = schemaHead + `<s:maxInclusive value="2"/>` + schemaEnd
				case "https://schemas.example/high.xsd":
					content = schemaHead + `<s:minInclusive value="10"/>` + schemaEnd
				case "https://schemas.example/currency.xsd":
					content = `<s:schema xmlns:s="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:price"><s:attribute name="currency" type="s:string"/></s:schema>`
				default:
					return nil, fmt.Errorf("unexpected URI %s", uri)
				}
				return io.NopCloser(strings.NewReader(content)), nil
			})})
			sheet, err := e.CompileXSLT(t.Context(), []byte(styleHead+test.declarations+styleEnd), transform.XSLTOptions{BaseURI: "https://schemas.example/main.xsl"})
			if (lowReads != 0) != test.readLow {
				t.Fatalf("read low precedence schema %d times; want read=%t", lowReads, test.readLow)
			}
			if test.code != "" {
				if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != test.code {
					t.Fatalf("compile error = %v; want %s", err, test.code)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out, err := sheet.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
			if err != nil || string(out.Primary) != "false|true" {
				t.Fatalf("result = %s, %v; want false|true", out.Primary, err)
			}
		})
	}
}

func TestXSLTValidatedResultsRetainAnnotations(t *testing.T) {
	t.Parallel()
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:t="urn:typed" exclude-result-prefixes="#all">
		<xsl:import-schema><xs:schema targetNamespace="urn:typed">
			<xs:element name="count" type="xs:integer"/>
		</xs:schema></xsl:import-schema>
		<xsl:template name="start">
			<xsl:result-document href="other.xml" validation="strict"><t:count>6</t:count></xsl:result-document>
			<xsl:result-document validation="strict"><t:count>4</t:count></xsl:result-document>
		</xsl:template>
	</xsl:stylesheet>`
	e := engine(t, transform.Config{EnableXSLTSchemaImports: true})
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := sheet.Execute(t.Context(), nil, transform.XSLTContext{
		Template: transform.Name{Local: "start"}, ResultMode: transform.ResultDocument, BaseOutputURI: "https://schemas.example/output.xml",
	})
	if err != nil {
		t.Fatal(err)
	}
	params := transform.Bindings{
		{Local: "primary"}:   result.Primary(),
		{Local: "secondary"}: result.Secondary()["https://schemas.example/other.xml"],
	}
	check, err := e.CompileXPath(t.Context(), `data($primary/*) instance of xs:integer and data($secondary/*) instance of xs:integer and data($primary/*)+data($secondary/*)=10`, transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := check.Evaluate(t.Context(), nil, transform.XPathContext{Variables: params})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := res.EffectiveBoolean(); err != nil || !ok {
		t.Fatalf("typed result check = %t, %v", ok, err)
	}
}

func TestXSLTSchemaAwareInputAndConstructedValues(t *testing.T) {
	t.Parallel()

	const head = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:t="urn:typed" exclude-result-prefixes="#all">
	<xsl:output method="text"/>
	<xsl:template match="/">
		<xsl:apply-templates select="/*"/>
	</xsl:template>
	<xsl:template match="schema-element(t:account)">
		<xsl:variable name="generated" as="element()"><xsl:element name="generated" type="t:Money">4.25</xsl:element></xsl:variable>
		<xsl:variable name="copy" as="element()"><xsl:copy-of select="$generated" validation="preserve"/></xsl:variable>
		<xsl:variable name="rebuilt" as="element()"><t:account xsl:validation="strict" id="b">
			<t:balance>2</t:balance><t:amounts>3 4</t:amounts><t:note>ok</t:note>
		</t:account></xsl:variable>
		<xsl:value-of select="(system-property('xsl:is-schema-aware'),element-available('xsl:import-schema'),type-available('t:Money'),
			data(t:balance)+1, sum(data(t:amounts)), nilled(t:note), exists(id('a')),
			data($copy)+1, data($rebuilt/@currency), sum(data($rebuilt/t:amounts)))" separator="|"/>
	</xsl:template>
	<xsl:import-schema namespace="urn:typed"/>
	</xsl:stylesheet>`

	e, snapshot := newTypedEngine(t)
	typed, err := e.ValidateXML(t.Context(), snapshot)
	if err != nil {
		t.Fatal(err)
	}

	sheet, err := e.CompileXSLT(t.Context(), []byte(head), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	output, err := sheet.Transform(t.Context(), typed, transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}

	if got := strings.TrimSpace(string(output.Primary)); got != "yes|true|true|2.5|3.25|true|true|5.25|RUB|7" {
		t.Fatalf("schema-aware transform = %q", got)
	}
}

func TestXSLTSchemaAwareDetachedValidationAndCopies(t *testing.T) {
	t.Parallel()

	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:typed">
		<xs:element name="ref" type="xs:IDREF"/>
		<xs:attribute name="qty" type="xs:integer"/>
		<xs:complexType name="Empty"/>
	</xs:schema>`

	const open = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:t="urn:typed" xmlns:xs="http://www.w3.org/2001/XMLSchema"><xsl:output method="text"/>
		<xsl:import-schema namespace="urn:typed"/><xsl:template name="start">`
	const end = `</xsl:template></xsl:stylesheet>`

	engine, _ := newXSLTSchemaEngine(t, declaration)
	for _, test := range []struct {
		name, body, text, code string
	}{
		{"detached IDREF", `<xsl:variable name="v" as="element()"><t:ref xsl:validation="strict">unknown</t:ref></xsl:variable><xsl:value-of select="data($v) instance of xs:IDREF"/>`, "true", ""},
		{"duplicate intrinsic IDs without root declaration", `<xsl:document validation="strict"><doc><a xml:id="same"/><b xml:id="same"/></doc></xsl:document>`, "", "XTTE1555"},
		{"distinct intrinsic IDs without root declaration", `<xsl:document validation="strict"><doc><a xml:id="a"/><b xml:id="b"/></doc></xsl:document>`, "", "XTTE1512"},
		{"invalid lexical IDREFS without root declaration", `<xsl:document validation="strict"><doc xmlns:i="http://www.w3.org/2001/XMLSchema-instance" i:type="xs:anyType"><a xml:id="a"/><refs i:type="xs:IDREFS">a 1</refs><b xml:id="b"/></doc></xsl:document>`, "", "XTTE1512"},
		{"resolved IDREFS without root declaration", `<xsl:document validation="strict"><doc xmlns:i="http://www.w3.org/2001/XMLSchema-instance" i:type="xs:anyType"><a xml:id="a"/><refs i:type="xs:IDREFS">a b</refs><b xml:id="b"/></doc></xsl:document>`, "", "XTTE1512"},
		{"root IDREF without declaration", `<xsl:document validation="strict"><doc xmlns:i="http://www.w3.org/2001/XMLSchema-instance" i:type="xs:IDREF">absent</doc></xsl:document>`, "", "XTTE1555"},
		{"malformed root type without declaration", `<xsl:document validation="strict"><doc xmlns="http://www.w3.org/2001/XMLSchema" xmlns:i="http://www.w3.org/2001/XMLSchema-instance" i:type=":IDREF">absent</doc></xsl:document>`, "", "XTTE1512"},
		{"unresolved IDREFS without root declaration", `<xsl:document validation="strict"><doc xmlns:i="http://www.w3.org/2001/XMLSchema-instance" i:type="xs:anyType"><a xml:id="a"/><refs i:type="xs:IDREFS">a absent</refs><b xml:id="b"/></doc></xsl:document>`, "", "XTTE1555"},
		{"unknown root type without root declaration", `<xsl:document validation="strict"><doc xmlns:i="http://www.w3.org/2001/XMLSchema-instance" i:type="t:Missing"><a xml:id="a"/><refs i:type="xs:IDREFS">a absent</refs><b xml:id="b"/></doc></xsl:document>`, "", "XTTE1512"},
		{"plain text without root declaration", `<xsl:document validation="strict"><doc xmlns:i="http://www.w3.org/2001/XMLSchema-instance" i:type="xs:anyType"><a xml:id="a"/><refs i:type="xs:string">a absent</refs><b xml:id="b"/></doc></xsl:document>`, "", "XTTE1512"},
		{"document IDREF", `<xsl:document validation="strict"><t:ref>unknown</t:ref></xsl:document>`, "", "XTTE1555"},
		{"unknown type", `<xsl:attribute name="v" type="t:Unknown" select="'ok'"/>`, "", "XTSE1520"},
		{"complex attribute type", `<xsl:attribute name="v" type="t:Empty" select="'ok'"/>`, "", "XTSE1530"},
		{"typed attribute copies", `<xsl:variable name="source" as="element()"><n t:qty="7"/></xsl:variable>
			<xsl:variable name="shallow" as="attribute()"><xsl:copy select="$source/@t:qty" validation="strict"/></xsl:variable>
			<xsl:variable name="deep" as="attribute()"><xsl:copy-of select="$source/@t:qty" type="xs:integer"/></xsl:variable>
			<xsl:value-of select="sum((data($shallow), data($deep)))"/>`, "14", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			sheet, err := engine.CompileXSLT(t.Context(), []byte(open+test.body+end), transform.XSLTOptions{})
			actual := ""
			if err == nil {
				out, runErr := sheet.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
				err = runErr
				if err == nil {
					actual = string(out.Primary)
				}
			}

			if test.code == "" {
				if err != nil || actual != test.text {
					t.Fatalf("transform = %q, %v; want %q", actual, err, test.text)
				}

				return
			}

			if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != test.code {
				t.Fatalf("error = %v; want %s", err, test.code)
			}
		})
	}
}

func newXSLTSchemaEngine(t *testing.T, source string) (*transform.Engine, *xsd.Schema) {
	t.Helper()

	doc, err := document.Parse(t.Context(), []byte(source), document.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	schema, err := xsd.Compile(t.Context(), doc, xsd.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}

	engine, err := transform.NewEngine(transform.Config{Schema: schema})
	if err != nil {
		t.Fatal(err)
	}

	return engine, schema
}

func TestXSLTSchemaAwareQNameAugmentation(t *testing.T) {
	t.Parallel()

	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:qname">
		<xs:element name="root"><xs:complexType>
		<xs:attribute name="given" type="xs:QName"/>
		<xs:attribute name="added" type="xs:QName" default="fresh"/>
		</xs:complexType></xs:element>
	</xs:schema>`

	const stylesheet = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:import-schema namespace="urn:qname"/><xsl:template name="start">
			<root xmlns="urn:qname" given="known" xsl:validation="strict"/>
		</xsl:template></xsl:stylesheet>`

	engine, schema := newXSLTSchemaEngine(t, declaration)
	sheet, err := engine.CompileXSLT(t.Context(), []byte(stylesheet), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	out, err := sheet.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
	if err != nil {
		t.Fatal(err)
	}

	doc, err := document.Parse(t.Context(), out.Primary, document.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	checked, err := schema.Validate(t.Context(), doc)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name string
		want document.Name
	}{
		{"given", document.Name{Space: "urn:qname", Local: "known"}},
		{"added", document.Name{Local: "fresh"}},
	} {
		a, ok := checked.Attribute(doc.Root(), document.Name{Local: test.name})
		if !ok || a.Defaulted || len(a.Values) != 1 || a.Values[0].QName != test.want {
			t.Errorf("attribute %s in %s = %+v; want present QName %+v", test.name, out.Primary, a, test.want)
		}
	}
}

func TestXSLTSchemaAwareNestedTransform(t *testing.T) {
	t.Parallel()

	const stylesheet = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:t="urn:typed">
		<xsl:import-schema namespace="urn:typed"/><xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:variable name="v" as="element()"><xsl:element name="n" type="t:Money">4.75</xsl:element></xsl:variable>
			<xsl:value-of select="data($v)+1"/>
		</xsl:template></xsl:stylesheet>`

	engine, _ := newTypedEngine(t)
	xpath, err := engine.CompileXPath(t.Context(), `transform(map{'stylesheet-text':$sheet,'initial-template':QName('','start'),'delivery-format':'serialized'})?output`, transform.XPathOptions{Version: transform.XPath31})
	if err != nil {
		t.Fatal(err)
	}

	value, err := xpath.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "sheet"}: transform.Values(transform.String(stylesheet))}})
	if err != nil {
		t.Fatal(err)
	}

	text, err := value.Text()
	if err != nil || text != "5.75" {
		t.Fatalf("nested result = %q, %v; want 5.75", text, err)
	}
}

func TestXSLTSchemaAwarePolicyAndValidationFailures(t *testing.T) {
	t.Parallel()

	const prefix = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:t="urn:typed">
	<xsl:import-schema namespace="urn:typed"/>
	<xsl:template name="start">`

	const suffix = `</xsl:template></xsl:stylesheet>`

	e, _ := newTypedEngine(t)
	for _, test := range []struct {
		name, body, code string
	}{
		{"strict unknown element", `<made-up xsl:validation="strict"/>`, "XTTE1512"},
		{"lax checks declared children", `<wrapper xsl:validation="lax"><t:account/></wrapper>`, "XTTE1515"},
		{"typed computed element", `<xsl:element name="value" type="t:Money">-1</xsl:element>`, "XTTE1540"},
		{"typed document disallows two roots", `<xsl:document type="t:Money"><a/><b/></xsl:document>`, "XTTE1550"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			sheet, err := e.CompileXSLT(t.Context(), []byte(prefix+test.body+suffix), transform.XSLTOptions{})
			if err != nil {
				t.Fatal(err)
			}

			_, err = sheet.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
			if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != test.code {
				t.Fatalf("validation = %v; want %s", err, test.code)
			}
		})
	}

	source := strings.Replace(prefix+suffix, `namespace="urn:typed"`, `namespace="urn:other" schema-location="https://invalid.test/schema.xsd"`, 1)
	if _, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{}); err == nil {
		t.Fatal("stylesheet selected an unconfigured schema")
	}
}

func TestXSLTTypedModeMatchesLeadingPathsBySchema(t *testing.T) {
	t.Parallel()

	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:t="urn:typed-mode" default-validation="preserve">
		<xsl:import-schema><xs:schema targetNamespace="urn:typed-mode">
			<xs:element name="head" type="xs:integer"/>
			<xs:element name="member" type="xs:integer" substitutionGroup="t:head"/>
		</xs:schema></xsl:import-schema>
		<xsl:output method="text"/>
		<xsl:mode name="typed" typed="lax"/>
		<xsl:template name="start">
			<xsl:variable name="source" as="document-node()">
				<xsl:document><root xml:id="anchor">
					<t:head xsl:type="xs:string">decoy</t:head>
					<t:member xsl:validation="strict">2</t:member>
				</root></xsl:document>
			</xsl:variable>
			<xsl:apply-templates select="$source/root/*" mode="typed"/>
		</xsl:template>
		<xsl:template match="*" mode="typed">fallback|</xsl:template>`

	e := engine(t, transform.Config{EnableXSLTSchemaImports: true})
	for _, pattern := range []string{"t:head", "id('anchor')/t:head", "id('anchor')//t:head"} {
		t.Run(pattern, func(t *testing.T) {
			t.Parallel()

			stylesheet := start + `<xsl:template match="` + pattern + `" mode="typed">matched|</xsl:template></xsl:stylesheet>`
			compiled, err := e.CompileXSLT(t.Context(), []byte(stylesheet), transform.XSLTOptions{})
			if err != nil {
				t.Fatal(err)
			}

			got, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "start"}})
			if err != nil || string(got.Primary) != "fallback|matched|" {
				t.Fatalf("typed-mode result = %q, %v; want fallback|matched|", got.Primary, err)
			}
		})
	}
}

func TestXSLTMergeSourceValidationAttributes(t *testing.T) {
	t.Parallel()

	const start = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:t="urn:typed">
		<xsl:import-schema namespace="urn:typed"/>
		<xsl:template name="start">
			<xsl:merge><xsl:merge-source select="."`
	const end = `><xsl:merge-key select="."/></xsl:merge-source>
		<xsl:merge-action><xsl:sequence select="current-merge-group()"/></xsl:merge-action>
		</xsl:merge></xsl:template></xsl:stylesheet>`

	engine, _ := newTypedEngine(t)
	for _, test := range []struct {
		name       string
		attributes string
		code       string
	}{
		{"type_and_validation", ` for-each-source="'input.xml'" type="t:Money" validation="preserve"`, "XTSE1505"},
		{"type_on_item_source", ` for-each-item="1" type="t:Money"`, "XTSE0020"},
		{"validation_on_implicit_source", ` validation="strip"`, "XTSE0020"},
		{"type_on_document_source", ` for-each-source="'input.xml'" type="t:Money"`, ""},
		{"local_type_prefix", ` xmlns:local="urn:typed" for-each-source="'input.xml'" type="local:Money"`, ""},
		{"local_default_type_namespace", ` xpath-default-namespace="urn:typed" for-each-source="'input.xml'" type="Money"`, ""},
		{"validation_on_document_source", ` for-each-source="'input.xml'" validation="strict"`, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := engine.CompileXSLT(t.Context(), []byte(start+test.attributes+end), transform.XSLTOptions{})
			if test.code == "" {
				if err != nil {
					t.Fatal(err)
				}

				return
			}

			if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != test.code {
				t.Fatalf("compile error = %v, want %s", err, test.code)
			}
		})
	}
}

func TestXSLTStreamedConstructorReadsNestedSources(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:for-each select="/items/categories/category">
					<xsl:variable name="category" select="string(@name)"/>
					<xsl:source-document href="items.xml" streamable="yes">
						<xsl:text expand-text="yes">{$category}:{count(/items/entry[@category = $category])};</xsl:text>
					</xsl:source-document>
				</xsl:for-each>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	const count = 300
	const expected = "blue:300;red:1;"

	input := `<items><categories><category name="blue"/><category name="red"/></categories>` +
		strings.Repeat(`<entry category="blue"/>`, count) + `<entry category="red"/></items>`
	opens := 0
	e := engine(t, transform.Config{
		Limits: transform.Limits{MaxNodes: 128},
		Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
			if uri != "https://example.test/items.xml" {
				return nil, fmt.Errorf("unexpected URI %q", uri)
			}
			opens++

			return io.NopCloser(strings.NewReader(input)), nil
		}),
	})

	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
		BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	result, err := sheet.Transform(t.Context(), nil, transform.XSLTContext{
		Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(result.Primary) != expected || opens != 3 {
		t.Fatalf("nested streams returned %q after %d opens, want %q after 3 opens", result.Primary, opens, expected)
	}
}

func TestXSLTStreamedDescendantCountFiltersImmediateParents(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:a="urn:attrs" xpath-default-namespace="urn:music" default-collation="%s">
		<xsl:output method="text"/>
		<xsl:template name="start">
			<xsl:variable name="partId" select="'blue'"/>
			<xsl:source-document href="items.xml" streamable="yes">
				<xsl:text expand-text="yes">{count(%s[parent::part/@a:id=$partId])}</xsl:text>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	input := `<root xmlns="urn:music" xmlns:a="urn:attrs" xmlns:other="urn:other">
		<part a:id="Blue">` + strings.Repeat("<measure/>", 300) + `
		<part a:id="red"><measure/></part><wrapper><measure/></wrapper><other:measure/>
		</part><wrapper><part a:id="blue"><measure/><part a:id="Blue"><measure/></part></part></wrapper>
		<part a:id="red"><measure/></part><other:part a:id="Blue"><measure/></other:part><part id="Blue"><measure/></part>
	</root>`
	for _, trial := range []struct {
		name, path, collation, expected string
	}{
		{"absolute path", "//measure", "http://www.w3.org/2005/xpath-functions/collation/html-ascii-case-insensitive", "302"},
		{"relative path", ".//measure", "http://www.w3.org/2005/xpath-functions/collation/codepoint", "1"},
		{"explicit axis", "descendant::measure", "http://www.w3.org/2005/xpath-functions/collation/codepoint", "1"},
	} {
		t.Run(trial.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, transform.Config{
				Limits: transform.Limits{MaxNodes: 128},
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(input)), nil
				}),
			})
			options := transform.XSLTOptions{BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true}
			sheet, err := e.CompileXSLT(t.Context(), []byte(fmt.Sprintf(style, trial.collation, trial.path)), options)
			if err != nil {
				t.Fatal(err)
			}

			result, err := sheet.Transform(t.Context(), nil, transform.XSLTContext{
				Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			if got := string(result.Primary); got != trial.expected {
				t.Errorf("streamed count = %q, want %q", got, trial.expected)
			}
		})
	}
}

func TestXSLTStreamedConstructorScansPastExistsForAccumulator(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:xs="http://www.w3.org/2001/XMLSchema" expand-text="yes">
		<xsl:output method="text"/>
		<xsl:accumulator name="counter" streamable="yes" initial-value="1" as="xs:integer">
			<xsl:accumulator-rule match="entry" select="$value + 1"/>
			<xsl:accumulator-rule match="bonus" phase="end" select="$value * 2"/>
		</xsl:accumulator>
		<xsl:template name="start">
			<xsl:source-document href="items.xml" streamable="yes" use-accumulators="counter">
				<exists>{exists(//entry)}</exists><count>{accumulator-after('counter')}</count>
			</xsl:source-document>
		</xsl:template>
	</xsl:stylesheet>`
	const count = 300
	const expected = "true604"

	input := `<items>` + strings.Repeat(`<entry/>`, count) + `<bonus><entry/></bonus></items>`
	e := engine(t, transform.Config{
		Limits: transform.Limits{MaxNodes: 128},
		Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
			if uri != "https://example.test/items.xml" {
				return nil, fmt.Errorf("unexpected URI %q", uri)
			}

			return io.NopCloser(strings.NewReader(input)), nil
		}),
	})

	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{
		BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	result, err := sheet.Transform(t.Context(), nil, transform.XSLTContext{
		Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(result.Primary) != expected {
		t.Fatalf("streamed accumulator result = %q, want %q", result.Primary, expected)
	}
}

func TestXSLTStreamedConstructorDefersAccumulatorError(t *testing.T) {
	t.Parallel()

	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
		xmlns:err="http://www.w3.org/2005/xqt-errors" expand-text="yes">
		<xsl:output method="text"/>
		<xsl:accumulator name="counter" streamable="yes" initial-value="1">
			<xsl:accumulator-rule match="entry" select="$value idiv 0"/>
		</xsl:accumulator>
		<xsl:template name="start">
			<xsl:try rollback-output="no">
				<xsl:source-document href="items.xml" streamable="STREAMABLE" use-accumulators="counter">
					BEFORE<xsl:text expand-text="yes">{accumulator-after('counter')}</xsl:text>
				</xsl:source-document>
				<xsl:catch errors="err:FOAR0001"><after>caught</after></xsl:catch>
			</xsl:try>
		</xsl:template>
	</xsl:stylesheet>`

	e := engine(t, transform.Config{
		Resolver: transform.ResolverFunc(func(_ context.Context, _ string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(`<items><entry/></items>`)), nil
		}),
	})

	for _, streaming := range []string{"yes", "no"} {
		for _, prefix := range []string{"", "<before>prefix</before>"} {
			source := strings.NewReplacer("STREAMABLE", streaming, "BEFORE", prefix).Replace(style)
			sheet, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{
				BaseURI: "https://example.test/stylesheet.xsl", CheckStreamability: true,
			})
			if err != nil {
				t.Fatal(err)
			}

			result, err := sheet.Transform(t.Context(), nil, transform.XSLTContext{
				Template: transform.Name{Local: "start"}, RequireStreamedSourceDocuments: streaming == "yes",
			})
			if prefix != "" {
				detail, ok := errors.AsType[*transform.Error](err)
				if !ok || detail.Code != "XTDE3530" {
					t.Fatalf("streamable=%s error after output = %v, want XTDE3530", streaming, err)
				}

				continue
			}

			if err != nil {
				t.Fatal(err)
			}
			if string(result.Primary) != "caught" {
				t.Fatalf("streamable=%s result = %q, want caught", streaming, result.Primary)
			}
		}
	}
}

func TestXSLTCompatibleTypedAtomization(t *testing.T) {
	t.Parallel()
	const style = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:t="urn:typed">
	<xsl:import-schema namespace="urn:typed"/>
	<xsl:output method="text"/>
	<xsl:template match="t:account">
		<xsl:number value="(t:note, t:amounts, t:balance)"/><xsl:text>|</xsl:text>
		<xsl:number version="1.0" value="(t:note, t:amounts, t:balance)"/><xsl:text>|</xsl:text>
		<xsl:number version="1.0" value="t:amounts"/><xsl:text>|</xsl:text>
		<xsl:number version="1.0" value="t:note"/><xsl:text>|</xsl:text>
		<xsl:value-of version="1.0" select="(t:note, t:amounts)"/><xsl:text>|</xsl:text>
		<xsl:value-of version="1.0" select="t:amounts"/><xsl:text>|</xsl:text>
		<xsl:value-of version="1.0" select="t:amounts" separator=","/>
	</xsl:template>
	</xsl:stylesheet>`
	e, snapshot := newTypedEngine(t)
	typed, err := e.ValidateXML(t.Context(), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	sheet, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	output, err := sheet.Transform(t.Context(), typed, transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(output.Primary); got != "1.2.2|1|1|NaN|1|1|1,2.25" {
		t.Fatalf("formatted values after atomization = %q", got)
	}
}
