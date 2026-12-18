package transform_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/big"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/transform"
	"github.com/skarm/xmlsec/xsd"
)

const (
	calendarDateExpression       = "xs:date('2026-01-01')"
	calendarTimeExpression       = "xs:time('12:00:00')"
	invalidTextEncodingArguments = `'urn:unread', ()`
	functionCodepointsToString   = "codepoints-to-string"
	functionConcat               = "concat"
	functionUnparsedText         = "unparsed-text"
	functionFormatDate           = "format-date"
	functionFormatTime           = "format-time"

	errCodeFOAY0001  = "FOAY0001"
	errCodeFOAY0002  = "FOAY0002"
	errCodeFOAR0001  = "FOAR0001"
	errCodeFOAR0002  = "FOAR0002"
	nameCodepointsAB = "AB"
	errCodeXPTY0117  = "XPTY0117"
	errCodeFOCH0001  = "FOCH0001"
	errCodeFOTY0013  = "FOTY0013"
	errCodeFOFD1340  = "FOFD1340"
	errCodeFOFD1350  = "FOFD1350"
	errCodeFOQM0006  = "FOQM0006"

	nameDecimalSeparator = "decimal-separator"
	nameInfinityProperty = "infinity"
	nameZeroDigit        = "zero-digit"
	namePositiveInfinity = "INF"
	namespaceVariables   = "urn:variables"
	name12Sum            = "(1,2)=>sum()"
	errCodeXPST0003      = "XPST0003"
	errCodeXPST0008      = "XPST0008"
	errCodeXPST0081      = "XPST0081"
	errCodeXPTY0004      = "XPTY0004"
	errCodeFORG0001      = "FORG0001"
	errCodeFODT0001      = "FODT0001"
	errCodeFODT0002      = "FODT0002"
	errCodeXPST0017      = "XPST0017"
	nameMatchesAbcAbC    = "matches('abc','(?:ab)c')"
)

const xpathLexicalXML = `<r xmlns:p="urn:test">2<p:local/><p:function/><p:map/><other/></r>`

const untypedNodeTypeXML = `<r xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:nil="true" a="1"><c/></r>`

const processingInstructionTypeXML = "<r><?p first?><?if keyword?><?é unicode?></r>"

const namespaceNodeTypeXML = `<p:r xmlns:p="urn:node" a="1" p:a="2"/>`

const basicAccessorXML = `<r xmlns="urn:default" xmlns:p="urn:p"><n xml:id="a"/><n xml:id="b"/><n/></r>`

func TestXPathTypedFunctionResults(t *testing.T) {
	t.Parallel()

	const ns = "http://www.w3.org/2005/xpath-functions"
	const base = "https://example.test/expressions/"

	const schema = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
	    targetNamespace="http://www.w3.org/2005/xpath-functions"
	    xmlns:j="http://www.w3.org/2005/xpath-functions" elementFormDefault="qualified">
	    <xs:element name="string" type="j:stringType"/>
	    <xs:complexType name="stringType">
	      <xs:simpleContent><xs:extension base="xs:string">
	        <xs:attribute name="escaped" type="xs:boolean" default="false"/>
	      </xs:extension></xs:simpleContent>
	    </xs:complexType>
	  </xs:schema>`

	snapshot, err := document.Parse(t.Context(), []byte(schema), document.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	compiled, err := xsd.Compile(t.Context(), snapshot, xsd.CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		config     transform.Config
		expression string
	}{
		{
			name:   "JSON PSVI augments defaults and retains static base URI",
			config: transform.Config{Schema: compiled},
			expression: `let $result := json-to-xml('"example"', map{'validate':true()})
				return $result instance of document-node(schema-element(j:string))
				  and data($result/j:string) instance of xs:string
				  and data($result/j:string/@escaped) instance of xs:boolean
				  and data($result/j:string/@escaped) eq false()
				  and base-uri($result) eq '` + base + `'`,
		},
		{
			name:   "JSON PSVI without an imported schema",
			config: transform.Config{EnableXPathSchemaAwareness: true},
			expression: `let $result := json-to-xml('[1,"example"]', map{'validate':true()})
				return data($result/j:array/j:number) instance of xs:double
				  and data($result/j:array/j:string/@escaped) eq false()
				  and base-uri($result) eq '` + base + `'`,
		},
		{
			name:   "analyze-string uses the intrinsic schema without an imported schema",
			config: transform.Config{EnableXPathSchemaAwareness: true},
			expression: `let $result := analyze-string("abc", "(b)")
				return not($result instance of element(*, xs:untyped))
				  and data($result//@nr) instance of xs:positiveInteger
				  and ($result//@nr)[1] instance of attribute(nr, xs:positiveInteger)
				  and data($result/j:non-match) instance of xs:string+
				  and data($result) eq "abc"`,
		},
		{
			name: "default analyze-string still returns untyped nodes",
			expression: `let $result := analyze-string("abc", "(b)")
				return $result instance of element(*, xs:untyped)
				  and data($result//@nr) instance of xs:untypedAtomic`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			e := engine(t, test.config)
			program, err := e.CompileXPath(t.Context(), test.expression, transform.XPathOptions{
				Namespaces: map[string]string{"j": ns}, BaseURI: base,
			})
			if err != nil {
				t.Fatal(err)
			}

			result, err := program.Evaluate(t.Context(), nil, transform.XPathContext{})
			if err != nil {
				t.Fatal(err)
			}

			if got, err := result.EffectiveBoolean(); err != nil || !got {
				t.Fatalf("typed result predicate = %v, %v; want true", got, err)
			}
		})
	}
}

func TestXPathCalendarOverflowCodes(t *testing.T) {
	e := engine(t, transform.Config{})
	for expression, code := range map[string]string{
		`xs:date('25252734927766555-07-28')`:                 errCodeFODT0001,
		`xs:date('-25252734927766555-06-07+02:00')`:          errCodeFODT0001,
		`xs:dateTime('18446744073709551616-05-15T16:15:00')`: errCodeFODT0001,
		`xs:gYear('99999999999999999999999999999')`:          errCodeFODT0001,
		`xs:gYearMonth('99999999999999999999999999999-01')`:  errCodeFODT0001,
		`xs:date('1000000001-02-29')`:                        errCodeFORG0001,
		`xs:dateTime('18446744073709551616-05-15T25:00:00')`: errCodeFORG0001,
		`xs:gYearMonth('99999999999999999999999999999-13')`:  errCodeFORG0001,
		`xs:date('00001000000001-01-01')`:                    errCodeFORG0001,
	} {
		_, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != code {
			t.Fatal(expression, err, code)
		}
	}

	for _, expression := range []string{`xs:date('999999999-12-31')`, `xs:date('-999999999-01-01')`, `xs:date('2000-02-29')`} {
		if _, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{}); err != nil {
			t.Fatal(expression, err)
		}
	}
}

func TestXPathCalendarExplicitOffsetsUnderLocalDST(t *testing.T) {
	const child = "XMLSEC_XPATH_CALENDAR_LOCAL_DST"
	if os.Getenv(child) != "1" {
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), binary, "-test.run=^TestXPathCalendarExplicitOffsetsUnderLocalDST$")
		cmd.Env = append(os.Environ(), child+"=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("XPath calendar test under local DST: %v\n%s", err, output)
		}
		return
	}

	// This child runs only this test, so changing time.Local is isolated.
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	time.Local = location

	e := engine(t, transform.Config{})
	options := transform.XPathContext{Context: transform.DynamicContext{ImplicitTimezone: time.FixedZone("caller", 2*60*60)}}
	for _, test := range []struct{ expression, want string }{
		{`xs:dateTime('2026-03-12T12:00:00-05:00')`, "2026-03-12T12:00:00-05:00"},
		{`xs:date('2026-03-12-05:00')`, "2026-03-12-05:00"},
		{`xs:dateTimeStamp('2026-03-12T12:00:00-05:00')`, "2026-03-12T12:00:00-05:00"},
		{`xs:dateTime('2006-03-12T12:00:00-05:00') + xs:dayTimeDuration('P30D')`, "2006-04-11T12:00:00-05:00"},
		{`xs:gMonthDay(xs:date('2026-03-12-05:00'))`, "--03-12-05:00"},
		{`xs:gMonthDay('--03-12-05:00')`, "--03-12-05:00"},
		{`xs:dateTime('2026-03-12T00:00:00Z')`, "2026-03-12T00:00:00Z"},
		{`xs:time('12:00:00-05:00')`, "12:00:00-05:00"},
		{`empty(timezone-from-dateTime(xs:dateTime('2026-03-12T12:00:00')))`, nameTrue},
		{`xs:dateTime('2026-03-12T12:00:00') eq xs:dateTime('2026-03-12T10:00:00Z')`, nameTrue},
	} {
		generated, err := query(t, e, test.expression, transform.XPath31).Evaluate(t.Context(), nil, options)
		if err != nil {
			t.Errorf("%s: %v", test.expression, err)
		} else if got := text(t, generated); got != test.want {
			t.Errorf("%s = %q; want %q", test.expression, got, test.want)
		}
	}
}

func TestXPathCalendarClockLexicalForms(t *testing.T) {
	for _, edition := range []transform.XMLSchemaVersion{transform.XMLSchema10, transform.XMLSchema11} {
		e := engine(t, transform.Config{XMLSchemaVersion: edition})
		for _, test := range []struct{ value, kind string }{
			{"2024-02-29T12:00:00,5Z", "dateTime"},
			{"2024-02-29T2:00:00Z", "dateTime"},
			{"12:00:00,5Z", "time"},
			{"2:00:00Z", "time"},
		} {
			quoted := "'" + test.value + "'"
			typeName := "xs:" + test.kind
			_, err := query(t, e, typeName+"("+quoted+")", transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != errCodeFORG0001 {
				t.Errorf("XSD %d %s rejected with %v; want FORG0001", edition, test.value, err)
			}
			if got := text(t, evaluate(t, e, quoted+" castable as "+typeName, transform.XPath31)); got != nameFalse {
				t.Errorf("XSD %d %s castable = %s; want false", edition, test.value, got)
			}
		}
		for _, test := range []struct{ expression, want string }{
			{`xs:dateTime('2024-02-29T12:00:00.5Z')`, "2024-02-29T12:00:00.5Z"},
			{`xs:dateTime('2024-02-29T24:00:00.0Z')`, "2024-03-01T00:00:00Z"},
			{`xs:time('02:00:00.5Z')`, "02:00:00.5Z"},
			{`xs:time('24:00:00.0Z')`, "00:00:00Z"},
		} {
			if got := text(t, evaluate(t, e, test.expression, transform.XPath31)); got != test.want {
				t.Errorf("XSD %d %s = %q; want %q", edition, test.expression, got, test.want)
			}
		}
	}
}

func TestXPathFiniteDecimalDivision(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, expression := range []string{
			`1 div 3`,
			`-1 div 6`,
			`1 div 999999999999999999`,
			`xs:integer('10000000000000000000000000000000000000000') div 3`,
			`0.0000000000000000000000000000000000000001 div 3`,
			`avg((1,0,0))`,
			`xs:dayTimeDuration('PT1S') div xs:dayTimeDuration('PT3S')`,
			`xs:yearMonthDuration('P1M') div xs:yearMonthDuration('P3M')`,
		} {
			value, err := evaluate(t, e, expression, version).Single()
			if err != nil {
				t.Fatal(err)
			}

			number, err := value.Decimal()
			if err != nil {
				t.Fatal(expression, err)
			}

			if _, exact := number.FloatPrec(); !exact || number.Sign() == 0 {
				t.Fatalf("XPath %d %s: non-finite or lost decimal %s", version, expression, number)
			}

			check := `for $v in (` + expression + `) return $v eq xs:decimal(string($v))`
			if got := text(t, evaluate(t, e, check, version)); got != nameTrue {
				t.Fatalf("XPath %d %s: decimal serialization changed its value", version, expression)
			}
		}

		for expression, want := range map[string]string{
			`1 div 8`:                   "0.125",
			`1 div 999999999999999999`:  "0.000000000000000001000000000000000001",
			`-1 div 999999999999999999`: "-0.000000000000000001000000000000000001",
		} {
			if got := text(t, evaluate(t, e, expression, version)); got != want {
				t.Fatalf("XPath %d %s: %q, want %q", version, expression, got, want)
			}
		}
	}
}

func TestXPathFiniteDurationDivision(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, expression := range []string{
			`xs:dayTimeDuration('PT1S') div 3`,
			`xs:dayTimeDuration('-PT1S') div 3`,
			`xs:dayTimeDuration('PT0.0000000000000000000000000000000000000001S') div 3`,
			`avg((xs:dayTimeDuration('PT1S'),xs:dayTimeDuration('PT0S'),xs:dayTimeDuration('PT0S')))`,
		} {
			check := `for $v in (` + expression + `) return $v eq xs:dayTimeDuration(string($v)) and $v ne xs:dayTimeDuration('PT0S')`
			if got := text(t, evaluate(t, e, check, version)); got != nameTrue {
				t.Fatal(version, expression, got)
			}
		}
	}
}

func TestXPathMultilineFinalNewline(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for expression, want := range map[string]string{
			`matches(codepoints-to-string(10), '^$', 'm')`:                      nameTrue,
			`matches(concat('line', codepoints-to-string(10)), '^$', 'm')`:      nameFalse,
			`matches(concat('line', codepoints-to-string((10,10))), '^$', 'm')`: nameTrue,
			`matches(concat('line', codepoints-to-string(10)), '$', 'm')`:       nameTrue,
			`matches('', '^$', 'm')`:                                            nameTrue,
		} {
			if got := text(t, evaluate(t, e, expression, version)); got != want {
				t.Fatalf("XPath %d %s: %q, want %q", version, expression, got, want)
			}
		}
	}
}

func TestXPathXMLSchemaEditions(t *testing.T) {
	for _, edition := range []transform.XMLSchemaVersion{transform.XMLSchema10, transform.XMLSchema11} {
		e := engine(t, transform.Config{XMLSchemaVersion: edition})
		for _, tc := range []struct {
			expression string
			modern     string
			legacyCode string
		}{
			{`xs:double('+INF')`, namePositiveInfinity, errCodeFORG0001},
			{`xs:float('+INF')`, namePositiveInfinity, errCodeFORG0001},
			{`xs:double#1('+INF')`, namePositiveInfinity, errCodeFORG0001},
			{`'+INF' cast as xs:double`, namePositiveInfinity, errCodeFORG0001},
			{`xs:date('0000-01-01')`, "0000-01-01", errCodeFORG0001},
			{`xs:dateTime('0000-01-01T00:00:00')`, "0000-01-01T00:00:00", errCodeFORG0001},
			{`xs:gYear('0000')`, "0000", errCodeFORG0001},
			{`xs:gYearMonth('-0000-01')`, "0000-01", errCodeFORG0001},
			{`xs:anyURI('%gg')`, "%gg", errCodeFORG0001},
			{`xs:anyURI(':/relative')`, ":/relative", errCodeFORG0001},
			{`xs:anyURI('####')`, "####", errCodeFORG0001},
			{`xs:anyURI('1scheme:value')`, "1scheme:value", errCodeFORG0001},
			{`xs:anyURI('//[not-ipv6]/')`, "//[not-ipv6]/", errCodeFORG0001},
			{`xs:anyURI('//[::ffff:192.0000.2.1]/')`, "//[::ffff:192.0000.2.1]/", errCodeFORG0001},
			{`sum((xs:untypedAtomic('+INF'),1))`, namePositiveInfinity, errCodeFORG0001},
			{`sum(xs:untypedAtomic('+INF'))`, namePositiveInfinity, errCodeFORG0001},
			{`avg((xs:untypedAtomic('+INF'),1))`, namePositiveInfinity, errCodeFORG0001},
			{`max((xs:untypedAtomic('+INF'),1))`, namePositiveInfinity, errCodeFORG0001},
			{`min(xs:untypedAtomic('+INF'))`, namePositiveInfinity, errCodeFORG0001},
			{`math:exp(xs:untypedAtomic('+INF'))`, namePositiveInfinity, errCodeFORG0001},
			{`substring('abc',xs:untypedAtomic('+INF'))`, "", errCodeFORG0001},
			{`xs:untypedAtomic('+INF') + 1`, namePositiveInfinity, errCodeFORG0001},
			{`xs:untypedAtomic('+INF') = xs:double('INF')`, nameTrue, errCodeFORG0001},
			{`matches('-', '[a-c-1-4x-z-7-9]')`, nameTrue, "FORX0002"},
			{`matches('-', '[a-Ö-x]')`, nameTrue, "FORX0002"},
		} {
			value, err := query(t, e, tc.expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			if edition == transform.XMLSchema10 {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != tc.legacyCode {
					t.Errorf("XSD 1.0 %s: %v, %v", tc.expression, value, err)
				}
			} else if err != nil || text(t, value) != tc.modern {
				t.Errorf("XSD 1.1 %s: %v, %v; want %q", tc.expression, value, err, tc.modern)
			}
		}

		for _, expression := range []string{
			`matches('-', '[a-z-]')`, `matches('-', '[-a-z]')`, `matches('-', '[a-z\-0-9]')`,
			`matches('b', '[a-z-[aeiou]]')`, `matches('[a-z-x]', '[a-z-x]', 'q')`,
			`xs:anyURI(' https://example.test/%20 ') eq xs:anyURI('https://example.test/%20')`,
			`string(xs:anyURI('urn:trailing:')) eq 'urn:trailing:'`,
			`string(xs:anyURI('relative/with:colon')) eq 'relative/with:colon'`,
			`string(xs:anyURI('urn:a\b^c` + "`" + `d')) eq 'urn:a\b^c` + "`" + `d'`,
			`string(xs:anyURI('http://[::1]:80/path?q#f')) eq 'http://[::1]:80/path?q#f'`,
			`string(xs:anyURI('//registry:word/path')) eq '//registry:word/path'`,
			`string(xs:anyURI('http://[::ffff:192.000.002.001]/')) eq 'http://[::ffff:192.000.002.001]/'`,
			`xs:date('2000-02-29') eq xs:date('2000-02-29')`,
		} {
			if got := text(t, evaluate(t, e, expression, transform.XPath31)); got != nameTrue {
				t.Fatal(edition, expression, got)
			}
		}

		for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
			if got := text(t, evaluate(t, e, `string(xs:anyURI('http://[::ffff:192.000.002.001]/')) eq 'http://[::ffff:192.000.002.001]/'`, version)); got != nameTrue {
				t.Fatal(edition, version, got)
			}
			value, err := query(t, e, `xs:anyURI('//[::ffff:192.0000.2.1]/')`, version).Evaluate(t.Context(), nil, transform.XPathContext{})
			if edition == transform.XMLSchema10 {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != errCodeFORG0001 {
					t.Fatal(edition, version, value, err)
				}
			} else if err != nil || text(t, value) != "//[::ffff:192.0000.2.1]/" {
				t.Fatal(edition, version, value, err)
			}
		}

		wantNumber := namePositiveInfinity
		if edition == transform.XMLSchema10 {
			wantNumber = valueNaN
		}

		if got := text(t, evaluate(t, e, `number('+INF')`, transform.XPath31)); got != wantNumber {
			t.Fatal(edition, "number", got)
		}
	}

	if _, err := transform.NewEngine(transform.Config{XMLSchemaVersion: 99}); !errors.Is(err, transform.ErrInput) {
		t.Fatal("invalid datatype edition", err)
	}
}

func TestXPathFunctionRetainsDatatypeEdition(t *testing.T) {
	for _, edition := range []transform.XMLSchemaVersion{transform.XMLSchema10, transform.XMLSchema11} {
		owner := engine(t, transform.Config{XMLSchemaVersion: edition})
		for _, source := range []string{`xs:double#1`, `function($s){xs:double($s)}`, `function-lookup(xs:QName('xs:double'),1)`, `xs:double(?)`} {
			function := evaluate(t, owner, source, transform.XPath31)

			other := transform.XMLSchema10
			if edition == transform.XMLSchema10 {
				other = transform.XMLSchema11
			}

			caller := engine(t, transform.Config{XMLSchemaVersion: other})

			result, err := query(t, caller, `$convert('+INF')`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "convert"}: function}})
			if edition == transform.XMLSchema10 {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != errCodeFORG0001 {
					t.Fatal(edition, source, result, err)
				}
			} else if err != nil || text(t, result) != namePositiveInfinity {
				t.Fatal(edition, source, result, err)
			}
		}
	}
}

func TestXPathDurationOverflowCodes(t *testing.T) {
	e := engine(t, transform.Config{})
	for expression, code := range map[string]string{
		`xs:duration('P768614336404564651Y')`:                       errCodeFODT0002,
		`xs:duration('-P768614336404564651Y')`:                      errCodeFODT0002,
		`xs:yearMonthDuration('P99999999999999999999999999999M')`:   errCodeFODT0002,
		`xs:duration('P768614336404564650Y11M')`:                    errCodeFODT0002,
		`xs:duration('P99999999999999999999999999999Y1Y')`:          errCodeFORG0001,
		`xs:yearMonthDuration('P99999999999999999999999999999Y1D')`: errCodeFORG0001,
		`xs:dayTimeDuration('P99999999999999999999999999999Y')`:     errCodeFORG0001,
		`xs:dayTimeDuration('P0Y1D')`:                               errCodeFORG0001,
		`xs:dayTimeDuration('P0M')`:                                 errCodeFORG0001,
		`xs:yearMonthDuration('P1Y0D')`:                             errCodeFORG0001,
		`xs:yearMonthDuration('P1YT0S')`:                            errCodeFORG0001,
	} {
		_, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != code {
			t.Fatal(expression, err, code)
		}
	}
}

func TestXPathDurationCanonicalFormatting(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, tc := range []struct {
		expression string
		want       string
	}{
		{`string(xs:duration('P14M1DT25H61M1.2300S'))`, "P1Y2M2DT2H1M1.23S"},
		{`string(xs:duration('-P1Y2M3DT4H5M6.0000012300S'))`, "-P1Y2M3DT4H5M6.00000123S"},
		{`string(xs:duration('PT0S'))`, "PT0S"},
		{`string(xs:yearMonthDuration('P0M'))`, "P0M"},
		{`string(xs:yearMonthDuration('-P25M'))`, "-P2Y1M"},
		{`string(xs:dayTimeDuration('PT86400.000000001S'))`, "P1DT0.000000001S"},
		{`string(xs:dayTimeDuration('P100000000000000000000D'))`, "P100000000000000000000D"},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			if got := text(t, evaluate(t, e, tc.expression, transform.XPath31)); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestXPathURIEscapeBytes(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, tc := range []struct {
		expression string
		want       string
	}{
		{`encode-for-uri('~é/😀')`, "~%C3%A9%2F%F0%9F%98%80"},
		{`iri-to-uri('https://example.test/é%2F?q=a b#😀')`, "https://example.test/%C3%A9%2F?q=a%20b#%F0%9F%98%80"},
		{`escape-html-uri('é/&%2F')`, "%C3%A9/&%2F"},
		{`escape-html-uri(codepoints-to-string((127, 159)))`, "%7F%C2%9F"},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			if got := text(t, evaluate(t, e, tc.expression, transform.XPath31)); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestXPathCalendarFormattingSignatures(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, expression := range []string{
		`format-date('2026-01-01', '[Y]')`,
		`format-dateTime('abc', '[Y]')`,
		`format-time('12:00:00', '[H]')`,
		`format-date((xs:date('2026-01-01'), xs:date('2026-01-02')), '[Y]')`,
		`format-date#2('2026-01-01', '[Y]')`,
	} {
		_, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != errCodeXPTY0004 {
			t.Fatal(expression, err)
		}
	}

	for _, expression := range []string{
		`empty(format-date((), '[Y]'))`,
		`empty(format-time((), '[H]'))`,
		`format-date(xs:untypedAtomic('2026-01-01'), '[Y]') = '2026'`,
		`empty(function-lookup(xs:QName('fn:format-date'), 3))`,
		`empty(function-lookup(xs:QName('fn:format-time'), 4))`,
	} {
		if got := text(t, evaluate(t, e, expression, transform.XPath31)); got != nameTrue {
			t.Fatal(expression, got)
		}
	}
}

func TestXPathStaticDecimalFormats(t *testing.T) {
	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			e := engine(t, transform.Config{})
			formats := map[transform.Name]map[string]string{
				{}:                                     {nameDecimalSeparator: ",", "grouping-separator": "."},
				{Space: "urn:format", Local: "signed"}: {nameDecimalSeparator: "!", "grouping-separator": ".", "minus-sign": "_", valueNaN: ""},
			}
			options := transform.XPathOptions{Version: version, DecimalFormats: formats}

			program, err := e.CompileXPath(t.Context(), `format-number(1234.5, '#.##0,00') || '|' || format-number(-1.5, '0!0', 'Q{urn:format}signed') || format-number(xs:double('NaN'), '0', 'Q{urn:format}signed')`, options)
			if err != nil {
				t.Fatal(err)
			}

			formats[transform.Name{}][nameDecimalSeparator] = "."
			formats[transform.Name{Space: "urn:format", Local: "signed"}]["minus-sign"] = "caller mutation"
			clear(formats)

			value, err := program.Evaluate(t.Context(), nil, transform.XPathContext{})
			if err != nil || text(t, value) != "1.234,50|_1!5" {
				t.Fatal("compiled formats did not retain an independent static context", value, err)
			}
		})
	}

	e := engine(t, transform.Config{})
	for _, properties := range []map[string]string{
		{"unknown": "x"},
		{nameDecimalSeparator: ""},
		{"digit": "two"},
		{nameZeroDigit: "1"},
		{nameDecimalSeparator: ","},
		{"digit": "1"},
		{valueNaN: "\xff"},
	} {
		_, err := e.CompileXPath(t.Context(), "1", transform.XPathOptions{DecimalFormats: map[transform.Name]map[string]string{{}: properties}})
		if !errors.Is(err, transform.ErrInput) {
			t.Fatal("invalid decimal-format properties accepted", properties, err)
		}
	}

	for _, version := range []transform.XPathVersion{transform.XPath10, transform.XPath20} {
		_, err := e.CompileXPath(t.Context(), "1", transform.XPathOptions{Version: version, DecimalFormats: map[transform.Name]map[string]string{{}: {}}})
		if !errors.Is(err, transform.ErrUnsupported) {
			t.Fatal("decimal formats accepted by an earlier XPath version", version, err)
		}
	}

	bounded := engine(t, transform.Config{Limits: transform.Limits{MaxProgramBytes: 16}})

	_, err := bounded.CompileXPath(t.Context(), "1", transform.XPathOptions{DecimalFormats: map[transform.Name]map[string]string{{}: {nameInfinityProperty: strings.Repeat("x", 17)}}})
	if !errors.Is(err, transform.ErrLimit) {
		t.Fatal("static decimal formats escaped the program budget", err)
	}
}

func TestDecimalFormatUnicodeDigitsAcrossPaths(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, zero := range []rune{'0', '\u0660', '\U0001d7d8', '\U0001d7ec'} {
		picture := string(zero)
		exponentPicture := "##." + picture + picture + "e" + picture
		expression := fmt.Sprintf(`string-join((
			format-number(2, '%s'), format-number(0, '#'), format-number(0, '.#'),
			format-number(1, '#.#'), format-number(1250, '%s')
		), '|')`, picture, exponentPicture)
		expected := strings.Join([]string{
			string(zero + 2), picture, "." + picture, string(zero+1) + "." + picture,
			string([]rune{zero, '.', zero + 1, zero + 2, 'e', zero + 4}),
		}, "|")

		program, err := e.CompileXPath(t.Context(), expression, transform.XPathOptions{DecimalFormats: map[transform.Name]map[string]string{{}: {nameZeroDigit: picture}}})
		if err != nil {
			t.Fatal(err)
		}

		value, err := program.Evaluate(t.Context(), nil, transform.XPathContext{})
		if err != nil || text(t, value) != expected {
			t.Fatal("XPath digit alphabet", picture, value, err)
		}

		sheet := stylesheet(t, e, `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0"><xsl:decimal-format zero-digit="`+picture+`"/><xsl:template name="start"><xsl:value-of select="`+expression+`"/></xsl:template></xsl:stylesheet>`)

		result, err := sheet.CallTemplate(t.Context(), nil, transform.Name{Local: nameStart}, transform.XSLTContext{})
		if err != nil || text(t, result.Primary()) != expected {
			t.Fatal("XSLT digit alphabet", picture, result, err)
		}

		_, err = e.CompileXPath(t.Context(), "1", transform.XPathOptions{DecimalFormats: map[transform.Name]map[string]string{{}: {nameZeroDigit: string(zero + 1)}}})
		if !errors.Is(err, transform.ErrInput) {
			t.Fatal("a nonzero Nd digit was accepted as zero-digit", zero+1, err)
		}
	}
}

func TestXPathVersions(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, v := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for source, want := range map[string]string{
			`sum(for $n in 1 to 10 return $n*$n)`:                                       "385",
			`some $n in (1,2,3) satisfies $n eq 2`:                                      nameTrue,
			`xs:decimal('0.1')+xs:decimal('0.2')`:                                       name03,
			`if (xs:decimal('0.1')+xs:decimal('0.2') eq 0.3) then 'exact' else 'wrong'`: "exact",
			`string-join(tokenize('a:b:c', ':'), ',')`:                                  "a,b,c",
			`matches('ab','a(b)')`:                                                      nameTrue,
		} {
			if got := text(t, evaluate(t, e, source, v)); got != want {
				t.Errorf("%v %s: %s", v, source, got)
			}
		}
	}

	for source, want := range map[string]string{
		`let $n := 5 return $n || '!'`:                "5!",
		`sum((1,2,3) ! (. * .))`:                      "14",
		`fold-left((1,2,3),0,function($a,$b){$a+$b})`: "6",
		`string-join(('a','b'))`:                      "ab",
		nameMatchesAbcAbC:                             nameTrue,
	} {
		for _, v := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
			if got := text(t, evaluate(t, e, source, v)); got != want {
				t.Errorf("%v %s = %s", v, source, got)
			}
		}
	}

	for source, want := range map[string]string{
		`map{'a':[1,2,3]}?a?2`:                "2",
		`parse-json('{"price":12.50}')?price`: "12.5",
		`(1,2,3) => sum()`:                    "6",
		`array:size(array {1 to 3})`:          "3",
	} {
		if got := text(t, evaluate(t, e, source, transform.XPath31)); got != want {
			t.Errorf("%s=%s", source, got)
		}
	}
}

func TestXPathCompatibilityProperty(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for expression, want := range map[string]string{
			`1 + '2'`:                        "3",
			`string-length(('ab','longer'))`: "2",
			`concat('x',('a','b'))`:          "xa",
			`substring('abcdef','2')`:        "bcdef",
		} {
			for _, compatible := range []bool{false, true} {
				q, err := e.CompileXPath(t.Context(), expression, transform.XPathOptions{Version: version, XPath10Compatibility: compatible})
				if err != nil {
					t.Fatal(version, expression, err)
				}

				value, err := q.Evaluate(t.Context(), nil, transform.XPathContext{})
				if compatible {
					if err != nil || text(t, value) != want {
						t.Fatal(version, expression, value, err)
					}
				} else {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != errCodeXPTY0004 {
						t.Fatal(version, expression, err)
					}
				}
			}
		}
	}
}

func TestXPathFunctionRetainsCompatibility(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, compatible := range []bool{false, true} {
		owner, err := e.CompileXPath(t.Context(), `function(){1+'2'}`, transform.XPathOptions{XPath10Compatibility: compatible})
		if err != nil {
			t.Fatal(err)
		}

		function, err := owner.Evaluate(t.Context(), nil, transform.XPathContext{})
		if err != nil {
			t.Fatal(err)
		}

		caller, err := e.CompileXPath(t.Context(), `$invoke()`, transform.XPathOptions{XPath10Compatibility: !compatible})
		if err != nil {
			t.Fatal(err)
		}

		value, err := caller.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "invoke"}: function}})
		if compatible {
			if err != nil || text(t, value) != "3" {
				t.Fatal(value, err)
			}
		} else {
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != errCodeXPTY0004 {
				t.Fatal(err)
			}
		}
	}
}

func TestGreekAlphabeticNumbering(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		for expression, want := range map[string]string{
			`string-join((17,18,19,25,26,650,651)!format-integer(.,'α;a'),' ')`:  "ρ ς σ ω αα ωω ααα",
			`string-join((17,18,19,24,25)!format-integer(.,'Α;a'),' ')`:          "Ρ Σ Τ Ω ΑΑ",
			`string-join((17,18,19,23,24,25,600,601)!format-integer(.,'α'),' ')`: "ρ σ τ ψ ω αα ωω ααα",
			`string-join((17,18,19,23,24,25,600,601)!format-integer(.,'Α'),' ')`: "Ρ Σ Τ Ψ Ω ΑΑ ΩΩ ΑΑΑ",
		} {
			if got := text(t, evaluate(t, e, expression, version)); got != want {
				t.Fatal(version, expression, got, want)
			}
		}
	}

	for _, version := range []string{version20, version30} {
		body := `<xsl:output method="text"/><xsl:template name="start"><xsl:for-each select="(17,18,19,23,24,25,600,601)"><xsl:if test="position() gt 1"><xsl:text> </xsl:text></xsl:if><xsl:number value="." format="α"/></xsl:for-each></xsl:template>`
		for _, nested := range []bool{false, true} {
			got, err := resourceStylesheetResult(t, e, sheet(version, body), nested)
			if err != nil || got != "ρ σ τ ψ ω αα ωω ααα" {
				t.Fatal(version, nested, got, err)
			}
			explicit := strings.Replace(body, `format="α"`, `format="α" letter-value="{'alphabetic'}"`, 1)
			got, err = resourceStylesheetResult(t, e, sheet(version, explicit), nested)
			if err != nil || got != "ρ ς σ χ ψ ω χω ψα" {
				t.Fatal(version, nested, got, err)
			}
		}
	}
}

func xpathSyntaxErrorSources() []string {
	return []string{
		"1 +", "$", "'unterminated", "1 ; 2", "sum(1", "unknown-axis::node()", "1e", "1E+", "1e-",
		"text(*)", "comment(*)", "node(*)", "processing-instruction(*)", "() instance of empty-sequence(1)",
		"child::item()", "/r/@item()", "1 + if (true()) then 2 else 3",
		"let $x : = 2 return $x", "let $x :(: delimiter :) = 2 return $x",
		"p: local", "p(:comment:):local", "p:(:comment:)local", "p: *", "*: local", "* :local",
		"*(:comment:):local", "*:(:comment:)local", "fn: true()", "fn(:comment:):true()", "fn:(:comment:)true()",
	}
}

func TestXPathSyntaxErrorCodes(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, source := range xpathSyntaxErrorSources() {
			t.Run(fmt.Sprintf("%d/g0/%v", version, source), func(t *testing.T) {
				publishedProofVector(t, errCodeXPST0003)

				_, err := e.CompileXPath(t.Context(), source, transform.XPathOptions{Version: version})

				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != errCodeXPST0003 || errors.Unwrap(err) == nil {
					t.Errorf("XPath %d %q: %v", version, source, err)
				}
			})
		}
	}
}

func TestXPathSourceUTF8(t *testing.T) {
	t.Parallel()

	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath10, transform.XPath20, transform.XPath30, transform.XPath31} {
		options := transform.XPathOptions{Version: version}
		wantCode := errCodeXPST0003
		if version == transform.XPath10 {
			wantCode = ""
		}

		for _, prefix := range []string{"", "'", "\n'\uFFFDтест"} {
			source := prefix + "\xff"
			if prefix != "" {
				source += "'"
			}
			expression, err := e.CompileXPath(t.Context(), source, options)
			if detail, ok := errors.AsType[*transform.Error](err); expression != nil || !ok || detail.Code != wantCode ||
				!strings.Contains(err.Error(), fmt.Sprintf("invalid UTF-8 at position %d", len(prefix))) {
				t.Errorf("XPath %d compiling %q = (%t, %v), want no expression and code %q at byte %d", version, source, expression != nil, err, wantCode, len(prefix))
			}
		}

		const valid = "\uFFFDтест"
		expression, err := e.CompileXPath(t.Context(), "'"+valid+"'", options)
		if err != nil {
			t.Fatalf("XPath %d compiling legal Unicode literal: %v", version, err)
		}
		result, err := expression.Evaluate(t.Context(), nil, transform.XPathContext{})
		if err != nil {
			t.Fatalf("XPath %d evaluating legal Unicode literal: %v", version, err)
		}
		if got, err := result.Text(); err != nil || got != valid {
			t.Errorf("XPath %d Unicode literal = (%q, %v), want %q", version, got, err, valid)
		}
	}
}

func TestXPathPositionPredicateResolvesFunctionNamespace(t *testing.T) {
	t.Parallel()

	calls := 0
	e := engine(t, transform.Config{Functions: []transform.Function{{
		Name: transform.Name{Space: namespaceApplication, Local: "position"},
		Call: func(context.Context, []transform.Sequence) (transform.Sequence, error) {
			calls++
			return transform.Values(transform.Integer(2)), nil
		},
	}}})
	doc, err := e.Parse(t.Context(), []byte(`<r><n id="a"/><n id="b"/></r>`))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		call, want string
		namespaces map[string]string
		wantCalls  int
	}{
		{"app:position()", "a|b", map[string]string{"app": namespaceApplication}, 2},
		{"fn:position()", "a|b", map[string]string{"fn": namespaceApplication}, 2},
		{"fn:position()", "b", nil, 0},
		{"position()", "b", nil, 0},
		{"Q{" + namespaceFunctions + "}position()", "b", map[string]string{"fn": namespaceApplication}, 0},
	} {
		calls = 0
		source := "string-join(/r/n[" + tc.call + " = 2]/@id, '|')"
		query, err := e.CompileXPath(t.Context(), source, transform.XPathOptions{Namespaces: tc.namespaces})
		if err != nil {
			t.Fatal(err)
		}
		result, err := query.Evaluate(t.Context(), doc, transform.XPathContext{})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := result.Text(); err != nil || got != tc.want || calls != tc.wantCalls {
			t.Errorf("%s with prefixes %v = (%q, %v), callback calls %d, want %q and %d calls", tc.call, tc.namespaces, got, err, calls, tc.want, tc.wantCalls)
		}
	}
}

func xpathLexicalCases(version transform.XPathVersion) map[string]string {
	cases := map[string]string{
		`count((1,2+3))`:                "2",
		`true() or false() and false()`: nameTrue,
		`1 eq 1 and 2 eq 2`:             nameTrue,
		`count(1+1 to 4-1)`:             "2",
		`10+6*2`:                        "22",
		`20-3-2`:                        "15",
		`24 div 3 div 2`:                "4",
		`-3*2`:                          "-6",
		`- - +3`:                        "3",
		`(1,2)[1]+3`:                    "4",
		`'2' cast as xs:integer + 3`:    "5",
		`-'1' cast as xs:integer`:       errCodeXPTY0004,
		`-('1' cast as xs:integer)`:     "-1",
		`1 cast as xs:integer castable as xs:decimal`:      nameTrue,
		`'2' castable as xs:integer eq true()`:             nameTrue,
		`1 treat as xs:integer instance of xs:integer`:     nameTrue,
		`count(/ | /r intersect /r/p:local)`:               "1",
		`count(/r/* except /r/p:local intersect /r/other)`: "1",
		`count(/r/* except /r/p:local except /r/other)`:    "2",
		`count(/r/p:local | /r/other/..)`:                  "2",
		`1<2<3`:                                            errCodeXPST0003,
		`if (true()) then 1 else 2+3`:                      "1",
		`1 + (if (true()) then 2 else 3)`:                  "3",
		`abs(if (false()) then -2 else -3)`:                "3",
		`1 instance of item()`:                             nameTrue,
		`count(/r/child::item)`:                            "0",
		`some $x in (1,2) satisfies $x eq 2 and true()`:    nameTrue,
		`/ * 5`:   errCodeXPST0003,
		`(/) * 5`: "10",
		`5 * /`:   "10",
		`count(/r/child::p:local) eq count(/r/p:local)`:                         nameTrue,
		`count(/r/p:local/parent::node()) eq count(/r/p:local/..)`:              nameTrue,
		`count(/r/attribute::*) eq count(/r/@*)`:                                nameTrue,
		`count(/descendant-or-self::node()/child::p:local) eq count(//p:local)`: nameTrue,
		`count(/r/p:local/ancestor-or-self::node())`:                            "3",
		`child::`:                             errCodeXPST0003,
		`@`:                                   errCodeXPST0003,
		`4 treat as item() + - 5`:             "-1",
		`(4 treat as item()) + -5`:            "-1",
		`4 treat as item() + 5`:               errCodeXPST0003,
		`for (: keyword :) $x in 2 return $x`: "2",
		`5 instance (: separator :) of xs:integer`: nameTrue,
		`1 + (: outer (: inner :) :) 2`:            "3",
		`(: "unbalanced :)" :) 1`:                  errCodeXPST0003,
		`(: "unbalanced (: " :) 1`:                 errCodeXPST0003,
		`1<=2`:                                     nameTrue,
		`1!=2`:                                     nameTrue,
		`.5 + 1e+2`:                                "100.5",
		`10div 3`:                                  errCodeXPST0003,
		`10 div3`:                                  errCodeXPST0003,
		`10div3`:                                   errCodeXPST0003,
		`1.2.3`:                                    errCodeXPST0003,
		`1e2foo`:                                   errCodeXPST0003,
		`for $é in 2 return $é`:                    "2",
		`for $á in 2 return $á`:                  "2",
		`for $1a in 2 return $1a`:                  errCodeXPST0003,
		"1\u00a0+2":                                errCodeXPST0003,
		"1\u1680+2":                                errCodeXPST0003,
		" \t\r\n 1 + 2 \r\n":                       "3",
		`concat('a (:literal:) b', ' / ', 'it''s', ' / ', "a""b")`: `a (:literal:) b / it's / a"b`,
		`count(/r/p:*)`:                "3",
		`count(/r/*:local)`:            "1",
		`count(/r/p: local)`:           errCodeXPST0003,
		`count(/r/p(:comment:):local)`: errCodeXPST0003,
	}
	if version >= transform.XPath30 {
		cases[`let $x:=2, $y (: before := :) := (: after := :) 3 return $x+$y`] = "5"
		cases[`string-join((1,2) ! string(. * 2), ' ')`] = "2 4"
		cases[`count(() ! error())`] = "0"
		cases[`string-join((1,2) ! string(position()), ' ')`] = "1 2"
		cases[`1 ! name()`] = "XPTY0004"
		cases[`1 instance of function() as xs:string *`] = nameFalse
		cases[`function() as xs:string * {('a','b')}() => count()`] = "2"
		// Arrow syntax belongs to 3.1, so use a direct call in 3.0.
		if version == transform.XPath30 {
			delete(cases, `function() as xs:string * {('a','b')}() => count()`)
			cases[`count(function() as xs:string * {('a','b')}())`] = "2"
		}
	}
	if version >= transform.XPath31 {
		cases[`array {1,2]`] = errCodeXPST0003
		cases[`[1,2}`] = errCodeXPST0003
	}
	return cases
}

func TestXPathQNameBoundaries(t *testing.T) {
	e := engine(t, transform.Config{})

	doc, err := e.Parse(t.Context(), []byte(`<r xmlns:p="urn:test"><p:local/><p:function/><p:map/><other/></r>`))
	if err != nil {
		t.Fatal(err)
	}

	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, source := range []string{
			`count(/r/p:*) = 3`, `count(/r/*:local) = 1`, `count(/r/*:function) = 1`,
			`count(/r/*:map) = 1`, `count(/r/p:local (:comment:)) = 1`,
			`map { 'key' : true() }?key`,
			`map { r: true() }('')`, `map { r(:comment:):true() }('')`,
			`map { r:(:comment:)true() }('')`,
		} {
			if version < transform.XPath31 && strings.HasPrefix(source, "map ") {
				continue
			}

			program, err := e.CompileXPath(t.Context(), source, transform.XPathOptions{
				Version: version, Namespaces: map[string]string{"p": "urn:test"},
			})
			if err != nil {
				t.Fatal(source, err)
			}

			result, err := program.Evaluate(t.Context(), doc, transform.XPathContext{})
			if err != nil || text(t, result) != nameTrue {
				t.Errorf("XPath %d %s: %v, %v", version, source, result, err)
			}
		}
	}
	lexicalDoc, err := e.Parse(t.Context(), []byte(xpathLexicalXML))
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for source, want := range xpathLexicalCases(version) {
			t.Run(fmt.Sprintf("%d/lexical/%s", version, strconv.QuoteToASCII(source)), func(t *testing.T) {
				publishedProofVector(t, want)
				program, err := e.CompileXPath(t.Context(), source, transform.XPathOptions{Version: version, Namespaces: map[string]string{"p": "urn:test"}})
				var got transform.Sequence
				if err == nil {
					got, err = program.Evaluate(t.Context(), lexicalDoc, transform.XPathContext{})
				}
				if len(want) == 8 && want[2] >= 'A' && want[2] <= 'Z' {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != want {
						t.Fatal(source, err, want)
					}
					return
				}
				if err != nil || text(t, got) != want {
					t.Fatal(source, got, err, want)
				}
			})
		}
	}
}

func TestXPathContextualKeywords(t *testing.T) {
	e := engine(t, transform.Config{})

	doc, err := e.Parse(t.Context(), []byte(contextualKeywordXML()))
	if err != nil {
		t.Fatal(err)
	}

	root, err := query(t, e, `/r`, transform.XPath31).Evaluate(t.Context(), doc, transform.XPathContext{})
	if err != nil {
		t.Fatal(err)
	}

	contextItem, err := root.Single()
	if err != nil {
		t.Fatal(err)
	}

	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, keyword := range []string{"for", "let", "some", "every", "if", "try", "map", "array"} {
			t.Run(fmt.Sprintf("%d/name/%s", version, keyword), func(t *testing.T) {
				publishedProofVector(t, "1")
				publishedProofVector(t, "XPDY0002")
				program := query(t, e, `count(`+keyword+`)`, version)

				value, err := program.Evaluate(t.Context(), nil, transform.XPathContext{ContextItem: contextItem})
				if err != nil || text(t, value) != "1" {
					t.Errorf("XPath %d %s: %v, %v", version, keyword, value, err)
				}

				_, err = query(t, e, keyword, version).Evaluate(t.Context(), nil, transform.XPathContext{})

				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != "XPDY0002" {
					t.Errorf("XPath %d %s without focus: %v", version, keyword, err)
				}
			})
		}
	}

	namespaces := map[string]string{}
	for _, keyword := range contextualOperatorKeywords() {
		namespaces[keyword] = "http://www.w3.org/2005/xpath-functions"
	}
	for _, test := range contextualKeywordOperandCases() {
		for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
			program, err := e.CompileXPath(t.Context(), test.expression, transform.XPathOptions{Version: version, Namespaces: namespaces})
			if err != nil {
				t.Fatal(test.expression, err)
			}
			value, err := program.Evaluate(t.Context(), nil, transform.XPathContext{ContextItem: contextItem})
			if err != nil || text(t, value) != test.want {
				t.Errorf("XPath %d %s: %v, %v; want %s", version, test.expression, value, err, test.want)
			}
		}
	}
}

func contextualOperatorKeywords() []string {
	return []string{"and", "or", "div", "mod", "idiv", "eq", "ne", "lt", "le", "gt", "ge", "is", "to", "union", "intersect", "except", "instance", "treat", "cast", "castable", "as", "of", "in", "return", "satisfies", "then", "else", "where", "by", "ascending", "descending", "stable"}
}

func contextualKeywordXML() string {
	var xml strings.Builder
	xml.WriteString("<r><for/><let/><some/><every/><if/><try/><map/><array/>")
	for _, keyword := range contextualOperatorKeywords() {
		xml.WriteString("<" + keyword + ">2</" + keyword + ">")
	}
	xml.WriteString("</r>")
	return xml.String()
}

func contextualKeywordOperandCases() []struct {
	expression string
	want       string
} {
	cases := make([]struct {
		expression string
		want       string
	}, 0, 2*len(contextualOperatorKeywords())+20)
	for _, keyword := range contextualOperatorKeywords() {
		// The preceding '*' is multiplication, so the following keyword is
		// an operand's name. Prefixes and names use the same grammar rule.
		cases = append(cases, struct {
			expression string
			want       string
		}{`6 * ` + keyword, "12"})
		cases = append(cases, struct {
			expression string
			want       string
		}{`6 * ` + keyword + `:abs(-2)`, "12"})
	}
	for _, keyword := range []string{"for", "let", "some", "every", "if", "try", "map", "array"} {
		cases = append(cases, struct {
			expression string
			want       string
		}{"count(" + keyword + ")", "1"})
	}

	cases = append(cases,
		struct {
			expression string
			want       string
		}{`6 * *:div`, "12"},
		struct {
			expression string
			want       string
		}{`6 * div[1]`, "12"},
		struct {
			expression string
			want       string
		}{`6 * div * mod`, "24"},
		struct {
			expression string
			want       string
		}{`div * mod div 2`, "2"},
		struct {
			expression string
			want       string
		}{`*[name() eq 'div'] div 2`, "1"},
		struct {
			expression string
			want       string
		}{`1 instance of xs:integer* and 2 eq 2`, nameTrue},
		struct {
			expression string
			want       string
		}{`(1 treat as xs:integer*) eq 1`, nameTrue},
		struct {
			expression string
			want       string
		}{`for $x in div return $x * mod`, "4"},
		struct {
			expression string
			want       string
		}{`for $x in 6 * div return $x`, "12"},
		struct {
			expression string
			want       string
		}{`6 * div eq 12 and 6 * mod eq 12`, nameTrue},
		struct {
			expression string
			want       string
		}{`(6 * div) instance of xs:double`, nameTrue},
		struct {
			expression string
			want       string
		}{`if (6 * div) then 6 * mod else 0`, "12"},
	)
	return cases
}

func TestXPathTypeNamespaceResolution(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, tc := range []struct {
			source string
			ns     map[string]string
			code   string
		}{
			{`() instance of none`, nil, errCodeXPST0051},
			{`1 instance of integer`, nil, errCodeXPST0051},
			{`1 instance of xs:integer`, map[string]string{"xs": namespaceCustom}, errCodeXPST0051},
			{`1 instance of t:unknown`, map[string]string{"t": namespaceSchema}, errCodeXPST0051},
			{`1 instance of t:integer`, nil, "XPST0081"},
			{`1 instance of t:integer`, map[string]string{"t": namespaceSchema}, ""},
			{`1 instance of integer`, map[string]string{"": namespaceSchema}, ""},
			{`codepoints-to-string(65) eq 'A'`, map[string]string{"xs": namespaceCustom}, ""},
			{`contains('abc','a')`, map[string]string{"xs": namespaceCustom}, ""},
		} {
			t.Run(fmt.Sprintf("%d/g0/%v", version, tc.source), func(t *testing.T) {
				expected := tc.code
				if expected == "" {
					expected = nameTrue
				}
				publishedProofVector(t, expected)

				program, err := e.CompileXPath(t.Context(), tc.source, transform.XPathOptions{Version: version, Namespaces: tc.ns})
				if tc.code != "" {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != tc.code {
						t.Errorf("XPath %d %s: %v; want %s", version, tc.source, err, tc.code)
					}

					return
				}

				if err != nil {
					t.Fatal(tc.source, err)
				}

				value, err := program.Evaluate(t.Context(), nil, transform.XPathContext{})
				if err != nil || text(t, value) != nameTrue {
					t.Errorf("XPath %d %s: %v, %v", version, tc.source, value, err)
				}
			})
		}
	}

	for _, source := range []string{
		`codepoints-to-string#1(65) eq 'A'`,
		`function-lookup(QName('http://www.w3.org/2005/xpath-functions','codepoints-to-string'),1)(65) eq 'A'`,
		`codepoints-to-string#1 instance of function(Q{http://www.w3.org/2001/XMLSchema}integer*) as Q{http://www.w3.org/2001/XMLSchema}string`,
	} {
		t.Run(fmt.Sprintf("%d/g1/%v", 31, source), func(t *testing.T) {
			publishedProofVector(t, nameTrue)

			program, err := e.CompileXPath(t.Context(), source, transform.XPathOptions{Version: transform.XPath31, Namespaces: map[string]string{"xs": namespaceCustom}})
			if err != nil {
				t.Fatal(source, err)
			}

			value, err := program.Evaluate(t.Context(), nil, transform.XPathContext{})
			if err != nil || text(t, value) != nameTrue {
				t.Fatal("caller namespace changed a standard function signature", source, value, err)
			}
		})
	}
}

func TestXPathEQNameGrammar(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		for _, source := range []string{
			`Q{{urn:test}local`, `Q{urn:test`, `Q{urn:test}1local`, `Q{urn:test}`,
			`$Q{{urn:test}local`, `$Q{urn:test`, `$Q{urn:test}*`,
			`1 instance of Q{{urn:test}integer`, `Q{{urn:test}true()`,
		} {
			t.Run(fmt.Sprintf("%d/g0/%v", version, source), func(t *testing.T) {
				publishedProofVector(t, errCodeXPST0003)

				_, err := e.CompileXPath(t.Context(), source, transform.XPathOptions{Version: version})

				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != errCodeXPST0003 {
					t.Errorf("XPath %d %s: %v", version, source, err)
				}
			})
		}

		for _, source := range []string{
			`Q{http://www.w3.org/2000/xmlns/}local`, `$Q{http://www.w3.org/2000/xmlns/}v`,
			`Q{http://www.w3.org/2000/xmlns/}f()`, `1 instance of Q{http://www.w3.org/2000/xmlns/}t`,
		} {
			t.Run(fmt.Sprintf("%d/g1/%v", version, source), func(t *testing.T) {
				publishedProofVector(t, errCodeXQST0070)

				_, err := e.CompileXPath(t.Context(), source, transform.XPathOptions{Version: version})

				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != errCodeXQST0070 {
					t.Errorf("XPath %d reserved EQName %s: %v", version, source, err)
				}
			})
		}

		for _, source := range []string{
			`Q{http://www.w3.org/2005/xpath-functions}true()`,
			`1 instance of Q{http://www.w3.org/2001/XMLSchema}integer`,
			`count(parse-xml('<r xmlns:p="urn:p"><p:a/></r>')/r/Q{ urn:p }*) = 1`,
			`let $Q{}v := 1 return $Q{}v = 1`,
		} {
			t.Run(fmt.Sprintf("%d/g2/%v", version, source), func(t *testing.T) {
				publishedProofVector(t, nameTrue)

				if got := text(t, evaluate(t, e, source, version)); got != nameTrue {
					t.Errorf("XPath %d %s = %s", version, source, got)
				}
			})
		}
	}
}

func xpathReservedNames(version transform.XPathVersion) []string {
	names := []string{"attribute", "comment", "document-node", "element", "empty-sequence", "if", "item", "node", "processing-instruction", "schema-attribute", "schema-element", "text", "typeswitch"}
	if version >= transform.XPath30 {
		names = append(names, "function", "namespace-node", "switch")
	}
	if version >= transform.XPath31 {
		names = append(names, "array", "map")
	}
	return names
}

func TestXPathReservedFunctionNames(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, source := range []string{"function()", "namespace-node(1)", "namespace-node()"} {
		_, err := e.CompileXPath(t.Context(), source, transform.XPathOptions{Version: transform.XPath20})
		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != errCodeXPST0017 {
			t.Errorf("XPath 2.0 %s: %v", source, err)
		}
	}

	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		for _, name := range []string{"attribute", "comment", "document-node", "element", "empty-sequence", "function", "if", nameItem, "namespace-node", "node", "processing-instruction", "schema-attribute", "schema-element", "switch", serializationText, "typeswitch"} {
			_, err := e.CompileXPath(t.Context(), name+"#0", transform.XPathOptions{Version: version})

			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != errCodeXPST0003 {
				t.Errorf("XPath %d %s: %v", version, name, err)
			}
		}
	}

	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		if got := text(t, evaluate(t, e, `fn:true#0()`, version)); got != nameTrue {
			t.Fatal("permitted function reference", got)
		}

		for _, name := range []string{"array", "map"} {
			for _, suffix := range []string{"#0", "()"} {
				_, err := e.CompileXPath(t.Context(), name+suffix, transform.XPathOptions{Version: version})

				want := errCodeXPST0017
				if version == transform.XPath31 {
					want = errCodeXPST0003
				}

				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != want {
					t.Errorf("XPath %d %s%s: %v", version, name, suffix, err)
				}
			}
		}
	}
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		functions := make([]transform.Function, 0, len(xpathReservedNames(version)))
		for _, name := range xpathReservedNames(version) {
			functions = append(functions, transform.Function{Name: transform.Name{Space: "urn:reserved-name-proof", Local: name}, Arity: 2, Call: func(ctx context.Context, _ []transform.Sequence) (transform.Sequence, error) {
				return transform.Values(transform.String("registered")), ctx.Err()
			}})
		}
		registered := engine(t, transform.Config{Functions: functions})
		for _, name := range xpathReservedNames(version) {
			if version >= transform.XPath30 {
				for _, prefixed := range []bool{false, true} {
					t.Run(fmt.Sprintf("%d/reference/%s/%t", version, name, prefixed), func(t *testing.T) {
						source := name + "#2(1,2)"
						want := errCodeXPST0003
						if prefixed {
							source = "p:" + source
							want = "registered"
						}
						publishedProofVector(t, want)
						program, err := registered.CompileXPath(t.Context(), source, transform.XPathOptions{Version: version, Namespaces: map[string]string{"p": "urn:reserved-name-proof"}})
						var got transform.Sequence
						if err == nil {
							got, err = program.Evaluate(t.Context(), nil, transform.XPathContext{})
						}
						if prefixed {
							if err != nil || text(t, got) != want {
								t.Fatal(got, err, want)
							}
							return
						}
						var detail *transform.Error
						if !errors.As(err, &detail) || detail.Code != want {
							t.Fatal(err, want)
						}
					})
				}
			}
			t.Run(fmt.Sprintf("%d/prefixed/%s", version, name), func(t *testing.T) {
				publishedProofVector(t, "registered")
				program, err := registered.CompileXPath(t.Context(), "p:"+name+"(1,2)", transform.XPathOptions{Version: version, Namespaces: map[string]string{"p": "urn:reserved-name-proof"}})
				if err != nil {
					t.Fatal(err)
				}
				got, err := program.Evaluate(t.Context(), nil, transform.XPathContext{})
				if err != nil || text(t, got) != "registered" {
					t.Fatal(got, err)
				}
			})
			t.Run(fmt.Sprintf("%d/unprefixed/%s", version, name), func(t *testing.T) {
				publishedProofVector(t, errCodeXPST0003)
				_, err := e.CompileXPath(t.Context(), name+"(1,2)", transform.XPathOptions{Version: version})
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != errCodeXPST0003 {
					t.Fatal(name, err)
				}
			})
		}
	}
}

func TestXPathInlineFunctionBody(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			publishedProofVector(t, "0")
			if version == transform.XPath30 {
				publishedProofVector(t, errCodeXPST0003)
			} else {
				publishedProofVector(t, "compiled")
			}

			_, err := e.CompileXPath(t.Context(), `function(){}()`, transform.XPathOptions{Version: version})
			if version == transform.XPath30 {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != errCodeXPST0003 {
					t.Fatal("empty body in XPath 3.0", err)
				}
			} else if err != nil {
				t.Fatal("empty body in XPath 3.1", err)
			}

			if got := text(t, evaluate(t, e, `count(function(){()}())`, version)); got != "0" {
				t.Fatal("explicit empty sequence body", got)
			}
		})
	}
}

func TestXPathVariableScope(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		options := transform.XPathOptions{Version: version, Namespaces: map[string]string{
			"p": namespaceVariables, "q": namespaceVariables, "": "urn:elements",
		}}
		for _, source := range []string{
			`$missing`, `some $x in () satisfies $missing`, `every $x in () satisfies $missing`,
			`false() and $missing`, `if (true()) then 1 else $missing`,
			`(for $x in 1 return $x), $x`, `for $x in $x return $x`,
		} {
			t.Run(fmt.Sprintf("%d/g0/%v", version, source), func(t *testing.T) {
				publishedProofVector(t, errCodeXPST0008)

				program, err := e.CompileXPath(t.Context(), source, options)
				if err != nil {
					t.Fatal(source, err)
				}

				_, err = program.Evaluate(t.Context(), nil, transform.XPathContext{})

				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != errCodeXPST0008 {
					t.Errorf("XPath %d %s: %v", version, source, err)
				}
			})
		}

		for _, test := range []struct {
			source string
			want   string
		}{
			{`for $p:x in 1 return $q:x`, "1"},
			{`count($empty)`, "0"},
			{`sum(for $p:x in 1 return ((for $q:x in 2 return $p:x), $p:x))`, "3"},
			{`sum(((for $x in 1 return $x), $x))`, "11"},
			{`$p:x + $q:x`, "14"},
			{`some $p:x in 1 satisfies $q:x = 1`, nameTrue},
		} {
			t.Run(fmt.Sprintf("%d/g1/%v", version, test.source), func(t *testing.T) {
				publishedProofVector(t, test.want)

				program, err := e.CompileXPath(t.Context(), test.source, options)
				if err != nil {
					t.Fatal(test.source, err)
				}

				result, err := program.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{
					{Local: "x"}:                            transform.Values(transform.Integer(10)),
					{Local: "empty"}:                        transform.Values(),
					{Space: namespaceVariables, Local: "x"}: transform.Values(transform.Integer(7)),
				}})
				if err != nil || text(t, result) != test.want {
					t.Errorf("XPath %d %s: %v, %v", version, test.source, result, err)
				}
			})
		}
	}

	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		for _, source := range []string{
			`for $Q{urn:variables}x in 1 return $q:x`,
			`for $q:x in 1 return $Q{urn:variables}x`,
			`function($p:x){$q:x}(1)`,
			`for $Q{}x in 1 return $x`, `$Q{}x`,
		} {
			t.Run(fmt.Sprintf("%d/g2/%v", version, source), func(t *testing.T) {
				publishedProofVector(t, "1")

				program, err := e.CompileXPath(t.Context(), source, transform.XPathOptions{
					Version:    version,
					Namespaces: map[string]string{"p": namespaceVariables, "q": "urn:variables"},
				})
				if err != nil {
					t.Fatal(source, err)
				}

				result, err := program.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{
					{Local: "x"}: transform.Values(transform.Integer(1)),
				}})
				if err != nil || text(t, result) != "1" {
					t.Errorf("XPath %d %s: %v, %v", version, source, result, err)
				}
			})
		}
	}
}

func TestXPathNodeContextErrors(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, source := range []string{`local-name()`, `namespace-uri()`, `name()`, `root()`, `base-uri()`} {
		for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
			program := query(t, e, source, version)
			for _, test := range []struct {
				item transform.Value
				code string
			}{
				{transform.Value{}, "XPDY0002"}, {transform.Integer(1), errCodeXPTY0004},
			} {
				t.Run(fmt.Sprintf("%d/g0/%v", version, test.code), func(t *testing.T) {
					publishedProofVector(t, test.code)

					_, err := program.Evaluate(t.Context(), nil, transform.XPathContext{ContextItem: test.item})

					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != test.code {
						t.Errorf("XPath %d %s: %v", version, source, err)
					}
				})
			}
		}
	}
}

func TestXPathInlineParameterNames(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		options := transform.XPathOptions{
			Version:    version,
			Namespaces: map[string]string{"p": "urn:parameters", "q": "urn:parameters"},
		}
		for _, source := range []string{
			`function($p:x,$q:x){$p:x}`, `function($Q{}x,$x){$x}`,
			`function($Q{urn:parameters}x,$q:x){$q:x}`,
		} {
			t.Run(fmt.Sprintf("%d/g0/%v", version, source), func(t *testing.T) {
				publishedProofVector(t, "XQST0039")

				_, err := e.CompileXPath(t.Context(), source, options)

				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != "XQST0039" {
					t.Errorf("XPath %d %s: %v", version, source, err)
				}
			})
		}

		program, err := e.CompileXPath(t.Context(), `function($p:x,$x){$p:x+$x}(1,2)`, options)
		if err != nil {
			t.Fatal(err)
		}

		result, err := program.Evaluate(t.Context(), nil, transform.XPathContext{})
		if err != nil || text(t, result) != "3" {
			t.Fatal("distinct expanded parameter names", result, err)
		}
	}
}

func TestXPathCastTargetContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, target := range []string{"xs:anyType", "xs:untyped", "xs:missing", "p:missing", "xs:anySimpleType", "xs:anyAtomicType", "xs:NOTATION"} {
			code := "XQST0052"
			if version == transform.XPath20 {
				code = "XPST0051"
			}
			if target == "xs:anyAtomicType" || target == "xs:NOTATION" || target == "xs:anySimpleType" && version != transform.XPath20 {
				code = "XPST0080"
			}
			for _, operator := range []string{"cast", "castable"} {
				for _, source := range []string{`'x' ` + operator + ` as ` + target, `if (false()) then ('x' ` + operator + ` as ` + target + `) else true()`} {
					_, err := e.CompileXPath(t.Context(), source, transform.XPathOptions{Version: version, Namespaces: map[string]string{"p": "urn:missing"}})
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != code {
						t.Errorf("XPath %d %s: %v, want %s", version, source, err, code)
					}
				}
			}
		}
	}
}

func TestXPathVersionedSchemaTypes(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, tc := range []struct {
			source  string
			want    string
			oldCode string
		}{
			{`xs:numeric(1) instance of xs:integer`, nameTrue, "XPST0017"},
			{`xs:numeric(xs:float('2')) instance of xs:float`, nameTrue, "XPST0017"},
			{`xs:numeric(2.5) instance of xs:decimal`, nameTrue, "XPST0017"},
			{`xs:numeric('2') instance of xs:double`, nameTrue, "XPST0017"},
			{`1 instance of xs:numeric`, nameTrue, "XPST0051"},
			{`() instance of element(*, xs:numeric)`, nameFalse, "XPST0008"},
			{`() instance of attribute(*, xs:numeric)`, nameFalse, "XPST0008"},
			{`1 treat as xs:numeric`, "1", "XPST0051"},
			{`1 cast as xs:numeric`, "1", "XQST0052"},
			{`1 castable as xs:numeric`, nameTrue, "XQST0052"},
			{`if(false()) then (1 cast as xs:numeric) else 1`, "1", "XQST0052"},
		} {
			t.Run(fmt.Sprintf("%d/g0/%v", version, tc.source), func(t *testing.T) {
				expected := tc.want
				if version < transform.XPath31 {
					expected = tc.oldCode
					if version == transform.XPath20 && expected == "XQST0052" {
						expected = "XPST0051"
					}
				}
				publishedProofVector(t, expected)

				q, err := e.CompileXPath(t.Context(), tc.source, transform.XPathOptions{Version: version})
				if version < transform.XPath31 {
					code := tc.oldCode
					if version == transform.XPath20 && code == "XQST0052" {
						code = "XPST0051"
					}
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != code {
						t.Errorf("%d %s: %v, want %s", version, tc.source, err, code)
					}
					return
				}
				if err != nil {
					t.Fatal(version, tc.source, err)
				}
				value, err := q.Evaluate(t.Context(), nil, transform.XPathContext{})
				if err != nil || text(t, value) != tc.want {
					t.Fatal(version, tc.source, value, err, tc.want)
				}
			})
		}
		for _, name := range []string{"NMTOKENS", "IDREFS", "ENTITIES"} {
			t.Run(fmt.Sprintf("%d/g1/%v", version, name), func(t *testing.T) {
				expected := "2"
				if version == transform.XPath20 {
					expected = "XPST0017"
				}
				publishedProofVector(t, expected)

				source := `count(xs:` + name + `('a b'))`
				q, err := e.CompileXPath(t.Context(), source, transform.XPathOptions{Version: version})
				if version == transform.XPath20 {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != "XPST0017" {
						t.Fatal(version, source, err)
					}
					return
				}
				if err != nil {
					t.Fatal(version, source, err)
				}
				value, err := q.Evaluate(t.Context(), nil, transform.XPathContext{})
				if err != nil || text(t, value) != "2" {
					t.Fatal(version, source, value, err)
				}
			})
		}

		for _, test := range []struct {
			source string
			want   string
			code   string
		}{
			{`empty(xs:error(()))`, nameTrue, "XPST0017"},
			{`() castable as xs:error?`, nameTrue, "XPST0051"},
			{`1 castable as xs:error`, nameFalse, "XPST0051"},
			{`empty(() cast as xs:error?)`, nameTrue, "XPST0051"},
			{`1 instance of xs:error`, nameFalse, "XPST0051"},
		} {
			t.Run(fmt.Sprintf("%d/g2/%v", version, test.source), func(t *testing.T) {
				expected := test.want
				if version == transform.XPath20 {
					expected = test.code
				}
				publishedProofVector(t, expected)

				q, err := e.CompileXPath(t.Context(), test.source, transform.XPathOptions{Version: version})
				if version == transform.XPath20 {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != test.code {
						t.Fatal(version, test.source, err)
					}

					return
				}

				if err != nil {
					t.Fatal(version, test.source, err)
				}

				value, err := q.Evaluate(t.Context(), nil, transform.XPathContext{})
				if err != nil || text(t, value) != test.want {
					t.Fatal(version, test.source, value, err)
				}
			})
		}
	}
	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		want := nameFalse
		if version == transform.XPath31 {
			want = nameTrue
		}
		if got := text(t, evaluate(t, e, `exists(function-lookup(QName('http://www.w3.org/2001/XMLSchema','numeric'),1))`, version)); got != want {
			t.Fatal(version, got)
		}
		_, err := e.CompileXPath(t.Context(), `'2' cast as n:numeric`, transform.XPathOptions{Version: version, Namespaces: map[string]string{"n": namespaceSchema, "xs": "urn:shadowed"}})
		if version == transform.XPath30 {
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != "XQST0052" {
				t.Fatal(version, err)
			}
		} else if err != nil {
			t.Fatal(version, err)
		}
	}
	for _, expression := range []string{
		`xs:numeric#1(xs:short(2)) instance of xs:short`,
		`function-lookup(xs:QName('xs:numeric'),1)(2.5) instance of xs:decimal`,
		`xs:numeric(?)(xs:float('2')) instance of xs:float`,
		`apply(xs:numeric#1,[1]) instance of xs:integer`,
		`xs:numeric(true()) instance of xs:double`,
		`empty(xs:numeric(()))`,
		`not(xs:date('2026-01-01') castable as xs:numeric)`,
	} {
		t.Run(fmt.Sprintf("%d/g3/%v", 31, expression), func(t *testing.T) {
			publishedProofVector(t, nameTrue)

			if got := text(t, evaluate(t, e, expression, transform.XPath31)); got != nameTrue {
				t.Fatal(expression, got)
			}
		})
	}
	for _, expression := range []string{`xs:numeric(xs:date('2026-01-01'))`, `xs:date('2026-01-01') cast as xs:numeric`} {
		t.Run(fmt.Sprintf("%d/g4/%v", 31, expression), func(t *testing.T) {
			publishedProofVector(t, errCodeFORG0001)

			_, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != errCodeFORG0001 {
				t.Fatal(expression, err)
			}
		})
	}
}

func TestXPathListCastContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		for _, target := range []string{"NMTOKENS", "IDREFS", "ENTITIES"} {
			for _, expression := range []string{
				`count('a b' cast as xs:` + target + `) eq 2`,
				`deep-equal('a b' cast as xs:` + target + `,xs:` + target + `('a b'))`,
				`count(xs:untypedAtomic('a b') cast as xs:` + target + `) eq 2`,
				`not(12 castable as xs:` + target + `)`,
				`not(xs:anyURI('a') castable as xs:` + target + `)`,
				`not('' castable as xs:` + target + `)`,
				`empty(() cast as xs:` + target + `?)`,
			} {
				if got := text(t, evaluate(t, e, expression, version)); got != nameTrue {
					t.Fatal(version, expression, got)
				}
			}
			for _, invalid := range []struct {
				source string
				code   string
			}{
				{`12`, errCodeXPTY0004},
				{`true()`, errCodeXPTY0004},
				{`xs:anyURI('a')`, errCodeXPTY0004},
				{`xs:date('2026-01-01')`, errCodeXPTY0004},
				{`''`, errCodeFORG0001},
				{`'a/'`, errCodeFORG0001},
			} {
				for _, expression := range []string{`xs:` + target + `(` + invalid.source + `)`, invalid.source + ` cast as xs:` + target} {
					_, err := query(t, e, expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != invalid.code {
						t.Fatal(version, expression, err)
					}
				}
			}
		}
	}

	for _, expression := range []string{
		`xs:NMTOKENS#1(12)`,
		`xs:NMTOKENS(?)(12)`,
		`function-lookup(xs:QName('xs:NMTOKENS'),1)(12)`,
		`apply(xs:NMTOKENS#1,[12])`,
	} {
		_, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != errCodeXPTY0004 {
			t.Fatal(expression, err)
		}
	}

	bounded := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 4}})
	for _, expression := range []string{`count('a b c d' cast as xs:NMTOKENS) eq 4`, `count(xs:NMTOKENS('a b c d')) eq 4`} {
		if got := text(t, evaluate(t, bounded, expression, transform.XPath31)); got != nameTrue {
			t.Fatal(expression, got)
		}
	}
	for _, expression := range []string{`'a b c d e' cast as xs:NMTOKENS`, `'a b c d e' castable as xs:NMTOKENS`, `xs:NMTOKENS('a b c d e')`} {
		_, err := query(t, bounded, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if !errors.Is(err, transform.ErrLimit) {
			t.Fatal(expression, err)
		}
	}
}

func TestXPathStaticNamespaceAndSchemaErrors(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, test := range []struct {
			source string
			code   string
		}{
			{`schema-element()`, errCodeXPST0003},
			{`schema-attribute()`, errCodeXPST0003},
			{`schema-element(missing)`, errCodeXPST0008},
			{`()/schema-attribute(missing)`, errCodeXPST0008},
			{`document-node(schema-element(missing))`, errCodeXPST0008},
			{`@xmlns:*`, errCodeXPST0081},
			{`@xmlns:local`, errCodeXPST0081},
			{`@p:local`, errCodeXPST0081},
			{`p:local()`, errCodeXPST0081},
			{`() instance of p:integer`, errCodeXPST0081},
			{`p:local`, errCodeXPST0081},
			{"1\u00a0+ 2", errCodeXPST0003},
			{"1\u0085+ 2", errCodeXPST0003},
			{"1\u2003+ 2", errCodeXPST0003},
			{`() instance of xs: integer`, errCodeXPST0003},
			{`() instance of element(*, xs:missing)`, errCodeXPST0008},
			{`() instance of attribute(*, xs:missing)`, errCodeXPST0008},
			{`() instance of document-node(element(*, xs:missing))`, errCodeXPST0008},
			{`if(false()) then (1 treat as element(*, p:missing)) else 1`, errCodeXPST0081},
		} {
			t.Run(fmt.Sprintf("%d/g0/%v", version, test.source), func(t *testing.T) {
				publishedProofVector(t, test.code)

				_, err := e.CompileXPath(t.Context(), test.source, transform.XPathOptions{
					Version: version, Namespaces: map[string]string{"p": ""},
				})

				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != test.code {
					t.Errorf("XPath %d %s: %v", version, test.source, err)
				}
			})
		}

		for _, namespaces := range []map[string]string{
			{"xml": "urn:wrong"},
			{"xmlns": "urn:wrong"},
			{"p": "http://www.w3.org/XML/1998/namespace"},
			{"p": "http://www.w3.org/2000/xmlns/"},
		} {
			t.Run(fmt.Sprintf("%d/g1/%v", version, namespaces), func(t *testing.T) {
				publishedProofVector(t, errCodeXQST0070)

				_, err := e.CompileXPath(t.Context(), "1", transform.XPathOptions{Version: version, Namespaces: namespaces})

				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != errCodeXQST0070 {
					t.Errorf("XPath %d reserved namespace binding %v: %v", version, namespaces, err)
				}
			})
		}

		for _, source := range []string{`() / element(missing)`, `() / attribute(missing)`, "concat('a\u00a0', 'b')"} {
			t.Run(fmt.Sprintf("%d/g2/%v", version, source), func(t *testing.T) {
				publishedProofVector(t, "compiled")

				if _, err := e.CompileXPath(t.Context(), source, transform.XPathOptions{Version: version}); err != nil {
					t.Fatal("valid syntax", source, err)
				}
			})
		}

		for _, source := range []string{`() instance of element(*, anyType)`, `() instance of attribute(*, string)`, `() instance of document-node(element(*, untyped))`} {
			t.Run(fmt.Sprintf("%d/g3/%v", version, source), func(t *testing.T) {
				publishedProofVector(t, nameFalse)

				q, err := e.CompileXPath(t.Context(), source, transform.XPathOptions{Version: version, Namespaces: map[string]string{"": namespaceSchema}})
				if err != nil {
					t.Fatal(version, source, err)
				}

				value, err := q.Evaluate(t.Context(), nil, transform.XPathContext{})
				if err != nil || text(t, value) != nameFalse {
					t.Fatal(version, source, value, err)
				}
			})
		}
	}

	for _, source := range []string{
		`() instance of element(*, Q{http://www.w3.org/2001/XMLSchema}missing)`,
		`() instance of attribute(*, Q{http://www.w3.org/2001/XMLSchema}missing)`,
		`() instance of function(element(*, xs:missing)) as item()*`,
		`() instance of array(element(*, xs:missing))`,
		`() instance of map(xs:string, attribute(*, xs:missing))`,
	} {
		t.Run(fmt.Sprintf("%d/g4/%v", 31, source), func(t *testing.T) {
			publishedProofVector(t, errCodeXPST0008)

			_, err := e.CompileXPath(t.Context(), source, transform.XPathOptions{Version: transform.XPath31})
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != errCodeXPST0008 {
				t.Fatal(source, err)
			}
		})
	}
}

func TestJSONOptionConversionsAndCodes(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range []struct {
		expression string
		want       string
	}{
		{`parse-json('true', map{'liberal': xs:untypedAtomic('false')})`, nameTrue},
		{`parse-json('true', map{'escape': [true()]})`, nameTrue},
		{`string(json-to-xml('1', map{'escape': xs:untypedAtomic('true')}))`, "1"},
		{`xml-to-json(json-to-xml('1'), map{'indent': xs:untypedAtomic('false')})`, "1"},
		{`empty(json-to-xml((),map{'validate':true()}))`, nameTrue},
		{`string(json-to-xml('1',map{'validate':false()}))`, "1"},
		{`parse-json('"\u0000"', map{'fallback': function($s) as xs:string {'?'}})`, "?"},
		{`function-lookup(xs:QName('fn:parse-json'), 2)('true', map{'liberal': xs:untypedAtomic('false')})`, nameTrue},
	} {
		values, err := query(t, e, test.expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if err != nil || text(t, values) != test.want {
			t.Errorf("%s: %v, %v", test.expression, values, err)
		}
	}
	for _, call := range []string{`json-to-xml`, `(json-to-xml#2)`, `function-lookup(xs:QName('fn:json-to-xml'),2)`, `json-to-xml(?,?)`} {
		_, err := query(t, e, call+`('1',map{'validate':true()})`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != "FOJS0004" {
			t.Fatal(call, err)
		}
	}

	for _, function := range []string{"parse-json", "json-to-xml"} {
		for _, test := range []struct {
			options string
			code    string
		}{
			{`map{'liberal': ()}`, errCodeXPTY0004},
			{`map{'escape': (true(), false())}`, errCodeXPTY0004},
			{`map{'liberal': 1}`, errCodeXPTY0004},
			{`map{'liberal': xs:untypedAtomic('maybe')}`, errCodeFORG0001},
			{`map{'duplicates': 1}`, errCodeXPTY0004},
			{`map{'duplicates': 'unknown'}`, "FOJS0005"},
			{`map{'fallback': ()}`, errCodeXPTY0004},
			{`map{'fallback': 42}`, errCodeXPTY0004},
			{`map{'fallback': function(){'x'}}`, errCodeXPTY0004},
			{`map{'escape': true(), 'fallback': function($s){'x'}}`, "FOJS0005"},
			{`map{'fallback': function($s) as xs:integer {1}}`, errCodeXPTY0004},
		} {
			for _, call := range []string{function, "(" + function + "#2)"} {
				source := call + `('"\u0000"', ` + test.options + `)`
				_, err := query(t, e, source, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})

				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != test.code {
					t.Errorf("%s: want %s, got %v", source, test.code, err)
				}
			}
		}
	}
}

func TestXPathLexicalCasts(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for source, want := range map[string]string{
			`'0x1p0' castable as xs:double`:                          nameFalse,
			`'1_000' castable as xs:float`:                           nameFalse,
			`'Infinity' castable as xs:double`:                       nameFalse,
			`'nan' castable as xs:double`:                            nameFalse,
			`'1e400' castable as xs:double`:                          nameTrue,
			`string(xs:double('1e400'))`:                             namePositiveInfinity,
			`1e400`:                                                  namePositiveInfinity,
			`xs:float('1.00000005960464477539062500000000001') gt 1`: nameTrue,
			`string(xs:float('-1e400'))`:                             "-INF",
			`1 div xs:double('-1e-400')`:                             "-INF",
			`xs:double('  +.5e1  ')`:                                 "5",
			"'\u00a01\u00a0' castable as xs:integer":                 nameFalse,
			"'\u00851\u0085' castable as xs:double":                  nameFalse,
			"'\u00a01\u00a0' castable as xs:float":                   nameFalse,
			`xs:normalizedString('  x  ')`:                           "  x  ",
			"xs:normalizedString('\tx\n')":                           " x ",
			"xs:token('\u00a0 x \u00a0')":                            "\u00a0 x \u00a0",
		} {
			if got := text(t, evaluate(t, e, source, version)); got != want {
				t.Errorf("XPath %d %s: %q, want %q", version, source, got, want)
			}
		}
	}

	for _, source := range []string{`1 cast as xs:error`, `'value' cast as xs:error`, `xs:error(1)`, `xs:error#1('value')`} {
		_, err := query(t, e, source, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != errCodeFORG0001 {
			t.Fatal(source, err)
		}
	}

	for _, source := range []string{`empty(xs:error([]))`, `empty(xs:error#1([()]))`} {
		if got := text(t, evaluate(t, e, source, transform.XPath31)); got != nameTrue {
			t.Errorf("%s = %s, want true", source, got)
		}
	}
}

func TestNumericBudgetExactness(t *testing.T) {
	e := engine(t, transform.Config{Limits: transform.Limits{MaxOutputBytes: 64 << 10}})
	want := new(big.Int).Lsh(big.NewInt(1), 4096)

	for _, initial := range []string{"2", "xs:decimal('2')", "xs:decimal('0.5')"} {
		t.Run(initial, func(t *testing.T) {
			value, err := evaluate(t, e, `fold-left(1 to 12, `+initial+`, function($a,$b){$a*$a})`, transform.XPath31).Single()
			if err != nil {
				t.Fatal(err)
			}

			if initial == "2" {
				got, err := value.Integer()
				if err != nil || got.Cmp(want) != 0 {
					t.Fatalf("integer mismatch: %v", err)
				}
			} else {
				got, err := value.Decimal()

				expected := new(big.Rat).SetInt(want)
				if initial == "xs:decimal('0.5')" {
					expected.Inv(expected)
				}

				if err != nil || got.Cmp(expected) != 0 {
					t.Fatalf("decimal mismatch: %v", err)
				}
			}
		})
	}
}

func TestIntegerMultiplicationBoundaries(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, a := range []int64{math.MinInt64, math.MinInt64 + 1, -3037000500, -1, 0, 1, 3037000500, math.MaxInt64} {
		for _, b := range []int64{math.MinInt64, -2, -1, 0, 1, 2, math.MaxInt64} {
			t.Run(fmt.Sprintf("%d/%d", a, b), func(t *testing.T) {
				source := fmt.Sprintf(`xs:integer('%d') * xs:integer('%d')`, a, b)
				result := evaluate(t, e, source, transform.XPath31)

				value, err := result.Single()
				if err != nil {
					t.Fatal(err)
				}

				got, err := value.Integer()

				want := new(big.Int).Mul(big.NewInt(a), big.NewInt(b))
				if err != nil || got.Cmp(want) != 0 {
					t.Fatalf("%s = %v (%v), want %s", source, got, err, want)
				}
			})
		}
	}
}

func TestIntegerMinimumMultiplication(t *testing.T) {
	e := engine(t, transform.Config{Limits: transform.Limits{MaxOutputBytes: 64}})
	for _, source := range []string{`-1 * xs:integer("-9223372036854775808")`, `xs:integer("-9223372036854775808") * -1`} {
		t.Run(source, func(t *testing.T) {
			value, err := evaluate(t, e, source, transform.XPath31).Single()
			if err != nil {
				t.Fatal(err)
			}

			got, err := value.Integer()

			want := new(big.Int).Lsh(big.NewInt(1), 63)
			if err != nil || got.Cmp(want) != 0 {
				t.Fatalf("got %v (%v), want %s", got, err, want)
			}
		})
	}
}

func TestXPathXMLWhitespaceAndJSONNumbers(t *testing.T) {
	e := engine(t, transform.Config{})

	for source, want := range map[string]string{
		"contains-token('\u00a0x\u00a0', '\u00a0x\u00a0')": nameTrue,
		"contains-token('x', '\u00a0x\u00a0')":             nameFalse,
		"count(xs:NMTOKENS('a\u1680b'))":                   "1",
		"count(xs:NMTOKENS(' a\tb '))":                     "2",
		"'a\u00a0b' castable as xs:NMTOKENS":               nameFalse,
	} {
		if got := text(t, evaluate(t, e, source, transform.XPath31)); got != want {
			t.Errorf("%s: %q, want %q", source, got, want)
		}
	}

	for _, xml := range []string{
		`<number xmlns="http://www.w3.org/2005/xpath-functions">1e400</number>`,
		"<boolean xmlns='http://www.w3.org/2005/xpath-functions'>\u00a0true\u00a0</boolean>",
		"<null xmlns='http://www.w3.org/2005/xpath-functions'>\u00a0</null>",
	} {
		program := query(t, e, `xml-to-json(parse-xml($jsonSource))`, transform.XPath31)
		_, err := program.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{
			{Local: "jsonSource"}: transform.Values(transform.String(xml)),
		}})

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != "FOJS0006" {
			t.Errorf("invalid XML representation of JSON %q: %v", xml, err)
		}
	}
}

func TestXPathIETFDateGrammar(t *testing.T) {
	e := engine(t, transform.Config{})
	for source, want := range map[string]string{
		`year-from-dateTime(parse-ietf-date('06 Jun 0070 07:29:35 GMT'))`:             "70",
		`year-from-dateTime(parse-ietf-date('06 Jun 70 07:29:35 GMT'))`:               "1970",
		"year-from-dateTime(parse-ietf-date('Wed,\n06\rJun\n1994\t07:29:35 GMT'))":    "1994",
		`timezone-from-dateTime(parse-ietf-date('06 Jun 1994 07:29:35 +0500 (EST)'))`: "PT5H",
	} {
		if got := text(t, evaluate(t, e, source, transform.XPath31)); got != want {
			t.Errorf("%s: %q, want %q", source, got, want)
		}
	}

	for _, source := range []string{
		"06 Jun 7 07:29:35 GMT", "06 Jun 12345 07:29:35 GMT",
		"06--Jun--1994 07:29:35 GMT", "06 Jun 1994 07:29:35 -05:::",
		"Wed , 06 Jun 1994 07:29:35 GMT", "06 Jun 1994 07:29:35 GMT(unknown)",
		"06 Jun 1994 07:29:35 +0500 (unknown)", "Jun 06 07:29:35 1994 GMT",
		"\u00a006 Jun 1994 07:29:35 GMT\u00a0",
	} {
		program := query(t, e, `parse-ietf-date($date)`, transform.XPath31)
		_, err := program.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{
			{Local: "date"}: transform.Values(transform.String(source)),
		}})

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != "FORG0010" {
			t.Errorf("invalid IETF date %q: %v", source, err)
		}
	}
}

func TestVersionBoundaries(t *testing.T) {
	e := engine(t, transform.Config{})

	cases := []struct {
		source  string
		version transform.XPathVersion
		code    string
	}{
		{`let $x:=1 return $x`, transform.XPath20, errCodeXPST0003},
		{`1 || 2`, transform.XPath20, errCodeXPST0003},
		{`1 ! (. + 1)`, transform.XPath20, errCodeXPST0003},
		{`function($x){$x}(1)`, transform.XPath20, errCodeXPST0003},
		{`Q{http://www.w3.org/2005/xpath-functions}true()`, transform.XPath20, errCodeXPST0003},
		{`head((1,2))`, transform.XPath20, errCodeXPST0017},
		{`math:pow(2,3)`, transform.XPath20, errCodeXPST0017},
		{`map{'x':1}`, transform.XPath30, errCodeXPST0003},
		{`[1,2]`, transform.XPath30, errCodeXPST0003},
		{name12Sum, transform.XPath30, errCodeXPST0003},
		{`parse-json('{}')`, transform.XPath30, errCodeXPST0017},
		{`tokenize('a b')`, transform.XPath30, errCodeXPST0017},
		{`try {1} catch * {2}`, transform.XPath31, errCodeXPST0003},
		{`for $v at $i in 1 to 2 return $i`, transform.XPath31, errCodeXPST0003},
	}
	for _, c := range cases {
		_, err := e.CompileXPath(t.Context(), c.source, transform.XPathOptions{Version: c.version})

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != c.code {
			t.Errorf("%s (%v): %v", c.source, c.version, err)
		}
	}

	for _, source := range []string{nameMatchesAbcAbC, `matches('a.c','a.c','q')`} {
		_, err := query(t, e, source, transform.XPath20).Evaluate(t.Context(), nil, transform.XPathContext{})

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != "FORX0001" && detail.Code != errCodeFORX0002 {
			t.Errorf("2.0 regex %s: %v", source, err)
		}
	}

	if _, err := e.CompileXPath(t.Context(), "1", transform.XPathOptions{Version: 11}); !errors.Is(err, transform.ErrUnsupported) {
		t.Fatal(err)
	}
}

func TestDocumentsAndBindings(t *testing.T) {
	e := engine(t, transform.Config{})
	raw := []byte(`<r xmlns:p="urn:p"><p:item>2</p:item><p:item>3</p:item></r>`)

	d, err := e.Parse(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}

	raw[1] = 'x'
	namespaces := map[string]string{"p": namespaceP}

	q, err := e.CompileXPath(t.Context(), `sum(/r/p:item) + $v:extra`, transform.XPathOptions{Namespaces: map[string]string{"p": namespaces["p"], "v": "urn:vars"}})
	if err != nil {
		t.Fatal(err)
	}

	huge := big.NewInt(7)
	value := transform.BigInteger(huge)
	huge.SetInt64(100)

	result, err := q.Evaluate(t.Context(), d, transform.XPathContext{Variables: transform.Bindings{{Space: "urn:vars", Local: "extra"}: transform.Values(value)}})
	if err != nil || text(t, result) != "12" {
		t.Fatal(text(t, result), err)
	}

	dec, err := transform.Decimal("0.125")
	if err != nil {
		t.Fatal(err)
	}

	rat, err := dec.Decimal()
	if err != nil || rat.RatString() != "1/8" {
		t.Fatal(rat, err)
	}

	rat.SetInt64(99)

	if s, err := dec.Text(); err != nil || s != "0.125" {
		t.Fatal(s, err)
	}

	m, err := transform.Map(transform.MapEntry{Key: transform.String("x"), Value: transform.Values(transform.Array(transform.Values(transform.Integer(5))))})
	if err != nil {
		t.Fatal(err)
	}

	mapped, err := query(t, e, `$data?x?1 + 1`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "data"}: transform.Values(m)}})
	if err != nil || text(t, mapped) != "6" {
		t.Fatal(mapped, err)
	}

	nodes, err := query(t, e, `/r/*`, transform.XPath31).Evaluate(t.Context(), d, transform.XPathContext{})
	if err != nil || nodes.Len() != 2 {
		t.Fatal(nodes, err)
	}

	first, _ := nodes.At(0)

	n, ok := first.Node()
	if !ok || n.Name() != (transform.Name{Space: namespaceP, Local: nameItem}) || n.StringValue() != "2" {
		t.Fatal(n)
	}

	atomic, err := query(t, e, `. + 1`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{ContextItem: transform.Integer(41)})
	if err != nil || text(t, atomic) != "42" {
		t.Fatal(atomic, err)
	}
}

// F&O 2.0 (Second Edition) §15.1.10, 3.0 §14.1.9 and 3.1 §14.1.8
// require exactly one xs:double for each supplied position/length argument.
func TestSubsequenceArgumentCardinality(t *testing.T) {
	e := engine(t, transform.Config{})

	if _, err := e.CompileXPath(t.Context(), `subsequence(/r/*,2)`, transform.XPathOptions{Version: transform.XPath10}); err == nil {
		t.Fatal("XPath 1.0 accepted a function outside its library")
	}

	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, source := range []string{
			`subsequence((1, 2, 3), 2, ())`,
			`subsequence((1, 2, 3), (), 2)`,
			`subsequence((1, 2, 3), 2, (1, 2))`,
			`subsequence((1, 2, 3), xs:double('NaN'), ())`,
		} {
			t.Run(fmt.Sprintf("%d/%s", version, source), func(t *testing.T) {
				q, err := e.CompileXPath(t.Context(), source, transform.XPathOptions{Version: version})
				if err == nil {
					_, err = q.Evaluate(t.Context(), nil, transform.XPathContext{})
				}

				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != errCodeXPTY0004 {
					t.Fatalf("expected XPTY0004 during compile/evaluate, got %v", err)
				}
			})
		}

		for _, tt := range []struct {
			args string
			want string
		}{
			{`2`, "2 3"},
			{`2, 0`, ""},
			{`2, -1`, ""},
			{`1.5, 1.5`, "2 3"},
			{`0, 3`, integerPairText},
			{`xs:double('NaN'), 2`, ""},
			{`1, xs:double('NaN')`, ""},
			{`1, xs:double('INF')`, integerSequenceText},
			{`xs:double('-INF')`, integerSequenceText},
			{`xs:double('INF')`, ""},
			{`xs:double('-INF'), xs:double('INF')`, ""},
			{`1, xs:double('-INF')`, ""},
		} {
			t.Run(fmt.Sprintf("%d/%s", version, tt.args), func(t *testing.T) {
				source := `string-join(for $n in subsequence((1, 2, 3), ` + tt.args + `) return string($n), ' ')`
				if got := text(t, evaluate(t, e, source, version)); got != tt.want {
					t.Fatalf("got %q, want %q", got, tt.want)
				}
			})
		}
	}
}

func TestSubsequenceWorkBudget(t *testing.T) {
	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 10_000_000, MaxOperations: 64}})
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath31} {
		q, err := e.CompileXPath(t.Context(), `subsequence(1 to 10000000,9999996,5)`, transform.XPathOptions{Version: version})
		if err != nil {
			t.Fatal(err)
		}
		result, err := q.Evaluate(t.Context(), nil, transform.XPathContext{})
		if err != nil {
			t.Fatal(err)
		} else if result.Len() != 5 {
			t.Fatal("skipped range prefix must require no traversal", result.Len(), err)
		}
		for i := range result.Len() {
			value, ok := result.At(i)
			got, textErr := value.Text()
			if !ok || textErr != nil || got != strconv.Itoa(9_999_996+i) {
				t.Fatal("incorrect indexed range result", i, got, textErr)
			}
		}

		q, err = e.CompileXPath(t.Context(), `subsequence(1 to 1000,1)`, transform.XPathOptions{Version: version})
		if err == nil {
			_, err = q.Evaluate(t.Context(), nil, transform.XPathContext{})
		}
		if !errors.Is(err, transform.ErrLimit) {
			t.Fatal("materialized subsequence ignored its work budget", err)
		}
	}
}

func TestSequenceTraversalWorkBudgets(t *testing.T) {
	e := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 64}})
	for _, expression := range []string{
		`count(tail(1 to 1000))`,
		`count(reverse(1 to 1000))`,
		`count(insert-before(1 to 1000,1,0))`,
		`count(remove(1 to 1000,1))`,
		`deep-equal(1 to 1000,1 to 1000)`,
		`deep-equal(map{'a':1 to 1000},map{'a':1 to 1000})`,
		`count(sort(1 to 1000))`,
	} {
		q, err := e.CompileXPath(t.Context(), expression, transform.XPathOptions{})
		if err == nil {
			_, err = q.Evaluate(t.Context(), nil, transform.XPathContext{})
		}
		if !errors.Is(err, transform.ErrLimit) {
			t.Fatalf("%s did not preserve the work limit: %v", expression, err)
		}
	}

	// The declared argument type check already visits 100000 atoms. The
	// following atomization and equality scan must not run for free afterwards.
	e = engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 100_064}})
	q, err := e.CompileXPath(t.Context(), `index-of(1 to 100000,100000)`, transform.XPathOptions{})
	if err == nil {
		_, err = q.Evaluate(t.Context(), nil, transform.XPathContext{})
	}
	if !errors.Is(err, transform.ErrLimit) {
		t.Fatal("index-of ran its second traversal beyond the remaining budget", err)
	}
}

func TestDeepEqualIndexedMapAndAttributeContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for expression, want := range map[string]string{
		`deep-equal(parse-xml('<r xml:id=" own "/>'),parse-xml('<r xml:id="own"/>'))`:                                                                             "true",
		`deep-equal(parse-xml('<r a=""/>'),parse-xml('<r b=""/>'))`:                                                                                               "false",
		`deep-equal(parse-xml('<r a=""/>'),parse-xml('<r a=""/>'))`:                                                                                               "true",
		`deep-equal(map{xs:integer(1):'v'},map{xs:decimal('1'):'v'})`:                                                                                             "true",
		`deep-equal(map{xs:token('x'):'v'},map{xs:anyURI('x'):'v'})`:                                                                                              "true",
		`deep-equal(map{xs:float('NaN'):'v'},map{xs:double('NaN'):'v'})`:                                                                                          "true",
		`deep-equal(map{QName('urn:a','a:k'):'v'},map{QName('urn:a','b:k'):'v'})`:                                                                                 "true",
		`deep-equal(map{QName('urn:a','a:k'):'v'},map{QName('urn:b','a:k'):'v'})`:                                                                                 "false",
		`deep-equal(map{'a':[1,map{'b':2}]},map{'a':[1,map{'b':3}]})`:                                                                                             "false",
		`deep-equal(map{'a':[function(){1}]},map{'a':[1]})`:                                                                                                       "FOTY0015",
		`deep-equal(parse-xml('<r xmlns:a="urn:a" xmlns:b="urn:b" a:x="one" b:x="two"/>'),parse-xml('<r xmlns:p="urn:b" xmlns:q="urn:a" p:x="two" q:x="one"/>'))`: "true",
		`deep-equal(parse-xml('<r xmlns:a="urn:a" xmlns:b="urn:b" a:x="one" b:x="two"/>'),parse-xml('<r xmlns:p="urn:b" xmlns:q="urn:a" p:x="one" q:x="two"/>'))`: "false",
		`string-join(sort(('a2','a1','b1'),(),function($s){substring($s,1,1)}),'|')`:                                                                              "a2|a1|b1",
	} {
		t.Run(expression, func(t *testing.T) {
			result, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			if want == "FOTY0015" {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != want {
					t.Fatalf("got %v, want %s", err, want)
				}
			} else if err != nil || text(t, result) != want {
				t.Fatalf("got %v (%v), want %s", result, err, want)
			}
		})
	}
}

func TestArraySortImmutableMembers(t *testing.T) {
	e := engine(t, transform.Config{})
	number := big.NewInt(2)
	first, err := transform.Map(transform.MapEntry{Key: transform.String("n"), Value: transform.Values(transform.BigInteger(number))})
	if err != nil {
		t.Fatal(err)
	}
	second, err := transform.Map(transform.MapEntry{Key: transform.String("n"), Value: transform.Values(transform.Integer(1))})
	if err != nil {
		t.Fatal(err)
	}
	members := []transform.Sequence{transform.Values(first), transform.Values(second)}
	input := transform.Array(members...)
	number.SetInt64(9)
	clear(members)
	q := query(t, e, `array:sort($a,(),function($m){$m?n})`, transform.XPath31)
	result, err := q.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "a"}: transform.Values(input)}})
	if err != nil {
		t.Fatal(err)
	}
	output, err := result.Single()
	if err != nil {
		t.Fatal(err)
	}
	get := func(array transform.Value, index int) *big.Int {
		t.Helper()
		member, err := array.Member(index)
		if err != nil {
			t.Fatal(err)
		}
		entry, err := member.Single()
		if err != nil {
			t.Fatal(err)
		}
		sequence, found := entry.Lookup(transform.String("n"))
		if !found {
			t.Fatal("sorted nested map lost its numeric value")
		}
		value, err := sequence.Single()
		if err != nil {
			t.Fatal(err)
		}
		n, err := value.Integer()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if get(output, 0).Int64() != 1 || get(output, 1).Int64() != 2 || get(input, 0).Int64() != 2 || get(input, 1).Int64() != 1 {
		t.Fatal("sorting changed source order or retained a mutable input")
	}
	get(output, 1).SetInt64(99)
	get(input, 0).SetInt64(88)
	if get(output, 1).Int64() != 2 || get(input, 0).Int64() != 2 {
		t.Fatal("public numeric accessors leaked borrowed member storage")
	}
}

func TestSumUntypedPromotion(t *testing.T) {
	e := engine(t, transform.Config{})
	for source, want := range map[string]string{
		`sum((xs:untypedAtomic('2'),3))`:                          "5",
		`sum((3,xs:untypedAtomic('2')))`:                          "5",
		`sum((xs:decimal('0.25'),xs:untypedAtomic(' 2.5 ')))`:     "2.75",
		`sum((xs:float('1.5'),xs:untypedAtomic('2.5')))`:          "4",
		`sum([xs:untypedAtomic('2'),[xs:untypedAtomic('3')]])`:    "5",
		`sum((xs:untypedAtomic('INF'),xs:untypedAtomic('-INF')))`: valueNaN,
		`sum((xs:untypedAtomic('NaN'),1))`:                        valueNaN,
		`sum((xs:untypedAtomic('-0'),xs:untypedAtomic('-0')))`:    "-0",
		`sum((xs:untypedAtomic('+INF'),1))`:                       namePositiveInfinity,
		`sum((xs:untypedAtomic('1e2'),1))`:                        "101",
		`sum((xs:untypedAtomic('1e9999'),1))`:                     namePositiveInfinity,
	} {
		seq := evaluate(t, e, source, transform.XPath31)
		if got := text(t, seq); got != want {
			t.Errorf("%s: %s, want %s", source, got, want)
		}

		value, _ := seq.At(0)
		if value.Type().Local != nameDouble {
			t.Errorf("%s: %v", source, value.Type())
		}
	}

	for source, code := range map[string]string{
		`sum((xs:untypedAtomic('0x1p0'),1))`:                       errCodeFORG0001,
		`sum((xs:untypedAtomic('inf'),1))`:                         errCodeFORG0001,
		`sum((xs:untypedAtomic('bad'),map{}))`:                     errCodeFOTY0013,
		`sum((xs:dayTimeDuration('PT1S'),xs:untypedAtomic('2')))`:  "FORG0006",
		`sum((xs:untypedAtomic('2'),xs:yearMonthDuration('P1M')))`: "FORG0006",
	} {
		_, err := query(t, e, source, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != code {
			t.Errorf("%s: %v, want %s", source, err, code)
		}
	}
}

func TestNormalizeUnicodeLongCombiningSequences(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, form := range []string{"NFC", "NFD", "NFKC", "NFKD"} {
		query, err := e.CompileXPath(t.Context(), `normalize-unicode($normalizationSource, '`+form+`')`, transform.XPathOptions{})
		if err != nil {
			t.Fatal(err)
		}

		for _, count := range []int{30, 31, 63, 4097} {
			input := "a" + strings.Repeat("\u0315", count) + "\u0300\u034f\u0301"

			want := "à" + strings.Repeat("\u0315", count) + "\u034f\u0301"
			if form == "NFD" || form == "NFKD" {
				want = "a\u0300" + strings.Repeat("\u0315", count) + "\u034f\u0301"
			}

			result, err := query.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "normalizationSource"}: transform.Values(transform.String(input))}})
			if err != nil {
				t.Fatal(err)
			}

			got, err := result.Text()
			if err != nil || got != want {
				t.Fatalf("%s/%d: unexpected normalization: %v", form, count, err)
			}
		}
	}
}

func TestXPathBuiltinArgumentContracts(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		for _, tc := range []struct {
			name  string
			args  string
			code  string
			arity int
		}{
			{functionCodepointsToString, `'hello'`, errCodeXPTY0004, 1},
			{functionCodepointsToString, `xs:decimal('65.0')`, errCodeXPTY0004, 1},
			{functionCodepointsToString, `xs:double(65)`, errCodeXPTY0004, 1},
			{functionCodepointsToString, `0`, errCodeFOCH0001, 1},
			{functionCodepointsToString, `xs:integer('18446744073709551616')`, errCodeFOCH0001, 1},
			{functionCodepointsToString, `xs:untypedAtomic('bad')`, errCodeFORG0001, 1},
			{functionConcat, `'a', string#1`, errCodeFOTY0013, 2},
			{functionConcat, `'a', map{}`, errCodeFOTY0013, 2},
			{functionConcat, `'a', (1,2), 'b'`, errCodeXPTY0004, 3},
			{functionUnparsedText, invalidTextEncodingArguments, errCodeXPTY0004, 2},
			{"unparsed-text-lines", invalidTextEncodingArguments, errCodeXPTY0004, 2},
			{"unparsed-text-available", invalidTextEncodingArguments, errCodeXPTY0004, 2},
			{functionUnparsedText, `(), ()`, errCodeXPTY0004, 2},
			{"local-name-from-QName", `xs:untypedAtomic('x')`, errCodeXPTY0117, 1},
			{"namespace-uri-from-QName", `parse-xml('<r>x</r>')/*`, errCodeXPTY0117, 1},
			{"prefix-from-QName", `xs:untypedAtomic('x')`, errCodeXPTY0117, 1},
			{"QName", `1, 'x'`, errCodeXPTY0004, 2},
			{"resolve-QName", `'x', (parse-xml('<r/>')/*,parse-xml('<r/>')/*)`, errCodeXPTY0004, 2},
			{"in-scope-prefixes", `1`, errCodeXPTY0004, 1},
			{"namespace-uri-for-prefix", `'p', parse-xml('<r/>')`, errCodeXPTY0004, 2},
		} {
			if version == transform.XPath30 && strings.Contains(tc.args, "map{") {
				continue
			}

			for _, call := range []string{tc.name, fmt.Sprintf("%s#%d", tc.name, tc.arity), fmt.Sprintf("function-lookup(xs:QName('fn:%s'),%d)", tc.name, tc.arity)} {
				expression := call + "(" + tc.args + ")"
				_, err := query(t, e, expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})

				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != tc.code {
					t.Errorf("version %v %s: %v; want %s", version, expression, err, tc.code)
				}
			}
		}
	}

	for expression, want := range map[string]string{
		`codepoints-to-string((xs:untypedAtomic('65'),xs:unsignedByte(66)))`:                                  nameCodepointsAB,
		`codepoints-to-string([65, [], [66]])`:                                                                nameCodepointsAB,
		`concat('a', [], 'b')`:                                                                                "ab",
		`concat#3('a', [1], 'b')`:                                                                             "a1b",
		`empty(unparsed-text((), 'UTF-8'))`:                                                                   nameTrue,
		`not(unparsed-text-available((), 'UTF-8'))`:                                                           nameTrue,
		`namespace-uri-from-QName(resolve-QName('p:x', parse-xml('<r xmlns:p="urn:p"/>')/*))`:                 "urn:p",
		`codepoints-to-string#1 instance of function(xs:integer*) as xs:string`:                               nameTrue,
		`concat#3 instance of function(xs:anyAtomicType?, xs:anyAtomicType?, xs:anyAtomicType?) as xs:string`: nameTrue,
	} {
		if got := text(t, evaluate(t, e, expression, transform.XPath31)); got != want {
			t.Errorf("%s: %q, want %q", expression, got, want)
		}
	}
}

func TestXPathCalendarPictureErrorCodes(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		for _, tc := range []struct {
			function string
			value    string
			picture  string
			code     string
		}{
			{functionFormatDate, calendarDateExpression, "[b]", errCodeFOFD1340},
			{functionFormatDate, calendarDateExpression, "[y]", errCodeFOFD1340},
			{functionFormatTime, calendarTimeExpression, "[b]", errCodeFOFD1340},
			{functionFormatTime, calendarTimeExpression, "[y]", errCodeFOFD1340},
			{functionFormatDate, calendarDateExpression, "[H]", errCodeFOFD1350},
			{functionFormatTime, calendarTimeExpression, "[Y]", errCodeFOFD1350},
		} {
			_, err := query(t, e, tc.function+"("+tc.value+",'"+tc.picture+"')", version).Evaluate(t.Context(), nil, transform.XPathContext{})

			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != tc.code {
				t.Errorf("%v %s %s: %v, want %s", version, tc.function, tc.picture, err, tc.code)
			}
		}
	}
}

func TestXPathMissingXQueryProcessor(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, expression := range []string{
		"load-xquery-module(1)", "load-xquery-module('urn:module', 1)", "load-xquery-module#2('urn:module', 1)",
		`load-xquery-module#1(0)`, `function-lookup(xs:QName('fn:load-xquery-module'),1)(0)`,
		`load-xquery-module(0, ?) (map{})`, `apply(load-xquery-module#1, [0])`,
	} {
		t.Run(expression, func(t *testing.T) {
			publishedProofVector(t, errCodeFOQM0006)
			_, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != errCodeFOQM0006 {
				t.Fatal("unavailable module loader", expression, err)
			}
		})
	}

	for _, call := range []string{"load-xquery-module", "load-xquery-module#1", "function-lookup(xs:QName('fn:load-xquery-module'),1)"} {
		t.Run(call+"('urn:module')", func(t *testing.T) {
			publishedProofVector(t, errCodeFOQM0006)
			_, err := query(t, e, call+"('urn:module')", transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != errCodeFOQM0006 {
				t.Fatal("missing XQuery processor error", call, err)
			}
		})
	}
}

func TestXPathOperationErrorContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for expression, code := range map[string]string{
		`'a' || string#1`:                      errCodeFOTY0013,
		`map{} || 'a'`:                         errCodeFOTY0013,
		`'a' || [map{}]`:                       errCodeFOTY0013,
		`'a' || (1,2)`:                         errCodeXPTY0004,
		`xs:double('INF') idiv 0`:              errCodeFOAR0001,
		`xs:float('-INF') idiv xs:float('-0')`: errCodeFOAR0001,
		`xs:double('NaN') idiv 1`:              errCodeFOAR0002,
		`xs:double('INF') idiv 1`:              errCodeFOAR0002,
		`xs:dayTimeDuration('PT1S') div xs:dayTimeDuration('PT0S')`:   errCodeFOAR0001,
		`xs:yearMonthDuration('P1Y') div xs:yearMonthDuration('P0M')`: errCodeFOAR0001,
		`array:subarray([1,2,3], 2, -1)`:                              errCodeFOAY0002,
		`array:subarray#3([1,2,3], 2, -1)`:                            errCodeFOAY0002,
		`array:subarray([1,2,3], 0, 0)`:                               errCodeFOAY0001,
		`array:subarray([1,2,3], 5)`:                                  errCodeFOAY0001,
		`array:subarray([1,2,3], 2, 3)`:                               errCodeFOAY0001,
	} {
		_, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != code {
			t.Errorf("%s: %v, want %s", expression, err, code)
		}
	}

	for expression, want := range map[string]string{
		`'a' || [[],[1]]`:                                               "a1",
		`() || 'a' || true()`:                                           "atrue",
		`array:size(array:subarray([1,2,3], 4))`:                        "0",
		`array:size(array:subarray([1,2,3], 4, 0))`:                     "0",
		`array:subarray([1,2,3], 2, 1)?1`:                               "2",
		`xs:yearMonthDuration('P1Y') div xs:yearMonthDuration('P2M')`:   "6",
		`xs:dayTimeDuration('PT1.5S') div xs:dayTimeDuration('PT0.5S')`: "3",
		`1 idiv xs:double('INF')`:                                       "0",
	} {
		if got := text(t, evaluate(t, e, expression, transform.XPath31)); got != want {
			t.Errorf("%s: %q, want %q", expression, got, want)
		}
	}
}

func TestXPathRangeComparisonEvaluatesCallbackOnce(t *testing.T) {
	for _, test := range []struct {
		name   string
		result func(int64) transform.Sequence
	}{
		{"double", func(n int64) transform.Sequence { return transform.Values(transform.Double(float64(n))) }},
		{"sequence", func(n int64) transform.Sequence { return transform.Values(transform.Integer(n), transform.Integer(9)) }},
		{"integer shortcut", func(n int64) transform.Sequence { return transform.Values(transform.Integer(n)) }},
	} {
		for _, expr := range []string{
			`Q{urn:callback}next() = (1 to 1)`, `(1 to 1) = Q{urn:callback}next()`,
			`Q{urn:callback}next() < (2 to 2)`, `(2 to 2) > Q{urn:callback}next()`,
		} {
			t.Run(test.name+"/"+expr, func(t *testing.T) {
				var calls int64
				e := engine(t, transform.Config{Functions: []transform.Function{{
					Name: transform.Name{Space: "urn:callback", Local: "next"},
					Call: func(context.Context, []transform.Sequence) (transform.Sequence, error) {
						calls++
						return test.result(calls), nil
					},
				}}})
				got := text(t, evaluate(t, e, expr, transform.XPath31))
				if got != nameTrue || calls != 1 {
					t.Errorf("comparison = %s with %d callback calls; want true with one call", got, calls)
				}
			})
		}
	}
}

func TestXPathInlineFunctionDefaultTypes(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		for expression, want := range map[string]string{
			`(function($fs as (function(xs:string) as xs:string)*) {string-join(for $f in $fs return $f('Abc e'),'~')})((upper-case#1,lower-case#1,function($x){translate($x,'e','i')},substring-before(?, ' ')))`: "ABC E~abc e~Abc i~Abc",
			`function($a,$b){$a+$b} instance of function(item()*,item()*) as item()*`:              nameTrue,
			`function($a,$b){$a+$b} instance of function(xs:integer,xs:integer) as item()*`:        nameTrue,
			`function($a,$b){$a+$b} instance of function(item()*,item()*) as xs:integer`:           nameFalse,
			`function($a as xs:string,$b){$a} instance of function(xs:integer,item()*) as item()*`: nameFalse,
			`function($a as xs:string,$b){$a} instance of function(xs:NCName,item()*) as item()*`:  nameTrue,
			`function($a,$b as xs:integer){$b} instance of function(item()*,xs:string) as item()*`: nameFalse,
			`function(){()} instance of function() as empty-sequence()`:                            nameFalse,
			`function() as empty-sequence(){()} instance of function() as empty-sequence()`:        nameTrue,
			`(function($f as function(xs:integer) as xs:integer){$f(7)})(function($x){$x})`:        "7",
		} {
			if got := text(t, evaluate(t, e, expression, version)); got != want {
				t.Errorf("%v %s: %q, want %q", version, expression, got, want)
			}
		}

		for _, expression := range []string{
			`(function($fs as (function(xs:string) as xs:string)*) {true()})((upper-case#1,concat#2))`,
			`(function($fs as (function(xs:string) as xs:string)*) {for $f in $fs return $f('x')})((upper-case#1,function($x){1}))`,
			`(function($fs as function(xs:string) as xs:string) {true()})((upper-case#1,lower-case#1))`,
		} {
			_, err := query(t, e, expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})

			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != errCodeXPTY0004 {
				t.Errorf("function sequence conversion %v %s: %v", version, expression, err)
			}
		}
	}
}

func TestXPath20ArgumentContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for expression, code := range map[string]string{
		`codepoints-to-string('hello')`:                errCodeXPTY0004,
		`codepoints-to-string(xs:double(65))`:          errCodeXPTY0004,
		`local-name-from-QName(xs:untypedAtomic('x'))`: errCodeXPTY0004,
		`concat('a',(1,2))`:                            errCodeXPTY0004,
	} {
		_, err := query(t, e, expression, transform.XPath20).Evaluate(t.Context(), nil, transform.XPathContext{})

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != code {
			t.Errorf("%s: %v, want %s", expression, err, code)
		}
	}

	if got := text(t, evaluate(t, e, `codepoints-to-string((xs:untypedAtomic('65'),xs:unsignedByte(66)))`, transform.XPath20)); got != nameCodepointsAB {
		t.Fatal(got)
	}
}

func standardFunctionTypeCases() map[string]string {
	cases := map[string]string{
		`transform#1 instance of function(map(*)) as map(*)`:                                  nameTrue,
		`transform#1 instance of function(xs:integer) as map(*)`:                              nameFalse,
		`transform(?) instance of function(map(*)) as map(*)`:                                 nameTrue,
		`load-xquery-module#1 instance of function(xs:string) as map(*)`:                      nameTrue,
		`load-xquery-module#1 instance of function(xs:integer) as map(*)`:                     nameFalse,
		`load-xquery-module(?) instance of function(xs:string) as map(*)`:                     nameTrue,
		`doc#1 instance of function(xs:string?) as document-node()?`:                          nameTrue,
		`doc(?) instance of function(xs:string?) as document-node()?`:                         nameTrue,
		`(doc#1)(?) instance of function(xs:string?) as document-node()?`:                     nameTrue,
		`doc#1 instance of function(xs:integer) as xs:string`:                                 nameFalse,
		`function-lookup(xs:QName('fn:doc'),1) instance of function(xs:integer) as xs:string`: nameFalse,
		`base-uri#0 instance of function() as xs:anyURI?`:                                     nameTrue,
		`base-uri#0 instance of function() as xs:string`:                                      nameFalse,
		`root#1 instance of function(node()?) as node()?`:                                     nameTrue,
		`data#1 instance of function(item()*) as xs:anyAtomicType*`:                           nameTrue,
		`data#1 instance of function(item()*) as xs:integer`:                                  nameFalse,
		`year-from-date#1 instance of function(xs:date?) as xs:string?`:                       nameFalse,
		`serialize#2 instance of function(item()*,item()?) as xs:string`:                      nameTrue,
		`map:get#2 instance of function(map(*),xs:anyAtomicType) as item()*`:                  nameTrue,
		`map:get(map{},?) instance of function(xs:anyAtomicType) as item()*`:                  nameTrue,
		`map:get(map{},?) instance of function(xs:anyAtomicType) as xs:string`:                nameFalse,
		`([1])(?) instance of function(xs:integer) as item()*`:                                nameTrue,
		`(map{'a':1})(?) instance of function(xs:anyAtomicType) as item()*`:                   nameTrue,
	}
	maps.Copy(cases, additionalFunctionTypeCases())
	return cases
}

func TestXPathCurrentDateTimeTypes(t *testing.T) {
	for _, edition := range []transform.XMLSchemaVersion{transform.XMLSchema10, transform.XMLSchema11} {
		e := engine(t, transform.Config{XMLSchemaVersion: edition})
		for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
			for expression, want := range map[string]string{
				`current-dateTime() - current-dateTime() eq xs:dayTimeDuration('PT0S')`:  nameTrue,
				`current-dateTime() + xs:dayTimeDuration('PT0S') eq current-dateTime()`:  nameTrue,
				`current-dateTime() - xs:yearMonthDuration('P0M') eq current-dateTime()`: nameTrue,
			} {
				if got := text(t, evaluate(t, e, expression, version)); got != want {
					t.Fatal(edition, version, expression, got)
				}
			}

			for _, call := range []string{`current-dateTime()`, `(current-dateTime#0)()`, `function-lookup(xs:QName('fn:current-dateTime'),0)()`} {
				typeName := "xs:dateTime"
				if edition == transform.XMLSchema11 {
					typeName = "xs:dateTimeStamp"
				}
				expression := call + ` instance of ` + typeName
				if got := text(t, evaluate(t, e, expression, version)); got != nameTrue {
					t.Fatal(edition, version, expression, got)
				}
				expression = `current-dateTime#0 instance of function() as ` + typeName
				if got := text(t, evaluate(t, e, expression, version)); got != nameTrue {
					t.Fatal(edition, version, expression, got)
				}
			}
		}
	}
}

func TestXPathStandardFunctionTypes(t *testing.T) {
	e := engine(t, transform.Config{})
	for expression, want := range standardFunctionTypeCases() {
		t.Run(expression, func(t *testing.T) {
			if got := text(t, evaluate(t, e, expression, transform.XPath31)); got != want {
				t.Fatal(got, want)
			}
		})
	}
}

func TestXPathVersionedFunctionContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for versionIndex, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, tc := range []struct {
			name  string
			args  string
			arity int
			want  [3]string // XPath 2.0, 3.0, 3.1.
		}{
			{"string-join", `(1,2,3),''`, 2, [3]string{errCodeXPTY0004, errCodeXPTY0004, "123"}},
			{"string-join", `(xs:untypedAtomic('a'),xs:anyURI('b')),'/'`, 2, [3]string{"a/b", "a/b", "a/b"}},
			{"string-join", `(),''`, 2, [3]string{"", "", ""}},
			{"string-join", `('a','b'),()`, 2, [3]string{errCodeXPTY0004, errCodeXPTY0004, errCodeXPTY0004}},
			{"string-join", `('a','b'),1`, 2, [3]string{errCodeXPTY0004, errCodeXPTY0004, errCodeXPTY0004}},
			{"error", `()`, 1, [3]string{errCodeXPTY0004, errCodeXPTY0004, "FOER0000"}},
			{"error", `(), 'description'`, 2, [3]string{"FOER0000", "FOER0000", "FOER0000"}},
			{"error", `(), 'description', (1,2)`, 3, [3]string{"FOER0000", "FOER0000", "FOER0000"}},
			{"error", `xs:QName('err:FOER0000')`, 1, [3]string{"FOER0000", "FOER0000", "FOER0000"}},
			{"error", `xs:untypedAtomic('err:FOER0000')`, 1, [3]string{errCodeXPTY0004, "XPTY0117", "XPTY0117"}},
		} {
			want := tc.want[versionIndex]
			calls := []string{tc.name + "(" + tc.args + ")"}
			if version != transform.XPath20 {
				arity := strconv.Itoa(tc.arity)
				calls = append(calls, tc.name+"#"+arity+"("+tc.args+")",
					"function-lookup(xs:QName('fn:"+tc.name+"'),"+arity+")("+tc.args+")")
				if version == transform.XPath31 {
					calls = append(calls, "apply("+tc.name+"#"+arity+",["+tc.args+"])")
				}
				if tc.name == "string-join" && tc.args == `(1,2,3),''` {
					calls = append(calls, `string-join((1,2,3),?)('')`, `string-join(?,'')((1,2,3))`)
				}
			}

			for _, expression := range calls {
				got, err := query(t, e, expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})
				if strings.HasPrefix(want, "XPTY") || strings.HasPrefix(want, "FOER") {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != want {
						t.Errorf("%v %s: %v, want %s", version, expression, err, want)
					}
				} else if err != nil || text(t, got) != want {
					t.Errorf("%v %s: %v, %v; want %q", version, expression, got, err, want)
				}
			}
		}
	}

	for _, name := range []string{"data", "document-uri", "nilled", "node-name"} {
		for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
			if got := text(t, evaluate(t, e, "empty(fn:"+name+"(()))", version)); got != nameTrue {
				t.Errorf("%v %s: %s", version, name, got)
			}

			_, err := e.CompileXPath(t.Context(), "fn:"+name+"()", transform.XPathOptions{Version: version})
			if version == transform.XPath20 {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != "XPST0017" {
					t.Errorf("%v %s: %v", version, name, err)
				}
			} else if err != nil {
				t.Errorf("%v %s: %v", version, name, err)
			}
		}
	}

	for expression, want := range map[string]string{
		`empty(unparsed-text(()))`:         nameTrue,
		`fn:unparsed-text-available(())`:   nameFalse,
		`format-number(1,'000')`:           "001",
		`empty(fn:format-date((),'[Y]'))`:  nameTrue,
		`empty(format-dateTime((),'[Y]'))`: nameTrue,
		`empty(fn:format-time((),'[H]'))`:  nameTrue,
	} {
		_, err := e.CompileXPath(t.Context(), expression, transform.XPathOptions{Version: transform.XPath20})
		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != "XPST0017" {
			t.Errorf("2.0 %s: %v", expression, err)
		}
		for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
			if got := text(t, evaluate(t, e, expression, version)); got != want {
				t.Errorf("%v %s: %q, want %q", version, expression, got, want)
			}
		}
	}
}

func TestXPathQNameCastVersions(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, tc := range []struct {
		expression string
		old        string
		modern     string
	}{
		{`'local' cast as xs:QName`, "local", "local"},
		{`'local' castable as xs:QName`, nameTrue, nameTrue},
		{`for $v in 'local' return $v cast as xs:QName`, errCodeXPTY0004, "local"},
		{`for $v in 'local' return $v castable as xs:QName`, nameFalse, nameTrue},
		{`xs:untypedAtomic('local') cast as xs:QName?`, errCodeXPTY0004, "local"},
		{`xs:untypedAtomic('local') castable as xs:QName`, nameFalse, nameTrue},
		{`xs:untypedAtomic('not a name') cast as xs:QName`, errCodeXPTY0004, "FORG0001"},
		{`xs:QName('local') cast as xs:QName`, "local", "local"},
		{`xs:QName('local') castable as xs:QName`, nameTrue, nameTrue},
		{`xs:QName(())`, "", ""},
		{`() cast as xs:QName?`, "", ""},
		{`() castable as xs:QName?`, nameTrue, nameTrue},
		{`for $v in 'local' return xs:QName($v)`, errCodeXPTY0004, "local"},
		{`xs:QName(xs:untypedAtomic('local'))`, errCodeXPTY0004, "local"},
		{`xs:QName(xs:QName('local'))`, "local", "local"},
		{`xs:QName('not a QName')`, "FORG0001", "FORG0001"},
		{`'not a QName' cast as xs:QName`, "FORG0001", "FORG0001"},
		{`if (false()) then xs:QName('not a QName') else true()`, nameTrue, nameTrue},
		{`if (false()) then ('not a QName' cast as xs:QName) else true()`, nameTrue, nameTrue},
	} {
		for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
			want := tc.modern
			if version == transform.XPath20 {
				want = tc.old
			}

			got, err := query(t, e, tc.expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})
			if want == errCodeXPTY0004 || want == "FORG0001" {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != want {
					t.Errorf("%v %s: %v, want %s", version, tc.expression, err, want)
				}
			} else if want == "" {
				if err != nil || got.Len() != 0 {
					t.Errorf("%v %s: %v, %v; want empty sequence", version, tc.expression, got, err)
				}
			} else if err != nil || text(t, got) != want {
				t.Errorf("%v %s: %v, %v; want %q", version, tc.expression, got, err, want)
			}
		}
	}
}

func TestXPathNumberPictureVersions(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		for expression, want := range map[string]string{
			`format-number(12345.678,'9.9999e999')`: "1.2346e004",
			`format-number(12,'e0')`:                "e12",
			`format-number(12,'0e')`:                "12e",
			`format-number(12,'0.0')`:               "12.0",
			`format-number(12.345,'0.0,00,')`:       "12.3,45",
		} {
			got, err := query(t, e, expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})
			if version == transform.XPath30 && strings.Contains(expression, "9.9999e999") {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != "FODF1310" {
					t.Errorf("%v %s: %v", version, expression, err)
				}
			} else if err != nil || text(t, got) != want {
				t.Errorf("%v %s: %v, %v; want %q", version, expression, got, err, want)
			}
		}
	}
}

func TestXPathFunctionRetainsLibraryVersion(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		for _, expression := range []string{
			`string-join#2 instance of function(xs:anyAtomicType*,xs:string) as xs:string`,
			`error#1 instance of function(xs:QName?) as item()*`,
		} {
			want := nameFalse
			if version == transform.XPath31 {
				want = nameTrue
			}
			if got := text(t, evaluate(t, e, expression, version)); got != want {
				t.Errorf("%v %s: %s, want %s", version, expression, got, want)
			}
		}

		for _, tc := range []struct {
			source string
			args   string
			want   string
		}{
			{`string-join#2`, `(1,2),''`, "12"},
			{`function-lookup(xs:QName('fn:string-join'),2)`, `(1,2),''`, "12"},
			{`string-join(?,'')`, `(1,2)`, "12"},
			{`error#1`, `()`, "FOER0000"},
			{`function-lookup(xs:QName('fn:error'),1)`, `()`, "FOER0000"},
			{`error(?)`, `()`, "FOER0000"},
		} {
			function := evaluate(t, e, tc.source, version)
			want := tc.want
			if version == transform.XPath30 {
				want = errCodeXPTY0004
			}

			for _, callerVersion := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
				got, err := query(t, e, "$f("+tc.args+")", callerVersion).Evaluate(t.Context(), nil, transform.XPathContext{
					Variables: transform.Bindings{{Local: "f"}: function},
				})
				if want == "12" {
					if err != nil || text(t, got) != want {
						t.Errorf("%v -> %v %s: %v, %v", version, callerVersion, tc.source, got, err)
					}
				} else {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != want {
						t.Errorf("%v -> %v %s: %v, want %s", version, callerVersion, tc.source, err, want)
					}
				}
			}
		}
	}
}

func TestXPathRepeatedFunctionSignatures(t *testing.T) {
	e := engine(t, transform.Config{})
	for expression, want := range map[string]string{
		`function-arity(concat#123456)`:                                                                     "123456",
		`function-arity(function-lookup(xs:QName('fn:concat'),123456))`:                                     "123456",
		`concat#3 instance of function(xs:string?,xs:anyAtomicType?,xs:integer?) as xs:string`:              nameTrue,
		`concat#3 instance of function(xs:anyAtomicType?,xs:anyAtomicType*,xs:anyAtomicType?) as xs:string`: nameFalse,
		`concat('a',?,?)('b','c')`:                                                                          "abc",
		`(function($f as function(item()*,item()*,item()*) as xs:string){$f('a','b','c')})(concat#3)`:       "abc",
	} {
		if got := text(t, evaluate(t, e, expression, transform.XPath31)); got != want {
			t.Errorf("%s: %q, want %q", expression, got, want)
		}
	}

	for _, expression := range []string{
		`concat('a',?,?)('b',(1,2))`,
		`(function($f as function(item()*,item()*,item()*) as xs:string){$f('a','b',(1,2))})(concat#3)`,
		`apply(concat#3, ['a','b',(1,2)])`,
	} {
		_, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != errCodeXPTY0004 {
			t.Fatal("repeated parameter type was lost", expression, err)
		}
	}

	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		for _, expression := range []string{`function-arity(concat#340282366920938463463374607431768211456)`, `function-name(concat#340282366920938463463374607431768211456)`} {
			_, err := e.CompileXPath(t.Context(), expression, transform.XPathOptions{Version: version})

			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != errCodeFOAR0002 {
				t.Fatal("arity capacity misclassified as a syntax error", expression, err)
			}
		}
	}
}

// sequenceSubtypeCases exercises declared signatures without evaluating bodies:
// the subtype judgement depends on the declared types, not sampled return values.
func sequenceSubtypeCases() map[string]string {
	cases := map[string]string{
		`(function() as xs:integer {error()}) instance of function() as xs:numeric`:                           nameTrue,
		`(function() as xs:double {error()}) instance of function() as xs:numeric`:                            nameTrue,
		`(function() as xs:numeric {error()}) instance of function() as xs:anyAtomicType`:                     nameTrue,
		`(function() as xs:numeric {error()}) instance of function() as xs:decimal`:                           nameFalse,
		`(function() as xs:string {error()}) instance of function() as xs:numeric`:                            nameFalse,
		`(function() as array(xs:integer) {error()}) instance of function() as array(xs:decimal)`:             nameTrue,
		`(function() as array(xs:decimal) {error()}) instance of function() as array(xs:integer)`:             nameFalse,
		`(function() as array(*) {error()}) instance of function() as array(item()*)`:                         nameFalse,
		`(function($x as xs:decimal) as xs:integer {error()}) instance of function(xs:integer) as xs:decimal`: nameTrue,
		`(function($x as xs:integer) as xs:integer {error()}) instance of function(xs:decimal) as xs:integer`: nameFalse,
		`(function($x as xs:string) as xs:integer {error()}) instance of function(xs:string) as xs:decimal`:   nameTrue,
		`(function($x as xs:string) as xs:decimal {error()}) instance of function(xs:string) as xs:integer`:   nameFalse,
		`(function($x as item()) as item() {error()}) instance of function() as item()`:                       nameFalse,
		`(function() as item() {error()}) instance of function(*)`:                                            nameTrue,
		`(function($x){$x}) instance of item()`:                                                               nameTrue,
		`(function($x){$x}) instance of node()`:                                                               nameFalse,
		`(function() as map(*) {map{}}) instance of function() as map(xs:anyAtomicType,item()*)`:              nameTrue,
		`(function() as map(xs:anyAtomicType,item()*) {map{}}) instance of function() as map(*)`:              nameTrue,
		`(function() as map(*) {map{}}) instance of function() as map(xs:string,item()*)`:                     nameFalse,
		`(function() as map(xs:error,item()*) {map{}}) instance of function() as map(xs:string,item()*)`:      nameTrue,
		`(function() as map(xs:string,item()*) {map{}}) instance of function() as map(xs:error,item()*)`:      nameFalse,
	}
	for _, target := range []string{`empty-sequence()`, `node()`, `xs:integer`, `item()+`, `xs:error`} {
		for _, bottom := range []string{`xs:error`, `xs:error+`} {
			cases[`(function() as `+bottom+` {error()}) instance of function() as `+target] = nameTrue
		}
	}
	for _, empty := range []string{`empty-sequence()`, `xs:error?`, `xs:error*`} {
		for _, target := range []string{`empty-sequence()`, `xs:error?`, `xs:error*`, `xs:integer?`, `node()*`} {
			cases[`(function() as `+empty+` {()}) instance of function() as `+target] = nameTrue
		}
		for _, target := range []string{`xs:error`, `xs:error+`, `xs:integer`, `node()+`} {
			cases[`(function() as `+empty+` {()}) instance of function() as `+target] = nameFalse
		}
	}
	for _, tc := range []struct {
		source string
		target string
		want   string
	}{
		{`processing-instruction(p)`, `processing-instruction(p)`, nameTrue},
		{`processing-instruction(p)`, `processing-instruction()`, nameTrue},
		{`processing-instruction()`, `processing-instruction(p)`, nameFalse},
		{`processing-instruction(p)`, `processing-instruction(q)`, nameFalse},
		{`processing-instruction(' p ')`, `processing-instruction(p)`, nameTrue},
		{`processing-instruction(p)`, `processing-instruction(' p ')`, nameTrue},
		{`processing-instruction(' p ')`, `processing-instruction(q)`, nameFalse},
		{`processing-instruction(p)`, `node()`, nameTrue},
		{`namespace-node()`, `namespace-node()`, nameTrue},
		{`namespace-node()`, `node()`, nameTrue},
		{`node()`, `namespace-node()`, nameFalse},
		{`element(n)`, `element(n,xs:anyType?)`, nameTrue},
		{`element(n)`, `element(n,xs:anyType)`, nameFalse},
		{`element(n,xs:integer?)`, `element(n,xs:anyType?)`, nameTrue},
		{`element(n,xs:integer?)`, `element(n,xs:integer)`, nameFalse},
		{`element(n,xs:integer)`, `element(*,xs:decimal)`, nameTrue},
		{`element(n,xs:integer)`, `element(m,xs:decimal)`, nameFalse},
		{`attribute(n)`, `attribute(n,xs:anyType)`, nameTrue},
		{`attribute(n)`, `attribute(n,xs:string)`, nameFalse},
		{`attribute(n,xs:integer)`, `attribute(n,xs:decimal)`, nameTrue},
		{`attribute(n,xs:integer)`, `attribute(n,xs:string)`, nameFalse},
		{`attribute(n,xs:integer)`, `attribute(*,xs:decimal)`, nameTrue},
		{`attribute(n,xs:integer)`, `attribute(*,xs:string)`, nameFalse},
		{`attribute(n,xs:integer)`, `attribute(m,xs:decimal)`, nameFalse},
		{`document-node(element(n,xs:integer))`, `document-node(element(n,xs:decimal))`, nameTrue},
		{`document-node(element(n,xs:integer))`, `document-node(element(m,xs:decimal))`, nameFalse},
	} {
		cases[`(function() as `+tc.source+` {error()}) instance of function() as `+tc.target] = tc.want
	}
	cases[`(function($x as node()) as empty-sequence() {()}) instance of function(xs:error) as empty-sequence()`] = nameTrue
	cases[`(function($x as xs:error) as empty-sequence() {()}) instance of function(node()) as empty-sequence()`] = nameFalse
	return cases
}

func TestXPathSequenceSubtypeContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		for expression, want := range sequenceSubtypeCases() {
			if version == transform.XPath30 && (strings.Contains(expression, "map(") || strings.Contains(expression, "array(") || strings.Contains(expression, "xs:numeric")) {
				continue
			}
			t.Run(fmt.Sprintf("%d/g0/%v", version, expression), func(t *testing.T) {
				publishedProofVector(t, want)

				if got := text(t, evaluate(t, e, expression, version)); got != want {
					t.Errorf("XPath %d %s: %q, want %q", version, expression, got, want)
				}
			})
		}
	}
}

func binaryOperatorExpressions() map[string]bool {
	cases := make(map[string]bool, 24)
	for _, values := range [][2]string{
		{`xs:hexBinary('01')`, `xs:hexBinary('02')`},
		{`xs:base64Binary('AQ==')`, `xs:base64Binary('Ag==')`},
	} {
		for _, op := range []string{`lt`, `le`, `<`, `<=`} {
			cases[values[0]+` `+op+` `+values[1]] = true
		}
		for _, op := range []string{`gt`, `ge`, `>`, `>=`} {
			cases[values[1]+` `+op+` `+values[0]] = true
		}
		for _, op := range []string{`eq`, `=`} {
			cases[values[0]+` `+op+` `+values[0]] = false
		}
		for _, op := range []string{`ne`, `!=`} {
			cases[values[0]+` `+op+` `+values[1]] = false
		}
	}
	return cases
}

func TestXPathBinaryComparisonEditions(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for expression, ordered := range binaryOperatorExpressions() {
			result, err := query(t, e, expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})
			if ordered && version < transform.XPath31 {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != errCodeXPTY0004 {
					t.Errorf("XPath %d %s: %v, want XPTY0004", version, expression, err)
				}
				continue
			}
			if err != nil {
				t.Errorf("XPath %d %s: %v", version, expression, err)
				continue
			}
			if got := text(t, result); got != nameTrue {
				t.Errorf("XPath %d %s: %q, want true", version, expression, got)
			}
		}
	}
}

func mapKeyAtomizationCases() map[string]string {
	return map[string]string{
		`map{[]:1}`:                 errCodeXPTY0004,
		`map{[1,2]:1}`:              errCodeXPTY0004,
		`map{map{}:1}`:              errCodeFOTY0013,
		`map{([], [1]): 'value'}?1`: "value",
		`map{[[],[1]]: 'value'}?1`:  "value",
		`string-join(map{1:'a',2:'b'}?([1,2]), '')`:       "ab",
		`string-join(map{1:'a',2:'b'} ! ?([1,2]), '')`:    "ab",
		`empty(map{1:'a'}?([]))`:                          nameTrue,
		`empty(map{1:'a'} ! ?([]))`:                       nameTrue,
		`string-join([10,20]?([1,2]) ! string(), ',')`:    "10,20",
		`string-join([10,20] ! ?([1,2]) ! string(), ',')`: "10,20",
		`empty([10,20]?([]))`:                             nameTrue,
		`empty([10,20] ! ?([]))`:                          nameTrue,
		`[10,20]?(map{})`:                                 errCodeFOTY0013,
		`map{1:'a'}?(map{})`:                              errCodeFOTY0013,
	}
}

func predicateNumericCases() map[string]string {
	cases := make(map[string]string, 30)
	for value, want := range map[string]string{
		`1.00000000000000000000000000000000000000001`:               "0",
		`0.99999999999999999999999999999999999999999`:               "0",
		`xs:decimal('1.00000000000000000000000000000000000000001')`: "0",
		`1.0`:              "1",
		`xs:double('NaN')`: "0",
		`xs:double('INF')`: "0",
	} {
		cases[`count((1,2)[`+value+`])`] = want
		cases[`count(parse-xml('<r><n/><n/></r>')/*/*[`+value+`])`] = want
		cases[`count((parse-xml('<r><n/><n/></r>')/*/*)[`+value+`])`] = want
	}
	return cases
}

func TestXPathMapKeyAtomization(t *testing.T) {
	e := engine(t, transform.Config{})
	for expression, want := range mapKeyAtomizationCases() {
		result, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if want == errCodeXPTY0004 || want == errCodeFOTY0013 {
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != want {
				t.Errorf("%s: %v, want %s", expression, err, want)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", expression, err)
			continue
		}
		if got := text(t, result); got != want {
			t.Errorf("%s: %q, want %q", expression, got, want)
		}
	}
}

func TestXPathTimeMapKeys(t *testing.T) {
	e := engine(t, transform.Config{})
	ctx := transform.XPathContext{Context: transform.DynamicContext{
		CurrentTime: time.Date(2026, time.November, 17, 12, 30, 0, 123, time.UTC),
	}}
	for _, test := range []struct{ name, time string }{
		{"current time", `current-time()`},
		{"absent timezone", `adjust-time-to-timezone(current-time(),())`},
		{"adjustment through midnight", `adjust-time-to-timezone(xs:time('23:15:00Z'),xs:dayTimeDuration('PT2H'))`},
	} {
		t.Run(test.name, func(t *testing.T) {
			expression := `let $t := ` + test.time + `, $copy := xs:time(string($t))
				return deep-equal($t,$copy) and map:contains(map:entry($t,true()),$copy)`
			value, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, ctx)
			if err != nil || text(t, value) != nameTrue {
				t.Fatal(value, err)
			}
		})
	}
}

func TestXPathNumericPredicates(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for expression, want := range predicateNumericCases() {
			if version == transform.XPath20 && strings.Contains(expression, "parse-xml") {
				continue
			}
			if got := text(t, evaluate(t, e, expression, version)); got != want {
				t.Errorf("XPath %d %s: %q, want %q", version, expression, got, want)
			}
		}
	}
}

func TestXPathStaticNamespaceWhitespace(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			publishedProofVector(t, nameTrue)
			publishedProofVector(t, errCodeXQST0070)

			bindings := map[string]string{"p": " \turn:p\n ", "": "\n urn:elements \t", "xs": " " + namespaceSchema + "\t"}
			program, err := e.CompileXPath(t.Context(), `namespace-uri-from-QName(xs:QName('p:n')) eq 'urn:p' and () instance of element(n)?`, transform.XPathOptions{Version: version, Namespaces: bindings})
			if err != nil {
				t.Fatal(version, err)
			}
			if bindings["p"] != " \turn:p\n " {
				t.Fatal("caller namespace bindings were changed")
			}
			bindings["p"] = "urn:changed"
			result, err := program.Evaluate(t.Context(), nil, transform.XPathContext{})
			if err != nil || text(t, result) != nameTrue {
				t.Fatal(version, err)
			}
			for _, bindings := range []map[string]string{
				{"p": " \thttp://www.w3.org/XML/1998/namespace\n"},
				{"xml": " urn:other "},
			} {
				_, err := e.CompileXPath(t.Context(), "1", transform.XPathOptions{Version: version, Namespaces: bindings})
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != errCodeXQST0070 {
					t.Fatal(version, err)
				}
			}
		})
	}
}

func xpathLineEndingCases() []struct {
	name    string
	literal string
	raw     string
	xml10   string
	xml11   string
} {
	// XML 1.0/1.1 §2.11 and §3.3.3: literal attribute line ends
	// normalize before XPath parsing, while character references bypass it.
	return []struct {
		name    string
		literal string
		raw     string
		xml10   string
		xml11   string
	}{
		{"CRLF", "\r\n", "13 10", "32", "32"},
		{"CR", "\r", "13", "32", "32"},
		{"CRNEL", "\r\u0085", "13 133", "32 133", "32"},
		{"NEL", "\u0085", "133", "133", "32"},
		{"LS", "\u2028", "8232", "8232", "32"},
		{"reference", "&#xD;", "38 35 120 68 59", "13", "13"},
	}
}

func xpathLineEndingExpression(literal string) string {
	return "string-join(for $c in string-to-codepoints('" + literal + "') return string($c),' ')"
}

func TestXPathLineEndingInputs(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, test := range xpathLineEndingCases() {
			t.Run(fmt.Sprintf("%d/raw/%s", version, test.name), func(t *testing.T) {
				publishedProofVector(t, test.raw)

				if got := text(t, evaluate(t, e, xpathLineEndingExpression(test.literal), version)); got != test.raw {
					t.Fatal(got, test.raw)
				}
			})
			for _, xmlVersion := range []string{"1.0", "1.1"} {
				t.Run(fmt.Sprintf("%d/XML%s/%s", version, xmlVersion, test.name), func(t *testing.T) {
					if xmlVersion == "1.0" {
						publishedProofVector(t, test.xml10)
					}

					source := `<?xml version="` + xmlVersion + `"?><r expression="` + xpathLineEndingExpression(test.literal) + `"/>`
					doc, err := e.Parse(t.Context(), []byte(source))
					if xmlVersion == "1.1" {
						// XML 1.1 construction is outside this XML 1.0 input host.
						// Its evaluator accepts caller-supplied expression text unchanged.
						if !errors.Is(err, document.ErrUnsupported) {
							t.Fatal("selected XML 1.0 host accepted XML 1.1 input", err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					selected, err := query(t, e, `string(/*/@expression)`, version).Evaluate(t.Context(), doc, transform.XPathContext{})
					if err != nil {
						t.Fatal(err)
					}
					expression := text(t, selected)
					want := test.xml10
					if xmlVersion == "1.1" {
						want = test.xml11
					}
					if got := text(t, evaluate(t, e, expression, version)); got != want {
						t.Fatal(got, want)
					}
				})
			}
		}
	}
}

func xpathCoreClauseCases() map[string]string {
	return map[string]string{
		`count((1,(2,3),()))`:               "3",
		`concat('it''s', ' / ', "a""b")`:    `it's / a"b`,
		`1 + (: outer (: inner :) :) 2 * 3`: "7",
		`20 - 3 - 2`:                        "15",
		`24 div 3 div 2`:                    "4",
		`- - + 3`:                           "3",
		`empty(() + 1)`:                     nameTrue,
		`xs:untypedAtomic('2') + 1 eq 3`:    nameTrue,
		`(1,2) + 1`:                         errCodeXPTY0004,
		`string-join(for $x in (1,2), $y in (3,4) return string($x*10+$y), ',')`: "13,14,23,24",
		`string-join(for $x in () return string($x), ',')`:                       "",
		`string-join(7 ! (for $x in (1,2) return string(.)), ',')`:               "7,7",
		`let $x := (1,2), $y := $x return deep-equal($x,$y)`:                     nameTrue,
		`some $x in () satisfies true()`:                                         nameFalse,
		`every $x in () satisfies false()`:                                       nameTrue,
		`some $x in (1,2), $y in (3,4) satisfies $x+$y eq 6`:                     nameTrue,
		`every $x in (1,2), $y in () satisfies false()`:                          nameTrue,
		`if (true()) then 'selected' else error()`:                               "selected",
		`if (false()) then error() else 'selected'`:                              "selected",
		`boolean((1,2))`:            "FORG0006",
		`boolean([])`:               "FORG0006",
		`boolean(map{})`:            "FORG0006",
		`boolean(())`:               nameFalse,
		`boolean(xs:double('NaN'))`: nameFalse,
		`let $d:=parse-xml('<r a="1"><n>1</n><n>2</n></r>') return string-join(($d/r/n[2],$d/r/n[1],$d/r/n[2])/self::node(), ',')`: "1,2",
		`let $d:=parse-xml('<r><n/><n/></r>') return count(($d/r/n[2],$d/r/n[1],$d/r/n[2]) | ())`:                                  "2",
		`let $d:=parse-xml('<r><n/><n/></r>') return count($d/r/n intersect $d/r/n[1])`:                                            "1",
		`let $d:=parse-xml('<r><n/><n/></r>') return count($d/r/n except $d/r/n[1])`:                                               "1",
		`1 union ()`:              errCodeXPTY0004,
		`() intersect 1`:          errCodeXPTY0004,
		`1/self::node()`:          "XPTY0019",
		`parse-xml('<r/>')/(.,1)`: "XPTY0018",
		`parse-xml('<r/>')/root(.) is parse-xml('<r/>')`:                                                            nameFalse,
		`let $d:=parse-xml('<r a="1"><n/><n/></r>') return $d << $d/r and $d/r << $d/r/@a and $d/r/@a << $d/r/n[1]`: nameTrue,
		`empty(() is ())`:              nameTrue,
		`1 is 1`:                       errCodeXPTY0004,
		`(1,2) eq 1`:                   errCodeXPTY0004,
		`(1,2) = 2`:                    nameTrue,
		`(1,2) != 2`:                   nameTrue,
		`empty(() eq 1)`:               nameTrue,
		`xs:untypedAtomic('2') = 2`:    nameTrue,
		`xs:untypedAtomic('2') eq 2`:   errCodeXPTY0004,
		`1 instance of xs:decimal`:     nameTrue,
		`() instance of xs:integer?`:   nameTrue,
		`(1,2) instance of xs:integer`: nameFalse,
		`1 treat as xs:integer`:        "1",
		`1 treat as xs:string`:         "XPDY0050",
		`let $f := function($x as xs:integer) as xs:integer {$x+1} return $f(2)`: "3",
		`let $f := function(){.} return 1 ! $f()`:                                "XPDY0002",
		`(concat(?, 'x'))('a')`:                                                  "ax",
		`'a' => concat('b') => upper-case()`:                                     "AB",
		`array:size([(),(1,2)])`:                                                 "2",
		`array:size(array {(),(1,2)})`:                                           "2",
		`deep-equal([(),(1,2)]?1,())`:                                            nameTrue,
		`deep-equal([(),(1,2)]?2,(1,2))`:                                         nameTrue,
		`deep-equal(array {(),(1,2)}?1,())`:                                      nameFalse,
		`deep-equal(array {(),(1,2)}?2,2)`:                                       nameTrue,
		`[function(){1}]?1() eq 1`:                                               nameTrue,
		`let $d:=parse-xml('<r/>') return [(),$d]?2 is $d`:                       nameTrue,
		`let $d:=parse-xml('<r/>') return map{'node':$d}?node is $d`:             nameTrue,
		`map{xs:float('NaN'):1,xs:double('NaN'):2}`:                              "XQDY0137",
		`empty(map{1:'a'}?missing)`:                                              nameTrue,
		`[10,20]?0`:                                                              errCodeFOAY0001,
		`[10,20]?(1.0)`:                                                          errCodeXPTY0004,
		`1?*`:                                                                    errCodeXPTY0004,
		`?name`:                                                                  "XPDY0002",
	}
}

func TestXPathCoreClauseContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for expression, want := range xpathCoreClauseCases() {
		t.Run(fmt.Sprintf("%d/g0/%v", 31, expression), func(t *testing.T) {
			publishedProofVector(t, want)

			program, err := e.CompileXPath(t.Context(), expression, transform.XPathOptions{Version: transform.XPath31})
			var result transform.Sequence
			if err == nil {
				result, err = program.Evaluate(t.Context(), nil, transform.XPathContext{})
			}
			if len(want) == 8 && want[2] >= 'A' && want[2] <= 'Z' {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != want {
					t.Errorf("%s: %v, want %s", expression, err, want)
				}
				return
			}
			if err != nil {
				t.Errorf("%s: %v", expression, err)
				return
			}
			if got := text(t, result); got != want {
				t.Errorf("%s: %q, want %q", expression, got, want)
			}
		})
	}
}

func exactFloatCastCases() map[string]string {
	return map[string]string{
		`xs:decimal('1.000000059604644775390626') gt xs:float(1)`: nameTrue,
		`xs:decimal('16777217') + xs:float('-16777216') eq 0`:     nameTrue,
		`xs:decimal('16777217') - xs:float('16777216') eq 0`:      nameTrue,

		`xs:float(xs:decimal('1.000000059604644775390626')) gt 1`:                            nameTrue,
		`xs:float(xs:decimal('1.000000059604644775390624')) eq 1`:                            nameTrue,
		`xs:float(xs:decimal('1.000000059604644775390625')) eq 1`:                            nameTrue,
		`xs:float(xs:decimal('-1.000000059604644775390626')) lt -1`:                          nameTrue,
		`xs:float(xs:decimal('-1.000000059604644775390624')) eq -1`:                          nameTrue,
		`xs:float(xs:integer('18446745173221179393')) gt xs:float('18446744073709551616')`:   nameTrue,
		`xs:float(xs:integer('-18446745173221179393')) lt xs:float('-18446744073709551616')`: nameTrue,
		`xs:float(xs:decimal('1e-100'))`:                                                     errCodeFORG0001,
		`xs:float(xs:decimal('0.000000000000000000000000000000000000000000000700649232162408535461864791644958065640130970938257885878534141944895541342930300743319094181060791015625')) eq 0`: nameTrue,
		`xs:float(xs:decimal('0.000000000000000000000000000000000000000000000700649232162408535461864791644958065640130970938257885878534141944895541342930300743319094181060791015626')) gt 0`: nameTrue,
		`1 div xs:float(xs:decimal('-0.0000000000000000000000000000000000000000000000000000000000000001')) eq xs:float('-INF')`:                                                                 nameTrue,
		`xs:float(xs:integer('9999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999')) eq xs:float('INF')`:                                       nameTrue,
	}
}

func TestXPathExactFloatCasts(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for expression, want := range exactFloatCastCases() {
			t.Run(fmt.Sprintf("%d/%s", version, expression), func(t *testing.T) {
				publishedProofVector(t, want)
				result, err := query(t, e, expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})
				if want == errCodeFORG0001 {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != want {
						t.Errorf("XPath %d %s: %v, want %s", version, expression, err, want)
					}
					return
				}
				if err != nil || text(t, result) != want {
					t.Errorf("XPath %d %s: %v", version, expression, err)
				}
			})
		}
	}
}

func untypedNodeTypeCases() map[string]string {
	return map[string]string{
		`/* instance of element()`:                           nameTrue,
		`/* instance of element(r)`:                          nameTrue,
		`/* instance of element(missing)`:                    nameFalse,
		`/* instance of element(*,xs:untyped)`:               nameTrue,
		`/* instance of element(r,xs:anyType)`:               nameTrue,
		`/* instance of element(r,xs:string?)`:               nameFalse,
		`nilled(/*)`:                                         nameFalse,
		`/*/@a instance of attribute()`:                      nameTrue,
		`/*/@a instance of attribute(a)`:                     nameTrue,
		`/*/@a instance of attribute(missing)`:               nameFalse,
		`/*/@a instance of attribute(*,xs:untypedAtomic)`:    nameTrue,
		`/*/@a instance of attribute(a,xs:anyAtomicType)`:    nameTrue,
		`/*/@a instance of attribute(a,xs:string)`:           nameFalse,
		`. instance of document-node(element(r,xs:untyped))`: nameTrue,
		`. instance of document-node(element(missing))`:      nameFalse,
		`/*/@a instance of element()`:                        nameFalse,
		`/* instance of attribute()`:                         nameFalse,
	}
}

func TestXPathUntypedNodeTypeMatching(t *testing.T) {
	e := engine(t, transform.Config{})
	doc, err := e.Parse(t.Context(), []byte(untypedNodeTypeXML))
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for expression, want := range untypedNodeTypeCases() {
			t.Run(fmt.Sprintf("%d/g0/%v", version, expression), func(t *testing.T) {
				publishedProofVector(t, want)

				program := query(t, e, expression, version)
				result, err := program.Evaluate(t.Context(), doc, transform.XPathContext{})
				if err != nil || text(t, result) != want {
					t.Errorf("XPath %d %s: %v, %v; want %s", version, expression, result, err, want)
				}
			})
		}
	}
}

func namespaceNodeTypeCases() map[string]string {
	return map[string]string{
		`/* instance of element(r)`:                      nameTrue,
		`/* instance of element(p:r)`:                    nameTrue,
		`/* instance of element(missing)`:                nameFalse,
		`/* instance of element(r,t:untyped)`:            nameTrue,
		`/* instance of element(r,t:string?)`:            nameFalse,
		`/*/@a instance of attribute(a,t:untypedAtomic)`: nameTrue,
		`/*/@p:a instance of attribute(a)`:               nameFalse,
		`/*/@p:a instance of attribute(p:a)`:             nameTrue,
		`/* instance of element(r,untyped)`:              errCodeXPST0008,
		`/*/@a instance of attribute(a,untypedAtomic)`:   errCodeXPST0008,
	}
}

func TestXPathNodeTypeNamespaces(t *testing.T) {
	e := engine(t, transform.Config{})
	doc, err := e.Parse(t.Context(), []byte(namespaceNodeTypeXML))
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for expression, want := range namespaceNodeTypeCases() {
			t.Run(fmt.Sprintf("%d/g0/%s", version, expression), func(t *testing.T) {
				publishedProofVector(t, want)
				program, evalErr := e.CompileXPath(t.Context(), expression, transform.XPathOptions{Version: version, Namespaces: map[string]string{"": "urn:node", "p": "urn:node", "t": namespaceSchema}})
				var result transform.Sequence
				if evalErr == nil {
					result, evalErr = program.Evaluate(t.Context(), doc, transform.XPathContext{})
				}
				if want == errCodeXPST0008 {
					var detail *transform.Error
					if !errors.As(evalErr, &detail) || detail.Code != want {
						t.Fatalf("%v, want %s", evalErr, want)
					}
				} else if evalErr != nil || text(t, result) != want {
					t.Fatalf("%v, %v; want %s", result, evalErr, want)
				}
			})
		}
	}
}

func processingInstructionTypeCases() map[string]string {
	return map[string]string{
		`count(/*/processing-instruction())`:                                     "3",
		`count(/*/processing-instruction(p))`:                                    "1",
		`count(/*/processing-instruction(' p '))`:                                "1",
		"count(/*/processing-instruction('\t p\r\n '))":                          "1",
		`count(/*/processing-instruction(if))`:                                   "1",
		`count(/*/processing-instruction('é'))`:                                  "1",
		"count(/*/processing-instruction('\u1680p'))":                            "0",
		`/*/processing-instruction(p) instance of processing-instruction(' p ')`: nameTrue,
		`/*/processing-instruction(p) instance of processing-instruction(q)`:     nameFalse,
		`/* instance of processing-instruction()`:                                nameFalse,
		`() instance of processing-instruction('')`:                              errCodeXPTY0004,
		`() instance of processing-instruction('  ')`:                            errCodeXPTY0004,
		`count(/*/processing-instruction('bad name'))`:                           errCodeXPTY0004,
		`count(/*/processing-instruction('p:q'))`:                                errCodeXPTY0004,
		"count(/*/processing-instruction('\u00a0p'))":                            errCodeXPTY0004,
		"count(/*/processing-instruction('\u0085p'))":                            errCodeXPTY0004,
		"count(/*/processing-instruction('\u2003p'))":                            errCodeXPTY0004,
	}
}

func processingInstructionFunctionTypeCases() map[string]string {
	return map[string]string{
		`(function($p as processing-instruction(' p ')) as processing-instruction(p) {$p})(/*/processing-instruction(p)) instance of processing-instruction(' p ')`: nameTrue,
		`function($p as processing-instruction('')) {$p}`:            errCodeXPTY0004,
		`function() as processing-instruction('bad name') {error()}`: errCodeXPTY0004,
	}
}

func TestXPathProcessingInstructionTypes(t *testing.T) {
	e := engine(t, transform.Config{})
	doc, err := e.Parse(t.Context(), []byte(processingInstructionTypeXML))
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		cases := processingInstructionTypeCases()
		if version >= transform.XPath30 {
			maps.Copy(cases, processingInstructionFunctionTypeCases())
		}
		for expression, want := range cases {
			t.Run(fmt.Sprintf("%d/g0/%s", version, strconv.QuoteToASCII(expression)), func(t *testing.T) {
				publishedProofVector(t, want)
				program, evalErr := e.CompileXPath(t.Context(), expression, transform.XPathOptions{Version: version})
				var result transform.Sequence
				if evalErr == nil {
					result, evalErr = program.Evaluate(t.Context(), doc, transform.XPathContext{})
				}
				if want == errCodeXPTY0004 {
					var detail *transform.Error
					if !errors.As(evalErr, &detail) || detail.Code != want {
						t.Fatalf("%v, want %s", evalErr, want)
					}
				} else if evalErr != nil || text(t, result) != want {
					t.Fatalf("%v, %v; want %s", result, evalErr, want)
				}
			})
		}
	}
}

func qnameWhitespaceCases() map[string]string {
	return map[string]string{
		"xs:QName('\u00a0local')":                             errCodeFORG0001,
		"xs:QName('\u0085local')":                             errCodeFORG0001,
		"xs:QName('\u2003local')":                             errCodeFORG0001,
		"xs:QName('\u00a0p:x')":                               errCodeFORG0001,
		"'\u00a0local' castable as xs:QName":                  nameFalse,
		"if (false()) then xs:QName('\u00a0p:x') else true()": nameTrue,
		"xs:QName(' \tlocal\n ' )":                            "local",
		"xs:QName('\u1680local')":                             "\u1680local",
	}
}

func qnameLiteral20Cases() map[string]string {
	return map[string]string{
		`xs:QName('missing:x')`:                                        "FONS0004",
		`'missing:x' cast as xs:QName`:                                 "FONS0004",
		`if (false()) then xs:QName('missing:x') else true()`:          "FONS0004",
		`if (false()) then ('missing:x' cast as xs:QName) else true()`: "FONS0004",
		`xs:QName('missing:x') castable as xs:QName`:                   "FONS0004",
	}
}

func TestXPathStaticQNameLiterals(t *testing.T) {
	e := engine(t, transform.Config{})
	for expression, want := range qnameLiteral20Cases() {
		_, err := e.CompileXPath(t.Context(), expression, transform.XPathOptions{Version: transform.XPath20})
		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != want {
			t.Errorf("%s: %v, want static %s", expression, err, want)
		}
	}
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for expression, want := range qnameWhitespaceCases() {
			result, err := query(t, e, expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})
			if want == errCodeFORG0001 {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != want {
					t.Errorf("QName whitespace %d %s: %v", version, expression, err)
				}
			} else if err != nil || text(t, result) != want {
				t.Errorf("QName whitespace %d %s: %v, %v; want %q", version, expression, result, err, want)
			}
		}
		for _, expression := range []string{
			`not('missing:x' castable as xs:QName)`,
			`not('not a QName' castable as xs:QName)`,
			`if (false()) then ('missing:x' castable as xs:QName) else true()`,
		} {
			if got := text(t, evaluate(t, e, expression, version)); got != nameTrue {
				t.Fatal(version, expression, got)
			}
		}
		for _, expression := range []string{
			`namespace-uri-from-QName(t:QName('p:x')) eq 'urn:literal'`,
			`namespace-uri-from-QName('p:x' cast as t:QName) eq 'urn:literal'`,
		} {
			program, err := e.CompileXPath(t.Context(), expression, transform.XPathOptions{Version: version, Namespaces: map[string]string{"t": namespaceSchema, "p": "urn:literal", "xs": "urn:rebound"}})
			if err != nil {
				t.Fatal(version, expression, err)
			}
			result, err := program.Evaluate(t.Context(), nil, transform.XPathContext{})
			if err != nil || text(t, result) != nameTrue {
				t.Fatal(version, expression, err)
			}
		}
		for _, expression := range []string{`QName('','p:x')`, `QName((),'p:x')`} {
			_, err := query(t, e, expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != "FOCA0002" {
				t.Fatal("empty QName namespace", version, expression, err)
			}
		}
		for _, expression := range []string{`xs:QName('p:x')`, `'p:x' cast as xs:QName`} {
			program, err := e.CompileXPath(t.Context(), expression, transform.XPathOptions{Version: version, Namespaces: map[string]string{"p": ""}})
			if version != transform.XPath20 && err != nil {
				t.Fatal("modern compile", expression, err)
			}
			if err == nil {
				_, err = program.Evaluate(t.Context(), nil, transform.XPathContext{})
			}
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != "FONS0004" {
				t.Fatal("unbound QName value prefix", version, expression, err)
			}
		}
		if version == transform.XPath20 {
			continue
		}
		for _, expression := range []string{
			`if (false()) then xs:QName('missing:x') else true()`,
			`if (false()) then ('not a QName' cast as xs:QName) else true()`,
		} {
			if got := text(t, evaluate(t, e, expression, version)); got != nameTrue {
				t.Fatal(version, expression, got)
			}
		}
	}
}

// publishedFunctionArityCases records argument counts from the pinned F&O
// 2.0/3.0/3.1 signatures. It does not inspect the implementation registry.
func publishedFunctionArityCases(version transform.XPathVersion) map[string]string {
	arities := make(map[string]int)
	add := func(count int, names string) {
		for name := range strings.FieldsSeq(names) {
			arities[name] = count
		}
	}
	add(1, "fn:concat fn:current-date fn:current-dateTime fn:current-time fn:default-collation fn:false fn:implicit-timezone")
	add(1, "fn:last fn:position fn:static-base-uri fn:true")
	add(2, "fn:abs fn:avg fn:base-uri fn:boolean fn:ceiling fn:codepoints-to-string fn:collection")
	add(2, "fn:count fn:data fn:day-from-date fn:day-from-dateTime fn:days-from-duration fn:doc fn:doc-available")
	add(2, "fn:document-uri fn:empty fn:encode-for-uri fn:escape-html-uri fn:exactly-one fn:exists fn:floor")
	add(2, "fn:hours-from-dateTime fn:hours-from-duration fn:hours-from-time fn:in-scope-prefixes fn:iri-to-uri fn:local-name fn:local-name-from-QName")
	add(2, "fn:lower-case fn:minutes-from-dateTime fn:minutes-from-duration fn:minutes-from-time fn:month-from-date fn:month-from-dateTime fn:months-from-duration")
	add(2, "fn:name fn:namespace-uri fn:namespace-uri-from-QName fn:nilled fn:node-name fn:normalize-space fn:not")
	add(2, "fn:number fn:one-or-more fn:prefix-from-QName fn:reverse fn:root fn:round fn:seconds-from-dateTime")
	add(2, "fn:seconds-from-duration fn:seconds-from-time fn:string fn:string-length fn:string-to-codepoints fn:timezone-from-date fn:timezone-from-dateTime")
	add(2, "fn:timezone-from-time fn:unordered fn:upper-case fn:year-from-date fn:year-from-dateTime fn:years-from-duration fn:zero-or-one")
	add(3, "fn:QName fn:adjust-date-to-timezone fn:adjust-dateTime-to-timezone fn:adjust-time-to-timezone fn:codepoint-equal fn:dateTime fn:distinct-values")
	add(3, "fn:element-with-id fn:id fn:idref fn:lang fn:max fn:min fn:namespace-uri-for-prefix")
	add(3, "fn:normalize-unicode fn:remove fn:resolve-QName fn:resolve-uri fn:round-half-to-even fn:string-join fn:sum")
	add(3, "fn:trace")
	add(4, "fn:compare fn:contains fn:deep-equal fn:ends-with fn:error fn:index-of fn:insert-before")
	add(4, "fn:matches fn:starts-with fn:subsequence fn:substring fn:substring-after fn:substring-before fn:tokenize")
	add(4, "fn:translate")
	add(5, "fn:replace")
	if version >= transform.XPath30 {
		add(1, "fn:available-environment-variables math:pi")
		add(2, "fn:environment-variable fn:function-arity fn:function-name fn:generate-id fn:has-children fn:head fn:innermost")
		add(2, "fn:outermost fn:parse-xml fn:parse-xml-fragment fn:path fn:tail fn:uri-collection math:acos")
		add(2, "math:asin math:atan math:cos math:exp math:exp10 math:log math:log10")
		add(2, "math:sin math:sqrt math:tan")
		add(3, "fn:filter fn:for-each fn:function-lookup fn:round fn:serialize fn:unparsed-text fn:unparsed-text-available")
		add(3, "fn:unparsed-text-lines math:atan2 math:pow")
		add(4, "fn:analyze-string fn:fold-left fn:fold-right fn:for-each-pair fn:format-integer fn:format-number")
		add(6, "fn:format-date fn:format-dateTime fn:format-time")
	}
	if version >= transform.XPath31 {
		add(1, "fn:default-language")
		add(2, "array:flatten array:head array:join array:reverse array:size array:tail fn:parse-ietf-date")
		add(2, "fn:random-number-generator fn:transform map:keys map:size")
		add(3, "array:append array:filter array:for-each array:get array:remove fn:apply fn:collation-key")
		add(3, "fn:json-doc fn:json-to-xml fn:load-xquery-module fn:parse-json fn:xml-to-json map:contains map:entry")
		add(3, "map:find map:for-each map:get map:merge map:remove")
		add(4, "array:fold-left array:fold-right array:for-each-pair array:insert-before array:put array:sort array:subarray")
		add(4, "fn:contains-token fn:sort map:put")
	}
	cases := make(map[string]string, len(arities))
	for name, count := range arities {
		args := strings.TrimSuffix(strings.Repeat("(),", count), ",")
		cases[name+"("+args+")"] = errCodeXPST0017
	}
	return cases
}

func TestXPathPublishedFunctionArities(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for expression, want := range publishedFunctionArityCases(version) {
			t.Run(fmt.Sprintf("%d/%s", version, expression), func(t *testing.T) {
				publishedProofVector(t, want)
				_, err := e.CompileXPath(t.Context(), expression, transform.XPathOptions{Version: version})
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != want {
					t.Fatalf("published function arity: %v; want %s", err, want)
				}
			})
		}
	}
}

func mathFunctionContractCases() map[string]string {
	cases := map[string]string{
		`math:pi() instance of xs:double`:                     nameTrue,
		`math:pow(2,3) instance of xs:double`:                 nameTrue,
		`math:atan2(0e0,1e0) instance of xs:double`:           nameTrue,
		`math:pow('2',3)`:                                     errCodeXPTY0004,
		`math:pow(2,'3')`:                                     errCodeXPTY0004,
		`math:pow(2,())`:                                      errCodeXPTY0004,
		`math:pow((),())`:                                     errCodeXPTY0004,
		`math:atan2((),1)`:                                    errCodeXPTY0004,
		`math:atan2(1,())`:                                    errCodeXPTY0004,
		`math:atan2('0',1)`:                                   errCodeXPTY0004,
		`math:atan2(1,'0')`:                                   errCodeXPTY0004,
		`string(math:atan2(xs:double('NaN'),1))`:              "NaN",
		`string(math:atan2(1,xs:double('NaN')))`:              "NaN",
		`abs(math:atan2(1,-1) - 3*math:pi() div 4) lt 1e-15`:  nameTrue,
		`abs(math:atan2(-1,-1) + 3*math:pi() div 4) lt 1e-15`: nameTrue,
		`abs(math:atan2(xs:double('INF'),xs:double('INF')) - math:pi() div 4) lt 1e-15`:  nameTrue,
		`abs(math:atan2(xs:double('-INF'),xs:double('INF')) + math:pi() div 4) lt 1e-15`: nameTrue,
	}
	for name := range strings.FieldsSeq("exp exp10 log log10 sqrt sin cos tan asin acos atan") {
		call := "math:" + name
		cases[call+`(0e0) instance of xs:double`] = nameTrue
		cases[call+`('1')`] = errCodeXPTY0004
		cases[call+`((1,2))`] = errCodeXPTY0004
	}
	return cases
}

func TestXPathMathFunctionContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		for expression, want := range mathFunctionContractCases() {
			t.Run(fmt.Sprintf("%d/%s", version, expression), func(t *testing.T) {
				result, err := query(t, e, expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})
				if comparisonErrorCode(want) {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != want {
						t.Fatal(result, err, want)
					}
				} else if err != nil || text(t, result) != want {
					t.Fatal(result, err, want)
				}
			})
		}
	}
}

func basicNodeAccessorCases() map[string]string {
	return map[string]string{
		`namespace-uri-for-prefix('p',$d/*)`:                         namespaceP,
		`namespace-uri-for-prefix('xml',$d/*)`:                       "http://www.w3.org/XML/1998/namespace",
		`namespace-uri-for-prefix('',$d/*)`:                          "urn:default",
		`namespace-uri-for-prefix((),$d/*)`:                          "urn:default",
		`empty(namespace-uri-for-prefix('missing',$d/*))`:            nameTrue,
		`namespace-uri-for-prefix('p',())`:                           errCodeXPTY0004,
		`namespace-uri-for-prefix(('p','xml'),$d/*)`:                 errCodeXPTY0004,
		`namespace-uri-for-prefix('p',$d/*/*)`:                       errCodeXPTY0004,
		`string-join(element-with-id(('b','a','a'),$d)/@xml:id,',')`: "a,b",
		`string-join(element-with-id(' b  a a ',$d)/@xml:id,',')`:    "a,b",
		`count(element-with-id((),$d))`:                              "0",
		`count(element-with-id('missing',$d))`:                       "0",
		`count(element-with-id('a',$d/*/*[2]))`:                      "1",
		`element-with-id('a',())`:                                    errCodeXPTY0004,
		`element-with-id('a',($d,$d))`:                               errCodeXPTY0004,
		`element-with-id('a',1)`:                                     errCodeXPTY0004,
	}
}

func basicNodeAccessorSheet(version, expression string) string {
	return sheet(version, `<xsl:variable name="d">`+basicAccessorXML+`</xsl:variable><xsl:template name="start">`+valueOfExpression(expression)+`</xsl:template>`)
}

func TestXPathBasicNodeAccessorContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XSLTVersion{transform.XSLT20, transform.XSLT30} {
		for expression, want := range basicNodeAccessorCases() {
			t.Run(fmt.Sprintf("%d/%s", version, expression), func(t *testing.T) {
				sourceVersion := version20
				if version == transform.XSLT30 {
					sourceVersion = version30
				}
				program, err := e.CompileXSLT(t.Context(), []byte(basicNodeAccessorSheet(sourceVersion, expression)), transform.XSLTOptions{Version: version})
				var result *transform.Output
				if err == nil {
					result, err = program.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
				}
				if comparisonErrorCode(want) {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != want {
						t.Fatal(result, err, want)
					}
				} else if err != nil || string(result.Primary) != want {
					t.Fatal(result, err, want)
				}
			})
		}
	}
}

func sequenceConcatenationContractCases() map[string]string {
	return map[string]string{
		`deep-equal((1,(2,3)),(1,2,3))`: nameTrue,
		`deep-equal((1,(),2),(1,2))`:    nameTrue,
		`deep-equal((1,2),(2,1))`:       nameFalse,
		`deep-equal((1,1),(1))`:         nameFalse,
	}
}

func TestXPathSequenceConcatenationContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for expression, want := range sequenceConcatenationContractCases() {
			t.Run(fmt.Sprintf("%d/%s", version, expression), func(t *testing.T) {
				if got := text(t, evaluate(t, e, expression, version)); got != want {
					t.Fatal(got, want)
				}
			})
		}
	}
}

func TestXPathErrorCodeNamespaceContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for name, space := range map[string]string{"empty": "", "application": namespaceApplication, "standard": namespaceErrors} {
		for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
			t.Run(fmt.Sprintf("%d/%s", version, name), func(t *testing.T) {
				publishedProofVector(t, "Q{"+space+"}"+errCodeXPTY0004)
				expression := `error(QName('` + space + `','XPTY0004'))`
				_, err := query(t, e, expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.CodeName() != (transform.Name{Space: space, Local: errCodeXPTY0004}) {
					t.Fatal(expression, err)
				}
			})
		}
	}
}

// publishedProofVector records the fixture's literal reference value, rather
// than the implementation's observed output, for the executable proof ledger.
func publishedProofVector(t *testing.T, want string) {
	t.Helper()
	if os.Getenv("XMLSEC_PROOF_CAPTURE") != "1" {
		return
	}
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("P3_VECTOR " + string(raw))
}

func TestFormatNumberRetainsLargeExactValues(t *testing.T) {
	e := engine(t, transform.Config{})
	large := "1" + strings.Repeat("0", 400)
	for expression, want := range map[string]string{
		`format-number(xs:integer('` + large + `'), '0')`:  large,
		`format-number(xs:decimal('` + large + `'), '0')`:  large,
		`format-number(xs:integer('-` + large + `'), '0')`: "-" + large,
		`format-number(xs:decimal('` + large + `'), '0%')`: large + "00%",
		`format-number(xs:double('1e308'), '0%')`:          "Infinity%",
		`format-number(xs:double('-0'), '0.0')`:            "-0.0",
		`format-number(1 div 7, '0.0000')`:                 "0.1429",
	} {
		if got := text(t, evaluate(t, e, expression, transform.XPath31)); got != want {
			t.Fatalf("formatted value as %q; want %q", got, want)
		}
	}
	value := "0." + strings.Repeat("0", 1000) + "59"
	picture := "0." + strings.Repeat("0", 1001)
	want := "0." + strings.Repeat("0", 1000) + "6"
	expression := `format-number(xs:decimal('` + value + `'), '` + picture + `')`
	if got := text(t, evaluate(t, e, expression, transform.XPath31)); got != want {
		t.Fatalf("wide picture rounded to %q; want %q", got, want)
	}
}

func TestFormatNumberRejectsUnboundedPictureWork(t *testing.T) {
	e := engine(t, transform.Config{Limits: transform.Limits{MaxOutputBytes: 1024, MaxNodes: 1024}})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	// fn:round-half-to-even takes an arbitrary integer precision, and decides
	// that this already finite decimal is unchanged without exponentiation.
	value, err := query(t, e, `round-half-to-even(1 div 3, 9223372036854775806) eq (1 div 3)`, transform.XPath31).Evaluate(ctx, nil, transform.XPathContext{})
	if err != nil || text(t, value) != nameTrue {
		t.Fatal("huge precision changed the finite quotient", err)
	}
	// format-number's precision instead comes from a materialized picture.
	// Both a huge dynamic construction and an existing oversized binding must
	// hit the invocation budget before decimal powers can be allocated.
	for _, expression := range []string{
		`format-number(1 div 3, string-join((1 to 9223372036854775806) ! '0', ''))`,
		`format-number(1 div 3, $picture)`,
	} {
		program := query(t, e, expression, transform.XPath31)
		invocation := transform.XPathContext{}
		if strings.Contains(expression, "$picture") {
			invocation.Variables = transform.Bindings{
				{Local: "picture"}: transform.Values(transform.String("0." + strings.Repeat("0", 4096))),
			}
		}
		_, err := program.Evaluate(ctx, nil, invocation)
		if !errors.Is(err, transform.ErrLimit) {
			t.Fatalf("unbounded picture: %v; want resource limit", err)
		}
	}
}

func TestRegexCharacterClassGroupLookalikes(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for expression, want := range map[string]string{
			`matches('(', '[(?]')`:     nameTrue,
			`matches('?', '[(?]')`:     nameTrue,
			`matches('a', '[(?]')`:     nameFalse,
			`matches('(', '[(?-[?]]')`: nameTrue,
			`matches('?', '[(?-[?]]')`: nameFalse,
		} {
			if got := text(t, evaluate(t, e, expression, version)); got != want {
				t.Fatal(version, expression, got, want)
			}
		}
		for _, expression := range []string{`matches('a', '[a](?=b)')`, `matches('a', '\[(?=a)')`} {
			_, err := query(t, e, expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != "FORX0002" {
				t.Fatal("lookaround was accepted", version, expression, err)
			}
		}
	}
}

func TestUCAMalformedBindingSubstringBoundaries(t *testing.T) {
	engine, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}
	queries := make(map[string]*transform.XPath, 2)
	for _, fn := range []string{"substring-before", "substring-after"} {
		query, err := engine.CompileXPath(t.Context(), fn+"($s,$needle,$uri)", transform.XPathOptions{})
		if err != nil {
			t.Fatal(err)
		}
		queries[fn] = query
	}
	const base = "http://www.w3.org/2013/collation/UCA"
	profiles := []struct {
		name, uri string
		projected bool
	}{
		{"Default", base, false},
		{"Numeric", base + "?numeric=yes", false},
		{"ShiftedPrimary", base + "?strength=primary;alternate=shifted", true},
		{"BlankedPrimary", base + "?strength=primary;alternate=blanked", true},
		{"ShiftedIdentical", base + "?strength=identical;alternate=shifted", false},
	}
	cases := []struct{ name, source, needle, before, after, projectedBefore, projectedAfter string }{
		{"InvalidPrefix", "\xffa", "a", "\xff", "", "\xff", ""},
		{"InvalidMiddle", "L\xffaR", "a", "L\xff", "R", "L\xff", "R"},
		{"TruncatedPrefix", "\xe2\x82a", "a", "\xe2\x82", "", "\xe2\x82", ""},
		{"OverlongPrefix", "\xc0\xafaR", "a", "\xc0\xaf", "R", "\xc0\xaf", "R"},
		{"SurrogatePrefix", "\xed\xa0\x80a", "a", "\xed\xa0\x80", "", "\xed\xa0\x80", ""},
		{"InvalidMatch", "L\xffR", "\ufffd", "L", "R", "", "L\xffR"},
		{"InvalidMatchAtEnd", "a\xff", "\ufffd", "a", "", "", "a\xff"},
		{"InvalidSuffixPreserved", "La\xff", "a", "L", "\xff", "L", "\xff"},
		{"InvalidNeedleMiss", "aé", "\xff", "", "", "", "aé"},
		{"InvalidNeedleAndMatch", "L\xffR", "\xff", "", "", "", "L\xffR"},
		{"InvalidAlternateMatch", "-.L\xffR.-", "\ufffd", "-.L", "R.-", "", "-.L\xffR.-"},
		{"LiteralReplacementControl", "L\ufffdR", "\ufffd", "L", "R", "", "L\ufffdR"},
		{"ComposedControl", "😀éZ", "e\u0301", "😀", "Z", "😀", "Z"},
		{"DecomposedControl", "😀e\u0301Z", "é", "😀", "Z", "😀", "\u0301Z"},
		{"EmptyNeedleControl", "\xffa", "", "", "\xffa", "", "\xffa"},
		{"EmptySourceControl", "", "\xff", "", "", "", ""},
	}
	for _, profile := range profiles {
		for _, tc := range cases {
			for _, fn := range []string{"substring-before", "substring-after"} {
				t.Run(profile.name+"/"+tc.name+"/"+fn, func(t *testing.T) {
					// A panic is always a failed public evaluation, never an accepted legacy result.
					defer func() {
						if p := recover(); p != nil {
							t.Fatalf("Evaluate panicked: %v", p)
						}
					}()
					want := tc.before
					if profile.projected {
						want = tc.projectedBefore
					}
					if fn == "substring-after" {
						want = tc.after
						if profile.projected {
							want = tc.projectedAfter
						}
					}
					seq, err := queries[fn].Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{
						{Local: "s"}:      transform.Values(transform.String(tc.source)),
						{Local: "needle"}: transform.Values(transform.String(tc.needle)),
						{Local: "uri"}:    transform.Values(transform.String(profile.uri)),
					}})
					if err != nil {
						t.Fatalf("Evaluate: %v", err)
					}
					text, err := seq.Text()
					if err != nil {
						t.Fatal(err)
					} else if seq.Len() != 1 || text != want {
						t.Fatalf("got %q count%d error%v; want %q", text, seq.Len(), err, want)
					}
				})
			}
		}
	}
}

func TestUCAMalformedBindingInputAndErrorControls(t *testing.T) {
	engine, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}
	query, err := engine.CompileXPath(t.Context(), "$s", transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}
	options := transform.XPathContext{Variables: transform.Bindings{{Local: "s"}: transform.Values(transform.String("\xffa"))}}
	seq, err := query.Evaluate(t.Context(), nil, options)
	if err != nil {
		t.Fatal(err)
	}
	text, err := seq.Text()
	if err != nil {
		t.Fatal(err)
	} else if seq.Len() != 1 || text != "\xffa" {
		t.Fatalf("public binding changed bytes: %q count%d err%v", text, seq.Len(), err)
	}
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want error
	}{
		{"NilContext", nil, transform.ErrInput},
		{"Canceled", func() context.Context { ctx, cancel := context.WithCancel(context.Background()); cancel(); return ctx }(), context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value, err := query.Evaluate(tc.ctx, nil, options)
			if !errors.Is(err, tc.want) || value != (transform.Sequence{}) {
				t.Fatalf("got result %+v error%v; want no result/%v", value, err, tc.want)
			}
		})
	}
	limited, err := transform.NewEngine(transform.Config{Limits: transform.Limits{MaxOutputBytes: 256}})
	if err != nil {
		t.Fatal(err)
	}
	limitedQuery, err := limited.CompileXPath(t.Context(), "substring-after($s,'a','http://www.w3.org/2013/collation/UCA')", transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}
	value, err := limitedQuery.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "s"}: transform.Values(transform.String(strings.Repeat("\xff", 257)))}})
	if !errors.Is(err, transform.ErrLimit) || value != (transform.Sequence{}) {
		t.Fatalf("limit got result %+v error%v", value, err)
	}
}

func TestUCAMalformedBindingConcurrentQueryAndStylesheetReuse(t *testing.T) {
	t.Parallel()

	engine, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}
	query, err := engine.CompileXPath(t.Context(), "(substring-before($s,$needle,$uri),substring-after($s,$needle,$uri))", transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}
	style, err := engine.CompileXSLT(t.Context(), []byte(`<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0"><xsl:param name="s"/><xsl:param name="needle"/><xsl:param name="uri"/><xsl:template name="run"><xsl:sequence select="substring-before($s,$needle,$uri),substring-after($s,$needle,$uri)"/></xsl:template></xsl:stylesheet>`), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const base = "http://www.w3.org/2013/collation/UCA"
	cases := []struct{ source, needle, uri, before, after string }{
		{"\xffa", "a", base, "\xff", ""},
		{"L\xffR", "\ufffd", base, "L", "R"},
		{"\xffaR", "a", base + "?strength=primary;alternate=shifted", "\xff", "R"},
		{"L\xffR", "\xff", base + "?strength=primary;alternate=shifted", "", "L\xffR"},
	}
	for worker := range 8 {
		t.Run(strconv.Itoa(worker), func(t *testing.T) {
			t.Parallel()
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("concurrent public invocation panicked: %v", p)
				}
			}()
			for _, tc := range cases {
				bindings := transform.Bindings{
					{Local: "s"}:      transform.Values(transform.String(tc.source)),
					{Local: "needle"}: transform.Values(transform.String(tc.needle)),
					{Local: "uri"}:    transform.Values(transform.String(tc.uri)),
				}
				value, err := query.Evaluate(t.Context(), nil, transform.XPathContext{Variables: bindings})
				if err != nil {
					t.Fatal(err)
				}
				checkUCAMalformedSequencePair(t, value, tc.before, tc.after)
				result, err := style.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: "run"}, Parameters: bindings, ResultMode: transform.ResultRaw})
				if err != nil {
					t.Fatal(err)
				}
				checkUCAMalformedSequencePair(t, result.Primary(), tc.before, tc.after)
			}
		})
	}
}

func checkUCAMalformedSequencePair(t *testing.T, value transform.Sequence, before, after string) {
	t.Helper()
	if value.Len() != 2 {
		t.Fatalf("got count%d; want2", value.Len())
	}
	for i, want := range []string{before, after} {
		item, ok := value.At(i)
		if !ok {
			t.Fatal("missing pair item")
		}
		text, err := item.Text()
		if err != nil || text != want {
			t.Fatalf("pair item%d got%q err%v want%q", i, text, err, want)
		}
	}
}

func FuzzUCAMalformedBindingSubstrings(f *testing.F) {
	engine, err := transform.NewEngine(transform.Config{})
	if err != nil {
		f.Fatal(err)
	}
	query, err := engine.CompileXPath(context.Background(), "(substring-before($s,'a',$uri),substring-after($s,'a',$uri))", transform.XPathOptions{})
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{"", "a", "abc", "\xffa", "L\xffaR", "a\xff", "\xe2\x82a", "\xc0\xafa", "\xed\xa0\x80a", "😀éa", "ae\u0301", "\x00a"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 64 {
			t.Skip("bounded raw string representation")
		}
		for _, uri := range []string{
			"http://www.w3.org/2013/collation/UCA",
			"http://www.w3.org/2013/collation/UCA?numeric=yes",
			"http://www.w3.org/2013/collation/UCA?strength=primary;alternate=shifted",
		} {
			value, err := query.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{
				{Local: "s"}:   transform.Values(transform.String(source)),
				{Local: "uri"}: transform.Values(transform.String(uri)),
			}})
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			if value.Len() != 2 {
				t.Fatalf("got count%d; want2", value.Len())
			}
			for i := range 2 {
				item, ok := value.At(i)
				if !ok {
					t.Fatal("missing substring result")
				}
				text, err := item.Text()
				if err != nil || len(text) > len(source) {
					t.Fatalf("substring%d %q err%v exceeds raw input%q", i, text, err, source)
				}
				if i == 0 && !strings.HasPrefix(source, text) || i == 1 && !strings.HasSuffix(source, text) {
					t.Fatalf("substring%d %q is not original prefix/suffix of%q", i, text, source)
				}
			}
		}
	})
}

func TestUCACandidatePublicProfilesAndOriginalOffsets(t *testing.T) {
	engine, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}
	query, err := engine.CompileXPath(t.Context(), "(contains($s,$n,$uri),starts-with($s,$n,$uri),ends-with($s,$n,$uri),substring-before($s,$n,$uri),substring-after($s,$n,$uri))", transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const base = "http://www.w3.org/2013/collation/UCA"
	cases := []struct {
		name, source, needle, uri string
		contains, prefix, suffix  bool
		before, after             string
	}{
		{"EarlyASCII", "zaaaa", "z", base, true, true, false, "", "aaaa"},
		{"LateASCII", "aaaaz", "z", base, true, false, true, "aaaa", ""},
		{"MissASCII", "aaaa", "z", base, false, false, false, "", ""},
		{"Composed", "😀éZ", "e\u0301", base, true, false, false, "😀", "Z"},
		{"Decomposed", "😀e\u0301Z", "é", base, true, false, false, "😀", "Z"},
		{"NumericSplit", "100", "10", base + "?numeric=yes", false, false, false, "", ""},
		{"NonNumericSplit", "100", "10", base, true, true, false, "", "0"},
		{"NumericWhole", "x10y", "10", base + "?numeric=yes", true, false, false, "x", "y"},
		{"ProjectedBothEnds", "-.a.-", "a", base + "?strength=primary;alternate=shifted", true, true, true, "-.", ".-"},
		{"ProjectedOriginalOffsets", "-a é.-z", "e\u0301", base + "?strength=primary;alternate=shifted", true, false, false, "-a ", ".-z"},
		{"ProjectedIgnorable", "abc", "\u0301", base + "?strength=primary;alternate=shifted", true, true, true, "", "abc"},
		{"MalformedSource", "\xffa", "a", base, true, false, true, "\xff", ""},
		{"MalformedNeedle", "abc", "\xff", base, false, false, false, "", ""},
		{"MalformedProjectedNeedle", "abc", "\xff", base + "?strength=primary;alternate=shifted", true, true, true, "", "abc"},
		{"ValidReplacement", "\ufffda", "a", base, true, false, true, "\ufffd", ""},
		{"EmptyNeedle", "abc", "", base, true, true, true, "", "abc"},
		{"EmptySource", "", "a", base, false, false, false, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			value, err := query.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{
				{Local: "s"}:   transform.Values(transform.String(tc.source)),
				{Local: "n"}:   transform.Values(transform.String(tc.needle)),
				{Local: "uri"}: transform.Values(transform.String(tc.uri)),
			}})
			if err != nil {
				t.Fatal(err)
			}
			if value.Len() != 5 {
				t.Fatalf("got%d items; want5", value.Len())
			}
			wants := []string{strconv.FormatBool(tc.contains), strconv.FormatBool(tc.prefix), strconv.FormatBool(tc.suffix), tc.before, tc.after}
			for i, want := range wants {
				item, ok := value.At(i)
				if !ok {
					t.Fatal("missing string operation result")
				}
				text, err := item.Text()
				if err != nil || text != want {
					t.Fatalf("item%d got%q err%v; want%q", i, text, err, want)
				}
			}
		})
	}
}

func TestXPathComprehensiveSemantics(t *testing.T) {
	engine, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, source, want    string
		compileCode, evalCode string
	}{
		{name: "JSON placeholder escaped supplementary", source: `string-join(string-to-codepoints(parse-json('"\u0000\uDB80\uDC00"')) ! string(.),' ')`, want: "65533 983040"},
		{name: "JSON placeholder literal supplementary control", source: `string-join(string-to-codepoints(parse-json(concat('"\u0000',codepoints-to-string(983040),'"'))) ! string(.),' ')`, want: "65533 983040"},
		{name: "JSON escaped supplementary alone control", source: `string-join(string-to-codepoints(parse-json('"\uDB80\uDC00"')) ! string(.),' ')`, want: "983040"},
		{name: "JSON XML duplicates retain", source: `count(json-to-xml('{"a":1,"a":2}')/*/*)`, want: "2"},
		{name: "JSON XML duplicates usefirst control", source: `count(json-to-xml('{"a":1,"a":2}',map{'duplicates':'use-first'})/*/*)`, want: "1"},
		{name: "XML JSON invalid plus", source: `xml-to-json(parse-xml('<number xmlns="http://www.w3.org/2005/xpath-functions">+</number>'))`, evalCode: "FOJS0006"},
		{name: "XML JSON invalid dot", source: `xml-to-json(parse-xml('<number xmlns="http://www.w3.org/2005/xpath-functions">.</number>'))`, evalCode: "FOJS0006"},
		{name: "XML JSON valid plus integer control", source: `xml-to-json(parse-xml('<number xmlns="http://www.w3.org/2005/xpath-functions">+2</number>'))`, want: "2"},
		{name: "EQName function local name", source: `local-name-from-QName(function-name(Q{http://www.w3.org/2005/xpath-functions/math}sqrt#1))`, want: "sqrt"},
		{name: "EQName function namespace", source: `namespace-uri-from-QName(function-name(Q{http://www.w3.org/2005/xpath-functions/math}sqrt#1))`, want: "http://www.w3.org/2005/xpath-functions/math"},
		{name: "prefixed function name control", source: `local-name-from-QName(function-name(math:sqrt#1))`, want: "sqrt"},
		{name: "dynamic array conversion", source: `[10]([(),1])`, want: "10"},
		{name: "array get conversion control", source: `array:get([10],[(),1])`, want: "10"},
		{name: "dynamic map conversion", source: `map{1:'v'}([(),1])`, want: "v"},
		{name: "map get conversion control", source: `map:get(map{1:'v'},[(),1])`, want: "v"},
		{name: "arrow local whitespace", source: `1 => fn: string()`, compileCode: "XPST0003"},
		{name: "arrow local comment", source: `1 => fn:(:x:)string()`, compileCode: "XPST0003"},
		{name: "arrow joined control", source: `1 => fn:string()`, want: "1"},
		{name: "keyword element type", source: `parse-xml('<map/>')/* instance of element(map)`, want: "true"},
		{name: "function without return grammar", source: `1 instance of function()`, compileCode: "XPST0003"},
		{name: "function with return control", source: `1 instance of function() as item()*`, want: "false"},
		{name: "reverse path order", source: `string-join(reverse(parse-xml('<r><a id="1"/><a id="2"/></r>')/*/*)/@id,',')`, want: "1,2"},
		{name: "reverse sequence control", source: `string-join(reverse(parse-xml('<r><a id="1"/><a id="2"/></r>')/*/*/@id),',')`, want: "2,1"},
		{name: "UCA prefix compressed", source: `starts-with('é','é','http://www.w3.org/2013/collation/UCA')`, want: "true"},
		{name: "UCA suffix compressed", source: `ends-with('é','é','http://www.w3.org/2013/collation/UCA')`, want: "true"},
		{name: "UCA ignorable empty prefix", source: `starts-with('',codepoints-to-string(769),'http://www.w3.org/2013/collation/UCA?strength=primary;alternate=shifted')`, want: "true"},
		{name: "UCA ignorable empty suffix", source: `ends-with('',codepoints-to-string(769),'http://www.w3.org/2013/collation/UCA?strength=primary;alternate=shifted')`, want: "true"},
		{name: "UCA ignorable punctuation prefix", source: `starts-with('-.',codepoints-to-string(769),'http://www.w3.org/2013/collation/UCA?strength=primary;alternate=shifted')`, want: "true"},
		{name: "UCA ignorable punctuation suffix", source: `ends-with('-.',codepoints-to-string(769),'http://www.w3.org/2013/collation/UCA?strength=primary;alternate=shifted')`, want: "true"},
		{name: "UCA empty compare control", source: `compare('',codepoints-to-string(769),'http://www.w3.org/2013/collation/UCA?strength=primary;alternate=shifted')`, want: "0"},
		{name: "UCA empty mismatch control", source: `starts-with('','a','http://www.w3.org/2013/collation/UCA?strength=primary;alternate=shifted')`, want: "false"},
		{name: "UCA contains composed control", source: `contains('é','é','http://www.w3.org/2013/collation/UCA')`, want: "true"},
		{name: "mathematical double struck", source: `format-integer(12,'𝟘𝟘')`, want: "𝟙𝟚"},
		{name: "mathematical bold control", source: `format-integer(12,'𝟎𝟎')`, want: "𝟏𝟐"},
		{name: "roman huge integer", source: `format-integer(18446744073709551616,'I')`, want: "18446744073709551616"},
		{name: "roman small control", source: `format-integer(12,'I')`, want: "XII"},
		{name: "JSON escaped supplementary first", source: `string-join(string-to-codepoints(parse-json('"\uDB80\uDC00\u0000"')) ! string(.),' ')`, want: "983040 65533"},
		{name: "JSON placeholders consecutive", source: `string-join(string-to-codepoints(parse-json('"\u0000\uDB80\uDC00\u0001\uDB80\uDC01"')) ! string(.),' ')`, want: "65533 983040 65533 983041"},
		{name: "JSON escape option", source: `parse-json('"\u0000\uDB80\uDC00"',map{'escape':true()}) eq concat('\u0000',codepoints-to-string(983040))`, want: "true"},
		{name: "JSON fallback option", source: `string-join(string-to-codepoints(parse-json('"\u0000\uDB80\uDC00"',map{'fallback':function($s){'X'}})) ! string(.),' ')`, want: "88 983040"},
		{name: "JSON invalid short and valid pair", source: `string-length(parse-json('"\b\f\uD800\uDFFF\u0000"'))`, want: "4"},
		{name: "JSON invalid fallback raw case", source: `parse-json('"\b\f\uD80A\u0000"',map{'fallback':function($s){concat('[',$s,']')}})`, want: `[\b][\f][\uD80A][\u0000]`},
		{name: "JSON invalid short escape control", source: `parse-json('"\b\f\u0000"',map{'escape':true()})`, want: `\b\f\u0000`},
		{name: "JSON literal backslash control", source: `parse-json('"\\u0000"')`, want: `\u0000`},
		{name: "JSON replacement duplicate key reject", source: `parse-json('{"\u0000":1,"\u0001":2}',map{'duplicates':'reject'})`, evalCode: "FOJS0003"},
		{name: "JSON replacement duplicate key first", source: `map:size(parse-json('{"\u0000":1,"\u0001":2}'))`, want: "1"},
		{name: "JSON escaped distinct keys control", source: `map:size(parse-json('{"\u0000":1,"\u0001":2}',map{'escape':true()}))`, want: "2"},
		{name: "JSON invalid key control", source: `string-to-codepoints(map:keys(parse-json('{"\u0000":0}')))`, want: "65533"},
		{name: "JSON liberal invalid fallback control", source: `parse-json('"\u0000"',map{'liberal':true(),'fallback':function($s){'X'}})`, want: "X"},
		{name: "JSON XML placeholder", source: `string-join(string-to-codepoints(string(json-to-xml('"\u0000\uDB80\uDC00"')/*)) ! string(.),' ')`, want: "65533 983040"},
		{name: "XML JSON invalid exponent mantissa", source: `xml-to-json(parse-xml('<number xmlns="http://www.w3.org/2005/xpath-functions">e2</number>'))`, evalCode: "FOJS0006"},
		{name: "XML JSON valid leading point", source: `xml-to-json(parse-xml('<number xmlns="http://www.w3.org/2005/xpath-functions">.2</number>'))`, want: "0.2"},
		{name: "XML JSON valid trailing point", source: `xml-to-json(parse-xml('<number xmlns="http://www.w3.org/2005/xpath-functions">2.</number>'))`, want: "2"},
		{name: "partial array conversion", source: `let $f := [10](?) return $f([(),1])`, want: "10"},
		{name: "apply array conversion", source: `apply([10],[[(),1]])`, want: "10"},
		{name: "partial map conversion", source: `let $f := map{1:'v'}(?) return $f([(),1])`, want: "v"},
		{name: "apply map conversion", source: `apply(map{1:'v'},[[(),1]])`, want: "v"},
		{name: "array cardinality error", source: `[10]([1,2])`, evalCode: "XPTY0004"},
		{name: "array atomization error", source: `[10](map{})`, evalCode: "FOTY0013"},
		{name: "array type error", source: `[10]('1')`, evalCode: "XPTY0004"},
		{name: "array put bound error", source: `array:put([10],0,())`, evalCode: "FOAY0001"},
		{name: "array insert bound error", source: `array:insert-before([10],0,())`, evalCode: "FOAY0001"},
		{name: "array bound error", source: `[10](0)`, evalCode: "FOAY0001"},
		{name: "map cardinality error", source: `map{1:'v'}([1,2])`, evalCode: "XPTY0004"},
		{name: "keyword attribute type", source: `parse-xml('<r if="v"/>')/*/@* instance of attribute(if)`, want: "true"},
		{name: "prefixed keyword element type", source: `parse-xml('<p:map xmlns:p="urn:test"/>')/* instance of element(Q{urn:test}map)`, want: "true"},
		{name: "wrong kind name control", source: `parse-xml('<map/>')/* instance of element(other)`, want: "false"},
		{name: "sort path order", source: `string-join(sort(parse-xml('<r><a id="1"/><a id="2"/></r>')/*/*,(),function($x){-xs:integer($x/@id)})/@id,',')`, want: "1,2"},
		{name: "atomic path order control", source: `string-join(reverse(parse-xml('<r><a id="1"/><a id="2"/></r>')/*/*)/string(@id),',')`, want: "2,1"},
		{name: "UCA longer mismatch", source: `ends-with('é','xyz','http://www.w3.org/2013/collation/UCA')`, want: "false"},
		{name: "mathematical date digits", source: `format-date(xs:date('2000-01-12'),'[D𝟘𝟘]')`, want: "𝟙𝟚"},
		{name: "arabic decimal digits control", source: `format-integer(12,'٠٠')`, want: "١٢"},
		{name: "roman negative huge", source: `format-integer(-18446744073709551616,'i')`, want: "-18446744073709551616"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q, err := engine.CompileXPath(context.Background(), tc.source, transform.XPathOptions{Version: transform.XPath31})
			if tc.compileCode != "" {
				requireComprehensiveXPathCode(t, err, tc.compileCode)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			value, err := q.Evaluate(context.Background(), nil, transform.XPathContext{})
			if tc.evalCode != "" {
				requireComprehensiveXPathCode(t, err, tc.evalCode)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			text, err := value.Text()
			if err != nil {
				t.Fatal(err)
			}
			if text != tc.want {
				t.Errorf("got %q; want %q", text, tc.want)
			}
		})
	}
}

func TestXPathComprehensiveIntermediateBudgets(t *testing.T) {
	cases := []struct {
		name, source string
		limit        transform.Limits
		vars         transform.Bindings
	}{
		{name: "quantified every operations", source: `every $i in 1 to 5000 satisfies true()`, limit: transform.Limits{MaxOperations: 1000}},
		{name: "quantified some operations", source: `some $i in 1 to 5000 satisfies false()`, limit: transform.Limits{MaxOperations: 1000}},
		{name: "FLWOR empty return operations", source: `count(for $i in 1 to 5000 return ())`, limit: transform.Limits{MaxOperations: 1000}},
		{name: "FLWOR materialized return control", source: `count(for $i in 1 to 5000 return $i)`, limit: transform.Limits{MaxOperations: 1000}},
		{name: "array put intermediate item cap", source: `array:size(array:put([1,2,3,4,5,6],1,1 to 6))`, limit: transform.Limits{MaxNodes: 10}},
		{name: "array insert intermediate member cap", source: `array:size(array:insert-before(fold-left(1 to 10,[],function($a,$i){array:append($a,())}),1,()))`, limit: transform.Limits{MaxNodes: 10}},
		{name: "array insert intermediate item cap", source: `array:size(array:insert-before([1,2,3,4,5],1,1 to 6))`, limit: transform.Limits{MaxNodes: 10}},
		{name: "JSON string intermediate bytes", source: `count(for $i in 1 to 100 return string-length(parse-json('"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"')))`, limit: transform.Limits{MaxOutputBytes: 1024}},
		{name: "JSON escaped string intermediate bytes", source: `count(for $i in 1 to 100 return string-length(parse-json('"\u0000\u0001"',map{'escape':true()})))`, limit: transform.Limits{MaxOutputBytes: 1024}},
		{name: "JSON fallback string intermediate bytes", source: `count(for $i in 1 to 100 return string-length(parse-json('"\u0000"',map{'fallback':function($s){'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'}})))`, limit: transform.Limits{MaxOutputBytes: 1024}},
		{name: "format integer intermediate bytes", source: `count(for $i in 1 to 100 return string-length(format-integer($i,'00000000000000000000000000000000')))`, limit: transform.Limits{MaxOutputBytes: 1024}},
		{name: "format number intermediate bytes control", source: `count(for $i in 1 to 100 return string-length(format-number($i,'00000000000000000000000000000000')))`, limit: transform.Limits{MaxOutputBytes: 1024}},
		{name: "array append intermediate cap", source: `array:size(fold-left(1 to 10,[1],function($a,$i){array:append($a,())}))`, limit: transform.Limits{MaxNodes: 10}},
		{name: "array join intermediate cap control", source: `array:size(array:join(([1,2,3,4,5,6],[7,8,9,10,11])))`, limit: transform.Limits{MaxNodes: 10}},
		{name: "map constructor intermediate cap", source: `map:size(map{0:(),1:(),2:(),3:(),4:(),5:(),6:(),7:(),8:(),9:(),10:()})`, limit: transform.Limits{MaxNodes: 10}},
		{name: "map merge intermediate cap control", source: `map:size(map:merge((map{0:()},map{1:()},map{2:()},map{3:()},map{4:()},map{5:()},map{6:()},map{7:()},map{8:()},map{9:()},map{10:()})))`, limit: transform.Limits{MaxNodes: 10}},
		{name: "general duration constructor intermediate bytes", source: `count(xs:duration('PT0.` + strings.Repeat("123456789", 100) + `S'))`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "year month duration constructor cumulative bytes", source: `count(for $i in 1 to 300 return xs:yearMonthDuration('P1Y'))`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "day time sum intermediate bytes", source: `let $d:=xs:dayTimeDuration('PT0.123456789S') return count(for $i in 1 to 100 return sum(($d,$d)))`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "year month sum intermediate bytes", source: `let $d:=xs:yearMonthDuration('P1Y') return count(for $i in 1 to 300 return sum(($d,$d)))`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "year month average intermediate bytes", source: `let $d:=xs:yearMonthDuration('P1Y') return count(for $i in 1 to 300 return avg(($d,$d)))`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "day time average intermediate bytes", source: `let $d:=xs:dayTimeDuration('PT0.123456789S') return count(for $i in 1 to 100 return avg(($d,$d)))`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "date time timezone intermediate bytes", source: `let $d:=xs:dateTime('2000-01-01T00:00:00+01:00') return count(for $i in 1 to 200 return timezone-from-dateTime($d))`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "date timezone intermediate bytes", source: `let $d:=xs:date('2000-01-01+01:00') return count(for $i in 1 to 200 return timezone-from-date($d))`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "time timezone intermediate bytes", source: `let $d:=xs:time('00:00:00+01:00') return count(for $i in 1 to 200 return timezone-from-time($d))`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "implicit timezone intermediate bytes", source: `count(for $i in 1 to 200 return implicit-timezone())`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "day time addition intermediate bytes", source: `let $d:=xs:dayTimeDuration('PT0.123456789S') return count(for $i in 1 to 100 return $d+$d)`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "year month addition intermediate bytes", source: `let $d:=xs:yearMonthDuration('P1Y') return count(for $i in 1 to 300 return $d+$d)`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "duration multiply existing bytes control", source: `let $d:=xs:dayTimeDuration('PT0.123456789S') return count(for $i in 1 to 100 return $d*2)`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "duration divide existing bytes control", source: `let $d:=xs:dayTimeDuration('PT0.123456789S') return count(for $i in 1 to 100 return $d div 2)`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "duration constructor intermediate bytes", source: `count(xs:dayTimeDuration('PT0.` + strings.Repeat("123456789", 100) + `S'))`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "duration constructor full result control", source: `xs:dayTimeDuration('PT0.` + strings.Repeat("123456789", 100) + `S')`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "duration constructor cumulative bytes", source: `count(for $i in 1 to 100 return xs:dayTimeDuration('PT0.123456789S'))`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "big integer range construction bytes", source: `100000000000000000000 to 100000000000000000099`, limit: transform.Limits{MaxOutputBytes: 512}},
		{name: "map put intermediate cap", source: `map:size(fold-left(1 to 10,map{0:0},function($m,$i){map:put($m,$i,())}))`, limit: transform.Limits{MaxNodes: 10}},
		{name: "tokenize intermediate cap", source: `count(tokenize($s))`, limit: transform.Limits{MaxNodes: 10}, vars: transform.Bindings{{Local: "s"}: transform.Values(transform.String("a a a a a a a a a a a a a a a a a a a a"))}},
		{name: "regex tokenize intermediate cap", source: `count(tokenize($s,' '))`, limit: transform.Limits{MaxNodes: 10}, vars: transform.Bindings{{Local: "s"}: transform.Values(transform.String("a a a a a a a a a a a a a a a a a a a a"))}},
		{name: "RNG permute operations", source: `count(random-number-generator(1)?permute(1 to 2000))`, limit: transform.Limits{MaxOperations: 1000}},
		{name: "reverse operations control", source: `count(reverse(1 to 2000))`, limit: transform.Limits{MaxOperations: 1000}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, err := transform.NewEngine(transform.Config{Limits: tc.limit})
			if err != nil {
				t.Fatal(err)
			}
			q, err := e.CompileXPath(context.Background(), tc.source, transform.XPathOptions{})
			if err != nil {
				t.Fatal("compile", err)
			}
			got, err := q.Evaluate(context.Background(), nil, transform.XPathContext{Variables: tc.vars})
			if err == nil {
				text, _ := got.Text()
				t.Errorf("accepted oversized intermediate/work: %s", text)
			} else if !errors.Is(err, transform.ErrLimit) {
				t.Fatal("limit category lost", err)
			}
		})
	}
}

func TestXPathComprehensivePredicateCollation(t *testing.T) {
	e, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{`count(parse-xml('<r><a id="A"/></r>')/*/*[@id='a'])`, `count(parse-xml('<r><a id="A"/></r>')/*/*[string(@id)='a'])`, `count(parse-xml('<r><a id="A"/></r>')//*[@id='a'])`} {
		t.Run(source, func(t *testing.T) {
			q, err := e.CompileXPath(context.Background(), source, transform.XPathOptions{DefaultCollation: "http://www.w3.org/2005/xpath-functions/collation/html-ascii-case-insensitive"})
			if err != nil {
				t.Fatal(err)
			}
			got, err := q.Evaluate(context.Background(), nil, transform.XPathContext{})
			if err != nil {
				t.Fatal(err)
			}
			text, _ := got.Text()
			if text != "1" {
				t.Errorf("got %s, want 1", text)
			}
		})
	}
}

func requireComprehensiveXPathCode(t *testing.T, err error, code string) {
	t.Helper()
	var detail *transform.Error
	if !errors.As(err, &detail) || detail.Code != code {
		t.Fatalf("got %v; want %s", err, code)
	}
}

func TestXPathComprehensiveBudgetBoundaries(t *testing.T) {
	engine, err := transform.NewEngine(transform.Config{Limits: transform.Limits{MaxNodes: 10, MaxOperations: 1000}})
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{
		`array:size(fold-left(1 to 10,[],function($a,$i){array:append($a,())}))=10`,
		`array:size(array:put([1,2,3,4,5],1,1 to 6))=5`,
		`array:size(array:insert-before([1,2,3,4],1,1 to 6))=5`,
		`array:size(array:put(fold-left(1 to 10,[],function($a,$i){array:append($a,())}),1,()))=10`,
		`format-integer(12,'0000')='0012'`,
		`string-length(parse-json('"abcdefghij"'))=10`,
		`map:size(map{0:(),1:(),2:(),3:(),4:(),5:(),6:(),7:(),8:(),9:()})=10`,
		`map:size(fold-left(1 to 10,map:merge(for $i in 1 to 10 return map{$i:()}),function($m,$i){map:put($m,$i,())}))=10`,
		`count(tokenize('a a a a a a a a a a'))=10`,
		`count(tokenize('a a a a a a a a a a',' '))=10`,
		`count(random-number-generator(1)?permute(1 to 10))=10`,
		`every $i in 1 to 10 satisfies true()`,
		`not(some $i in 1 to 10 satisfies false())`,
		`count(for $i in 1 to 10 return ())=0`,
	} {
		t.Run(source, func(t *testing.T) {
			program, err := engine.CompileXPath(context.Background(), source, transform.XPathOptions{})
			if err != nil {
				t.Fatal(err)
			}
			value, err := program.Evaluate(context.Background(), nil, transform.XPathContext{})
			if err != nil {
				t.Fatal(err)
			}
			text, err := value.Text()
			if err != nil || text != "true" {
				t.Fatalf("got %q, %v", text, err)
			}
		})
	}
}

func TestXPathComprehensiveJSONCapacity(t *testing.T) {
	engine, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}
	program, err := engine.CompileXPath(context.Background(), `string-length(parse-json($s))`, transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var privateUse strings.Builder
	for r := rune(0xF0000); r <= 0xFFFFD; r++ {
		privateUse.WriteRune(r)
	}
	for _, tc := range []struct {
		name, input string
		want        int
	}{
		{"small replacement control", `"` + strings.Repeat(`\u0000`, 16) + `"`, 16},
		{"repeated invalid escape", `"` + strings.Repeat(`\u0000`, 65535) + `"`, 65535},
		{"all prior private use markers", `"` + privateUse.String() + `\u0000"`, 65535},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value, err := program.Evaluate(context.Background(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "s"}: transform.Values(transform.String(tc.input))}})
			if err != nil {
				t.Fatal(err)
			}
			text, err := value.Text()
			if err != nil || text != strconv.Itoa(tc.want) {
				t.Fatalf("got %q, %v; want %d", text, err, tc.want)
			}
		})
	}
	for _, liberal := range []bool{false, true} {
		t.Run("raw control liberal="+strconv.FormatBool(liberal), func(t *testing.T) {
			query, err := engine.CompileXPath(context.Background(), `parse-json($s,map{'liberal':$liberal})`, transform.XPathOptions{})
			if err != nil {
				t.Fatal(err)
			}
			_, err = query.Evaluate(context.Background(), nil, transform.XPathContext{Variables: transform.Bindings{
				{Local: "s"}:       transform.Values(transform.String("\"\x00\"")),
				{Local: "liberal"}: transform.Values(transform.Boolean(liberal)),
			}})
			requireComprehensiveXPathCode(t, err, "FOJS0001")
		})
	}
}

func TestXPathComprehensiveStringBudgetBoundaries(t *testing.T) {
	engine, err := transform.NewEngine(transform.Config{Limits: transform.Limits{MaxOutputBytes: 1024}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ source, want string }{
		{`count(100000000000000000000 to 100000000000000000002)`, "3"},
		{`count(1 to 2000)`, "2000"},
		{`string-length(parse-json('"` + strings.Repeat("a", 1000) + `"'))`, "1000"},
		{`string-length(parse-json('"\u0000"',map{'fallback':function($s){'` + strings.Repeat("a", 1000) + `'}}))`, "1000"},
		{`string-length(format-integer(12,'` + strings.Repeat("0", 500) + `'))`, "500"},
	} {
		t.Run(tc.want+tc.source[:min(24, len(tc.source))], func(t *testing.T) {
			program, err := engine.CompileXPath(context.Background(), tc.source, transform.XPathOptions{})
			if err != nil {
				t.Fatal(err)
			}
			value, err := program.Evaluate(context.Background(), nil, transform.XPathContext{})
			if err != nil {
				t.Fatal(err)
			}
			text, err := value.Text()
			if err != nil || text != tc.want {
				t.Fatalf("got %q,%v; want %q", text, err, tc.want)
			}
		})
	}
}

func TestXPathComprehensiveUCAIgnorable(t *testing.T) {
	engine, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"?strength=primary", "?strength=primary;alternate=shifted"} {
		uri := "http://www.w3.org/2013/collation/UCA" + suffix
		for _, tc := range []struct{ source, want string }{
			{`contains('',codepoints-to-string(769),'` + uri + `')`, "true"},
			{`contains('abc',codepoints-to-string(769),'` + uri + `')`, "true"},
			{`starts-with('abc',codepoints-to-string(769),'` + uri + `')`, "true"},
			{`ends-with('abc',codepoints-to-string(769),'` + uri + `')`, "true"},
			{`substring-before('abc',codepoints-to-string(769),'` + uri + `')`, ""},
			{`substring-after('abc',codepoints-to-string(769),'` + uri + `')`, "abc"},
			{`substring-after('-.',codepoints-to-string(769),'` + uri + `')`, "-."},
			{`compare('',codepoints-to-string(769),'` + uri + `')`, "0"},
			{`contains('abc',codepoints-to-string(769),'http://www.w3.org/2005/xpath-functions/collation/codepoint')`, "false"},
			{`contains('abc',codepoints-to-string(769),'http://www.w3.org/2013/collation/UCA?strength=tertiary')`, "false"},
		} {
			t.Run(tc.source, func(t *testing.T) {
				query, err := engine.CompileXPath(context.Background(), tc.source, transform.XPathOptions{})
				if err != nil {
					t.Fatal(err)
				}
				value, err := query.Evaluate(context.Background(), nil, transform.XPathContext{})
				if err != nil {
					t.Fatal(err)
				}
				text, err := value.Text()
				if err != nil || text != tc.want {
					t.Fatalf("got %q,%v; want %q", text, err, tc.want)
				}
			})
		}
	}
}

func TestXPathComprehensiveDurationConstructorBoundaries(t *testing.T) {
	engine, err := transform.NewEngine(transform.Config{Limits: transform.Limits{MaxOutputBytes: 512}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, source, want string }{
		{"canonical short despite long input", `string(xs:dayTimeDuration('PT0.` + strings.Repeat("0", 900) + `S'))`, "PT0S"},
		{"exact day time fraction", `string(xs:dayTimeDuration('PT0.1234567890123456789S'))`, "PT0.1234567890123456789S"},
		{"day time exact addition", `let $d:=xs:dayTimeDuration('PT0.123456789S') return string($d+$d)`, "PT0.246913578S"},
		{"year month addition", `let $d:=xs:yearMonthDuration('P1Y') return string($d+$d)`, "P2Y"},
		{"duration ratio numeric type", `(xs:dayTimeDuration('PT1S') div xs:dayTimeDuration('PT2S')) instance of xs:decimal`, "true"},
		{"duration result type", `(xs:dayTimeDuration('PT1S')+xs:dayTimeDuration('PT2S')) instance of xs:dayTimeDuration`, "true"},
		{"date result type", `(xs:date('2000-01-01')+xs:dayTimeDuration('P1D')) instance of xs:date`, "true"},
		{"day time exact sum", `string(sum((xs:dayTimeDuration('PT0.123456789S'),xs:dayTimeDuration('PT0.123456789S'))))`, "PT0.246913578S"},
		{"day time exact average", `string(avg((xs:dayTimeDuration('PT0.123456789S'),xs:dayTimeDuration('PT0.123456789S'))))`, "PT0.123456789S"},
		{"year month sum", `string(sum((xs:yearMonthDuration('P1Y'),xs:yearMonthDuration('P2Y'))))`, "P3Y"},
		{"year month average", `string(avg((xs:yearMonthDuration('P1Y'),xs:yearMonthDuration('P2Y'))))`, "P1Y6M"},
		{"negative date time timezone", `string(timezone-from-dateTime(xs:dateTime('2000-01-01T00:00:00-03:30')))`, "-PT3H30M"},
		{"negative date timezone", `string(timezone-from-date(xs:date('2000-01-01-03:30')))`, "-PT3H30M"},
		{"negative time timezone", `string(timezone-from-time(xs:time('00:00:00-03:30')))`, "-PT3H30M"},
		{"absent timezone", `count(timezone-from-dateTime(xs:dateTime('2000-01-01T00:00:00')))`, "0"},
		{"empty timezone argument", `count(timezone-from-dateTime(()))`, "0"},
		{"implicit timezone default", `string(implicit-timezone())`, "PT0S"},
		{"year month canonical", `string(xs:yearMonthDuration('P12M'))`, "P1Y"},
		{"general duration fraction", `string(xs:duration('P1Y2MT0.1234567890123456789S'))`, "P1Y2MT0.1234567890123456789S"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query, err := engine.CompileXPath(context.Background(), tc.source, transform.XPathOptions{})
			if err != nil {
				t.Fatal(err)
			}
			value, err := query.Evaluate(context.Background(), nil, transform.XPathContext{})
			if err != nil {
				t.Fatal(err)
			}
			text, err := value.Text()
			if err != nil || text != tc.want {
				t.Fatalf("got %q,%v; want %q", text, err, tc.want)
			}
		})
	}
}

func TestXPathComprehensiveReuseContext(t *testing.T) {
	for _, tc := range []struct{ name, scope, sortAttr, sortKey, extraSort, want string }{
		{"local sort static collation", "", `default-collation="http://www.w3.org/2005/xpath-functions/collation/html-ascii-case-insensitive"`, `if ('A'='a') then xs:integer(@n) else -xs:integer(@n)`, "", "12"},
		{"parent collation control", `default-collation="http://www.w3.org/2005/xpath-functions/collation/html-ascii-case-insensitive"`, "", `if ('A'='a') then xs:integer(@n) else -xs:integer(@n)`, "", "12"},
		{"codepoint control", "", "", `if ('A'='a') then xs:integer(@n) else -xs:integer(@n)`, "", "21"},
		{"explicit codepoint override", `default-collation="http://www.w3.org/2005/xpath-functions/collation/html-ascii-case-insensitive"`, `default-collation="http://www.w3.org/2005/xpath-functions/collation/codepoint"`, `if ('A'='a') then xs:integer(@n) else -xs:integer(@n)`, "", "21"},
		{"restore base between sort keys", "", `default-collation="http://www.w3.org/2005/xpath-functions/collation/html-ascii-case-insensitive"`, `if ('A'='a') then 0 else 0`, `<xsl:sort select="if ('A'='a') then xs:integer(@n) else -xs:integer(@n)" data-type="number"/>`, "21"},
		{"pinned time control", "", "", `if (year-from-date(current-date())=2000) then xs:integer(@n) else -xs:integer(@n)`, "", "12"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			engine, err := transform.NewEngine(transform.Config{})
			if err != nil {
				t.Fatal(err)
			}
			source := `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:xs="http://www.w3.org/2001/XMLSchema" version="3.0" ` + tc.scope + `><xsl:output method="text"/><xsl:template match="/"><xsl:for-each select="r/a"><xsl:sort ` + tc.sortAttr + ` select="` + tc.sortKey + `" data-type="number"/>` + tc.extraSort + `<xsl:value-of select="@n"/></xsl:for-each></xsl:template></xsl:stylesheet>`
			sheet, err := engine.CompileXSLT(context.Background(), []byte(source), transform.XSLTOptions{})
			if err != nil {
				t.Fatal(err)
			}
			doc, err := engine.Parse(context.Background(), []byte(`<r><a n="2"/><a n="1"/></r>`))
			if err != nil {
				t.Fatal(err)
			}
			result, err := sheet.Transform(context.Background(), doc, transform.XSLTContext{Context: transform.DynamicContext{CurrentTime: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)}})
			if err != nil {
				t.Fatal(err)
			}
			if string(result.Primary) != tc.want {
				t.Fatalf("got %q; want %q", result.Primary, tc.want)
			}
		})
	}
}

func TestXPathISOWeekWithinMonthCalendarDates(t *testing.T) {
	e, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, source, place string
		want                int
	}{
		{"March3_NY", "2025-03-03T12:00:00-05:00", "America/New_York", 1},
		{"March10_NY", "2025-03-10T12:00:00-04:00", "America/New_York", 2},
		{"March17_NY", "2025-03-17T12:00:00-04:00", "America/New_York", 3},
		{"March3_UTC", "2025-03-03T12:00:00-05:00", "UTC", 1},
		{"March10_UTC", "2025-03-10T12:00:00-04:00", "UTC", 2},
		{"March17_UTC", "2025-03-17T12:00:00-04:00", "UTC", 3},
		{"March3_Fixed", "2025-03-03T12:00:00-05:00", "Etc/GMT+4", 1},
		{"March10_Fixed", "2025-03-10T12:00:00-04:00", "Etc/GMT+4", 2},
		{"March17_Fixed", "2025-03-17T12:00:00-04:00", "Etc/GMT+4", 3},
		{"FallOctober27", "2025-10-27T12:00:00-04:00", "America/New_York", 5},
		{"FallNovember3", "2025-11-03T12:00:00-05:00", "America/New_York", 1},
		{"FallNovember10", "2025-11-10T12:00:00-05:00", "America/New_York", 2},
		{"December30", "2024-12-30T12:00:00-05:00", "America/New_York", 1},
		{"January1", "2025-01-01T12:00:00-05:00", "America/New_York", 1},
		{"W3CJanuary29", "2013-01-29T12:00:00-05:00", "America/New_York", 5},
		{"W3CFebruary1", "2013-02-01T12:00:00-05:00", "America/New_York", 5},
		{"LeapFebruary29", "2024-02-29T12:00:00-05:00", "America/New_York", 5},
		{"AfterLeapMarch1", "2024-03-01T12:00:00-05:00", "America/New_York", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := time.LoadLocation(tc.place); err != nil {
				t.Fatal(err)
			}
			expression := `format-dateTime(xs:dateTime('` + tc.source + `'),'[w]','en','ISO','` + tc.place + `')`
			query, err := e.CompileXPath(t.Context(), expression, transform.XPathOptions{})
			if err != nil {
				t.Fatal(err)
			}
			result, err := query.Evaluate(t.Context(), nil, transform.XPathContext{})
			if err != nil {
				t.Fatal(err)
			}
			text, err := result.Text()
			if err != nil {
				t.Fatal(err)
			} else if result.Len() != 1 || text != strconv.Itoa(tc.want) {
				t.Fatalf("got %q (length %d), %v; want %d", text, result.Len(), err, tc.want)
			}
		})
	}
}

func TestXPathNameTestsEmptyNamespace(t *testing.T) {
	e, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}
	d, err := e.Parse(t.Context(), []byte(`<r xmlns:p="urn:other"><n>plain</n><p:n>namespaced</p:n></r>`))
	if err != nil {
		t.Fatal(err)
	}
	for _, defaultNS := range []string{"", "urn:other"} {
		bare := "plain"
		if defaultNS != "" {
			bare = "namespaced"
		}
		for _, tc := range []struct{ name, source, want string }{
			{"explicit empty exact", `string-join(/*/Q{}n/string(), ',')`, "plain"},
			{"explicit empty wildcard", `count(/*/Q{}*)`, "1"},
			{"nonempty exact control", `string-join(/*/Q{urn:other}n/string(), ',')`, "namespaced"},
			{"nonempty wildcard control", `count(/*/Q{urn:other}*)`, "1"},
			{"missing namespace control", `count(/*/Q{urn:missing}*)`, "0"},
			{"bare namespace control", `string-join(/*/n/string(), ',')`, bare},
			{"universal wildcard control", `count(/*/*)`, "2"},
		} {
			t.Run(fmt.Sprintf("default=%s/%s", defaultNS, tc.name), func(t *testing.T) {
				q, err := e.CompileXPath(t.Context(), tc.source, transform.XPathOptions{Version: transform.XPath31, Namespaces: map[string]string{"": defaultNS}})
				if err != nil {
					t.Fatal(err)
				}
				got, err := q.Evaluate(t.Context(), d, transform.XPathContext{})
				if err != nil {
					t.Fatal(err)
				}
				s, err := got.Text()
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("source=%q defaultNS=%q actual=%q expected=%q", tc.source, defaultNS, s, tc.want)
				if s != tc.want {
					t.Errorf("actual %q; expected %q", s, tc.want)
				}
			})
		}
	}
}

func TestXPathKindTestGrammar(t *testing.T) {
	e, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, tc := range []struct{ source, code string }{
			{`element(,xs:untyped)`, "XPST0003"},
			{`element(n,)`, "XPST0003"},
			{`element(*,)`, "XPST0003"},
			{`attribute(,xs:untypedAtomic)`, "XPST0003"},
			{`attribute(a,)`, "XPST0003"},
			{`attribute(*,)`, "XPST0003"},
			{`document-node(element(n,))`, "XPST0003"},
			{`() instance of element(n,)`, "XPST0003"},
			{`element(n,,xs:untyped)`, "XPST0003"},
			{`element()`, ""},
			{`element(n)`, ""},
			{`element(*)`, ""},
			{`element(*,xs:untyped)`, ""},
			{`attribute()`, ""},
			{`attribute(a)`, ""},
			{`attribute(*)`, ""},
			{`attribute(*,xs:untypedAtomic)`, ""},
			{`document-node(element(n))`, ""},
			{`() instance of element(n)`, ""},
		} {
			t.Run(fmt.Sprintf("%d/%s", version, tc.source), func(t *testing.T) {
				q, err := e.CompileXPath(t.Context(), tc.source, transform.XPathOptions{Version: version})
				gotCode := ""
				if detail, ok := errors.AsType[*transform.Error](err); ok {
					gotCode = detail.Code
				}
				t.Logf("source=%q actualError=%v actualCode=%q expectedCode=%q queryNil=%t", tc.source, err, gotCode, tc.code, q == nil)
				if tc.code == "" {
					if err != nil || q == nil {
						t.Errorf("valid control rejected: query=%v error=%v", q, err)
					}
				} else if err == nil || gotCode != tc.code || q != nil {
					t.Errorf("actual queryNil=%t/code=%q/error=%v; expected nil query/%s", q == nil, gotCode, err, tc.code)
				}
			})
		}
	}
}

func TestXSLTNameTestsEmptyNamespace(t *testing.T) {
	e, err := transform.NewEngine(transform.Config{})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := e.Parse(t.Context(), []byte(`<r xmlns:p="urn:other"><n>plain</n><p:n>namespaced</p:n></r>`))
	if err != nil {
		t.Fatal(err)
	}
	for _, padding := range []int{0, 16} {
		var extra strings.Builder
		for i := range padding {
			fmt.Fprintf(&extra, `<xsl:template match="Q{urn:unused}n%d">unused</xsl:template>`, i)
		}
		for _, tc := range []struct{ name, decl, body, want string }{
			{"explicit empty exact", `<xsl:template match="*">wild|</xsl:template><xsl:template match="Q{urn:other}n">other|</xsl:template><xsl:template match="Q{}n">empty|</xsl:template>`, `<xsl:apply-templates select="/*/*"/>`, "empty|other|"},
			{"explicit empty wildcard", `<xsl:template match="*">wild|</xsl:template><xsl:template match="Q{}*">empty|</xsl:template>`, `<xsl:apply-templates select="/*/*"/>`, "empty|wild|"},
			{"wildcard default priority", `<xsl:template match="Q{}*">empty|</xsl:template><xsl:template match="*">wild|</xsl:template>`, `<xsl:apply-templates select="/*/*"/>`, "empty|wild|"},
			{"key namespace", `<xsl:key name="k" match="Q{}n" use="string(.)"/>`, `<xsl:value-of select="count(key('k','plain'))"/><xsl:text>|</xsl:text><xsl:value-of select="count(key('k','namespaced'))"/>`, "1|0"},
			{"nonempty exact control", `<xsl:template match="*">wild|</xsl:template><xsl:template match="Q{urn:other}n">other|</xsl:template>`, `<xsl:apply-templates select="/*/*"/>`, "wild|other|"},
			{"universal wildcard control", `<xsl:template match="*">wild|</xsl:template>`, `<xsl:apply-templates select="/*/*"/>`, "wild|wild|"},
		} {
			t.Run(fmt.Sprintf("padding%d/%s", padding, tc.name), func(t *testing.T) {
				style := `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xpath-default-namespace="urn:other"><xsl:output method="text"/>` + extra.String() + tc.decl + `<xsl:template match="/">` + tc.body + `</xsl:template></xsl:stylesheet>`
				s, err := e.CompileXSLT(t.Context(), []byte(style), transform.XSLTOptions{})
				if err != nil {
					t.Fatal(err)
				}
				out, err := s.Transform(t.Context(), doc, transform.XSLTContext{})
				if err != nil || out == nil {
					t.Fatalf("output=%v error=%v", out, err)
				}
				t.Logf("actual=%q expected=%q", out.Primary, tc.want)
				if string(out.Primary) != tc.want {
					t.Errorf("actual %q; expected %q", out.Primary, tc.want)
				}
			})
		}
	}
}

func TestXPathAnalyzeStaticContext(t *testing.T) {
	t.Parallel()

	name := transform.Name{Space: namespaceApplication, Local: "inspect"}
	calls := 0
	e := engine(t, transform.Config{Functions: []transform.Function{{
		Name: name,
		Call: func(context.Context, []transform.Sequence) (transform.Sequence, error) {
			calls++
			return transform.Sequence{}, nil
		},
	}}})
	expression, err := e.CompileXPath(t.Context(), `(count(/r/item[child::ready]), fn:count#1, $task(.), app:inspect())`, transform.XPathOptions{
		Namespaces: map[string]string{"app": name.Space},
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := expression.Analyze(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	want := []transform.FunctionReference{
		{Name: transform.Name{Space: namespaceFunctions, Local: "count"}, Arity: 1},
		{Name: name, Arity: 0},
	}
	if !slices.Equal(got.Functions, want) || !got.ContextItem || !got.DynamicCalls || !got.NonMotionlessPredicates || got.DownwardSelections != 2 {
		t.Errorf("Analyze = %+v; want functions %+v, applied focus, dynamic call, non-motionless predicate and two downward selections", got, want)
	}
	if version := expression.Version(); version != transform.XPath31 || calls != 0 {
		t.Errorf("compiled version = %d, callback calls = %d; want XPath 3.1 and no calls", version, calls)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := expression.Analyze(ctx); !errors.Is(err, context.Canceled) || len(result.Functions) != 0 {
		t.Errorf("canceled Analyze = %+v, %v; want empty result and context.Canceled", result, err)
	}
	var absent *transform.XPath
	if _, err := absent.Analyze(t.Context()); !errors.Is(err, transform.ErrInput) || absent.Version() != 0 {
		t.Errorf("nil XPath accepted by Analyze or Version: %v", err)
	}
}

func TestXPathAnalyzeExecutionBudget(t *testing.T) {
	t.Parallel()

	e := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 1}})
	expression := query(t, e, `(true(), false())`, transform.XPath31)
	got, err := expression.Analyze(t.Context())
	if !errors.Is(err, transform.ErrLimit) || len(got.Functions) != 0 {
		t.Fatalf("budget-limited Analyze = %+v, %v; want an empty result and ErrLimit", got, err)
	}
}
