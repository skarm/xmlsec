package transform_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"unicode/utf16"

	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/resource"
	"github.com/skarm/xmlsec/transform"
)

const (
	textLatinMediaType = "text/plain; charset=iso-8859-1"
	textUTF8Encoding   = "utf-8"
	textEncodingError  = "FOUT1190"
)

type collectionResolverFixture struct {
	collection func(context.Context, string) (transform.Sequence, error)
	uris       func(context.Context, string) ([]string, error)
}

func (f collectionResolverFixture) ResolveCollection(ctx context.Context, uri string) (transform.Sequence, error) {
	return f.collection(ctx, uri)
}

func (f collectionResolverFixture) ResolveURICollection(ctx context.Context, uri string) ([]string, error) {
	if f.uris == nil {
		return nil, transform.ErrResource
	}

	return f.uris(ctx, uri)
}

func TestPackageExposureContracts(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range []struct {
		body string
		code string
	}{
		{`<xsl:variable name="v"/><xsl:expose component="variable" names="missing" visibility="public"/>`, errCodeXTSE3020},
		{`<xsl:param name="p"/><xsl:expose component="variable" names="p" visibility="private"/>`, errCodeXTSE3020},
		{`<xsl:template name="h"/><xsl:expose component="*" names="h" visibility="public"/>`, "XTSE3022"},
		{`<xsl:template name="h"/><xsl:expose component="template" names="h" visibility="hidden"/>`, errCodeXTSE0020},
		{`<xsl:template name="h"/><xsl:expose component="template" names="h#0" visibility="public"/>`, errCodeXTSE3020},
		{`<xsl:template name="h"/><xsl:expose component="template" names="h#-1" visibility="public"/>`, errCodeXTSE0020},
		{`<xsl:template name="h"/><xsl:expose component="*" names="h#0" visibility="public"/>`, "XTSE3022"},
		{`<xsl:function name="p:f"/><xsl:expose component="function" names="p:f#bad" visibility="public"/>`, errCodeXTSE0020},
		{`<xsl:function name="p:f"/><xsl:expose component="function" names="p:f#-1" visibility="public"/>`, errCodeXTSE0020},
		{`<xsl:expose component="template" names="foo:*" visibility="public"/>`, errCodeXTSE0020},
		{`<xsl:expose component="template" names="foo:h" visibility="public"/>`, errCodeXTSE0280},
		{`<xsl:expose component="template" names="Q{{urn:bad}h" visibility="public"/>`, errCodeXTSE0020},
		{`<xsl:expose component="template" names="  " visibility="public"/>`, errCodeXTSE0020},
		{`<xsl:expose component="template" names="h&#160;other" visibility="public"/>`, errCodeXTSE0020},
		{`<xsl:mode/><xsl:expose component="mode" names="#unnamed" visibility="public"/>`, errCodeXTSE0020},
		{`<xsl:template name="h" visibility="public"/><xsl:expose component="template" names="h" visibility="abstract"/>`, "XTSE3010"},
		{`<xsl:template name="h"/><xsl:expose component="template" names="h" visibility="abstract"/>`, "XTSE3025"},
	} {
		_, err := e.CompileXSLT(t.Context(), []byte(packageSheet("", test.body)), transform.XSLTOptions{})

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != test.code {
			t.Fatal(test.body, err, test.code)
		}
	}

	for _, body := range []string{
		`<xsl:template name="p:h">ok</xsl:template><xsl:expose component="template" names="p:h" visibility="public"/><xsl:expose component="*" names="*" visibility="private"/>`,
		`<xsl:template name="p:h">ok</xsl:template><xsl:expose component="template" names="p:*" visibility="public"/><xsl:expose component="*" names="*" visibility="private"/>`,
		`<xsl:template name="p:h" visibility="public">ok</xsl:template><xsl:expose component="template" names="*" visibility="private"/>`,
		`<xsl:template name="p:h">ok</xsl:template><xsl:expose component="template" names="p:h" visibility="private"/><xsl:expose component="template" names="p:h" visibility="public"/>`,
		`<xsl:template name="p:h">ok</xsl:template><xsl:expose component="template" names="*" visibility="private"/><xsl:expose component="template" names="p:h" visibility="public"/>`,
	} {
		result, err := stylesheet(t, e, packageSheet("", body)).CallTemplate(t.Context(), nil, transform.Name{Space: "urn:components", Local: "h"}, transform.XSLTContext{})
		if err != nil || text(t, result.Primary()) != "ok" {
			t.Fatal(body, result, err)
		}
	}

	for _, pattern := range []string{"p:f", "p:f#00", "Q{urn:components}f#0", "Q{urn:components}*"} {
		compiled := stylesheet(t, e, packageSheet("", `<xsl:function name="p:f"><xsl:sequence select="42"/></xsl:function><xsl:expose component="function" names="`+pattern+`" visibility="public"/>`))

		result, err := compiled.CallFunction(t.Context(), nil, transform.Name{Space: "urn:components", Local: "f"}, nil, transform.XSLTContext{})
		if err != nil || text(t, result.Primary()) != "42" {
			t.Fatal(pattern, result, err)
		}
	}

	for _, body := range []string{
		`<xsl:import-schema namespace="urn:unused" use-when="false()"/><xsl:template name="start" visibility="public">ok</xsl:template>`,
		`<xsl:template name="start" visibility="public">ok</xsl:template><xsl:expose use-when="false()" component="template" names="missing" visibility="public"/>`,
	} {
		for _, nested := range []bool{false, true} {
			got, err := resourceStylesheetResult(t, e, packageSheet("", body), nested)
			if err != nil || got != "ok" {
				t.Fatal(body, nested, got, err)
			}
		}
	}

	compiled := stylesheet(t, e, packageSheet("", `<xsl:template name="Q{urn:components#fragment}h">ok</xsl:template><xsl:expose component="template" names="Q{urn:components#fragment}*" visibility="public"/>`))

	result, err := compiled.CallTemplate(t.Context(), nil, transform.Name{Space: "urn:components#fragment", Local: "h"}, transform.XSLTContext{})
	if err != nil || text(t, result.Primary()) != "ok" {
		t.Fatal(result, err)
	}
}

func TestPackageRootShadowAttributes(t *testing.T) {
	e := engine(t, transform.Config{})

	for _, test := range []struct {
		attributes string
		version    string
		code       string
	}{
		{`_xmlns="urn:injected"`, "", errCodeXTSE0090},
		{`__version="3.0"`, "", errCodeXTSE0090},
		{`_="3.0"`, "", errCodeXTSE0090},
		{"", "", ""},
		{`package-version="2.0-valid"`, "", ""},
		{`package-version="invalid" _package-version="2.0-valid"`, "", ""},
		{`_version="3.0"`, invalidValue, ""},
		{`default-collation="urn:unavailable" _default-collation="http://www.w3.org/2005/xpath-functions/collation/codepoint"`, "", ""},
		{emptyPackageVersionAttribute, "", errCodeXTSE0020},
		{`package-version="1..0"`, "", errCodeXTSE0020},
		{`package-version="1-"`, "", errCodeXTSE0020},
		{`package-version="1" _package-version=""`, "", errCodeXTSE0020},
		{`package-version="1" _package-version="{1 div 0}"`, "", errCodeFOAR0001},
	} {
		source := packageSheet(test.attributes, `<xsl:template name="start" visibility="public">ok</xsl:template>`)
		if test.version != "" {
			source = strings.Replace(source, `version="3.0"`, `version="`+test.version+`"`, 1)
		}

		for _, nested := range []bool{false, true} {
			got, err := resourceStylesheetResult(t, e, source, nested)
			if test.code == "" {
				if err != nil || got != "ok" {
					t.Fatal(test.attributes, nested, got, err)
				}

				continue
			}

			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != test.code {
				t.Fatal(test.attributes, nested, err, test.code)
			}
		}
	}

	source := packageSheet(`package-version="invalid" _package-version="2"`, `<xsl:template name="start" visibility="public"><xsl:value-of select="document('')/*/@package-version"/></xsl:template>`)
	for _, nested := range []bool{false, true} {
		got, err := resourceStylesheetResult(t, e, source, nested)
		if err != nil || got != invalidValue {
			t.Fatal("shadow processing changed source document", nested, got, err)
		}
	}

	for _, attributes := range []string{emptyPackageVersionAttribute, `_package-version="1"`} {
		source := strings.ReplaceAll(packageSheet(attributes, `<xsl:template name="start" visibility="public">ok</xsl:template>`), "xsl:package", "xsl:stylesheet")
		_, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{})

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != errCodeXTSE0090 {
			t.Fatal(attributes, err)
		}
	}
}

func TestResolvedPackageShadowIdentity(t *testing.T) {
	for _, version := range []string{"2", "1"} {
		resolver := engine(t, transform.Config{PackageResolver: transform.PackageResolverFunc(func(ctx context.Context, _, _ string) (transform.PackageResource, error) {
			return transform.PackageResource{BaseURI: "urn:effective", Reader: io.NopCloser(strings.NewReader(packageSheet(`name="urn:wrong" _name="urn:effective" package-version="invalid" _package-version="2"`, `<xsl:template name="helper" visibility="public">ok</xsl:template>`)))}, ctx.Err()
		})})

		source := sheet(version30, `<xsl:use-package name="urn:effective" package-version="`+version+`"/><xsl:template name="start"><xsl:call-template name="helper"/></xsl:template>`)
		for _, nested := range []bool{false, true} {
			got, err := resourceStylesheetResult(t, resolver, source, nested)
			if version == "2" {
				if err != nil || got != "ok" {
					t.Fatal(version, nested, got, err)
				}

				continue
			}

			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != "XTSE3000" {
				t.Fatal(version, nested, err)
			}
		}
	}
}

type packageBindingCase struct {
	name       string
	library    string
	using      string
	want       string
	oracleWant string
}

func packageBindingCases() []packageBindingCase {
	var tests []packageBindingCase

	for _, component := range []struct {
		kind        string
		name        string
		declaration string
		invoke      string
	}{
		{"function", "p:f#0", `<xsl:function name="p:f" visibility="abstract" as="xs:integer"/>`, packageFunctionInvocation},
		{"template", "p:t", `<xsl:template name="p:t" visibility="abstract" as="xs:integer"/>`, packageTemplateInvocation},
		{"variable", "p:v", `<xsl:variable name="p:v" visibility="abstract" as="xs:integer"/>`, `<xsl:value-of select="$p:v"/>`},
		{"attribute-set", "p:a", `<xsl:attribute-set name="p:a" visibility="abstract"/>`, `<r xsl:use-attribute-sets="p:a"/>`},
	} {
		library := packageSheet(`name="urn:binding-library"`, component.declaration+`<xsl:template name="p:run" visibility="public">`+component.invoke+`</xsl:template>`)
		for _, acceptance := range []struct {
			name   string
			accept string
			want   string
		}{
			{"default", "", errCodeXTDE3052},
			{"hidden", `<xsl:accept component="` + component.kind + `" names="` + component.name + `" visibility="hidden"/>`, errCodeXTDE3052},
			{"incompatible wildcard", `<xsl:accept component="*" names="*" visibility="public"/>`, errCodeXTDE3052},
			{"abstract", `<xsl:accept component="` + component.kind + `" names="` + component.name + `" visibility="abstract"/>`, "XTSE3080"},
			{"incompatible explicit", `<xsl:accept component="` + component.kind + `" names="` + component.name + `" visibility="public"/>`, "XTSE3040"},
		} {
			using := packageSheet(`name="urn:binding-user"`, `<xsl:use-package name="urn:binding-library">`+acceptance.accept+`</xsl:use-package><xsl:template name="start" visibility="public"><xsl:call-template name="p:run"/></xsl:template>`)
			tests = append(tests, packageBindingCase{component.kind + " " + acceptance.name, library, using, acceptance.want, ""})
		}

		using := packageSheet(`name="urn:binding-user"`, `<xsl:use-package name="urn:binding-library"/><xsl:template name="start" visibility="public">ok</xsl:template>`)
		tests = append(tests, packageBindingCase{component.kind + " unused", library, using, "ok", ""})
	}

	for _, invoke := range []string{`<xsl:value-of select="(p:f#0)()"/>`, `<xsl:value-of select="apply(p:f#0,[])"/>`} {
		library := packageSheet(`name="urn:binding-library"`, `<xsl:function name="p:f" visibility="abstract" as="xs:integer"/><xsl:template name="p:run" visibility="public">`+invoke+`</xsl:template>`)
		using := packageSheet(`name="urn:binding-user"`, `<xsl:use-package name="urn:binding-library"/><xsl:template name="start" visibility="public"><xsl:call-template name="p:run"/></xsl:template>`)
		tests = append(tests, packageBindingCase{invoke, library, using, errCodeXTDE3052, "XPTY0004"})
	}

	const (
		privateBindings = `<xsl:function name="p:f" as="xs:string"><xsl:sequence select="'L'"/></xsl:function><xsl:variable name="p:v" select="'L'"/><xsl:template name="p:t">L</xsl:template><xsl:attribute-set name="p:a"><xsl:attribute name="value">L</xsl:attribute></xsl:attribute-set>`
		bindingProbe    = `<xsl:value-of select="p:f()||$p:v"/><xsl:call-template name="p:t"/><xsl:variable name="tree"><r xsl:use-attribute-sets="p:a"/></xsl:variable><xsl:value-of select="$tree/r/@value"/>`
	)

	library := packageSheet(`name="urn:binding-library"`, privateBindings+`<xsl:template name="p:run" visibility="public">`+bindingProbe+`</xsl:template>`)
	using := packageSheet(`name="urn:binding-user"`, `<xsl:use-package name="urn:binding-library"/>`+strings.ReplaceAll(privateBindings, "L", "U")+`<xsl:template name="start" visibility="public"><xsl:call-template name="p:run"/>`+bindingProbe+`</xsl:template>`)

	tests = append(tests, packageBindingCase{"package-local homonyms", library, using, "LLLLUUUU", ""})
	for _, target := range []struct {
		declaration string
		invoke      string
	}{
		{`<xsl:function name="p:f" visibility="public" as="xs:string"><xsl:sequence select="'ok'"/></xsl:function>`, packageFunctionInvocation},
		{`<xsl:template name="p:t" visibility="public">ok</xsl:template>`, packageTemplateInvocation},
		{`<xsl:variable name="p:v" visibility="public" select="'ok'"/>`, `<xsl:value-of select="$p:v"/>`},
		{`<xsl:attribute-set name="p:a" visibility="public"><xsl:attribute name="value">ok</xsl:attribute></xsl:attribute-set>`, `<xsl:variable name="tree"><r xsl:use-attribute-sets="p:a"/></xsl:variable><xsl:value-of select="$tree/r/@value"/>`},
	} {
		library := packageSheet(`name="urn:binding-library"`, target.declaration+`<xsl:template name="p:run" visibility="public">`+target.invoke+`</xsl:template>`)
		for _, hidden := range []bool{false, true} {
			accept, body := "", target.invoke
			if hidden {
				accept = `<xsl:accept component="*" names="*" visibility="hidden"/><xsl:accept component="template" names="p:run" visibility="private"/>`
				body = `<xsl:call-template name="p:run"/>`
			}

			using := packageSheet(`name="urn:binding-user"`, `<xsl:use-package name="urn:binding-library">`+accept+`</xsl:use-package><xsl:template name="start" visibility="public">`+body+`</xsl:template>`)

			label := "accepted private "
			if hidden {
				label = "hidden concrete "
			}

			tests = append(tests, packageBindingCase{label + target.declaration, library, using, "ok", ""})
		}
	}

	library = packageSheet(`name="urn:binding-library"`, `<xsl:function name="p:f" visibility="abstract" as="xs:integer"/><xsl:template name="p:run" visibility="public"><xsl:value-of select="exists(function-lookup(QName('urn:components','f'),0))"/></xsl:template>`)
	using = packageSheet(`name="urn:binding-user"`, `<xsl:use-package name="urn:binding-library"/><xsl:template name="start" visibility="public"><xsl:call-template name="p:run"/></xsl:template>`)

	tests = append(tests, packageBindingCase{"abstract dynamic lookup", library, using, nameFalse, ""})
	for _, each := range []string{"", ` new-each-time="yes"`, ` new-each-time="no"`} {
		library := packageSheet(`name="urn:binding-library"`, `<xsl:function name="p:f" cache="yes" as="element()"`+each+`><r/></xsl:function><xsl:template name="p:run" visibility="public"><xsl:value-of select="p:f() is p:f()"/></xsl:template>`)
		using := packageSheet(`name="urn:binding-user"`, `<xsl:use-package name="urn:binding-library"/><xsl:template name="start" visibility="public"><xsl:call-template name="p:run"/></xsl:template>`)

		want := nameFalse
		if strings.Contains(each, `"no"`) {
			want = nameTrue
		}

		tests = append(tests, packageBindingCase{"function identity" + each, library, using, want, nameTrue})
	}

	for _, probe := range []string{`exists(function-lookup(QName('urn:components','f'),0))`, `function-available('p:f',0)`} {
		library := packageSheet(`name="urn:binding-library"`, `<xsl:function name="p:f" visibility="public"><xsl:sequence select="'L'"/></xsl:function>`)
		using := packageSheet(`name="urn:binding-user"`, `<xsl:use-package name="urn:binding-library"/><xsl:template name="start" visibility="public"><xsl:value-of select="`+probe+`"/></xsl:template>`)
		tests = append(tests, packageBindingCase{"accepted dynamic " + probe, library, using, nameTrue, ""})
	}

	for _, declared := range []string{`<xsl:function name="p:f" visibility="public"><xsl:sequence select="'L'"/></xsl:function>`, `<xsl:function name="p:f" visibility="abstract"/>`} {
		library := packageSheet(`name="urn:binding-library"`, declared+`<xsl:template name="p:run" visibility="public"><xsl:value-of select="p:f()||':'||function-available('p:f',0)||':'||exists(function-lookup(QName('urn:components','f'),0))"/></xsl:template>`)
		using := packageSheet(`name="urn:binding-user"`, `<xsl:use-package name="urn:binding-library"><xsl:override><xsl:function name="p:f"><xsl:sequence select="'U'"/></xsl:function></xsl:override></xsl:use-package><xsl:template name="start" visibility="public"><xsl:call-template name="p:run"/></xsl:template>`)

		want := "U:true:true"
		if strings.Contains(declared, `visibility="abstract"`) {
			want = "U:false:false"
		}

		oracleWant := ""
		if want == "U:false:false" {
			oracleWant = "U:true:false"
		}

		tests = append(tests, packageBindingCase{"declared dynamic " + declared, library, using, want, oracleWant})
	}

	tests = append(tests, packageOverrideCases()...)
	tests = append(tests, lexicalModeCases()...)
	tests = append(tests, keyContractCases()...)
	tests = append(tests, packageGlobalCases()...)

	return tests
}

func keyContractCases() []packageBindingCase {
	const (
		documentValue = `<xsl:variable name="d" select="parse-xml('&lt;r>&lt;n id=&quot;1&quot; k=&quot;a&quot;/>&lt;n id=&quot;2&quot; k=&quot;b&quot;/>&lt;/r>')"/>`
		keyNameError  = "XTDE1260"
		ordinaryKey   = `<xsl:key name="k" match="n" use="@k"/>`
	)

	tests := make([]packageBindingCase, 0, 44)

	for _, test := range []struct {
		name         string
		declarations string
		expression   string
		want         string
	}{
		{"unknown key", "", `key('missing','a',$d)`, keyNameError},
		{"unknown key empty value", "", `key('missing',(),$d)`, keyNameError},
		{"invalid key name", ordinaryKey, `key('bad name','a',$d)`, keyNameError},
		{"unbound key name", ordinaryKey, `key('bad:k','a',$d)`, keyNameError},
		{"empty key name", ordinaryKey, `key((),'a',$d)`, errCodeXPTY0004},
		{"numeric key name", ordinaryKey, `key(1,'a',$d)`, errCodeXPTY0004},
		{"multiple key names", ordinaryKey, `key(('k','k'),'a',$d)`, errCodeXPTY0004},
		{"empty key root", ordinaryKey, `key('k','a',())`, errCodeXPTY0004},
		{"atomic key root", ordinaryKey, `key('k','a',1)`, errCodeXPTY0004},
		{"multiple key roots", ordinaryKey, `key('k','a',($d,$d))`, errCodeXPTY0004},
		{"atomic context", ordinaryKey, `1 ! key('k','a')`, "XTDE1270"},
		{"context document", ordinaryKey, `$d ! string-join(key('k','a') ! string(@id),',')`, "1"},
		{"request order and duplicates", ordinaryKey, `string-join(key('k',('b','a','b'),$d) ! string(@id),',')`, "1,2"},
		{"array key values", ordinaryKey, `string-join(key('k',[['b'],[],['a']],$d) ! string(@id),',')`, "1,2"},
		{"scoped key root", ordinaryKey, `string-join(key('k',('a','b'),$d/r/n[2]) ! string(@id),',')`, "2"},
		{"composite empty sequence", `<xsl:key name="k" match="n" use="()" composite="yes"/>`, `count(key('k',(),$d))`, "2"},
		{"composite NaN", `<xsl:key name="k" match="n" use="xs:double('NaN')" composite="yes"/>`, `count(key('k',xs:double('NaN'),$d))`, "2"},
		{"composite array specifier", `<xsl:key name="k" match="n" use="[@k,[]]" composite="yes"/>`, `count(key('k',['a'],$d))`, "1"},
		{"composite ignores backwards compatibility", `<xsl:key name="k" match="n" use="2" composite="yes" version="1.0"/>`, `count(key('k','2',$d))`, "0"},
		{"composite numeric duplicates", `<xsl:key name="k" match="n" use="16777217" composite="yes"/><xsl:key name="k" match="n" use="xs:float(16777216)" composite="yes"/>`, `count(key('k',xs:float(16777216),$d))`, "2"},
		{"ordinary empty sequence", ordinaryKey, `count(key('k',(),$d))`, "0"},
		{"ordinary NaN", `<xsl:key name="k" match="n" use="xs:double('NaN')"/>`, `count(key('k',xs:double('NaN'),$d))`, "0"},
		{"numeric bucket collision", `<xsl:key name="k" match="n" use="(9007199254740992,9007199254740993)"/>`, `count(key('k',9007199254740993,$d))`, "2"},
		{"numeric float promotion", `<xsl:key name="k" match="n" use="16777217"/>`, `count(key('k',xs:float(16777216),$d))`, "2"},
		{"numeric signed zero", `<xsl:key name="k" match="n" use="xs:double('-0')"/>`, `count(key('k',0,$d))`, "2"},
		{"nontransitive numeric equality", `<xsl:key name="k" match="n" use="(16777217,xs:float(16777216))"/>`, `count(key('k',16777216,$d))`, "2"},
		{"map key specifier", `<xsl:key name="k" match="n" use="map{}"/>`, `key('k','a',$d)`, "FOTY0013"},
		{"composite map specifier", `<xsl:key name="k" match="n" use="map{}" composite="yes"/>`, `key('k',(),$d)`, "FOTY0013"},
		{"array specifier", `<xsl:key name="k" match="n" use="[[@k],[],['z']]"/>`, `count(key('k','z',$d))`, "2"},
		{"key focus", `<xsl:key name="k" match="n" use="position() + last()"/>`, `(1 to 3) ! count(key('k',2,$d))`, "2 2 2"},
		{"key global variable scope", `<xsl:variable name="v" select="'a'"/><xsl:key name="k" match="n" use="$v"/>`, `let $v := 'b' return count(key('k','a',$d))`, "2"},
		{"key self-reference in use", `<xsl:key name="k" match="n" use="key('k',@k)"/>`, `count(key('k','a',$d))`, errCodeXTDE0640},
		{"key mutual use-reference", `<xsl:key name="k" match="n" use="key('other',@k)"/><xsl:key name="other" match="n" use="key('k',@k)"/>`, `count(key('k','a',$d))`, errCodeXTDE0640},
		{"key self-reference in body", `<xsl:key name="k" match="n"><xsl:sequence select="key('k',@k)"/></xsl:key>`, `count(key('k','a',$d))`, errCodeXTDE0640},
		{"key self-reference in match", `<xsl:key name="k" match="n[exists(key('k',@k))]" use="@k"/>`, `count(key('k','a',$d))`, errCodeXTDE0640},
		{"key reference through function", `<xsl:key name="k" match="n" use="p:key(.)"/><xsl:function name="p:key"><xsl:param name="n"/><xsl:sequence select="key('k',$n/@k,root($n))"/></xsl:function>`, `count(key('k','a',$d))`, errCodeXTDE0640},
		{"unevaluated key self-reference", `<xsl:key name="k" match="n" use="if (false()) then key('k',@k) else @k"/>`, `count(key('k','a',$d))`, "1"},
		{"unused circular key", `<xsl:key name="k" match="n" use="key('k',@k)"/>`, `'ok'`, "ok"},
		{"different document key reference", `<xsl:key name="k" match="n" use="if (@id) then key('k','a',parse-xml('&lt;r>&lt;n k=&quot;a&quot;/>&lt;/r>'))/@k else @k"/>`, `count(key('k','a',$d))`, "2"},
	} {
		using := packageSheet(`name="urn:binding-user"`, documentValue+test.declarations+`<xsl:template name="start" visibility="public"><xsl:value-of select="`+test.expression+`"/></xsl:template>`)

		var oracleWant string
		// REC §20.2.2 uses deep-equal for composite keys and excludes them
		// from backwards-compatible key conversion. Keep Saxon's differences visible.
		switch test.name {
		case "composite NaN":
			oracleWant = "0"
		case "composite ignores backwards compatibility":
			oracleWant = "2"
		case "numeric float promotion":
			oracleWant = "0"
		}

		tests = append(tests, packageBindingCase{test.name, packageSheet(`name="urn:binding-library"`, ""), using, test.want, oracleWant})
	}

	for _, function := range []string{`key#3`, `fn:key#3`, `key(?,?,?)`, `function-lookup(QName('http://www.w3.org/2005/xpath-functions','key'),3)`, `function($name,$value,$node){key($name,$value,$node)}`} {
		library := packageSheet(`name="urn:binding-library" xmlns:x="urn:library-key" xmlns:fn="http://www.w3.org/2005/xpath-functions"`, `<xsl:key name="x:k" match="n" use="'L'"/><xsl:function name="p:lookup" visibility="public"><xsl:sequence select="`+function+`"/></xsl:function>`)
		using := packageSheet(`name="urn:binding-user" xmlns:x="urn:other-key"`, `<xsl:use-package name="urn:binding-library"/>`+documentValue+`<xsl:key name="x:k" match="n" use="'U'"/><xsl:template name="start" visibility="public"><xsl:variable name="f" select="p:lookup()"/><xsl:value-of select="count($f('x:k','L',$d))"/></xsl:template>`)
		tests = append(tests, packageBindingCase{"key reference " + function, library, using, "2", ""})
	}

	for _, test := range []struct {
		name         string
		declarations string
		body         string
		want         string
	}{
		{"key declaration local namespaces", `<xsl:key name="k" match="n" xmlns:x="urn:local" use="x:v"/>`, `<xsl:value-of select="count(key('k','a',parse-xml('&lt;r xmlns:l=&quot;urn:local&quot;>&lt;n>&lt;l:v>a&lt;/l:v>&lt;/n>&lt;/r>')))"/>`, "1"},
		{"key use default namespace", `<xsl:key name="k" match="n" xpath-default-namespace="urn:local" use="v"/>`, `<xsl:value-of select="count(key('k','a',parse-xml('&lt;r xmlns=&quot;urn:local&quot;>&lt;n>&lt;v>a&lt;/v>&lt;/n>&lt;/r>')))"/>`, "1"},
		{"key lexical QName", `<xsl:key xmlns:x="urn:local" name="x:k" match="n" use="@k"/>`, `<xsl:value-of xmlns:x="urn:local" select="count(key('x:k','a',$d))"/>`, "1"},
		{"key ignores template locals", `<xsl:variable name="v" select="'a'"/><xsl:key name="k" match="n" use="$v"/>`, `<xsl:variable name="v" select="'b'"/><xsl:value-of select="count(key('k','a',$d))"/>`, "2"},
		{"key declaration base URI", `<xsl:key xml:base="https://example.org/keys/" name="k" match="n" use="static-base-uri()"/>`, `<xsl:value-of select="count(key('k','https://example.org/keys/',$d))"/>`, "2"},
		{"key missing current template", `<xsl:key name="k" match="n"><xsl:next-match/></xsl:key>`, `<xsl:value-of select="count(key('k','a',$d))"/>`, "XTDE0560"},
		{"undeclared standard prefix", ordinaryKey, `<xsl:value-of select="fn:count(key('k','a',$d))"/>`, errCodeXPST0081},
		{"sibling namespace does not leak", `<xsl:variable xmlns:z="urn:sibling" name="v" select="'a'"/>`, `<xsl:value-of select="z:missing()"/>`, errCodeXPST0081},
	} {
		using := packageSheet(`name="urn:binding-user" xmlns:x="urn:unrelated"`, documentValue+test.declarations+`<xsl:template name="start" visibility="public">`+test.body+`</xsl:template>`)
		tests = append(tests, packageBindingCase{test.name, packageSheet(`name="urn:binding-library"`, ""), using, test.want, ""})
	}

	return tests
}

func lexicalModeCases() []packageBindingCase {
	const (
		unknownMode = "#unknown"
		nbspMode    = "p:m&#160;"
		selectNode  = `<xsl:apply-templates select="parse-xml('&lt;n/>')/*" mode="#default"/>`
		localMode   = `<xsl:mode name="p:m"/>`
	)

	var tests []packageBindingCase

	add := func(name, attributes, body, want string) {
		tests = append(tests, packageBindingCase{name, packageSheet(`name="urn:binding-library"`, ""), packageSheet(`name="urn:binding-user" `+attributes, body), want, ""})
	}
	for _, token := range []string{"", ` mode="#default"`} {
		add("root default mode "+token, `default-mode="p:m"`, localMode+`<xsl:template match="n"`+token+`>L</xsl:template><xsl:template name="start" visibility="public">`+selectNode+`</xsl:template>`, "L")
	}

	add("default QName retains ancestor binding", `default-mode="p:m"`, localMode+`<xsl:template xmlns:p="urn:shadow" match="n" mode="#default">L</xsl:template><xsl:template name="start" visibility="public">`+selectNode+`</xsl:template>`, "L")
	add("literal result default retains binding", "", localMode+`<xsl:template match="n" mode="p:m">L</xsl:template><xsl:template name="start" visibility="public"><out xsl:default-mode="p:m"><xsl:apply-templates xmlns:p="urn:shadow" select="parse-xml('&lt;n/>')/*" mode="#default"/></out></xsl:template>`, "L")
	add("template default selects its own rule", "", localMode+`<xsl:template match="n" default-mode="p:m" mode="#default">L</xsl:template><xsl:template name="start" visibility="public" default-mode="p:m">`+selectNode+`</xsl:template>`, "L")
	add("URI qualified mode with colon", "", `<xsl:mode name="Q{urn:colon:mode}m"/><xsl:template match="n" mode="Q{urn:colon:mode}m">L</xsl:template><xsl:template name="start" visibility="public" default-mode="Q{urn:colon:mode}m">`+selectNode+`</xsl:template>`, "L")
	add("unnamed override of root default", `default-mode="p:m"`, localMode+`<xsl:mode/><xsl:template match="n" default-mode="#unnamed" mode="#default">L</xsl:template><xsl:template name="start" visibility="public" default-mode="#unnamed">`+selectNode+`</xsl:template>`, "L")

	for _, visibility := range []string{`abstract`, `hidden`, ""} {
		add("invalid mode visibility "+visibility, "", `<xsl:mode name="p:m" visibility="`+visibility+`"/><xsl:template name="start" visibility="public"/>`, errCodeXTSE0020)
	}

	for _, token := range []string{"", "#default", "#current", "#all", unknownMode, "bad name", nbspMode} {
		add("invalid default mode "+token, `default-mode="`+token+`"`, `<xsl:template name="start" visibility="public"/>`, errCodeXTSE0020)
		add("invalid declaration mode "+token, "", `<xsl:mode name="`+token+`"/><xsl:template name="start" visibility="public"/>`, errCodeXTSE0020)
	}

	for _, token := range []string{"", "#all", unknownMode, "p:m p:other", nbspMode} {
		add("invalid apply mode "+token, "", `<xsl:template name="start" visibility="public"><xsl:apply-templates select="()" mode="`+token+`"/></xsl:template>`, errCodeXTSE0020)
	}

	for _, token := range []string{"#current", unknownMode, nbspMode} {
		add("invalid template mode "+token, "", `<xsl:template match="n" mode="`+token+`"/><xsl:template name="start" visibility="public"/>`, "XTSE0550")
	}

	for _, attribute := range []string{`default-mode="bad:m"`, ""} {
		body := `<xsl:template name="start" visibility="public"/>`
		if attribute == "" {
			body = `<xsl:mode name="bad:m"/>` + body
		}

		add("undeclared mode prefix "+attribute, attribute, body, errCodeXTSE0280)
	}

	add("default mode requires declaration", `default-mode="p:missing"`, `<xsl:template name="start" visibility="public"/>`, "XTSE3085")
	add("literal default mode requires declaration", "", `<xsl:template name="start" visibility="public"><out xsl:default-mode="p:missing"/></xsl:template>`, "XTSE3085")

	return tests
}

func TestModuleDefaultModeScopes(t *testing.T) {
	for _, kind := range []string{"include", "import"} {
		for _, mode := range []string{"#unnamed", "part"} {
			part := strings.Replace(sheet(version30, `<xsl:template match="n">I</xsl:template>`), `version="3.0"`, `version="3.0" default-mode="`+mode+`"`, 1)
			if mode == "#unnamed" {
				part = strings.Replace(part, ` default-mode="#unnamed"`, "", 1)
			}

			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
				if uri != "urn:mode-part" {
					return nil, transform.ErrResource
				}

				return io.NopCloser(strings.NewReader(part)), ctx.Err()
			})})

			source := strings.Replace(sheet(version30, `<xsl:`+kind+` href="urn:mode-part"/><xsl:template match="n">U</xsl:template><xsl:template name="start"><xsl:variable name="n" select="parse-xml('&lt;n/>')/*"/><xsl:apply-templates select="$n" mode="`+mode+`"/><xsl:apply-templates select="$n" mode="#default"/></xsl:template>`), `version="3.0"`, `version="3.0" default-mode="main"`, 1)
			if kind == "import" {
				source = strings.Replace(source, `<xsl:output method="text"/><xsl:import href="urn:mode-part"/>`, `<xsl:import href="urn:mode-part"/><xsl:output method="text"/>`, 1)
			}

			for _, nested := range []bool{false, true} {
				got, err := resourceStylesheetResult(t, e, source, nested)
				if err != nil || got != "IU" {
					t.Fatal(kind, mode, nested, got, err)
				}
			}
		}
	}
}

func TestImportedCopyBaseURI(t *testing.T) {
	const moduleURI = "https://example.test/library/copy.xsl"
	const principal = sheetStart + version30 + `"><xsl:import href="../library/copy.xsl"/>
		<xsl:output method="text"/>
		<xsl:template match="/">
			<xsl:variable name="nodes" as="element()+" xml:base="https://example.test/caller/">
				<xsl:call-template name="copies"/>
			</xsl:variable>
			<xsl:value-of select="$nodes ! string(base-uri(.))" separator="|"/>
		</xsl:template></xsl:stylesheet>`
	module := sheet(version30, `<xsl:template name="copies">
		<xsl:copy-of select="r/child"/>
		<xsl:copy select="r/child"><xsl:copy-of select="@xml:base"/></xsl:copy>
	</xsl:template>`)
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
		if uri != moduleURI {
			return nil, fs.ErrNotExist
		}
		return io.NopCloser(strings.NewReader(module)), nil
	})})
	compiled, err := e.CompileXSLT(t.Context(), []byte(principal), transform.XSLTOptions{BaseURI: "https://example.test/main/sheet.xsl"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, source, want string }{
		{"relative", `<r><child xml:base="rel/"/></r>`, "https://example.test/library/rel/|https://example.test/library/rel/"},
		{"absent", `<r><child/></r>`, "|"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := e.Parse(t.Context(), []byte(tc.source))
			if err != nil {
				t.Fatal(err)
			}
			out, err := compiled.Transform(t.Context(), doc, transform.XSLTContext{})
			if err != nil {
				t.Fatal(err)
			}
			if got := string(out.Primary); got != tc.want {
				t.Fatalf("base URIs = %q, want %q", got, tc.want)
			}
		})
	}
}

func packageOverrideCases() []packageBindingCase {
	tests := make([]packageBindingCase, 0, 18)

	for _, test := range []struct {
		name     string
		base     string
		override string
		invoke   string
		want     string
	}{
		{"function argument", `<xsl:function name="p:f" as="xs:integer" visibility="public"><xsl:param name="x" as="xs:integer"/><xsl:sequence select="$x"/></xsl:function>`, `<xsl:function name="p:f" as="xs:integer"><xsl:param name="x" as="xs:string"/><xsl:sequence select="1"/></xsl:function>`, "", errCodeXTSE3070},
		{"function return", `<xsl:function name="p:f" as="xs:integer" visibility="public"><xsl:sequence select="1"/></xsl:function>`, `<xsl:function name="p:f" as="xs:string"><xsl:sequence select="'x'"/></xsl:function>`, "", errCodeXTSE3070},
		{"function missing arity", `<xsl:function name="p:f" visibility="public"><xsl:param name="x"/></xsl:function>`, emptyPackageFunction, "", "XTSE3058"},
		{"function return default", `<xsl:function name="p:f" as="xs:integer" visibility="public"><xsl:sequence select="1"/></xsl:function>`, emptyPackageFunction, "", errCodeXTSE3070},
		{"function new-each-time", `<xsl:function name="p:f" new-each-time="yes" visibility="public"/>`, `<xsl:function name="p:f" new-each-time="no"/>`, "", errCodeXTSE3070},
		{"function final", `<xsl:function name="p:f" visibility="final"/>`, emptyPackageFunction, "", "XTSE3060"},
		{"template missing parameter", `<xsl:template name="p:t" visibility="public"><xsl:param name="x"/></xsl:template>`, emptyPackageTemplate, "", errCodeXTSE3070},
		{"template tunnel parameter", `<xsl:template name="p:t" visibility="public"><xsl:param name="x"/></xsl:template>`, `<xsl:template name="p:t"><xsl:param name="x" tunnel="yes"/></xsl:template>`, "", errCodeXTSE3070},
		{"template required parameter", `<xsl:template name="p:t" visibility="public"><xsl:param name="x" required="yes"/></xsl:template>`, `<xsl:template name="p:t"><xsl:param name="x"/></xsl:template>`, "", errCodeXTSE3070},
		{"template return default", `<xsl:template name="p:t" visibility="public" as="xs:integer"><xsl:sequence select="1"/></xsl:template>`, emptyPackageTemplate, "", errCodeXTSE3070},
		{"template context", `<xsl:template name="p:t" visibility="public"><xsl:context-item use="required"/></xsl:template>`, emptyPackageTemplate, "", errCodeXTSE3070},
		{"template final", `<xsl:template name="p:t" visibility="final"/>`, emptyPackageTemplate, "", "XTSE3060"},
		{"template empty pattern", `<xsl:mode name="p:m" visibility="public"/><xsl:template name="p:t" visibility="public" match="n" mode="p:m"/>`, `<xsl:template name="p:t" match="" mode="p:m"/>`, "", "XTSE0340"},
		{"template invalid union pattern", `<xsl:mode name="p:m" visibility="public"/><xsl:template name="p:t" visibility="public" match="n" mode="p:m"/>`, `<xsl:template name="p:t" match="n |" mode="p:m"/>`, "", "XTSE0340"},
		{"template valid union pattern", `<xsl:mode name="p:m" visibility="public"/><xsl:template name="p:t" visibility="public" match="n" mode="p:m"/>`, `<xsl:template name="p:t" match="n | m" mode="p:m">ok</xsl:template>`, packageTemplateInvocation, "ok"},
		{"variable required type", `<xsl:variable name="p:v" as="xs:integer" visibility="public" select="1"/>`, `<xsl:variable name="p:v"/>`, "", errCodeXTSE3070},
		{"same type aliases", `<xsl:function xmlns:a="http://www.w3.org/2001/XMLSchema" name="p:f" as="a:integer" visibility="public"><xsl:sequence select="1"/></xsl:function>`, `<xsl:function xmlns:b="http://www.w3.org/2001/XMLSchema" name="p:f" as="b:integer"><xsl:sequence select="2"/></xsl:function>`, packageFunctionInvocation, "2"},
		{"template context defaults", `<xsl:template name="p:t" visibility="public"/>`, `<xsl:template name="p:t"><xsl:context-item as="item()" use="optional"/>ok</xsl:template>`, packageTemplateInvocation, "ok"},
	} {
		library := packageSheet(`name="urn:binding-library"`, test.base)
		using := packageSheet(`name="urn:binding-user"`, `<xsl:use-package name="urn:binding-library"><xsl:override>`+test.override+`</xsl:override></xsl:use-package><xsl:template name="start" visibility="public">`+test.invoke+`</xsl:template>`)
		tests = append(tests, packageBindingCase{test.name, library, using, test.want, ""})
	}

	const local = `<xsl:function name="p:f"/>`
	const use = `<xsl:use-package name="urn:binding-library"><xsl:override>` + local + `</xsl:override></xsl:use-package>`

	for _, tc := range []struct{ name, declarations string }{
		{"local function before override", local + use},
		{"local function after override", use + local},
	} {
		library := packageSheet(`name="urn:binding-library"`, `<xsl:function name="p:f" visibility="public"/>`)
		using := packageSheet(`name="urn:binding-user"`, tc.declarations)
		tests = append(tests, packageBindingCase{tc.name, library, using, "XTSE0770", ""})
	}

	return tests
}

func packageGlobalCases() []packageBindingCase {
	var tests []packageBindingCase
	add := func(name, base, override, body, want string) {
		library := packageSheet(`name="urn:binding-library"`, base+`<xsl:template name="p:run" visibility="public"><xsl:value-of select="$p:v"/></xsl:template>`)
		use := `<xsl:use-package name="urn:binding-library">`
		if override != "" {
			use += `<xsl:override>` + override + `</xsl:override>`
		}
		if body == "" {
			body = `<xsl:template name="start" visibility="public">accepted</xsl:template>`
		}
		using := packageSheet(`name="urn:binding-user"`, use+`</xsl:use-package>`+body)
		var oracleWant string
		// Separate REC 3.5.3.3/3.5.3.4/9.5 diagnostics from exact agreements.
		switch name {
		case "param original variable", "param original param", "param abstract original":
			oracleWant = errCodeXTSE0650
		case "variable abstract original":
			oracleWant = errCodeXTDE3052
		case "param overrides static":
			oracleWant = "accepted"
		case "static param remains local":
			oracleWant = "XTSE3050"
		case "override param conflicts local variable", "override param conflicts local param":
			oracleWant = "XTSE0630"
		case "inline function keeps original global":
			oracleWant = "diagnostic:java.lang.AssertionError: Target of component reference variable xsl:original is undefined"
		}
		tests = append(tests, packageBindingCase{name, library, using, want, oracleWant})
	}
	const startValue = `<xsl:template name="start" visibility="public"><xsl:call-template name="p:run"/><xsl:value-of select="$p:v"/></xsl:template>`
	for _, baseKind := range []string{"variable", "param"} {
		visibility := ""
		if baseKind == "variable" {
			visibility = ` visibility="public"`
		}
		base := `<xsl:` + baseKind + ` name="p:v" as="xs:integer"` + visibility + ` select="1"/>`
		for _, kind := range []string{"variable", "param"} {
			add(kind+" overrides "+baseKind, base, `<xsl:`+kind+` name="p:v" as="xs:integer" select="2"/>`, startValue, "22")
			add(kind+" original "+baseKind, base, `<xsl:`+kind+` name="p:v" as="xs:integer" select="$xsl:original + 1"/>`, startValue, "22")
			add(kind+" incompatible "+baseKind, base, `<xsl:`+kind+` name="p:v" as="xs:string" select="'x'"/>`, "", errCodeXTSE3070)
		}
	}
	for _, visibility := range []string{"private", "final"} {
		add("param overrides "+visibility, `<xsl:variable name="p:v" as="xs:integer" visibility="`+visibility+`" select="1"/>`, `<xsl:param name="p:v" as="xs:integer" select="2"/>`, "", "XTSE3060")
	}
	add("param overrides static", `<xsl:param name="p:v" as="xs:integer" static="yes" select="1"/>`, `<xsl:param name="p:v" as="xs:integer" select="2"/>`, "", "XTSE3060")
	add("overridden required param removed", `<xsl:param name="p:v" as="xs:integer" required="yes"/>`, `<xsl:variable name="p:v" as="xs:integer" select="2"/>`, startValue, "22")
	add("original actual cycle", `<xsl:variable name="p:v" as="xs:integer" visibility="public" select="p:recursive()"/><xsl:function name="p:recursive"><xsl:sequence select="$p:v"/></xsl:function>`, `<xsl:variable name="p:v" as="xs:integer" select="$xsl:original + 1"/>`, startValue, "XTDE0640")
	for _, kind := range []string{"variable", "param"} {
		add(kind+" abstract original", `<xsl:variable name="p:v" as="xs:integer" visibility="abstract"/>`, `<xsl:`+kind+` name="p:v" as="xs:integer" select="$xsl:original"/>`, startValue, "XTSE3075")
	}
	add("param default private function", `<xsl:function name="p:value"><xsl:sequence select="'L'"/></xsl:function><xsl:param name="p:v" select="p:value()"/>`, "", `<xsl:function name="p:value"><xsl:sequence select="'U'"/></xsl:function>`+startValue, "LL")
	add("homonymous global dependency", `<xsl:variable name="p:v" select="'L'"/><xsl:function name="p:value" visibility="public"><xsl:sequence select="$p:v"/></xsl:function>`, "", `<xsl:variable name="p:v" select="p:value()||'U'"/>`+startValue, "LLU")
	add("static param remains local", `<xsl:param name="p:v" static="yes" select="'L'"/>`, "", `<xsl:param name="p:v" select="'U'"/>`+startValue, "LU")
	add("library parameter lacks position", `<xsl:param name="p:v" select="position()"/>`, "", startValue, "XPDY0002")
	add("library variable lacks size", `<xsl:global-context-item use="optional"/><xsl:variable name="p:v" visibility="public" select="last()"/>`, "", startValue, "XPDY0002")
	add("library cannot see caller globals", `<xsl:variable name="p:v" select="$p:leaked"/>`, "", `<xsl:variable name="p:leaked" select="'secret'"/>`+startValue, "XPST0008")
	add("accepted node identity", `<xsl:variable name="p:v" visibility="public" as="element()"><n/></xsl:variable><xsl:function name="p:get" visibility="public"><xsl:sequence select="$p:v"/></xsl:function>`, "", `<xsl:template name="start" visibility="public"><xsl:value-of select="p:get() is $p:v"/></xsl:template>`, nameTrue)
	add("original node identity", `<xsl:variable name="p:v" visibility="public" as="element()*"><n/></xsl:variable>`, `<xsl:variable name="p:v" as="element()*" select="($xsl:original,$xsl:original)"/>`, `<xsl:template name="start" visibility="public"><xsl:value-of select="$p:v[1] is $p:v[2]"/></xsl:template>`, nameTrue)
	add("global declaration type namespace", `<xsl:variable xmlns:a="http://www.w3.org/2001/XMLSchema" name="p:v" visibility="public" as="a:integer" select="1"/>`, "", startValue, "11")
	add("global declaration default namespace", `<xsl:variable name="p:v" visibility="public" as="element(n)" xpath-default-namespace="urn:local"><n xmlns="urn:local">L</n></xsl:variable>`, "", startValue, "LL")
	add("inline function keeps global package", `<xsl:variable name="p:v" select="'L'"/><xsl:function name="p:get" visibility="public"><xsl:sequence select="function(){ $p:v }"/></xsl:function>`, "", `<xsl:variable name="p:v" select="'U'"/><xsl:template name="start" visibility="public"><xsl:value-of select="(p:get())()"/></xsl:template>`, "L")
	add("inline function keeps original global", `<xsl:variable name="p:v" visibility="public" as="function(*)" select="function(){'L'}"/>`, `<xsl:variable name="p:v" as="function(*)" select="function(){ $xsl:original()||'U' }"/>`, `<xsl:template name="start" visibility="public"><xsl:value-of select="($p:v(),$p:v())"/></xsl:template>`, "LU LU")

	for _, kind := range []string{"variable", "param"} {
		base := `<xsl:` + kind + ` name="p:v" select="1"/>`
		if kind == "variable" {
			base = `<xsl:variable name="p:v" visibility="public" select="1"/>`
		}
		add("local param conflicts "+kind, base, "", `<xsl:param name="p:v" select="2"/>`, "XTSE3050")
		add("override param conflicts local "+kind, base, `<xsl:param name="p:v" select="2"/>`, `<xsl:`+kind+` name="p:v" select="3"/>`, "XTSE3055")
	}
	return tests
}

func TestApplicationFunctionTypes(t *testing.T) {
	calls := 0
	e := engine(t, transform.Config{Functions: []transform.Function{{Name: transform.Name{Space: "urn:callback", Local: "echo"}, Arity: 1, Call: func(_ context.Context, args []transform.Sequence) (transform.Sequence, error) {
		calls++
		return args[0], nil
	}}}})
	for _, ref := range []string{`Q{urn:callback}echo#1`, `Q{urn:callback}echo(?)`, `function-lookup(QName('urn:callback','echo'),1)`} {
		for _, test := range []struct {
			result string
			want   string
		}{{`item()*`, nameTrue}, {`xs:string`, nameFalse}} {
			expression := ref + ` instance of function(xs:string) as ` + test.result
			if got := text(t, evaluate(t, e, expression, transform.XPath31)); got != test.want {
				t.Fatal(expression, got, test.want)
			}
			source := sheet(version30, `<xsl:template name="start">`+valueOfExpression(expression)+`</xsl:template>`)
			for _, nested := range []bool{false, true} {
				got, err := resourceStylesheetResult(t, e, source, nested)
				if err != nil || got != test.want {
					t.Fatal(expression, nested, got, err, test.want)
				}
			}
		}
	}
	if calls != 0 {
		t.Fatal("type inspection invoked the callback", calls)
	}
	expression := `(function($f as function(xs:string) as xs:string){$f('ok')})(Q{urn:callback}echo#1)`
	if got := text(t, evaluate(t, e, expression, transform.XPath31)); got != "ok" {
		t.Fatal(got)
	}
}

func TestProactiveFunctionCallback(t *testing.T) {
	for _, each := range []string{"", ` new-each-time="yes"`} {
		for _, nested := range []bool{false, true} {
			calls := 0
			e := engine(t, transform.Config{Functions: []transform.Function{{Name: transform.Name{Space: "urn:callback", Local: "next"}, Arity: 0, Call: func(context.Context, []transform.Sequence) (transform.Sequence, error) {
				calls++
				return transform.Values(transform.Integer(int64(calls))), nil
			}}}})

			source := packageSheet("", `<xsl:function name="p:f" cache="yes"`+each+`><xsl:sequence select="Q{urn:callback}next()"/></xsl:function><xsl:template name="start" visibility="public"><xsl:value-of select="(p:f(),p:f())"/></xsl:template>`)

			got, err := resourceStylesheetResult(t, e, source, nested)
			if err != nil || got != integerPairText || calls != 2 {
				t.Fatal(each, nested, got, calls, err)
			}
		}
	}
}

func TestProactiveOriginalFunctionBindings(t *testing.T) {
	for _, nested := range []bool{false, true} {
		calls := 0
		library := packageSheet(`name="urn:binding-library"`, `<xsl:function name="p:f" visibility="public" cache="yes" as="xs:integer"><xsl:param name="n" as="xs:integer"/><xsl:sequence select="if ($n=0) then 1 else p:f($n - 1)"/></xsl:function><xsl:function name="p:original" visibility="public"><xsl:sequence select="function-lookup(QName('urn:components','f'),1)"/></xsl:function>`)
		e := engine(t, transform.Config{Functions: []transform.Function{{Name: transform.Name{Space: "urn:callback", Local: "next"}, Arity: 0, Call: func(context.Context, []transform.Sequence) (transform.Sequence, error) {
			calls++
			return transform.Values(transform.Integer(int64(calls))), nil
		}}}, PackageResolver: transform.PackageResolverFunc(func(ctx context.Context, name, _ string) (transform.PackageResource, error) {
			return transform.PackageResource{BaseURI: name, Reader: io.NopCloser(strings.NewReader(library))}, ctx.Err()
		})})
		source := packageSheet("", `<xsl:use-package name="urn:binding-library"><xsl:override><xsl:function name="p:f" as="xs:integer"><xsl:param name="n" as="xs:integer"/><xsl:sequence select="Q{urn:callback}next()"/></xsl:function></xsl:override></xsl:use-package><xsl:template name="start" visibility="public"><xsl:variable name="original" select="p:original()"/><xsl:value-of select="($original(2),$original(2))"/></xsl:template>`)

		got, err := resourceStylesheetResult(t, e, source, nested)
		if err != nil || got != integerPairText || calls != 2 {
			t.Fatal(nested, got, calls, err)
		}
	}
}

func TestPackageBindings(t *testing.T) {
	for _, test := range packageBindingCases() {
		t.Run(test.name, func(t *testing.T) {
			e := engine(t, transform.Config{PackageResolver: transform.PackageResolverFunc(func(ctx context.Context, name, _ string) (transform.PackageResource, error) {
				if name != "urn:binding-library" {
					return transform.PackageResource{}, transform.ErrResource
				}

				return transform.PackageResource{BaseURI: name, Reader: io.NopCloser(strings.NewReader(test.library))}, ctx.Err()
			})})
			for _, nested := range []bool{false, true} {
				got, err := resourceStylesheetResult(t, e, test.using, nested)
				if !comparisonErrorCode(test.want) {
					if err != nil || got != test.want {
						t.Fatal(nested, got, err)
					}

					continue
				}

				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != test.want {
					t.Fatal(nested, got, err, test.want)
				}
			}
		})
	}
}

type packageGlobalChainCase struct {
	name       string
	using      string
	want       string
	oracleWant string
	libraries  map[string]string
}

func packageGlobalChainCases() []packageGlobalChainCase {
	const base = `<xsl:function name="p:secret"><xsl:sequence select="'L'"/></xsl:function><xsl:variable name="p:v" visibility="public" as="xs:string" select="p:secret()"/><xsl:template name="p:run" visibility="public"><xsl:value-of select="$p:v"/></xsl:template>`
	const accept = `<xsl:accept component="template" names="p:run" visibility="public"/>`
	const body = `<xsl:function name="p:secret"><xsl:sequence select="'U'"/></xsl:function><xsl:template name="start" visibility="public"><xsl:call-template name="p:run"/><xsl:value-of select="$p:v"/></xsl:template>`
	tests := make([]packageGlobalChainCase, 0, 4)
	for _, test := range []struct {
		name   string
		middle string
		main   string
		want   string
		oracle string
	}{
		{"reexport preserves lexical owner", `<xsl:accept component="variable" names="p:v" visibility="public"/>`, "", "LL", ""},
		{"three variable overrides", `<xsl:override><xsl:variable name="p:v" visibility="public" as="xs:string" select="$xsl:original||'M'"/></xsl:override>`, `<xsl:override><xsl:variable name="p:v" as="xs:string" select="$xsl:original||'U'"/></xsl:override>`, "LMULMU", ""},
		{"three mixed overrides", `<xsl:override><xsl:param name="p:v" as="xs:string" select="$xsl:original||'M'"/></xsl:override>`, `<xsl:override><xsl:variable name="p:v" as="xs:string" select="$xsl:original||'U'"/></xsl:override>`, "LMULMU", errCodeXTSE0650},
		{"override defaults private", `<xsl:override><xsl:variable name="p:v" as="xs:string" select="$xsl:original||'M'"/></xsl:override>`, "", "LMU", ""},
	} {
		middle := packageSheet(`name="urn:binding-middle"`, `<xsl:use-package name="urn:binding-library">`+accept+test.middle+`</xsl:use-package>`)
		usingBody := `<xsl:use-package name="urn:binding-middle">` + test.main + `</xsl:use-package>` + body
		if test.name == "override defaults private" {
			usingBody += `<xsl:variable name="p:v" select="'U'"/>`
		}
		tests = append(tests, packageGlobalChainCase{test.name, packageSheet(`name="urn:binding-user"`, usingBody), test.want, test.oracle, map[string]string{"urn:binding-library": packageSheet(`name="urn:binding-library"`, base), "urn:binding-middle": middle}})
	}
	return tests
}

func TestPackageGlobalChains(t *testing.T) {
	for _, test := range packageGlobalChainCases() {
		e := engine(t, transform.Config{PackageResolver: transform.PackageResolverFunc(func(ctx context.Context, name, _ string) (transform.PackageResource, error) {
			source, ok := test.libraries[name]
			if !ok {
				return transform.PackageResource{}, transform.ErrResource
			}
			return transform.PackageResource{BaseURI: name, Reader: io.NopCloser(strings.NewReader(source))}, ctx.Err()
		})})
		for _, nested := range []bool{false, true} {
			got, err := resourceStylesheetResult(t, e, test.using, nested)
			if err != nil || got != test.want {
				t.Fatal(test.name, nested, got, err, test.want)
			}
		}
	}
}

func TestPackageGlobalParameters(t *testing.T) {
	library := packageSheet(`name="urn:binding-library"`, `<xsl:param xmlns:a="http://www.w3.org/2001/XMLSchema" name="p:v" as="a:string" select="'L'"/><xsl:template name="p:run" visibility="public"><xsl:value-of select="$p:v"/></xsl:template>`)
	e := engine(t, transform.Config{PackageResolver: transform.PackageResolverFunc(func(ctx context.Context, name, _ string) (transform.PackageResource, error) {
		return transform.PackageResource{BaseURI: name, Reader: io.NopCloser(strings.NewReader(library))}, ctx.Err()
	})})
	for _, override := range []string{"", `<xsl:override><xsl:param name="p:v" as="xs:string" select="$xsl:original||'M'"/></xsl:override>`} {
		source := packageSheet(`name="urn:binding-user"`, `<xsl:use-package name="urn:binding-library">`+override+`</xsl:use-package><xsl:template name="start" visibility="public"><xsl:call-template name="p:run"/><xsl:value-of select="$p:v"/></xsl:template>`)
		compiled := stylesheet(t, e, source)
		for _, value := range []string{"A", "B"} {
			result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, Parameters: transform.Bindings{{Space: "urn:components", Local: "v"}: transform.Values(transform.String(value))}})
			if err != nil || string(result.Primary) != value+value {
				t.Fatal(override, value, result, err)
			}
			q := query(t, e, `transform(map{'stylesheet-text':$stylesheet,'initial-template':QName('','start'),'stylesheet-params':map{QName('urn:components','v'):$value},'delivery-format':'serialized'})?output`, transform.XPath31)
			resultValue, err := q.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: variableStylesheet}: transform.Values(transform.String(source)), {Local: "value"}: transform.Values(transform.String(value))}})
			if err != nil || text(t, resultValue) != value+value {
				t.Fatal(override, value, resultValue, err)
			}
		}
	}
}

type packageModeCase struct {
	name             string
	using            string
	want             string
	libraries        map[string]string
	oracleWant       string
	oracleDiagnostic string
}

func packageModeCases() []packageModeCase {
	const (
		libraryName = "urn:mode-library"
		middleName  = "urn:mode-middle"
		publicMode  = `<xsl:mode name="p:m" visibility="public"/>`
		nodeCall    = `<xsl:apply-templates select="parse-xml('&lt;n>&lt;i/>&lt;/n>')/*" mode="p:m"/>`
		runCall     = `<xsl:call-template name="p:run"/>`
		libraryRule = `<xsl:template match="n" mode="p:m" priority="1000">L</xsl:template>`
	)

	var tests []packageModeCase

	add := func(name, library, use, local, body, want string) {
		tests = append(tests, packageModeCase{
			name: name, using: packageSheet(`name="urn:mode-user"`, `<xsl:use-package name="`+libraryName+`">`+use+`</xsl:use-package>`+local+`<xsl:template name="start" visibility="public">`+body+`</xsl:template>`), want: want,
			libraries: map[string]string{libraryName: packageSheet(`name="`+libraryName+`"`, library)},
		})
	}

	for _, visibility := range []string{visibilityPrivate, "public"} {
		accept := ""
		if visibility == "public" {
			accept = `<xsl:accept component="template" names="p:t" visibility="hidden"/>`
		}

		add("named "+visibility+" match", publicMode+`<xsl:template name="p:t" visibility="`+visibility+`" match="n" mode="p:m">L</xsl:template>`, accept, "", nodeCall, "L")
	}

	for _, condition := range []string{"false()", "true()"} {
		want := "ok"
		if condition == "true()" {
			want = "XTSE3055"
		}
		add("conditional override homonym "+condition, `<xsl:template name="p:t" visibility="public">old</xsl:template>`, `<xsl:override><xsl:template name="p:t">ok</xsl:template></xsl:override>`, `<xsl:template name="p:t" use-when="`+condition+`">bad</xsl:template>`, packageTemplateInvocation, want)
	}

	add("named override retains original rule", publicMode+`<xsl:template name="p:t" visibility="public" match="n" mode="p:m">L</xsl:template>`, `<xsl:override><xsl:template name="p:t">U</xsl:template></xsl:override>`, "", nodeCall+packageTemplateInvocation, "LU")

	for _, mode := range []string{"", ` name="p:m"`} {
		attribute := ""
		if mode != "" {
			attribute = ` mode="p:m"`
		}

		rules := `<xsl:mode` + mode + `/><xsl:template match="n"` + attribute + `>L</xsl:template>`
		probe := strings.ReplaceAll(nodeCall, ` mode="p:m"`, attribute)
		add("private mode"+mode, rules+`<xsl:template name="p:run" visibility="public">`+probe+`</xsl:template>`, "", strings.ReplaceAll(rules, ">L<", ">U<"), runCall+probe, "LU")
	}

	add("hidden mode homonym", publicMode+libraryRule+`<xsl:template name="p:run" visibility="public">`+nodeCall+`</xsl:template>`, `<xsl:accept component="mode" names="p:m" visibility="hidden"/>`, `<xsl:mode name="p:m"/><xsl:template match="n" mode="p:m">U</xsl:template>`, runCall+nodeCall, "LU")
	add("all modes stay in their declaring package", `<xsl:mode/>`+publicMode+`<xsl:template match="n" mode="#all">L</xsl:template>`, "", `<xsl:mode/><xsl:mode name="p:u"/><xsl:template match="n" mode="#all">U</xsl:template>`, nodeCall+strings.ReplaceAll(nodeCall, "p:m", "p:u"), "LU")

	tests[len(tests)-1].oracleDiagnostic = "java.lang.IllegalArgumentException: #all is not a real mode"

	add("package precedence before priority", publicMode+libraryRule, `<xsl:override><xsl:template match="n" mode="p:m" priority="50">H<xsl:next-match/></xsl:template><xsl:template match="n" mode="p:m" priority="-100">U<xsl:next-match/></xsl:template></xsl:override>`, "", nodeCall, "HUL")
	add("next-match from a used helper", publicMode+libraryRule+`<xsl:template name="p:next" visibility="public"><xsl:next-match/></xsl:template>`, `<xsl:override><xsl:template match="n" mode="p:m">U<xsl:call-template name="p:next"/></xsl:template></xsl:override>`, "", nodeCall, "UL")
	add("apply-imports within an override", publicMode+libraryRule, `<xsl:override><xsl:template match="n" mode="p:m">U<xsl:apply-imports/></xsl:template></xsl:override>`, "", nodeCall, "XTSE3460")
	add("current mode through a used helper", publicMode+`<xsl:template name="p:walk" visibility="public"><xsl:apply-templates mode="#current"/></xsl:template><xsl:template match="i" mode="p:m">L</xsl:template>`, `<xsl:override><xsl:template match="n" mode="p:m">U<xsl:call-template name="p:walk"/></xsl:template><xsl:template match="i" mode="p:m">I<xsl:next-match/></xsl:template></xsl:override>`, "", nodeCall, "UIL")
	add("built-in rules retain the bound mode", publicMode+`<xsl:template match="i" mode="p:m">L</xsl:template>`, `<xsl:override><xsl:template match="n" mode="p:m">U<xsl:next-match/></xsl:template></xsl:override>`, "", nodeCall, "UL")
	add("atomic rule lexical function scope", publicMode+`<xsl:function name="p:f"><xsl:sequence select="'L'"/></xsl:function><xsl:template name="p:t" match=".[. instance of xs:integer]" mode="p:m"><xsl:value-of select="p:f()"/></xsl:template>`, "", `<xsl:function name="p:f"><xsl:sequence select="'U'"/></xsl:function>`, `<xsl:apply-templates select="(1,2)" mode="p:m"/>`, "LL")
	add("predicate lexical function scope", publicMode+`<xsl:function name="p:f"><xsl:sequence select="true()"/></xsl:function><xsl:template match="n[p:f()]" mode="p:m">L</xsl:template>`, "", `<xsl:function name="p:f"><xsl:sequence select="false()"/></xsl:function>`, nodeCall, "L")
	add("apply-imports in an external helper", publicMode+libraryRule+`<xsl:template name="p:imports" visibility="public"><xsl:apply-imports/></xsl:template>`, `<xsl:override><xsl:template match="n" mode="p:m">U<xsl:call-template name="p:imports"/></xsl:template></xsl:override>`, "", nodeCall, "U")

	tests[len(tests)-1].oracleWant = "UL"

	add("hidden current mode across an overridden helper", publicMode+`<xsl:template name="p:walk" visibility="public"/><xsl:template name="p:run" visibility="public">`+nodeCall+`</xsl:template><xsl:template match="n" mode="p:m"><xsl:call-template name="p:walk"/></xsl:template><xsl:template match="i" mode="p:m">L</xsl:template>`, `<xsl:accept component="mode" names="p:m" visibility="hidden"/><xsl:override><xsl:template name="p:walk"><xsl:apply-templates mode="#current"/></xsl:template></xsl:override>`, `<xsl:mode name="p:m"/><xsl:template match="n" mode="p:m">U</xsl:template>`, runCall+nodeCall, "LU")

	for _, visibility := range []string{visibilityPrivate, "final"} {
		add("cannot extend "+visibility+" mode", strings.ReplaceAll(publicMode, `visibility="public"`, `visibility="`+visibility+`"`), `<xsl:override><xsl:template match="n" mode="p:m">U</xsl:template></xsl:override>`, "", nodeCall, "XTSE3060")
	}

	add("rebuild accepted mode index", publicMode+strings.Repeat(`<xsl:template match="n[false()]" mode="p:m"/>`, 20)+libraryRule, `<xsl:override><xsl:template match="n" mode="p:m" priority="-100">U<xsl:next-match/></xsl:template></xsl:override>`, "", nodeCall, "UL")

	for _, next := range []string{`<xsl:next-match/>`, `<xsl:apply-imports/>`} {
		declarations := func(value string) string {
			return `<xsl:function name="p:f"><xsl:sequence select="'` + value + `'"/></xsl:function>`
		}
		override := `<xsl:override><xsl:template match="n" mode="p:m"><xsl:value-of select="p:f()"/>` + next + `</xsl:template></xsl:override>`
		library := packageSheet(`name="`+libraryName+`"`, publicMode+declarations("Q")+`<xsl:template match="n" mode="p:m"><xsl:value-of select="p:f()"/></xsl:template><xsl:template name="p:run" visibility="public">`+nodeCall+`</xsl:template>`)
		middle := packageSheet(`name="`+middleName+`"`, `<xsl:use-package name="`+libraryName+`"><xsl:accept component="mode" names="p:m" visibility="public"/><xsl:accept component="template" names="p:run" visibility="public"/>`+override+`</xsl:use-package>`+declarations("P"))
		using := packageSheet(`name="urn:mode-user"`, `<xsl:use-package name="`+middleName+`">`+override+`</xsl:use-package>`+declarations("R")+`<xsl:template name="start" visibility="public">`+runCall+`</xsl:template>`)

		want := "RPQ"
		if next == `<xsl:apply-imports/>` {
			want = "XTSE3460"
		}

		tests = append(tests, packageModeCase{name: "three-package chain " + next, using: using, want: want, libraries: map[string]string{libraryName: library, middleName: middle}})
	}

	tests = append(tests, packageModeCase{name: "homonymous accepted modes", using: packageSheet(`name="urn:mode-user"`, `<xsl:use-package name="`+libraryName+`"><xsl:accept component="mode" names="p:m" visibility="public"/></xsl:use-package><xsl:use-package name="`+middleName+`"><xsl:accept component="mode" names="p:m" visibility="public"/></xsl:use-package><xsl:template name="start" visibility="public">`+nodeCall+`</xsl:template>`), want: "XTSE3050", libraries: map[string]string{
		libraryName: packageSheet(`name="`+libraryName+`"`, publicMode+libraryRule), middleName: packageSheet(`name="`+middleName+`"`, publicMode+libraryRule),
	}})
	tests[len(tests)-1].oracleWant = "L"

	return tests
}

func TestPackageModeBindings(t *testing.T) {
	for _, test := range packageModeCases() {
		t.Run(test.name, func(t *testing.T) {
			e := engine(t, transform.Config{PackageResolver: transform.PackageResolverFunc(func(ctx context.Context, name, _ string) (transform.PackageResource, error) {
				if source, ok := test.libraries[name]; ok {
					return transform.PackageResource{BaseURI: name, Reader: io.NopCloser(strings.NewReader(source))}, ctx.Err()
				}

				return transform.PackageResource{}, transform.ErrResource
			})})
			for _, nested := range []bool{false, true} {
				got, err := resourceStylesheetResult(t, e, test.using, nested)
				if comparisonErrorCode(test.want) {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != test.want {
						t.Fatal(nested, got, err, test.want)
					}

					continue
				}

				if err != nil || got != test.want {
					t.Fatal(nested, got, err, test.want)
				}
			}
		})
	}
}

func TestPackageTemplateBindingVisibility(t *testing.T) {
	e := engine(t, transform.Config{PackageResolver: transform.PackageResolverFunc(func(ctx context.Context, name, _ string) (transform.PackageResource, error) {
		if name != "urn:template-library" {
			return transform.PackageResource{}, transform.ErrResource
		}

		return transform.PackageResource{BaseURI: "urn:template-source", Reader: io.NopCloser(strings.NewReader(`<xsl:package xmlns:xsl="http://www.w3.org/1999/XSL/Transform" name="urn:template-library" package-version="1" version="3.0"><xsl:template name="helper" visibility="public">ok</xsl:template></xsl:package>`))}, ctx.Err()
	})})

	for _, hidden := range []bool{false, true} {
		source := sheet(version30, `<xsl:use-package name="urn:template-library"><xsl:accept component="template" names="helper" visibility="private"/></xsl:use-package><xsl:template name="start"><xsl:call-template name="helper"/></xsl:template>`)
		if hidden {
			source = strings.Replace(source, `visibility="private"`, `visibility="hidden"`, 1)
		}

		for _, nested := range []bool{false, true} {
			if !hidden {
				got, err := resourceStylesheetResult(t, e, source, nested)
				if err != nil || got != "ok" {
					t.Fatal(nested, got, err)
				}

				continue
			}

			var err error
			if nested {
				_, err = resourceStylesheetResult(t, e, source, true)
			} else {
				_, err = e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{})
			}

			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != errCodeXTSE0650 {
				t.Fatal(nested, err)
			}
		}
	}
}

func TestErrorSourceLinesInModules(t *testing.T) {
	const module = `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0">
<xsl:template name="raise">
<xsl:sequence select="1 idiv 0"/>
</xsl:template>
</xsl:stylesheet>`
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(module)), ctx.Err()
	})})
	for _, declaration := range []string{"include", "import"} {
		body := `<xsl:` + declaration + ` href="urn:line-module"/><xsl:template name="start"><xsl:try><xsl:call-template name="raise"/><xsl:catch xmlns:err="http://www.w3.org/2005/xqt-errors"><xsl:value-of select="concat($err:module, ':', $err:line-number)"/></xsl:catch></xsl:try></xsl:template>`
		for _, nested := range []bool{false, true} {
			got, err := resourceStylesheetResult(t, e, sheet(version30, body), nested)
			if err != nil || got != "urn:line-module:3" {
				t.Fatal(declaration, nested, got, err)
			}
		}
	}
}

func TestUseWhenDocumentAvailability(t *testing.T) {
	for _, version := range []string{version20, version30} {
		loads := 0
		e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
			loads++
			return io.NopCloser(strings.NewReader(`<r/>`)), ctx.Err()
		})})
		body := `<xsl:template name="start"><xsl:text use-when="doc-available('urn:probe')">static:</xsl:text><xsl:value-of select="doc-available('urn:probe')"/></xsl:template>`
		for _, nested := range []bool{false, true} {
			before := loads
			got, err := resourceStylesheetResult(t, e, sheet(version, body), nested)
			want, reads := "static:true", 2
			if version == version20 && !nested {
				want, reads = nameTrue, 1
			}
			if err != nil || got != want || loads-before != reads {
				t.Fatal(version, nested, got, err, loads-before, want, reads)
			}
		}
	}
}

func TestSourceDocumentIdentity(t *testing.T) {
	for _, uri := range []string{"urn:source-document", "file:///virtual/source.xml", "file:/virtual/source.xml", "file:///virtual/space%20name.xml"} {
		t.Run(uri, func(t *testing.T) {
			loads := 0
			loader := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
				loads++
				return io.NopCloser(strings.NewReader(`<r/>`)), ctx.Err()
			})})
			value, ok := evaluate(t, loader, `doc('`+uri+`')`, transform.XPath31).At(0)
			if !ok {
				t.Fatal("missing source document")
			}
			node, ok := value.Node()
			if !ok {
				t.Fatal("source is not a node")
			}
			source := node.Document()
			for _, version := range []string{version20, version30} {
				program := sheet(version, `<xsl:template match="/"><xsl:value-of select="doc(document-uri(.)) is ."/><xsl:value-of select="document(document-uri(.)) is ."/></xsl:template>`)
				out, err := stylesheet(t, loader, program).Transform(t.Context(), source, transform.XSLTContext{})
				if err != nil || string(out.Primary) != "truetrue" || loads != 1 {
					t.Fatal(version, out, err, loads)
				}
				expression := `transform(map{'stylesheet-text':$stylesheet,'source-node':$source,'delivery-format':'serialized'})?output`
				result, err := query(t, loader, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{
					{Local: variableStylesheet}: transform.Values(transform.String(program)),
					{Local: sourceName}:         transform.Values(value),
				}})
				if err != nil || text(t, result) != "truetrue" || loads != 1 {
					t.Fatal(version, result, err, loads)
				}
			}
		})
	}
}

func TestCollectionDocumentIdentity(t *testing.T) {
	const memberURI = "urn:collection-member"

	loader := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
		if uri != memberURI {
			return nil, transform.ErrResource
		}

		return io.NopCloser(strings.NewReader(`<r/>`)), ctx.Err()
	})})
	first := evaluate(t, loader, `doc('`+memberURI+`')`, transform.XPath31)
	second := evaluate(t, loader, `doc('`+memberURI+`')`, transform.XPath31)
	child := evaluate(t, loader, `doc('`+memberURI+`')/r`, transform.XPath31)
	firstValue, _ := first.At(0)
	secondValue, _ := second.At(0)
	loads, calls := 0, 0
	e := engine(t, transform.Config{
		Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
			loads++
			return io.NopCloser(strings.NewReader(`<r/>`)), ctx.Err()
		}),
		CollectionResolver: collectionResolverFixture{collection: func(ctx context.Context, uri string) (transform.Sequence, error) {
			calls++

			switch uri {
			case "urn:child":
				return child, ctx.Err()
			case "urn:conflict":
				return transform.Values(firstValue, secondValue), ctx.Err()
			default:
				return first, ctx.Err()
			}
		}},
	})

	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, expression := range []string{
			`collection('urn:members') is collection('urn:members')`,
			`for $d in collection('urn:members') return doc(document-uri($d)) is $d`,
			`for $n in collection('urn:child') return doc(document-uri(root($n))) is root($n)`,
			`for $f in collection#1 return $f('urn:members') is $f('urn:members')`,
		} {
			if version == transform.XPath20 && strings.Contains(expression, "#") {
				continue
			}

			before := calls
			if got := text(t, evaluate(t, e, expression, version)); got != nameTrue || calls != before+1 || loads != 0 {
				t.Fatal(version, expression, got, calls, loads)
			}
		}

		for _, expression := range []string{
			`collection('urn:conflict')`,
			`for $d in doc('` + memberURI + `') return count(collection('urn:members'))`,
		} {
			_, err := query(t, e, expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})

			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != "FODC0003" {
				t.Fatal(version, expression, err)
			}
		}

		loads = 0
	}

	for _, version := range []string{version20, version30} {
		source := sheet(version, `<xsl:template name="start"><xsl:sequence select="collection('urn:conflict')"/></xsl:template>`)
		for _, nested := range []bool{false, true} {
			_, err := resourceStylesheetResult(t, e, source, nested)

			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != "FODC0003" {
				t.Fatal(version, nested, err)
			}
		}
	}
}

func TestCollectionStabilityAcrossXSLT(t *testing.T) {
	loader := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`<r> <a/> </r>`)), ctx.Err()
	})})
	members := evaluate(t, loader, `doc('urn:member')`, transform.XPath31)
	collections, uris, loads := 0, 0, 0

	e := engine(t, transform.Config{
		CollectionResolver: collectionResolverFixture{
			collection: func(ctx context.Context, _ string) (transform.Sequence, error) {
				collections++
				return members, ctx.Err()
			},
			uris: func(ctx context.Context, _ string) ([]string, error) {
				uris++
				return []string{"urn:member"}, ctx.Err()
			},
		},
		Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
			loads++
			return nil, transform.ErrResource
		}),
	})
	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		before := uris
		if got := text(t, evaluate(t, e, `deep-equal(uri-collection('urn:members'), uri-collection('urn:members'))`, version)); got != nameTrue || uris != before+1 {
			t.Fatal(version, got, uris, before)
		}
	}

	for _, version := range []string{version20, version30} {
		for _, strip := range []string{"", `<xsl:strip-space elements="*"/>`} {
			body := `<xsl:variable name="first" select="collection('urn:members')"/><xsl:value-of select="$first is collection('urn:members')"/><xsl:value-of select="doc(document-uri($first)) is $first"/>`
			want, uriCalls := "truetrue", 0

			if version == version30 {
				body += `<xsl:variable name="uris" select="uri-collection('urn:members')"/><xsl:value-of select="deep-equal($uris,uri-collection('urn:members'))"/>`
				want += nameTrue
				uriCalls = 1
			}

			source := sheet(version, strip+`<xsl:output method="text"/><xsl:template name="start">`+body+`</xsl:template>`)

			for _, nested := range []bool{false, true} {
				beforeCollections, beforeURIs := collections, uris

				got, err := resourceStylesheetResult(t, e, source, nested)
				if err != nil {
					t.Fatal(version, strip, nested, err)
				}

				if got != want || collections != beforeCollections+1 || uris != beforeURIs+uriCalls || loads != 0 {
					t.Fatal(version, strip, nested, got, collections, uris, loads)
				}
			}
		}
	}
}

func TestMergeSourceContracts(t *testing.T) {
	for _, test := range []struct {
		name    string
		anchors string
		action  string
		attr    string
		want    string
		reads   int
	}{
		{"integer URI", `1`, `.`, "", "XPTY0004", 0},
		{"validate all URI items before reading", `('urn:one',1)`, `.`, "", "XPTY0004", 0},
		{"map URI", `map{}`, `.`, "", "FOTY0013", 0},
		{"promoted URI", `xs:anyURI('urn:one')`, `concat(.,':',current())`, "", "node:node", 1},
		{"atomized URI", `parse-xml('&lt;r>urn:one&lt;/r>')/r`, `.`, "", "node", 1},
		{"array URI", `['urn:one',['urn:two']]`, `.`, "", "node", 2},
		{"document anchor positions", `('urn:one','urn:two')`, `.`, ``, "node:1:2node:2:2", 2},
		{"streamable position", `'urn:one'`, `position()`, ` streamable="yes"`, "1", 1},
		{"streamable absent size", `'urn:one'`, `last()`, ` streamable="yes"`, "XPDY0002", 1},
		{"streamable captured size", `'urn:one'`, `last#0()`, ` streamable="yes"`, "XPDY0002", 1},
		{"rebound type prefix", `Q{http://www.w3.org/2001/XMLSchema}anyURI('urn:one')`, `.`, "", "node", 1},
		{"streamable predicate focus", `'urn:one'`, `(10,20)[position()=last()]`, ` streamable="yes"`, "20", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, nested := range []bool{false, true} {
				reads := 0
				e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
					reads++
					if uri != "urn:one" && uri != "urn:two" {
						t.Fatal(uri)
					}
					return io.NopCloser(strings.NewReader(`<r>node</r>`)), nil
				})})
				selection := `r`
				if test.name == "document anchor positions" {
					selection = `concat(r,':',position(),':',last())`
				}
				source := sheet(version30, `<xsl:template name="start"><xsl:for-each select="99"><xsl:merge><xsl:merge-source for-each-source="`+test.anchors+`" select="`+selection+`"`+test.attr+`><xsl:merge-key select="."/></xsl:merge-source><xsl:merge-action><xsl:value-of select="`+test.action+`"/></xsl:merge-action></xsl:merge></xsl:for-each></xsl:template>`)
				if test.name == "rebound type prefix" {
					source = strings.Replace(source, `xmlns:xs="http://www.w3.org/2001/XMLSchema"`, `xmlns:xs="urn:rebound"`, 1)
				}
				got, err := resourceStylesheetResult(t, e, source, nested)
				if comparisonErrorCode(test.want) {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != test.want {
						t.Fatal(nested, got, err, test.want)
					}
				} else if err != nil || got != test.want {
					t.Fatal(nested, got, err, test.want)
				}
				if reads != test.reads {
					t.Fatalf("nested=%t: %d resource reads, want %d", nested, reads, test.reads)
				}
			}
		})
	}
}

func TestXPathTransformResources(t *testing.T) {
	source := sheet(version30, `<xsl:template name="start"><xsl:value-of select="unparsed-text('urn:payload')"/></xsl:template>`)

	for _, maxResources := range []int{1, 2} {
		var readers []*lifecycleReader

		e := engine(t, transform.Config{Limits: transform.Limits{MaxResources: maxResources}, Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
			body := source

			switch uri {
			case "mem://suite/styles/main.xsl":
			case "urn:payload":
				body = "payload"
			default:
				return nil, transform.ErrResource
			}

			r := &lifecycleReader{Reader: strings.NewReader(body)}
			readers = append(readers, r)

			return r, ctx.Err()
		})})

		program, err := e.CompileXPath(t.Context(), `transform(map{'stylesheet-location':'styles/main.xsl','initial-template':QName('', 'start'),'delivery-format':'serialized'})?output`, transform.XPathOptions{BaseURI: "mem://suite/query.xq"})
		if err != nil {
			t.Fatal(err)
		}

		result, err := program.Evaluate(t.Context(), nil, transform.XPathContext{})
		if maxResources == 1 {
			if !errors.Is(err, transform.ErrLimit) || result != (transform.Sequence{}) {
				t.Fatal("nested resource budget", result, err)
			}
		} else if err != nil || text(t, result) != "payload" {
			t.Fatal(result, err)
		}

		for _, reader := range readers {
			if !reader.closed {
				t.Fatal("resource reader was not closed")
			}
		}
	}

	failure := errors.New("stylesheet resolver failure")
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) { return nil, failure })})

	_, err := query(t, e, `transform(map{'stylesheet-location':'urn:missing'})`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
	if !errors.Is(err, failure) || !errors.Is(err, transform.ErrResource) {
		t.Fatal("resolver cause was lost", err)
	}
}

func readWriteConflictCases() []struct {
	name string
	body string
	data string
} {
	return []struct {
		name string
		body string
		data string
	}{
		{"doc", `<xsl:value-of select="doc('urn:shared')/r"/>`, `<r>1</r>`},
		{"doc reference", `<xsl:value-of select="(doc#1)('urn:shared')/r"/>`, `<r>1</r>`},
		{"document", `<xsl:value-of select="document('urn:shared')/r"/>`, `<r>1</r>`},
		{"doc available", `<xsl:value-of select="doc-available('urn:shared')"/>`, `<r>1</r>`},
		{"text", `<xsl:value-of select="unparsed-text('urn:shared')"/>`, "text"},
		{"text lookup", `<xsl:value-of select="function-lookup(QName('http://www.w3.org/2005/xpath-functions','unparsed-text'),1)('urn:shared')"/>`, "text"},
		{"text apply", `<xsl:value-of select="apply(unparsed-text#1,['urn:shared'])"/>`, "text"},
		{"text lines", `<xsl:value-of select="unparsed-text-lines('urn:shared')"/>`, "text\n"},
		{"text available", `<xsl:value-of select="unparsed-text-available('urn:shared')"/>`, "text"},
		{"JSON", `<xsl:value-of select="json-doc('urn:shared')?k"/>`, `{"k":1}`},
		{"source document", `<xsl:source-document href="urn:shared"><xsl:value-of select="r"/></xsl:source-document>`, `<r>1</r>`},
		{"evaluate text", `<xsl:evaluate xpath="&quot;unparsed-text('urn:shared')&quot;"/>`, "text"},
		{"parsed entity", `<xsl:value-of select="parse-xml('&lt;!DOCTYPE r [&lt;!ENTITY e SYSTEM &quot;urn:shared&quot;>]>&lt;r>&amp;e;&lt;/r>')/r"/>`, `<v>1</v>`},
		{"external DTD", `<xsl:value-of select="parse-xml('&lt;!DOCTYPE r SYSTEM &quot;urn:shared&quot;>&lt;r>&amp;e;&lt;/r>')/r"/>`, `<!ENTITY e "ok">`},
		{"parameter document", `<xsl:variable name="uri" select="'urn:shared'"/><xsl:result-document href="urn:other" parameter-document="{$uri}"><out/></xsl:result-document>`, `<serialization-parameters xmlns="http://www.w3.org/2010/xslt-xquery-serialization"><indent value="no"/></serialization-parameters>`},
	}
}

func TestXSLTReadWriteConflicts(t *testing.T) {
	for _, test := range readWriteConflictCases() {
		for _, readFirst := range []bool{false, true} {
			for _, nested := range []bool{false, true} {
				var readers []*lifecycleReader
				e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
					if uri != "urn:shared" {
						return nil, transform.ErrResource
					}
					r := &lifecycleReader{Reader: strings.NewReader(test.data)}
					readers = append(readers, r)
					return r, ctx.Err()
				})})
				const write = `<xsl:result-document href="urn:shared"><out/></xsl:result-document>`
				body := write + test.body
				if readFirst {
					body = test.body + write
				}
				got, err := resourceStylesheetResult(t, e, sheet(version30, `<xsl:template name="start">`+body+`</xsl:template>`), nested)
				var detail *transform.Error
				if got != "" || !errors.As(err, &detail) || detail.Code != "XTDE1500" {
					t.Fatal(test.name, readFirst, nested, got, err)
				}
				for _, reader := range readers {
					if !reader.closed {
						t.Fatal(test.name, "reader not closed", reader.closed)
					}
				}
			}
		}
	}
}

func TestXSLTReadWriteRecovery(t *testing.T) {
	const catchCode = `<xsl:catch><xsl:value-of xmlns:err="http://www.w3.org/2005/xqt-errors" select="local-name-from-QName($err:code)"/></xsl:catch>`
	for _, test := range []struct {
		name string
		body string
		data string
		want string
	}{
		{"cache survives rejected output", `<xsl:variable name="d" select="doc('urn:shared')"/><xsl:value-of select="$d/r"/><xsl:try><xsl:result-document href="urn:shared"><out/></xsl:result-document>` + catchCode + `</xsl:try><xsl:value-of select="$d is doc('urn:shared')"/>`, `<r>1</r>`, "1XTDE1500true"},
		{"failed retrieval", `<xsl:try><xsl:value-of select="doc('urn:missing')"/><xsl:catch/></xsl:try><xsl:result-document href="urn:missing"><out/></xsl:result-document>ok`, `<r>1</r>`, "ok"},
		{"failed source retrieval", `<xsl:try><xsl:source-document href="urn:missing"><xsl:sequence select="."/></xsl:source-document><xsl:catch/></xsl:try><xsl:result-document href="urn:missing"><out/></xsl:result-document>ok`, `<r>1</r>`, "ok"},
		{"failed output releases URI", `<xsl:try><xsl:result-document href="urn:shared"><xsl:sequence select="error()"/></xsl:result-document><xsl:catch/></xsl:try><xsl:value-of select="doc('urn:shared')/r"/>`, `<r>1</r>`, "1"},
		{"malformed input was read", `<xsl:try><xsl:value-of select="doc('urn:shared')"/><xsl:catch/></xsl:try><xsl:try><xsl:result-document href="urn:shared"><out/></xsl:result-document>` + catchCode + `</xsl:try>`, `<r>`, "XTDE1500"},
		{"read rejection preserves output reservation", `<xsl:result-document href="urn:shared"><out/></xsl:result-document><xsl:try><xsl:value-of select="unparsed-text('urn:shared')"/>` + catchCode + `</xsl:try>|<xsl:try><xsl:result-document href="urn:shared"><out/></xsl:result-document>` + catchCode + `</xsl:try>`, "text", "XTDE1500|XTDE1490"},
	} {
		for _, nested := range []bool{false, true} {
			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
				if uri != "urn:shared" {
					return nil, transform.ErrResource
				}
				return io.NopCloser(strings.NewReader(test.data)), ctx.Err()
			})})
			got, err := resourceStylesheetResult(t, e, sheet(version30, `<xsl:template name="start">`+test.body+`</xsl:template>`), nested)
			if err != nil || got != test.want {
				t.Fatal(test.name, nested, got, err)
			}
		}
	}
}

func TestXSLTCollectionReadWriteConflicts(t *testing.T) {
	var members transform.Sequence
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`<r>1</r>`)), ctx.Err()
	}), CollectionResolver: collectionResolverFixture{collection: func(ctx context.Context, _ string) (transform.Sequence, error) {
		return members, ctx.Err()
	}, uris: func(ctx context.Context, _ string) ([]string, error) {
		return []string{"urn:shared"}, ctx.Err()
	}}})
	members = evaluate(t, e, `doc('urn:shared')`, transform.XPath31)
	const write = `<xsl:result-document href="urn:shared"><out/></xsl:result-document>`
	for _, read := range []string{`<xsl:value-of select="collection('urn:c')/r"/>`, `<xsl:value-of select="collection('urn:c')/r"/><xsl:value-of select="collection('urn:c')/r"/>`} {
		for _, body := range []string{read + write, write + read} {
			for _, nested := range []bool{false, true} {
				_, err := resourceStylesheetResult(t, e, sheet(version30, `<xsl:template name="start">`+body+`</xsl:template>`), nested)
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != "XTDE1500" {
					t.Fatal(nested, body, err)
				}
			}
		}
	}
	for _, nested := range []bool{false, true} {
		got, err := resourceStylesheetResult(t, e, sheet(version30, `<xsl:template name="start"><xsl:value-of select="count(uri-collection('urn:c'))"/>`+write+`</xsl:template>`), nested)
		if err != nil || got != "1" {
			t.Fatal(nested, got, err)
		}
	}
}

func TestXSLTPrimaryReadWriteConflicts(t *testing.T) {
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`<r>1</r>`)), ctx.Err()
	})})
	for _, body := range []string{`<xsl:value-of select="doc('urn:shared')/r"/>`, `prefix<xsl:value-of select="doc('urn:shared')/r"/>`} {
		source := sheet(version30, `<xsl:template name="start">`+body+`</xsl:template>`)
		result, err := stylesheet(t, e, source).Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, BaseOutputURI: "urn:shared"})
		var detail *transform.Error
		if result != nil || !errors.As(err, &detail) || detail.Code != "XTDE1500" {
			t.Fatal(body, result, err)
		}
	}
	for _, entry := range []string{`'initial-template':QName('', 'start')`, `'initial-function':QName('urn:f','start'),'function-params':[]`} {
		source := sheet(version30, `<xsl:template name="start"><xsl:sequence select="'ok'"/></xsl:template><xsl:function xmlns:f="urn:f" name="f:start" visibility="public"><xsl:sequence select="'ok'"/></xsl:function>`)
		expression := `let $source := doc('urn:shared') return transform(map{'stylesheet-text':$stylesheet,'source-node':$source,'base-output-uri':'urn:shared','delivery-format':'serialized',` + entry + `})`
		values, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: variableStylesheet}: transform.Values(transform.String(source))}})
		var detail *transform.Error
		if values.Len() != 0 || !errors.As(err, &detail) || detail.Code != "XTDE1500" {
			t.Fatal(entry, values, err)
		}
	}
}

func TestXSLTNestedResourceScopes(t *testing.T) {
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`<r>1</r>`)), ctx.Err()
	})})
	const (
		read  = `<xsl:value-of select="doc('urn:shared')/r"/>`
		write = `<xsl:result-document href="urn:shared"><out/></xsl:result-document>`
	)
	for _, test := range []struct {
		outer string
		inner string
		want  string
	}{
		{read, write + `inner`, "1inner"},
		{write, read, "1"},
	} {
		var escaped strings.Builder
		if err := xml.EscapeText(&escaped, []byte(sheet(version30, `<xsl:template name="start">`+test.inner+`</xsl:template>`))); err != nil {
			t.Fatal(err)
		}
		source := sheet(version30, `<xsl:variable name="inner" as="xs:string"><xsl:text>`+escaped.String()+`</xsl:text></xsl:variable><xsl:template name="start">`+test.outer+`<xsl:value-of select="transform(map{'stylesheet-text':$inner,'initial-template':QName('', 'start'),'delivery-format':'serialized'})?output"/></xsl:template>`)
		for _, nested := range []bool{false, true} {
			got, err := resourceStylesheetResult(t, e, source, nested)
			if err != nil || got != test.want {
				t.Fatal(nested, test.outer, got, err)
			}
		}
	}
}

func TestEscapedFunctionResourceScopes(t *testing.T) {
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`<r>1</r>`)), ctx.Err()
	})})
	producer := sheet(version30, `<xsl:function name="Q{urn:f}read" as="xs:string"><xsl:sequence select="string(doc('urn:shared')/r)"/></xsl:function><xsl:template name="start"><xsl:sequence select="Q{urn:f}read#0"/></xsl:template>`)
	result, err := stylesheet(t, e, producer).Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: transform.ResultRaw})
	if err != nil {
		t.Fatal(err)
	}
	const (
		read  = `<xsl:value-of select="$reader()"/>`
		write = `<xsl:result-document href="urn:shared"><out/></xsl:result-document>`
	)
	for _, body := range []string{read + write, write + read} {
		source := sheet(version30, `<xsl:param name="reader" as="function() as xs:string"/><xsl:template name="start">`+body+`</xsl:template>`)
		got, err := stylesheet(t, e, source).Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, Parameters: transform.Bindings{{Local: "reader"}: result.Primary()}})
		var detail *transform.Error
		if got != nil || !errors.As(err, &detail) || detail.Code != "XTDE1500" {
			t.Fatal(body, got, err)
		}
		values, err := query(t, e, `transform(map{'stylesheet-text':$stylesheet,'stylesheet-params':map{QName('', 'reader'):$reader},'initial-template':QName('', 'start'),'delivery-format':'serialized'})?output`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: variableStylesheet}: transform.Values(transform.String(source)), {Local: "reader"}: result.Primary()}})
		if values.Len() != 0 || !errors.As(err, &detail) || detail.Code != "XTDE1500" {
			t.Fatal("nested", body, values, err)
		}
	}
}

func TestXSLTDocumentFunctionContracts(t *testing.T) {
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`<r>1</r>`)), ctx.Err()
	})})
	for _, test := range documentFunctionContractCases() {
		t.Run(test.expression, func(t *testing.T) {
			source := sheet(version30, `<xsl:template name="start">`+valueOfExpression(test.expression)+`</xsl:template>`)
			for _, nested := range []bool{false, true} {
				got, err := resourceStylesheetResult(t, e, source, nested)
				if comparisonErrorCode(test.want) {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != test.want {
						t.Fatal(nested, got, err, test.want)
					}
				} else if err != nil || got != test.want {
					t.Fatal(nested, got, err, test.want)
				}
			}
		})
	}
}

func TestXSLTDocumentSelections(t *testing.T) {
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
		if uri != "urn:shared" {
			return nil, transform.ErrResource
		}
		return io.NopCloser(strings.NewReader(`<r><a xml:id="a"/><b xml:id="b"/></r>`)), ctx.Err()
	})})
	for _, call := range []string{`document`, `(document#1)`, `function-lookup(QName('http://www.w3.org/2005/xpath-functions','document'),1)`, `document(?)`} {
		for _, test := range []struct {
			argument string
			want     string
		}{
			{`42`, errCodeXPTY0004},
			{`[]`, errCodeXPTY0004},
			{`map{}`, errCodeXPTY0004},
			{`('urn:shared#b','urn:shared#a','urn:shared#a')`, "a,b"},
			{`('urn:shared#missing','urn:shared#b')`, "b"},
			{`('urn:shared','urn:shared#a','urn:shared')`, ",a"},
		} {
			expression := `string-join(for $n in ` + call + `(` + test.argument + `) return local-name($n),',')`
			t.Run(expression, func(t *testing.T) {
				source := sheet(version30, `<xsl:template name="start">`+valueOfExpression(expression)+`</xsl:template>`)
				for _, nested := range []bool{false, true} {
					got, err := resourceStylesheetResult(t, e, source, nested)
					if comparisonErrorCode(test.want) {
						var detail *transform.Error
						if !errors.As(err, &detail) || detail.Code != test.want {
							t.Fatal(nested, got, err, test.want)
						}
					} else if err != nil || got != test.want {
						t.Fatal(nested, got, err, test.want)
					}
				}
			})
		}
	}
}

type documentBaseCase struct {
	name   string
	global string
	body   string
	want   string
	reads  int
}

func documentBaseCases() []documentBaseCase {
	tests := make([]documentBaseCase, 0, 13)
	tests = append(tests, []documentBaseCase{
		{"absolute orphan base", `<xsl:variable name="base" as="text()"><xsl:text>ignored</xsl:text></xsl:variable>`, `local-name(document('DOC',$base)/*)`, "loaded", 1},
		{"absolute node URI", `<xsl:variable name="uri" as="text()"><xsl:text>DOC</xsl:text></xsl:variable>`, `local-name(document($uri)/*)`, "loaded", 1},
		{"explicit XML base", `<xsl:variable name="base"><r xml:base="DOC"/></xsl:variable>`, `local-name(document('data.xml',$base/r)/*)`, "loaded", 1},
		{"node XML base", `<xsl:variable name="uri"><r xml:base="DOC">data.xml</r></xsl:variable>`, `local-name(document($uri/r/text())/*)`, "loaded", 1},
		{"stylesheet fragment", `<d:ref xmlns:d="urn:data" xml:id="picked"/>`, `local-name(document('#picked'))`, "ref", 0},
		{"encoded stylesheet fragment", `<d:ref xmlns:d="urn:data" xml:id="picked"/>`, `local-name(document('#%70icked'))`, "ref", 0},
		{"empty node base", `<xsl:variable name="base"><r xml:base="DOC"/></xsl:variable>`, `local-name(document('',$base/r)/*)`, "loaded", 1},
		{"missing node base", `<xsl:variable name="base" as="text()"><xsl:text>ignored</xsl:text></xsl:variable>`, `local-name(document('data.xml',$base)/*)`, "XTDE1162", 0},
		{"module document identity", "", `document('') is doc(static-base-uri())`, "true", 0},
		{"empty URI sequence", `<xsl:variable name="base" as="text()"><xsl:text>ignored</xsl:text></xsl:variable>`, `empty(document((),$base))`, "true", 0},
	}...)
	for _, call := range []string{`document#1`, `function-lookup(QName('http://www.w3.org/2005/xpath-functions','document'),1)`, `document(?)`} {
		tests = append(tests, documentBaseCase{call, `<xsl:variable name="loader" xml:base="DOC" select="` + call + `"/>`, `local-name($loader('data.xml')/*)`, "loaded", 1})
	}
	return tests
}

func documentBaseSource(test documentBaseCase, docURI string) string {
	global := strings.ReplaceAll(test.global, "DOC", docURI)
	body := valueOfExpression(strings.ReplaceAll(test.body, "DOC", docURI))
	if strings.Contains(test.body, "$loader") {
		body = `<xsl:for-each xml:base="elsewhere/" select="1">` + body + `</xsl:for-each>`
	}
	return sheet(version30, global+`<xsl:template name="start">`+body+`</xsl:template>`)
}

func TestXSLTFileResourceURIs(t *testing.T) {
	files := fstest.MapFS{"dir with space/data.xml": &fstest.MapFile{Data: []byte(`<r xml:id="picked">42</r>`)}}
	for _, base := range []string{"file:///virtual/", "file:/virtual/", "file:///C:/virtual/"} {
		resolver, err := resource.NewFSResolver(resource.FSConfig{FS: files, BaseURI: base})
		if err != nil {
			t.Fatal(err)
		}
		for _, rejected := range []string{"/virtual/dir%20with%20space/data.xml", "file://server/share/data.xml", "file:////server/share/data.xml", base + `%5Cserver/share/data.xml`} {
			if reader, resolveErr := resolver.Resolve(t.Context(), rejected); reader != nil || !errors.Is(resolveErr, resource.ErrPolicy) {
				t.Fatal("filesystem URI policy changed", rejected, reader, resolveErr)
			}
		}
		for _, nested := range []bool{false, true} {
			reads := 0
			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
				reads++
				if uri != base+"dir%20with%20space/data.xml" {
					t.Errorf("resolver lost file URI or escaped path: %q", uri)
				}
				return resolver.Resolve(ctx, uri)
			})})
			body := `<xsl:template name="start"><xsl:variable name="d" select="doc('dir with space/data.xml')"/><xsl:value-of select="$d/r, $d is document('dir%20with%20space/data.xml'), document('dir%20with%20space/data.xml#picked'), document-uri($d) = '` + base + `dir%20with%20space/data.xml'" separator="|"/></xsl:template>`
			source := strings.Replace(sheet(version30, body), `version="3.0"`, `version="3.0" xml:base="`+base+`main.xsl"`, 1)
			got, executeErr := resourceStylesheetResult(t, e, source, nested)
			if executeErr != nil || got != "42|true|42|true" || reads != 1 {
				t.Fatal(base, nested, got, executeErr, reads)
			}

			for _, readFirst := range []bool{false, true} {
				read := `<xsl:value-of select="doc('dir with space/data.xml')/r"/>`
				write := `<xsl:result-document href="` + base + `dir%20with%20space/data.xml"><out/></xsl:result-document>`
				body = write + read
				if readFirst {
					body = read + write
				}
				source = strings.Replace(sheet(version30, `<xsl:template name="start">`+body+`</xsl:template>`), `version="3.0"`, `version="3.0" xml:base="`+base+`main.xsl"`, 1)
				_, executeErr = resourceStylesheetResult(t, e, source, nested)
				var detail *transform.Error
				if !errors.As(executeErr, &detail) || detail.Code != "XTDE1500" {
					t.Fatal("file URI read/write aliases diverged", base, nested, readFirst, executeErr)
				}
			}
		}
	}
}

func TestXSLTDocumentBaseURI(t *testing.T) {
	for _, test := range documentBaseCases() {
		t.Run(test.name, func(t *testing.T) {
			reads := 0
			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
				reads++
				if uri != "file:/docs/data.xml" {
					t.Errorf("wrong document URI %q", uri)
					return nil, transform.ErrResource
				}
				return io.NopCloser(strings.NewReader(`<loaded/>`)), ctx.Err()
			})})
			versions := []string{version30}
			if !strings.Contains(test.body, "$loader") {
				versions = append(versions, version20)
			}
			for _, version := range versions {
				source := strings.Replace(documentBaseSource(test, "file:/docs/data.xml"), `version="3.0"`, `version="`+version+`"`, 1)
				for _, nested := range []bool{false, true} {
					var got string
					var err error
					if nested {
						q, compileErr := e.CompileXPath(t.Context(), `transform(map{'stylesheet-text':$stylesheet,'stylesheet-base-uri':'file:/styles/main.xsl','source-node':parse-xml('<src xml:id="picked"/>'),'initial-template':QName('', 'start'),'delivery-format':'serialized'})?output`, transform.XPathOptions{Version: transform.XPath31, BaseURI: "file:/docs/data.xml"})
						if compileErr != nil {
							t.Fatal(compileErr)
						}
						result, evaluateErr := q.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: variableStylesheet}: transform.Values(transform.String(source))}})
						err = evaluateErr
						if err == nil {
							got = text(t, result)
						}
					} else {
						compiled, compileErr := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{BaseURI: "file:/styles/main.xsl"})
						err = compileErr
						if err == nil {
							doc, parseErr := e.Parse(t.Context(), []byte(`<src xml:id="picked"/>`))
							if parseErr != nil {
								t.Fatal(parseErr)
							}
							out, executeErr := compiled.Transform(t.Context(), doc, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
							err = executeErr
							if err == nil {
								got = string(out.Primary)
							}
						}
					}
					if comparisonErrorCode(test.want) {
						var detail *transform.Error
						if !errors.As(err, &detail) || detail.Code != test.want {
							t.Fatal(nested, got, err, test.want)
						}
					} else if err != nil || got != test.want {
						t.Fatal(nested, got, err, test.want)
					}
				}
			}
			if reads != 2*len(versions)*test.reads {
				t.Fatal("document reads", reads, 2*len(versions)*test.reads)
			}
		})
	}
}

func xsltFunctionTypeCases() map[string]string {
	return map[string]string{
		`current-output-uri#0 instance of function() as xs:anyURI?`:    nameTrue,
		`current-output-uri#0 instance of function() as xs:integer`:    nameFalse,
		`current-group#0 instance of function() as xs:string`:          nameFalse,
		`current-grouping-key#0 instance of function() as xs:integer`:  nameFalse,
		`regex-group#1 instance of function(xs:integer) as xs:string`:  nameTrue,
		`regex-group(?) instance of function(xs:integer) as xs:string`: nameTrue,
		`(regex-group#1)(1.5)`: errCodeXPTY0004,
		`function-lookup(QName('http://www.w3.org/2005/xpath-functions','regex-group'),1)('1')`: errCodeXPTY0004,
		`regex-group(())`:                    errCodeXPTY0004,
		`regex-group(xs:untypedAtomic('1'))`: "",
		`key#2 instance of function(xs:string,xs:anyAtomicType*) as node()*`:    nameTrue,
		`key#2 instance of function(xs:string,xs:anyAtomicType*) as xs:integer`: nameFalse,
		`document#2 instance of function(item()*,node()) as node()*`:            nameTrue,
		`document((),())`: errCodeXPTY0004,
		`current-merge-group#1 instance of function(xs:string) as item()*`: nameTrue,
		`current-merge-group(1)`:                                           errCodeXPTY0004,
		`current-merge-key#0 instance of function() as xs:integer`:         nameFalse,
		`unparsed-entity-uri('x',parse-xml('<r/>')) instance of xs:anyURI`: nameTrue,
		`unparsed-entity-uri('x')`:                                         "XPDY0002",
		`(1 to 1)!unparsed-entity-public-id('x')`:                          errCodeXPTY0004,
		`unparsed-entity-uri('x',())`:                                      errCodeXPTY0004,
		`unparsed-entity-public-id((),parse-xml('<r/>'))`:                  errCodeXPTY0004,
		`(current#0)()`: "XTDE1360",
	}
}

func TestXSLTFunctionTypes(t *testing.T) {
	e := engine(t, transform.Config{})
	for expression, want := range xsltFunctionTypeCases() {
		t.Run(expression, func(t *testing.T) {
			source := sheet(version30, `<xsl:template name="start">`+valueOfExpression(expression)+`</xsl:template>`)
			for _, nested := range []bool{false, true} {
				got, err := resourceStylesheetResult(t, e, source, nested)
				if comparisonErrorCode(want) {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != want {
						t.Fatal(nested, got, err, want)
					}
				} else if err != nil || got != want {
					t.Fatal(nested, got, err, want)
				}
			}
		})
	}
}

func TestSingleByteXMLResources(t *testing.T) {
	var readers []*lifecycleReader

	e := engine(t, transform.Config{AllowSingleByteEncodings: true, Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
		var source string

		switch uri {
		case "urn:latin-document":
			source = `<?xml version="1.0" encoding="ISO-8859-1"?><r>caf` + "\xe9" + `</r>`
		case "urn:latin-stylesheet":
			source = `<?xml version="1.0" encoding="ISO-8859-1"?>` + sheet(version30, `<xsl:template name="latin"><xsl:text>caf`+"\xe9"+`</xsl:text></xsl:template>`)
		default:
			return nil, transform.ErrResource
		}

		reader := &lifecycleReader{Reader: strings.NewReader(source)}
		readers = append(readers, reader)

		return reader, ctx.Err()
	})})

	if value := text(t, evaluate(t, e, `string(doc('urn:latin-document')/r)`, transform.XPath31)); value != xmlLatinText {
		t.Fatal(value)
	}

	source := `<?xml version="1.0" encoding="ASCII"?>` + sheet(version30, `<xsl:include href="urn:latin-stylesheet"/><xsl:template name="start"><xsl:call-template name="latin"/><xsl:text>:</xsl:text><xsl:value-of select="doc('urn:latin-document')/r"/></xsl:template>`)

	compiled, err := e.CompileXSLTReader(t.Context(), strings.NewReader(source), transform.XSLTOptions{})
	if err != nil {
		t.Fatal(err)
	}

	result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
	if err != nil || string(result.Primary) != "café:café" {
		t.Fatal(result, err)
	}

	for _, reader := range readers {
		if !reader.closed {
			t.Fatal("encoded XML resource was not closed")
		}
	}

	unicodeStylesheet := `<?xml version="1.0" encoding="ISO-8859-1"?>` + sheet(version30, `<xsl:template name="start"><xsl:text>café 中</xsl:text></xsl:template>`)
	for _, configured := range []*transform.Engine{e, engine(t, transform.Config{})} {
		value, err := query(t, configured, `transform(map{'stylesheet-text':$source,'initial-template':QName('', 'start'),'delivery-format':'serialized'})?output`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: sourceName}: transform.Values(transform.String(unicodeStylesheet))}})
		if err != nil || text(t, value) != xmlCharacters {
			t.Fatal("stylesheet text was reinterpreted as bytes", value, err)
		}

		bad := strings.Replace(unicodeStylesheet, `encoding="ISO-8859-1"`, `encoding="1bad"`, 1)
		_, err = query(t, configured, `transform(map{'stylesheet-text':$source,'initial-template':QName('', 'start')})`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: sourceName}: transform.Values(transform.String(bad))}})

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != "FOXT0003" {
			t.Fatal("malformed stylesheet declaration accepted", err)
		}
	}
}

func TestXMLIDResources(t *testing.T) {
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
		if uri != "urn:xmlid" {
			return nil, transform.ErrResource
		}

		return io.NopCloser(strings.NewReader(`<r xml:id=" &#x9;root&#xD; "/>`)), ctx.Err()
	})})
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		expression := `for $d in doc('urn:xmlid') return string($d/r/@xml:id) eq 'root' and id('root',$d) is $d/r`
		if got := text(t, evaluate(t, e, expression, version)); got != nameTrue {
			t.Fatal(version, got)
		}
	}
	for _, read := range []string{`doc('urn:xmlid')`, `document('urn:xmlid')`} {
		for _, nested := range []bool{false, true} {
			source := sheet(version30, `<xsl:template name="start"><xsl:variable name="d" select="`+read+`"/><xsl:value-of select="string($d/r/@xml:id) eq 'root' and id('root',$d) is $d/r"/></xsl:template>`)
			got, err := resourceStylesheetResult(t, e, source, nested)
			if err != nil || got != nameTrue {
				t.Fatal(read, nested, got, err)
			}
		}
	}
}

func TestCollectionVersionContracts(t *testing.T) {
	e := engine(t, transform.Config{CollectionResolver: collectionResolverFixture{collection: func(ctx context.Context, _ string) (transform.Sequence, error) {
		return transform.Values(transform.Integer(42)), ctx.Err()
	}}})
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		value, err := query(t, e, `collection('urn:items')`, version).Evaluate(t.Context(), nil, transform.XPathContext{})
		if version == transform.XPath31 {
			if err != nil || text(t, value) != "42" {
				t.Fatal(version, value, err)
			}
		} else {
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != errCodeXPTY0004 {
				t.Fatal(version, value, err)
			}
		}
	}
}

func TestRelativeNamespaceResources(t *testing.T) {
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`<p:r xmlns:p="relative"/>`)), ctx.Err()
	})})
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		if got := text(t, evaluate(t, e, `namespace-uri(doc('urn:relative')/*)`, version)); got != "relative" {
			t.Fatal(version, got)
		}
	}
	for _, read := range []string{`doc('urn:relative')`, `document('urn:relative')`} {
		for _, nested := range []bool{false, true} {
			source := sheet(version30, `<xsl:template name="start"><xsl:value-of select="namespace-uri(`+read+`/*)"/></xsl:template>`)
			got, err := resourceStylesheetResult(t, e, source, nested)
			if err != nil || got != "relative" {
				t.Fatal(read, nested, got, err)
			}
		}
	}
}

func TestStreamAvailableXMLValidation(t *testing.T) {
	for _, test := range []struct {
		data string
		want string
	}{
		{`<r/>`, nameTrue},
		{`<r xmlns="relative"/>`, nameTrue},
		{`<r><unfinished`, nameTrue},
		{`<r/><s/>`, nameTrue},
		{strings.Repeat(" ", 512) + `<r/>`, nameTrue},
		{`<`, nameFalse},
		{`<>`, nameFalse},
		{`<!--unfinished`, nameFalse},
		{`<r a=>`, nameFalse},
		{`<r a="1" a="2"/>`, nameFalse},
		{`<p:r/>`, nameFalse},
		{`<!DOCTYPE r><r/>`, nameFalse},
		{`text`, nameFalse},
	} {
		t.Run(test.data, func(t *testing.T) {
			var readers []*lifecycleReader
			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
				reader := &lifecycleReader{Reader: strings.NewReader(test.data)}
				readers = append(readers, reader)
				return reader, ctx.Err()
			})})
			for expression, want := range map[string]string{
				`stream-available('urn:stream')`:     test.want,
				`(stream-available#1)('urn:stream')`: test.want,
				`stream-available(?)('urn:stream')`:  test.want,
				`stream-available([])`:               nameFalse,
				`stream-available(42)`:               errCodeXPTY0004,
				`stream-available(':/')`:             "FODC0005",
			} {
				source := sheet(version30, `<xsl:template name="start">`+valueOfExpression(expression)+`</xsl:template>`)
				for _, nested := range []bool{false, true} {
					got, err := resourceStylesheetResult(t, e, source, nested)
					if comparisonErrorCode(want) {
						var detail *transform.Error
						if !errors.As(err, &detail) || detail.Code != want {
							t.Fatal(expression, nested, got, err, want)
						}
					} else if err != nil || got != want {
						t.Fatal(expression, nested, got, err, want)
					}
				}
			}
			for _, reader := range readers {
				if !reader.closed {
					t.Fatal("stream availability reader was not closed")
				}
			}
		})
	}
}

func TestDocumentResourceURIValidation(t *testing.T) {
	var calls int

	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		calls++
		return nil, transform.ErrResource
	})})

	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, uri := range []string{":/", "http://[", "http://example.org/%zz", "relative.xml"} {
			want := "FODC0005"
			if uri == "relative.xml" {
				want = "FODC0002"
			}

			_, err := query(t, e, `doc($uri)`, version).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: variableURI}: transform.Values(transform.String(uri))}})

			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != want {
				t.Errorf("XPath %d doc(%q): %v; want %s", version, uri, err, want)
			}

			value, err := query(t, e, `doc-available($uri)`, version).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: variableURI}: transform.Values(transform.String(uri))}})
			if want == "FODC0005" && version != transform.XPath31 {
				if !errors.As(err, &detail) || detail.Code != want {
					t.Fatal(version, uri, value, err, want)
				}
			} else if err != nil || text(t, value) != nameFalse {
				t.Fatal("doc-available did not suppress the retrieval error", uri, value, err)
			}
		}
	}

	if calls != 0 {
		t.Fatal("invalid or unresolved URI reached the resolver", calls)
	}
}

func TestTextResourceMediaType(t *testing.T) {
	for _, tc := range []struct {
		name      string
		input     string
		mediaType string
		encoding  string
		want      string
		code      string
	}{
		{"transport", "\xe9", textLatinMediaType, "", "é", ""},
		{"transport-before-argument", "\xe9", textLatinMediaType, textUTF8Encoding, "é", ""},
		{"transport-alias", "x", `text/plain; charset="UTF 8"`, "", "x", ""},
		{"transport-with-bom", "\xfe\xff\x00x", "text/plain; charset=utf-16", "ascii", "x", ""},
		{"xml-before-argument", "<?xml version='1.0' encoding='iso-8859-1'?><r>\xe9</r>", "application/example+xml", textUTF8Encoding, "<?xml version='1.0' encoding='iso-8859-1'?><r>é</r>", ""},
		{"plain-argument", "<?xml version='1.0' encoding='iso-8859-1'?><r>\xe9</r>", "text/plain", textUTF8Encoding, "", textEncodingError},
		{"unknown-transport", "x", "text/plain; charset=unknown-codec", "", "", textEncodingError},
		{"malformed-utf16", "\xd8\x00", "text/plain; charset=utf-16be", "", "", textEncodingError},
		{"ucs2-bmp", "\x00A\x4e\x2d\xff\xfd", "text/plain; charset=ISO-10646-UCS-2", "", "A中\ufffd", ""},
		{"ucs2-supplementary", "\xd8\x3d\xde\x00", "text/plain", "UCS-2", "", textEncodingError},
		{"utf16-supplementary", "\xd8\x3d\xde\x00", "text/plain", "UTF-16BE", "😀", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
				reader := &typedTextReader{Reader: strings.NewReader(tc.input), mediaType: tc.mediaType}
				e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) { return reader, nil })})

				expression := `unparsed-text('urn:text')`
				if tc.encoding != "" {
					expression = `unparsed-text('urn:text', '` + tc.encoding + `')`
				}

				value, err := query(t, e, expression, version).Evaluate(t.Context(), nil, transform.XPathContext{})
				if !reader.closed {
					t.Fatal("text stream not closed")
				}

				if tc.code == "" {
					if err != nil || text(t, value) != tc.want {
						t.Fatal(version, value, err)
					}
				} else {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != tc.code || value.Len() != 0 {
						t.Fatal(version, value, err)
					}
				}
			}
		})
	}
}

func TestXSLTTextResourceMediaType(t *testing.T) {
	for _, dynamic := range []bool{false, true} {
		reader := &typedTextReader{Reader: strings.NewReader("\xe9"), mediaType: textLatinMediaType}
		e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) { return reader, nil })})
		source := sheet(version30, `<xsl:template name="start"><xsl:sequence select="unparsed-text('urn:text', 'utf-8')"/></xsl:template>`)

		var (
			value transform.Sequence
			err   error
		)
		if dynamic {
			value, err = query(t, e, `transform(map{'stylesheet-text':$stylesheet,'initial-template':QName('','start'),'delivery-format':'raw'})?output`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: variableStylesheet}: transform.Values(transform.String(source))}})
		} else {
			result, runErr := stylesheet(t, e, source).CallTemplate(t.Context(), nil, transform.Name{Local: nameStart}, transform.XSLTContext{})
			err = runErr

			if result != nil {
				value = result.Primary()
			}
		}

		if err != nil || text(t, value) != "é" || !reader.closed {
			t.Fatal("XSLT text metadata", dynamic, value, err, reader.closed)
		}
	}
}

func TestXPathTransformProgramBudget(t *testing.T) {
	e := engine(t, transform.Config{Limits: transform.Limits{MaxProgramBytes: 512}})

	source := sheet(version30, `<xsl:template name="start"><xsl:text>`+strings.Repeat("x", 600)+`</xsl:text></xsl:template>`)
	for _, expression := range []string{
		transformSerializedQuery,
		`transform(map{'stylesheet-node':parse-xml($stylesheet),'initial-template':QName('', 'start')})`,
	} {
		result, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{
			{Local: variableStylesheet}: transform.Values(transform.String(source)),
		}})
		if !errors.Is(err, transform.ErrLimit) || result != (transform.Sequence{}) {
			t.Fatal("dynamic stylesheet program budget", result, err)
		}
	}
}

func TestJSONDocResourceErrorCodes(t *testing.T) {
	for _, uri := range []string{"urn:missing", "https://invalid.example/%gg", "urn:json#fragment"} {
		e := engine(t, transform.Config{})
		_, err := query(t, e, `json-doc($uri)`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: variableURI}: transform.Values(transform.String(uri))}})

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != "FOUT1170" {
			t.Errorf("%s: %v", uri, err)
		}
	}

	for _, test := range []struct {
		body string
		code string
	}{{`{"value":7}`, ""}, {`{`, "FOJS0001"}} {
		e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(test.body)), ctx.Err()
		})})

		result, err := query(t, e, `json-doc('urn:json')?value`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if test.code == "" {
			if err != nil || text(t, result) != "7" {
				t.Fatal(result, err)
			}
		} else {
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != test.code || result.Len() != 0 {
				t.Fatal("JSON parse error was reclassified", result, err)
			}
		}
	}

	e := engine(t, transform.Config{Limits: transform.Limits{MaxInputBytes: 8}, Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`{"value":123456789}`)), ctx.Err()
	})})

	result, err := query(t, e, `json-doc('urn:json')`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
	if !errors.Is(err, transform.ErrLimit) || result != (transform.Sequence{}) {
		t.Fatal("resource budget lost", result, err)
	}
}

func TestResolverClosesReaderOnFailure(t *testing.T) {
	failure := errors.New("resolver failed after opening resource")
	r := &lifecycleReader{Reader: strings.NewReader("untrusted")}

	e, err := transform.NewEngine(transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return r, failure
	})})
	if err != nil {
		t.Fatal(err)
	}

	q, err := e.CompileXPath(t.Context(), `doc('urn:failed')`, transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}

	_, err = q.Evaluate(t.Context(), nil, transform.XPathContext{})
	if !errors.Is(err, transform.ErrResource) || !errors.Is(err, failure) || !r.closed {
		t.Fatalf("closed=%v, error=%v", r.closed, err)
	}
}

func TestResourceLimitPreservesTerminalReadFailure(t *testing.T) {
	t.Parallel()

	const xml = "<r/>"
	failure := errors.New("resource failed during final read")
	for _, tc := range []struct {
		name string
		read error
		want error
	}{
		{"plain EOF is only overflow", io.EOF, nil},
		{"read error with overflow byte", failure, failure},
		{"joined EOF and read error with overflow byte", errors.Join(io.EOF, failure), failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			source := &lifecycleReader{Reader: io.MultiReader(
				strings.NewReader(xml),
				&dtdFailureReader{Reader: strings.NewReader(" "), readError: tc.read},
			)}
			e := engine(t, transform.Config{
				Limits: transform.Limits{MaxInputBytes: len(xml)},
				Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return source, nil
				}),
			})
			out, err := query(t, e, `doc('urn:fixture')`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			if out.Len() != 0 || !source.closed || !errors.Is(err, transform.ErrLimit) || !errors.Is(err, transform.ErrResource) {
				t.Fatalf("items=%d, closed=%t, error=%v; want no result and a closed, over-limit resource", out.Len(), source.closed, err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("error %v lost the original failure %v", err, tc.want)
			}
			if tc.want == nil && errors.Is(err, io.EOF) {
				t.Errorf("normal EOF was reported as an additional failure: %v", err)
			}
		})
	}
}

func TestResolverTypedNilReader(t *testing.T) {
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("typed-nil reader caused panic: %v", p)
		}
	}()

	var r *lifecycleReader

	e, err := transform.NewEngine(transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return r, nil
	})})
	if err != nil {
		t.Fatal(err)
	}

	q, err := e.CompileXPath(t.Context(), `doc('urn:nil')`, transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := q.Evaluate(t.Context(), nil, transform.XPathContext{}); !errors.Is(err, transform.ErrResource) {
		t.Fatalf("error=%v", err)
	}
}

func TestNilResolverFunction(t *testing.T) {
	var resolver transform.ResolverFunc
	if _, err := resolver.Resolve(t.Context(), "urn:nil"); !errors.Is(err, transform.ErrResource) {
		t.Fatal(err)
	}

	e, err := transform.NewEngine(transform.Config{Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}

	q, err := e.CompileXPath(t.Context(), `doc('urn:nil')`, transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := q.Evaluate(t.Context(), nil, transform.XPathContext{}); err == nil {
		t.Fatal("nil resolver allowed a resource lookup")
	}
}

func TestResolverStopsReadingAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	r := &cancelReadResource{Reader: strings.NewReader(`<r/>`), cancel: cancel}

	e, err := transform.NewEngine(transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return r, nil
	})})
	if err != nil {
		t.Fatal(err)
	}

	q, err := e.CompileXPath(ctx, `doc('urn:cancel')`, transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}

	_, err = q.Evaluate(ctx, nil, transform.XPathContext{})
	if !errors.Is(err, context.Canceled) || r.reads != 1 || !r.closed {
		t.Fatalf("reads=%d closed=%v error=%v", r.reads, r.closed, err)
	}
}

func TestMaximumInputBudgetDoesNotOverflowResourceRead(t *testing.T) {
	e, err := transform.NewEngine(transform.Config{Limits: transform.Limits{MaxInputBytes: int(^uint(0) >> 1)}, Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`<r/>`)), nil
	})})
	if err != nil {
		t.Fatal(err)
	}

	q, err := e.CompileXPath(t.Context(), `count(doc('urn:small')/r)`, transform.XPathOptions{})
	if err != nil {
		t.Fatal(err)
	}

	out, err := q.Evaluate(t.Context(), nil, transform.XPathContext{})
	if err != nil {
		t.Fatal(err)
	}

	if got, err := out.Text(); err != nil || got != "1" {
		t.Fatalf("got %q: %v", got, err)
	}
}

func TestImportedModulesAndResourceLimits(t *testing.T) {
	ctx := t.Context()
	closed := false
	included := sheet(version20, `<xsl:template name="included"><xsl:text>included</xsl:text></xsl:template>`)
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
		if uri != "https://example.invalid/module.xsl" {
			return nil, errors.New("unexpected URI")
		}

		return trackedReader{Reader: strings.NewReader(included), closed: &closed}, ctx.Err()
	})})
	main := sheet(version30, `<xsl:include href="module.xsl"/><xsl:template name="start"><xsl:call-template name="included"/></xsl:template>`)

	s, err := e.CompileXSLT(ctx, []byte(main), transform.XSLTOptions{BaseURI: "https://example.invalid/main.xsl"})
	if err != nil || !closed {
		t.Fatal(closed, err)
	}

	out, err := s.Transform(ctx, nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
	if err != nil || string(out.Primary) != "included" {
		t.Fatal(out, err)
	}

	closed = false
	capped := engine(t, transform.Config{Limits: transform.Limits{MaxInputBytes: 32}, Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		return trackedReader{Reader: strings.NewReader(`<r>` + strings.Repeat("x", 100) + `</r>`), closed: &closed}, ctx.Err()
	})})

	_, err = query(t, capped, `doc('urn:large')`, transform.XPath31).Evaluate(ctx, nil, transform.XPathContext{})
	if !errors.Is(err, transform.ErrLimit) || !closed {
		t.Fatal(closed, err)
	}
}

func TestXSLTImportOrder(t *testing.T) {
	for _, test := range []struct {
		prefix          string
		importAttribute string
		invalid         bool
	}{
		{`<xsl:template name="earlier"/>`, "", true},
		{`<xsl:include href="urn:include"/>`, "", true},
		{`<d:data xmlns:d="urn:data"/>`, "", true},
		{`<!--comment--><?test pi?>`, "", false},
		{`<xsl:template name="earlier" use-when="false()"/>`, "", false},
		{`<d:data xmlns:d="urn:data" xsl:use-when="false()"/>`, "", false},
		{`<xsl:template name="earlier"/>`, ` use-when="false()"`, false},
	} {
		for _, processor := range []transform.XSLTVersion{transform.XSLT20, transform.XSLT30} {
			calls := 0
			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
				calls++
				return io.NopCloser(strings.NewReader(sheet(version20, ""))), ctx.Err()
			})})
			source := sheetStart + version20 + `">` + test.prefix + `<xsl:import href="urn:base"` + test.importAttribute + `/><xsl:output method="text"/><xsl:template name="start">ok</xsl:template></xsl:stylesheet>`
			compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: processor})
			if test.invalid && processor == transform.XSLT20 {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != "XTSE0200" || calls != 0 {
					t.Fatal(processor, test, calls, err)
				}
				continue
			}
			if err != nil {
				t.Fatal(processor, test, err)
			}
			result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
			if err != nil || string(result.Primary) != "ok" {
				t.Fatal(processor, test, result, err)
			}
		}
	}
	for _, kind := range []string{nameInclude, nameImport} {
		calls := 0
		e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
			calls++
			body := ""
			if uri == "urn:outer" {
				body = `<xsl:template name="earlier"/><xsl:import href="urn:base"/>`
			}
			return io.NopCloser(strings.NewReader(sheet(version20, body))), ctx.Err()
		})})
		source := sheetStart + version20 + `"><xsl:` + kind + ` href="urn:outer"/><xsl:output method="text"/><xsl:template name="start">ok</xsl:template></xsl:stylesheet>`
		_, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: transform.XSLT20})
		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != "XTSE0200" || calls != 1 {
			t.Fatal(kind, calls, err)
		}
	}
}

func TestExcludedModuleDeclarations(t *testing.T) {
	for _, kind := range []string{nameImport, nameInclude, "use-package"} {
		calls := 0
		module := sheet(version30, `<xsl:use-package name="urn:missing" use-when="false()" bogus="ignored"/><xsl:template name="included">ok</xsl:template>`)
		e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
			calls++
			return io.NopCloser(strings.NewReader(module)), ctx.Err()
		})})
		attributes := `href="urn:missing"`
		if kind == "use-package" {
			attributes = `name="urn:missing"`
		}
		source := sheet(version30, `<xsl:`+kind+` `+attributes+` use-when="false()" bogus="ignored"/><xsl:template name="start">ok</xsl:template>`)
		got, err := resourceStylesheetResult(t, e, source, false)
		if err != nil || got != "ok" || calls != 0 {
			t.Fatal(kind, got, err, calls)
		}
		source = sheet(version30, `<xsl:import href="urn:module"/><xsl:template name="start"><xsl:call-template name="included"/></xsl:template>`)
		got, err = resourceStylesheetResult(t, e, source, false)
		if err != nil || got != "ok" || calls != 1 {
			t.Fatal(kind, got, err, calls)
		}
	}
}

func TestXSLT20IgnoresFutureDeclarations(t *testing.T) {
	for _, future := range []string{`<xsl:mode bogus="ignored"/>`, `<xsl:mode use-when="map{}"/>`, `<xsl:use-package name="urn:missing" package-version="1"/>`, `<xsl:future><not-well-formed-xslt/></xsl:future>`} {
		calls := 0
		e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
			calls++
			return io.NopCloser(strings.NewReader(sheet(version20, ""))), ctx.Err()
		})})
		source := sheetStart + version30 + `">` + future + `<xsl:import href="urn:base"/><xsl:output method="text"/><xsl:template name="start">ok</xsl:template></xsl:stylesheet>`
		compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: transform.XSLT20})
		if err != nil || calls != 1 {
			t.Fatal(future, calls, err)
		}
		result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
		if err != nil || string(result.Primary) != "ok" {
			t.Fatal(future, result, err)
		}
	}
}

func moduleUseWhenNamespaceSources(kind string, rootCondition bool) (string, string) {
	condition := ` xmlns:t="http://www.w3.org/2001/XMLSchema" use-when="t:integer('1') eq 1"`
	module := sheet(version20, `<xsl:template name="included">42</xsl:template>`)
	main := sheetStart + version20 + `"><xsl:` + kind + ` href="urn:module"` + condition + `/><xsl:output method="text"/><xsl:template name="start"><xsl:call-template name="included"/>:<xsl:value-of select="type-available('t:integer')"/></xsl:template></xsl:stylesheet>`
	main = strings.Replace(main, `xmlns:xs=`, `xmlns:t="urn:wrong" xmlns:xs=`, 1)
	if rootCondition {
		module = strings.Replace(module, ` version=`, condition+` version=`, 1)
		main = strings.Replace(main, ` href="urn:module"`+condition, ` href="urn:module"`, 1)
	}
	return main, module
}

func TestXSLTModuleUseWhenNamespaces(t *testing.T) {
	for _, kind := range []string{nameInclude, nameImport} {
		for _, rootCondition := range []bool{false, true} {
			for _, processor := range []transform.XSLTVersion{transform.XSLT20, transform.XSLT30} {
				main, module := moduleUseWhenNamespaceSources(kind, rootCondition)
				e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader(module)), ctx.Err()
				})})
				compiled, err := e.CompileXSLT(t.Context(), []byte(main), transform.XSLTOptions{ProcessorVersion: processor})
				if err != nil {
					t.Fatal(kind, rootCondition, processor, err)
				}
				result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
				if err != nil || string(result.Primary) != "42:false" {
					t.Fatal(kind, rootCondition, processor, result, err)
				}
			}
		}
	}
}

func TestXSLTProcessorVersionModules(t *testing.T) {
	for _, kind := range []string{nameInclude, nameImport} {
		t.Run(kind, func(t *testing.T) {
			closed := false
			module := sheet(version20, `<xsl:template name="included"><xsl:value-of select="map{'value':42}?value"/></xsl:template>`)
			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
				if uri != "https://example.invalid/module.xsl" {
					return nil, transform.ErrResource
				}

				return trackedReader{Reader: strings.NewReader(module), closed: &closed}, ctx.Err()
			})})
			main := sheet(version20, `<xsl:`+kind+` href="module.xsl"/><xsl:output method="text"/><xsl:template name="start"><xsl:call-template name="included"/></xsl:template>`)

			s, err := e.CompileXSLT(t.Context(), []byte(main), transform.XSLTOptions{ProcessorVersion: transform.XSLT30, BaseURI: "https://example.invalid/main.xsl"})
			if err != nil || !closed {
				t.Fatal(closed, err)
			}

			out, err := s.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
			if err != nil || string(out.Primary) != "42" {
				t.Fatal(out, err)
			}
		})
	}

	for _, processor := range []transform.XSLTVersion{transform.XSLT10, transform.XSLT20, transform.XSLT30} {
		for _, test := range []struct {
			name string
			body string
			want string
		}{
			{"unknown instruction", `<xsl:banana/>`, "XTDE1450"},
			{"unreachable unknown instruction", `<xsl:if test="false()"><xsl:banana/></xsl:if>`, ""},
			{"extension instruction", `<n:missing xmlns:n="urn:unavailable" xsl:extension-element-prefixes="n"/>`, "XTDE1450"},
			{"empty fallback", `<xsl:banana><xsl:fallback/></xsl:banana>`, ""},
		} {
			source := sheet("22.0", `<xsl:template name="start">`+test.body+`</xsl:template>`)
			e := engine(t, transform.Config{})
			compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: processor})
			if processor >= transform.XSLT20 && strings.Contains(test.name, "unknown instruction") {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != "XTSE0010" {
					t.Fatal("unknown XSLT instruction must fail during compilation", processor, test.name, err)
				}

				continue
			}

			if err != nil {
				t.Fatal(processor, test.name, err)
			}

			output, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
			if test.want == "XTDE1450" {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != test.want {
					t.Fatal(processor, test.name, err)
				}
			} else if err != nil || string(output.Primary) != test.want {
				t.Fatal(processor, test.name, output, err)
			}
		}
	}
}

func TestXPathFunctionConversionBudgets(t *testing.T) {
	e := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 1000}})
	for _, expression := range []string{`function-arity(concat#1000000000)`, `function-arity(function-lookup(xs:QName('fn:concat'),1000000000))`} {
		if got := text(t, evaluate(t, e, expression, transform.XPath31)); got != "1000000000" {
			t.Fatal("variadic function metadata was not compact", expression, got)
		}
	}

	for _, expression := range []string{
		`(1 to 10000) || 'a'`,
		`(function($x as xs:integer*) {true()})(1 to 10000)`,
		`codepoints-to-string(33 to 10033)`,
		`codepoints-to-string#1(33 to 10033)`,
		`function-lookup(xs:QName('fn:codepoints-to-string'),1)(33 to 10033)`,
	} {
		value, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if !errors.Is(err, transform.ErrLimit) || value != (transform.Sequence{}) {
			t.Fatal("function conversion ignored the operation budget", expression, value, err)
		}
	}
}

func TestTextResourceArgumentValidation(t *testing.T) {
	reads := 0
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
		reads++
		return io.NopCloser(strings.NewReader("ok")), nil
	})})

	for _, name := range []string{functionUnparsedText, "unparsed-text-lines", "unparsed-text-available"} {
		for _, arguments := range []string{`'urn:text', ()`, `'urn:text', 1`, `(), ()`, `(), ('UTF-8','UTF-16')`} {
			_, err := query(t, e, name+"("+arguments+")", transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})

			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != errCodeXPTY0004 {
				t.Fatal("text resource signature", name, arguments, err)
			}
		}
	}
	for _, version := range []transform.XPathVersion{transform.XPath30, transform.XPath31} {
		for _, encoding := range []string{"UTF 8", "UTF:8", " UTF-8 "} {
			for _, name := range []string{functionUnparsedText, "unparsed-text-lines"} {
				call := name + `('urn:text', '` + encoding + `')`
				result, err := query(t, e, call, version).Evaluate(t.Context(), nil, transform.XPathContext{})

				var detail *transform.Error
				if result.Len() != 0 || !errors.As(err, &detail) || detail.Code != textEncodingError {
					t.Errorf("XPath %d %s = %v, %v; want %s", version, call, result, err, textEncodingError)
				}
			}

			call := `unparsed-text-available('urn:text', '` + encoding + `')`
			if got := text(t, evaluate(t, e, call, version)); got != "false" {
				t.Errorf("XPath %d %s = %s; want false", version, call, got)
			}
		}
	}

	if reads != 0 {
		t.Fatal("invalid arguments reached the resource resolver", reads)
	}

	got := text(t, evaluate(t, e, `unparsed-text(xs:anyURI('urn:text'), xs:untypedAtomic('UTF-8'))`, transform.XPath31))
	if got != "ok" || reads != 1 {
		t.Fatal("valid function conversion did not reach the resource", got, reads)
	}
}

func TestXSLTFunctionConversionBudgets(t *testing.T) {
	e := engine(t, transform.Config{})
	bounded := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 1000}})
	argument := evaluate(t, e, `1 to 10000`, transform.XPath31)
	for _, declaration := range []string{`as="xs:integer*"`, `as="function(xs:integer*) as xs:boolean"`} {
		t.Run(declaration, func(t *testing.T) {
			test := functionArgumentCase{declaration: declaration, check: `true()`}
			value := argument
			if strings.Contains(declaration, "function(") {
				value = evaluate(t, e, `function($v as xs:double*) {true()}`, transform.XPath31)
				test.check = `$v(1 to 10000)`
			}
			result, err := stylesheet(t, bounded, functionArgumentSheet(test)).CallFunction(t.Context(), nil, transform.Name{Space: "urn:function", Local: "check"}, []transform.Sequence{value}, transform.XSLTContext{})
			if result != nil || !errors.Is(err, transform.ErrLimit) {
				t.Fatal(result, err)
			}
		})
	}
}

func TestXSLTStaticParameterBudgets(t *testing.T) {
	e := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 1000}})
	for _, nested := range []bool{false, true} {
		for _, size := range []string{"10", "10000"} {
			source := sheet(version30, `<xsl:output method="text"/><xsl:param name="p" static="yes" as="xs:integer*" select="1 to `+size+`"/><xsl:template name="start">kept</xsl:template>`)
			got, err := resourceStylesheetResult(t, e, source, nested)
			if size == "10" {
				if err != nil || got != nameKept {
					t.Fatal(nested, size, got, err)
				}
			} else if !errors.Is(err, transform.ErrLimit) {
				t.Fatal("static conversion lost its shared operation limit", nested, got, err)
			}
		}
	}
}

func TestXSLTStaticParameterModules(t *testing.T) {
	for _, relation := range []string{nameInclude, nameImport} {
		for _, test := range []struct {
			declaration string
			argument    string
			check       string
			want        string
			following   string
		}{
			{`as="xs:double"`, `41`, `$p instance of xs:double and $p eq 41`, nameTrue, ""},
			{`select="error()"`, `41`, `$p eq 41`, nameTrue, ""},
			{`select="upper-case($later)"`, "", `true()`, "XPST0008", `<xsl:param name="later" static="yes" select="'success'"/>`},
			{`select="upper-case($later)"`, `41`, `$p eq 41`, nameTrue, `<xsl:param name="later" static="yes" select="'success'"/>`},
			{`required="yes"`, "", `true()`, "XTDE0050", ""},
			{`required="yes" use-when="false()"`, "", `true()`, nameTrue, ""},
		} {
			module := sheet(version30, `<xsl:param name="p" static="yes" `+test.declaration+`/>`+test.following)
			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
				if uri != "urn:static-module" {
					return nil, errors.New("unexpected module URI")
				}
				return io.NopCloser(strings.NewReader(module)), ctx.Err()
			})})
			source := sheet(version30, `<xsl:`+relation+` href="urn:static-module"/><xsl:template name="start"><xsl:value-of select="`+test.check+`"/></xsl:template>`)
			for _, nested := range []bool{false, true} {
				got, err := staticParameterResult(t, e, source, test.argument, nested)
				if test.want == nameTrue {
					if err != nil || got != nameTrue {
						t.Fatal(relation, nested, test.declaration, got, err)
					}
				} else {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != test.want {
						t.Fatal(relation, nested, test.declaration, err, test.want)
					}
				}
			}
		}
	}
}

func staticModuleCompilationCases() []struct {
	name   string
	source string
	module string
	want   string
} {
	tests := make([]struct {
		name   string
		source string
		module string
		want   string
	}, 0, 30)
	for _, lower := range []struct {
		name        string
		declaration string
	}{
		{"variable select", `<xsl:variable name="v" select="$v + 1"/>`},
		{"variable body", `<xsl:variable name="v"><xsl:value-of select="$v + 1"/></xsl:variable>`},
		{"parameter select", `<xsl:param name="v" select="$v + 1"/>`},
	} {
		source := sheet(version30, `<xsl:import href="module.xsl"/><xsl:variable name="v" select="1"/><xsl:template name="start"><xsl:value-of select="$v"/></xsl:template>`)
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{"shadowed global reference " + lower.name, source, sheet(version20, lower.declaration), "1"})
	}
	source := sheet(version30, `<xsl:import href="module.xsl"/><xsl:variable name="v" select="$v + 1"/><xsl:template name="start">ok</xsl:template>`)
	tests = append(tests, struct {
		name   string
		source string
		module string
		want   string
	}{"winning global self reference", source, sheet(version20, `<xsl:variable name="v" select="1"/>`), "XPST0008"})

	for _, kind := range []string{nameInclude, nameImport} {
		for _, test := range []struct {
			name        string
			declaration string
			want        string
		}{
			{"unbound unused template", `<xsl:template name="unused"><xsl:value-of select="$missing"/></xsl:template>`, "XPST0008"},
			{"unbound unused function", `<xsl:function xmlns:f="urn:f" name="f:unused"><xsl:sequence select="$missing"/></xsl:function>`, "XPST0008"},
			{"global forward reference", `<xsl:template name="module"><xsl:value-of select="$later"/></xsl:template>`, "7"},
		} {
			body := `<xsl:value-of select="'ok'"/>`
			if test.want == "7" {
				body = `<xsl:call-template name="module"/>`
			}
			source := sheet(version30, `<xsl:`+kind+` href="module.xsl"/><xsl:variable name="later" select="7"/><xsl:template name="start">`+body+`</xsl:template>`)
			tests = append(tests, struct {
				name   string
				source string
				module string
				want   string
			}{kind + " variable scope " + test.name, source, sheet(version20, test.declaration), test.want})
		}
	}
	for _, kind := range []string{nameInclude, nameImport} {
		for _, test := range []struct {
			name string
			body string
			want string
		}{
			{"missing fallback", `<xsl:banana/>`, "XTSE0010"},
			{"empty fallback", `<xsl:banana><xsl:fallback/></xsl:banana>`, ""},
			{"fallback body", `<xsl:banana><xsl:value-of select="error()"/><xsl:fallback>fallback</xsl:fallback></xsl:banana>`, "fallback"},
			{"excluded instruction", `<xsl:banana use-when="false()"/>`, ""},
		} {
			source := sheet(version30, `<xsl:`+kind+` href="module.xsl"/><xsl:template name="start"><xsl:call-template name="module"/></xsl:template>`)
			module := sheet("22.0", `<xsl:template name="module">`+test.body+`</xsl:template>`)
			tests = append(tests, struct {
				name   string
				source string
				module string
				want   string
			}{kind + " unknown XSLT " + test.name, source, module, test.want})
		}
		source := sheet(version30, `<xsl:`+kind+` href="module.xsl"/><xsl:template name="start">ok</xsl:template>`)
		module := sheet("22.0", `<xsl:template name="unused"><xsl:banana/></xsl:template>`)
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " unused unknown XSLT", source, module, "XTSE0010"})
	}

	for _, kind := range []string{nameInclude, nameImport} {
		for _, declaration := range []string{`<xsl:variable name="p:value" select="1"/>`, `<xsl:param name="p:value" select="1"/>`, `<xsl:template name="p:unused"/>`, `<xsl:attribute-set name="p:unused"/>`} {
			source := strings.Replace(sheet(version30, `<xsl:`+kind+` href="module.xsl"/><xsl:template name="start">ok</xsl:template>`), `<xsl:stylesheet `, `<xsl:stylesheet xmlns:p="urn:principal" `, 1)
			tests = append(tests, struct {
				name   string
				source string
				module string
				want   string
			}{kind + " lexical binding " + declaration, source, sheet(version30, declaration), "XTSE0280"})
		}
	}

	for _, kind := range []string{nameInclude, nameImport} {
		link := `<xsl:` + kind + ` href="module.xsl"/>`
		collation := "http://www.w3.org/2005/xpath-functions/collation/html-ascii-case-insensitive"
		collationModule := strings.Replace(sheet(version30, `<xsl:variable name="collation" select="default-collation()"/><xsl:function xmlns:f="urn:f" name="f:collation"><xsl:sequence select="default-collation()"/></xsl:function><xsl:template name="module"><xsl:value-of xmlns:f="urn:f" select="concat($collation,'|',f:collation())"/></xsl:template>`), `<xsl:stylesheet `, `<xsl:stylesheet default-collation="`+collation+`" `, 1)
		collationSource := sheet(version30, link+`<xsl:template name="start"><xsl:call-template name="module"/></xsl:template>`)
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " lexical module collation", collationSource, collationModule, collation + "|" + collation})

		call := `<xsl:template name="start"><xsl:call-template name="module"/></xsl:template>`
		inspect := `<xsl:template name="start"><xsl:variable name="v" as="element()"><xsl:call-template name="module"/></xsl:variable><xsl:value-of select="namespace-uri-for-prefix('p',$v)"/></xsl:template>`
		principal := func(body, policy string) string {
			return strings.Replace(sheet(version30, body), `<xsl:stylesheet `, `<xsl:stylesheet xmlns:p="urn:policy" `+policy+` `, 1)
		}
		for _, policy := range []struct {
			attr string
			want string
		}{{`exclude-result-prefixes="missing"`, "XTSE0808"}, {`exclude-result-prefixes="#default"`, "XTSE0809"}} {
			tests = append(tests, struct {
				name   string
				source string
				module string
				want   string
			}{kind + " invalid module result policy " + policy.want, principal(link+call, ""), principal(`<xsl:template name="module"/>`, policy.attr), policy.want})
		}
		module := principal(`<xsl:template name="module"><out/></xsl:template>`, "")
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " isolated result exclusions", principal(link+inspect, `exclude-result-prefixes="p"`), module, "urn:policy"})
		module = principal(`<xsl:template name="module"><p:out><xsl:fallback>fallback</xsl:fallback></p:out></xsl:template>`, "")
		inspect = strings.Replace(inspect, `namespace-uri-for-prefix('p',$v)`, `concat(local-name($v),':',namespace-uri($v))`, 1)
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " isolated extension designations", principal(link+inspect, `extension-element-prefixes="p"`), module, "out:urn:policy"})
		module = principal(`<xsl:template name="module"><p:out><xsl:fallback>fallback</xsl:fallback></p:out></xsl:template>`, `extension-element-prefixes="p"`)
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " module extension designation", principal(link+call, ""), module, "fallback"})
		module = principal(`<xsl:template name="module" extension-element-prefixes="p"><p:out><xsl:fallback>fallback</xsl:fallback></p:out></xsl:template>`, "")
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " template extension designation", principal(link+call, ""), module, "fallback"})
		module = principal(`<xsl:function name="p:fn" as="element()" exclude-result-prefixes="p"><out/></xsl:function><xsl:template name="module"><xsl:value-of select="exists(namespace-uri-for-prefix('p',p:fn()))"/></xsl:template>`, "")
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " function result exclusions", principal(link+call, ""), module, nameFalse})
		module = principal(`<xsl:function name="p:fn" extension-element-prefixes="p"><p:out><xsl:fallback>fallback</xsl:fallback></p:out></xsl:function><xsl:template name="module"><xsl:value-of select="p:fn()"/></xsl:template>`, "")
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " function extension designation", principal(link+call, ""), module, "fallback"})
		module = principal(`<xsl:template name="module"><out/></xsl:template>`, `exclude-result-prefixes="p"`)
		inspect = `<xsl:template name="start"><xsl:variable name="v" as="element()"><out/></xsl:variable><xsl:value-of select="namespace-uri-for-prefix('p',$v)"/></xsl:template>`
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " restore principal result exclusions", principal(link+inspect, ""), module, "urn:policy"})
	}

	for _, kind := range []string{nameInclude, nameImport} {
		for _, policy := range []string{"preserve", "default"} {
			spaceModule := strings.Replace(sheet(version30, `<xsl:template name="module"> <xsl:text>X</xsl:text> </xsl:template>`), `<xsl:stylesheet `, `<xsl:stylesheet xml:space="`+policy+`" `, 1)
			spaceSource := sheet(version30, `<xsl:`+kind+` href="module.xsl"/><xsl:template name="start"><xsl:call-template name="module"/></xsl:template>`)
			want := "X"
			if policy == "preserve" {
				want = " X "
			}
			tests = append(tests, struct {
				name   string
				source string
				module string
				want   string
			}{kind + " module xml space " + policy, spaceSource, spaceModule, want})
			spaceModule = strings.Replace(sheet(version30, `<xsl:function xmlns:f="urn:f" name="f:space" xml:space="`+policy+`" as="element()"><out> </out></xsl:function><xsl:template name="module"><xsl:value-of xmlns:f="urn:f" select="string-length(f:space())"/></xsl:template>`), `<xsl:stylesheet `, `<xsl:stylesheet xml:space="preserve" `, 1)
			want = "0"
			if policy == "preserve" {
				want = "1"
			}
			tests = append(tests, struct {
				name   string
				source string
				module string
				want   string
			}{kind + " function xml space " + policy, spaceSource, spaceModule, want})
		}
		textModule := sheet(version30, "<xsl:template name=\"module\">A<!--merge-->\n  <xsl:text>X</xsl:text></xsl:template>")
		textSource := sheet(version30, `<xsl:`+kind+` href="module.xsl"/><xsl:template name="start"><xsl:call-template name="module"/></xsl:template>`)
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " comment text preprocessing", textSource, textModule, "A\n  X"})
		module := sheet(version30, `<xsl:variable name="ready" static="yes" select="true()"/>`)
		dependent := `<xsl:template name="start"><xsl:text use-when="$ready">ok</xsl:text></xsl:template>`
		link := `<xsl:` + kind + ` href="module.xsl"/>`
		for _, decl := range []string{`<xsl:template name="unused" use-when="true()"><xsl:element type="xs:string" name="n"/></xsl:template>`, `<xsl:template name="unused" use-when="true()"><xsl:for-each bogus="x" select="1"/></xsl:template>`} {
			want := "XTSE1660"
			if strings.Contains(decl, "bogus") {
				want = "XTSE0090"
			}
			tests = append(tests, struct {
				name   string
				source string
				module string
				want   string
			}{kind + " included validation " + want, sheet(version30, link+`<xsl:template name="start">ok</xsl:template>`), sheet(version30, decl), want})
		}

		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " static prior", sheet(version30, link+dependent), module, "ok"}, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " static future", sheet(version30, dependent+link), module, "XPST0008"})
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " root shadow exclusion", sheet(version30, link+`<xsl:template name="start">ok</xsl:template>`), strings.Replace(sheet(version30, `<xsl:template name="unused"><xsl:element type="xs:string"/></xsl:template>`), `version="3.0"`, `version="3.0" _use-when="false()"`, 1), "ok"})
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " prior shadow type", sheet(version30, `<xsl:variable name="target" static="yes" select="'http://www.w3.org/2001/XMLSchema'"/>`+link+`<xsl:template name="start"><xsl:call-template name="module"/></xsl:template>`), strings.Replace(sheet(version30, `<xsl:template name="module"><xsl:text use-when="1 instance of integer">ok</xsl:text></xsl:template>`), `version="3.0"`, `version="3.0" _xpath-default-namespace="{$target}"`, 1), "ok"})
		module = sheet(version30, `<xsl:template name="module"><s:n xmlns:s="urn:source"/></xsl:template>`)
		for _, included := range []bool{false, true} {
			condition := "false()"
			want := "urn:source"
			if included {
				condition = "true()"
				want = "urn:target"
			}
			alias := `<xsl:namespace-alias xmlns:s="urn:source" xmlns:r="urn:target" stylesheet-prefix="s" result-prefix="r" use-when="` + condition + `"/>`
			body := `<xsl:template name="start"><xsl:variable name="result"><xsl:call-template name="module"/></xsl:variable><xsl:value-of select="namespace-uri($result/*)"/></xsl:template>`
			tests = append(tests, struct {
				name   string
				source string
				module string
				want   string
			}{kind + " conditional alias " + condition, sheet(version30, link+alias+body), module, want})
		}
	}

	for _, kind := range []string{nameInclude, nameImport} {
		link := `<xsl:` + kind + ` href="module.xsl"/>`
		body := `<xsl:template name="start"><xsl:variable name="v" as="element()"><xsl:apply-templates select="parse-xml('&lt;r/>')"/></xsl:variable><xsl:value-of select="namespace-uri($v)"/></xsl:template>`
		module := `<s:out xmlns:s="urn:source" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xsl:version="3.0"/>`
		alias := `<xsl:namespace-alias xmlns:s="urn:source" xmlns:r="urn:target" stylesheet-prefix="s" result-prefix="r"/>`
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " simplified alias", sheet(version30, link+alias+body), module, "urn:target"})
		module = strings.Replace(module, `xsl:version="3.0"`, `xsl:version="3.0" xsl:use-when="$ready"`, 1)
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " simplified static context", sheet(version30, `<xsl:variable name="ready" static="yes" select="true()"/>`+link+body), module, "urn:source"})
	}

	for _, kind := range []string{nameInclude, nameImport} {
		for _, policy := range []struct {
			outer string
			own   string
			want  string
		}{{"preserve", "", "1:0"}, {"preserve", `xml:space="default"`, "0:1"}, {"default", `xml:space="preserve"`, "1:1"}, {"default", "", "0:0"}} {
			module := `<wrapper xml:space="` + policy.outer + `" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><out xml:id="part" xsl:version="3.0" ` + policy.own + `> </out></wrapper>`
			body := `<xsl:template name="start"><xsl:variable name="v" as="element()"><xsl:apply-templates select="parse-xml('&lt;r/>')"/></xsl:variable><xsl:value-of select="concat(string-length($v),':',count($v/@xml:space))"/></xsl:template>`
			source := sheet(version30, `<xsl:`+kind+` href="module.xsl#part"/>`+body)
			tests = append(tests, struct {
				name   string
				source string
				module string
				want   string
			}{kind + " embedded simplified xml space " + policy.outer + " " + policy.own, source, module, policy.want})
		}
	}

	for _, kind := range []string{nameInclude, nameImport} {
		module := `<wrapper xmlns:s="urn:source" xmlns:t="http://www.w3.org/1999/XSL/Transform" xml:base="nested/"><s:out xml:id="part" t:version="3.0"><t:value-of select="local-name(document('')/*)"/></s:out></wrapper>`
		link := `<xsl:` + kind + ` href="module.xsl#part"/>`
		body := `<xsl:template name="start"><xsl:variable name="v" as="element()"><xsl:apply-templates select="parse-xml('&lt;r/>')"/></xsl:variable><xsl:value-of select="concat(namespace-uri($v),':',string($v))"/></xsl:template>`
		alias := `<xsl:namespace-alias xmlns:s="urn:source" xmlns:r="urn:target" stylesheet-prefix="s" result-prefix="r"/>`
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " embedded simplified source", sheet(version30, link+alias+body), module, "urn:target:wrapper"})
	}

	for _, kind := range []string{nameInclude, nameImport} {
		link := `<xsl:` + kind + ` href="module.xsl"/>`
		module := `<s:out xmlns:s="urn:source" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xsl:version="2.0"/>`
		alias := `<xsl:namespace-alias xmlns:s="urn:source" xmlns:r="urn:target" stylesheet-prefix="s" result-prefix="r"/>`
		body := `<xsl:template name="start"><xsl:variable name="v"><xsl:apply-templates select="document('')"/></xsl:variable><xsl:value-of select="namespace-uri($v/*)"/></xsl:template>`
		source := sheetStart + version20 + `">` + link + `<xsl:output method="text"/>` + alias + body + `</xsl:stylesheet>`
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{kind + " 2.0 simplified alias", source, module, "urn:target"})
	}

	for _, test := range []struct {
		name     string
		before   string
		after    string
		imported string
		want     string
	}{
		{"higher prior value", `<xsl:variable name="p" static="yes" select="3"/>`, "", `<xsl:variable name="p" static="yes" select="1"/>`, "3"},
		{"higher prior kind", `<xsl:param name="p" static="yes" select="3"/>`, "", `<xsl:variable name="p" static="yes" select="1"/>`, "3"},
		{"higher later consistent", "", `<xsl:variable name="p" static="yes" select="3"/>`, `<xsl:variable name="p" static="yes" select="3"/>`, "3"},
		{"higher later inconsistent", "", `<xsl:variable name="p" static="yes" select="3"/>`, `<xsl:variable name="p" static="yes" select="1"/>`, "XTSE3450"},
		{"higher later kind", "", `<xsl:param name="p" static="yes" select="3"/>`, `<xsl:variable name="p" static="yes" select="3"/>`, "XTSE3450"},
		{"QName value identity", "", `<xsl:variable name="p" static="yes" select="QName('urn:q','q:n')"/>`, `<xsl:variable name="p" static="yes" select="QName('urn:q','p:n')"/>`, "q:n"},
	} {
		source := sheet(version30, test.before+`<xsl:import href="module.xsl"/>`+test.after+`<xsl:template name="start"><xsl:value-of _select="{'$p'}"/></xsl:template>`)
		tests = append(tests, struct {
			name   string
			source string
			module string
			want   string
		}{test.name, source, sheet(version30, test.imported), test.want})
	}
	return tests
}

type variableScopeCase struct {
	name         string
	declarations string
	body         string
	want         string
	modern       bool
}

func variableScopeCases() []variableScopeCase {
	cases := []variableScopeCase{
		{"unused template", `<xsl:template name="unused"><xsl:value-of select="$missing"/></xsl:template>`, `ok`, "XPST0008", false},
		{"unevaluated expression", "", `<xsl:value-of select="if (false()) then $missing else 1"/>`, "XPST0008", false},
		{"local forward reference", "", `<xsl:value-of select="$later"/><xsl:variable name="later" select="1"/>`, "XPST0008", false},
		{"local self reference", "", `<xsl:variable name="v" select="$v"/>`, "XPST0008", false},
		{"local self body", "", `<xsl:variable name="v"><xsl:value-of select="$v"/></xsl:variable>`, "XPST0008", false},
		{"nested binding cannot escape", "", `<xsl:if test="true()"><xsl:variable name="v" select="1"/></xsl:if><xsl:value-of select="$v"/>`, "XPST0008", false},
		{"sibling branch cannot escape", "", `<xsl:choose><xsl:when test="true()"><xsl:variable name="v" select="1"/></xsl:when><xsl:otherwise><xsl:value-of select="$v"/></xsl:otherwise></xsl:choose>`, "XPST0008", false},
		{"earlier parameter", "", `<xsl:param name="p" select="2"/><xsl:param name="q" select="$p + 1"/><xsl:value-of select="$q"/>`, "3", false},
		{"later parameter", "", `<xsl:param name="p" select="$q"/><xsl:param name="q" select="2"/>`, "XPST0008", false},
		{"parameter shadows global", `<xsl:variable name="p" select="4"/>`, `<xsl:param name="p" select="$p + 1"/><xsl:value-of select="$p"/>`, "5", false},
		{"variable shadows global", `<xsl:variable name="v" select="4"/>`, `<xsl:variable name="v" select="$v + 1"/><xsl:value-of select="$v"/>`, "5", false},
		{"global forward reference", `<xsl:variable name="v" select="$later + 1"/><xsl:variable name="later" select="2"/>`, `<xsl:value-of select="$v"/>`, "3", false},
		{"global self body", `<xsl:variable name="v"><xsl:value-of select="$v"/></xsl:variable>`, `ok`, "XPST0008", false},
		{"excluded reference", `<xsl:template name="unused" use-when="false()"><xsl:value-of select="$missing"/></xsl:template>`, `ok`, "ok", false},
		{"use when static reference", `<xsl:template name="unused" use-when="if (false()) then $missing else true()"/>`, `ok`, "XPST0008", false},
		{"bound XPath variable", `<xsl:variable name="v" select="for $v in (2) return $v"/>`, `<xsl:value-of select="$v"/>`, "2", false},
		{"bound QName aliases", `<xsl:variable xmlns:p="urn:v" xmlns:q="urn:v" name="p:v" select="for $q:v in (2) return $p:v"/>`, `<xsl:value-of xmlns:p="urn:v" select="$p:v"/>`, "2", false},
		{"local QName aliases", "", `<xsl:variable xmlns:p="urn:v" name="p:v" select="2"/><xsl:value-of xmlns:q="urn:v" select="$q:v"/>`, "2", false},
		{"AVT missing variable", "", `<out value="{$missing}"/>`, "XPST0008", false},
		{"pattern missing variable", `<xsl:template match="*[. = $missing]"/>`, `ok`, "XPST0008", false},
		{"key forward reference", `<xsl:key name="k" match="*" use="$later"/><xsl:variable name="later" select="2"/>`, `ok`, "ok", false},
		{"key missing variable", `<xsl:key name="k" match="*" use="$missing"/>`, `ok`, "XPST0008", false},
		{"key local body binding", `<xsl:key name="k" match="*"><xsl:variable name="v" select="2"/><xsl:sequence select="$v"/></xsl:key>`, `ok`, "ok", false},
		{"function parameter", `<xsl:function xmlns:f="urn:f" name="f:echo"><xsl:param name="v"/><xsl:sequence select="$v"/></xsl:function>`, `<xsl:value-of xmlns:f="urn:f" select="f:echo(3)"/>`, "3", false},
		{"fallback sibling binding hidden", "", `<xsl:banana version="17"><xsl:variable name="v" select="4"/><xsl:fallback><xsl:value-of select="$v"/></xsl:fallback></xsl:banana>`, "XPST0008", false},
		{"fallback outer binding", "", `<xsl:variable name="v" select="3"/><xsl:banana version="17"><xsl:variable name="v" select="4"/><xsl:fallback><xsl:value-of select="$v"/></xsl:fallback></xsl:banana>`, "3", false},
		{"template text variable", `<xsl:template name="t" expand-text="yes"><xsl:variable name="v" select="3"/>{$v}</xsl:template>`, `<xsl:call-template name="t"/>`, "3", true},
		{"constructor text variable", "", `<xsl:if test="true()" expand-text="yes"><xsl:variable name="v" select="3"/>{$v}</xsl:if>`, "3", true},
		{"for each text variable focus", "", `<xsl:for-each select="1 to 2" expand-text="yes"><xsl:variable name="v" select="."/>{$v}</xsl:for-each>`, "12", true},
		{"for each text missing variable", "", `<xsl:for-each select="1" expand-text="yes">{$missing}</xsl:for-each>`, "XPST0008", true},
		{"group text variable focus", "", `<xsl:for-each-group select="(1,1,2)" group-by="." expand-text="yes"><xsl:variable name="v" select="count(current-group())"/>{.}:{$v};</xsl:for-each-group>`, "1:2;2:1;", true},
		{"group text missing variable", "", `<xsl:for-each-group select="1" group-by="." expand-text="yes">{$missing}</xsl:for-each-group>`, "XPST0008", true},
		{"try literal text", "", `<xsl:try>A<xsl:catch/></xsl:try>`, "A", true},
		{"try missing catch", "", `<xsl:try>A</xsl:try>`, "XTSE0010", true},
		{"try text after catch", "", `<xsl:try><xsl:catch/>A</xsl:try>`, "XTSE0010", true},
		{"try instruction after catch", "", `<xsl:try><xsl:catch/><xsl:text>A</xsl:text></xsl:try>`, "XTSE0010", true},
		{"try select body text", "", `<xsl:try select="1">A<xsl:catch/></xsl:try>`, "XTSE3140", true},
		{"try empty select", "", `<xsl:try select=""><xsl:catch/></xsl:try>`, "XPST0003", true},
		{"catch empty select", "", `<xsl:try><xsl:catch select=""/></xsl:try>`, "XPST0003", true},
		{"try fallback positions", "", `<xsl:try><xsl:fallback/>A<xsl:catch/><xsl:fallback/></xsl:try>`, "A", true},
		{"perform sort literal text", "", `<xsl:perform-sort><xsl:sort/>A</xsl:perform-sort>`, "A", false},
		{"perform sort empty constructor", "", `<xsl:perform-sort><xsl:sort/></xsl:perform-sort>`, "", false},
		{"perform sort text variable", "", `<xsl:perform-sort expand-text="yes"><xsl:sort/><xsl:variable name="v" select="3"/>{$v}</xsl:perform-sort>`, "3", true},
		{"perform sort text missing variable", "", `<xsl:perform-sort expand-text="yes"><xsl:sort/>{$missing}</xsl:perform-sort>`, "XPST0008", true},
		{"perform sort select body text", "", `<xsl:perform-sort select="1"><xsl:sort/>A</xsl:perform-sort>`, "XTSE1040", false},
		{"perform sort missing sort", "", `<xsl:perform-sort>A</xsl:perform-sort>`, "XTSE0010", false},
		{"perform sort text before sort", "", `<xsl:perform-sort>A<xsl:sort/></xsl:perform-sort>`, "XTSE0010", false},
		{"perform sort empty select", "", `<xsl:perform-sort select=""><xsl:sort/></xsl:perform-sort>`, "XPST0003", false},
		{"apply templates empty select", "", `<xsl:apply-templates select=""/>`, "XPST0003", false},
		{"for each empty select", "", `<xsl:for-each select=""/>`, "XPST0003", false},
		{"group empty select", "", `<xsl:for-each-group select="" group-by="1"/>`, "XPST0003", false},
		{"sort empty select", "", `<xsl:perform-sort select="1"><xsl:sort select=""/></xsl:perform-sort>`, "XPST0003", false},
		{"with param empty select", `<xsl:template name="t"><xsl:param name="p"/></xsl:template>`, `<xsl:call-template name="t"><xsl:with-param name="p" select=""/></xsl:call-template>`, "XPST0003", false},
		{"if empty test", "", `<xsl:if test=""/>`, "XPST0003", false},
		{"when empty test", "", `<xsl:choose><xsl:when test=""/></xsl:choose>`, "XPST0003", false},
		{"group empty by", "", `<xsl:for-each-group select="1" group-by=""/>`, "XPST0003", false},
		{"group empty adjacent", "", `<xsl:for-each-group select="1" group-adjacent=""/>`, "XPST0003", false},
		{"group empty starting pattern", "", `<xsl:for-each-group select="()" group-starting-with=""/>`, "XTSE0340", false},
		{"group empty ending pattern", "", `<xsl:for-each-group select="()" group-ending-with=""/>`, "XTSE0340", false},
		{"analyze string empty select", "", `<xsl:analyze-string select="" regex="x"><xsl:matching-substring/></xsl:analyze-string>`, "XPST0003", false},
		{"evaluate empty xpath", "", `<xsl:evaluate xpath=""/>`, "XPST0003", true},
		{"evaluate empty context expression", "", `<xsl:evaluate xpath="'1'" context-item=""/>`, "XPST0003", true},
		{"evaluate empty namespace expression", "", `<xsl:evaluate xpath="'1'" namespace-context=""/>`, "XPST0003", true},
		{"evaluate empty params expression", "", `<xsl:evaluate xpath="'1'" with-params=""/>`, "XPST0003", true},
		{"try text variable focus nested catch", "", `<xsl:for-each select="3"><xsl:variable name="v" select="."/><xsl:try expand-text="yes"><xsl:variable name="w" select="$v + 1"/>{$w}<xsl:try><xsl:sequence select="error()"/><xsl:catch>{$v}</xsl:catch></xsl:try><xsl:catch/></xsl:try></xsl:for-each>`, "43", true},
		{"try text missing variable", "", `<xsl:try expand-text="yes">{$missing}<xsl:catch>caught</xsl:catch></xsl:try>`, "XPST0008", true},
		{"nested catch text sibling binding hidden", "", `<xsl:try><xsl:variable name="v" select="3"/><xsl:sequence select="error()"/><xsl:catch><xsl:try><xsl:sequence select="error()"/><xsl:catch expand-text="yes">{$v}</xsl:catch></xsl:try></xsl:catch></xsl:try>`, "XPST0008", true},
		{"text missing variable", `<xsl:template name="unused" expand-text="yes">{$missing}</xsl:template>`, `ok`, "XPST0008", true},
		{"iterate text variable", "", `<xsl:iterate select="1" expand-text="yes"><xsl:param name="p" select="2"/><xsl:variable name="v" select="$p + 1"/>{$v}</xsl:iterate>`, "3", true},
		{"iterate earlier parameter", "", `<xsl:iterate select="()"><xsl:param name="p" select="2"/><xsl:param name="q" select="$p + 1"/><xsl:on-completion select="$q"/></xsl:iterate>`, "3", true},
		{"iterate later parameter", "", `<xsl:iterate select="()"><xsl:param name="p" select="$q"/><xsl:param name="q" select="2"/></xsl:iterate>`, "XPST0008", true},
		{"catch implicit variable", "", `<xsl:try><xsl:sequence select="error()"/><xsl:catch xmlns:err="http://www.w3.org/2005/xqt-errors"><xsl:value-of select="concat('caught:',local-name-from-QName($err:code))"/></xsl:catch></xsl:try>`, "caught:FOER0000", true},
		{"catch sibling binding hidden", "", `<xsl:try><xsl:variable name="v" select="4"/><xsl:sequence select="error()"/><xsl:catch select="$v"/></xsl:try>`, "XPST0008", true},
		{"catch outer binding", "", `<xsl:variable name="v" select="3"/><xsl:try><xsl:variable name="v" select="4"/><xsl:sequence select="error()"/><xsl:catch select="$v"/></xsl:try>`, "3", true},
		{"catch variable cannot escape", "", `<xsl:try><xsl:sequence select="error()"/><xsl:catch/></xsl:try><xsl:value-of xmlns:err="http://www.w3.org/2005/xqt-errors" select="$err:code"/>`, "XPST0008", true},
		{"accumulator implicit value", `<xsl:accumulator name="a" initial-value="0"><xsl:accumulator-rule match="*" select="$value + 1"/></xsl:accumulator>`, `ok`, "ok", true},
		{"accumulator match value hidden", `<xsl:accumulator name="a" initial-value="0"><xsl:accumulator-rule match="*[$value]" select="$value + 1"/></xsl:accumulator>`, `ok`, "XPST0008", true},
		{"accumulator match XPath binding", `<xsl:accumulator name="a" initial-value="0"><xsl:accumulator-rule match="*[some $value in 1 satisfies $value = 1]" select="$value + 1"/></xsl:accumulator>`, `ok`, "ok", true},
		{"accumulator match global value", `<xsl:variable name="value" select="1"/><xsl:accumulator name="a" initial-value="0"><xsl:accumulator-rule match="*[$value]" select="$value + 1"/></xsl:accumulator>`, `ok`, "ok", true},
		{"accumulator initial value scope", `<xsl:accumulator name="a" initial-value="$value"><xsl:accumulator-rule match="*" select="$value + 1"/></xsl:accumulator>`, `ok`, "XPST0008", true},
		{"closure captures local", "", `<xsl:variable name="v" select="3"/><xsl:variable name="f" select="function(){$v}"/><xsl:value-of select="$f()"/>`, "3", true},
		{"EQName variable", "", `<xsl:variable name="Q{urn:v}v" select="3"/><xsl:value-of select="$Q{urn:v}v"/>`, "3", true},
		{"static select reference", `<xsl:variable name="v" static="yes" select="if (false()) then $missing else 1"/>`, `ok`, "XPST0008", true},
		{"static select runtime global hidden", `<xsl:variable name="v" select="1"/><xsl:variable name="s" static="yes" select="if (false()) then $v else 1"/>`, `ok`, "XPST0008", true},
		{"shadow static reference", `<xsl:template name="unused" _name="{if (false()) then $missing else 'unused'}"/>`, `ok`, "XPST0008", true},
	}

	rollbackValues := []struct {
		value string
		want  string
	}{
		{"no", "XTDE3530"},
		{"false", "XTDE3530"},
		{"0", "XTDE3530"},
		{"yes", "B"},
		{"true", "B"},
		{"1", "B"},
		{"&#x9;false&#xA;", "XTDE3530"},
		{"", "XTSE0020"},
		{"invalid", "XTSE0020"},
		{"&#xA0;false&#xA0;", "XTSE0020"},
	}
	result := make([]variableScopeCase, 0, len(cases)+len(rollbackValues))
	result = append(result, cases...)
	for _, rollback := range rollbackValues {
		body := `<xsl:try rollback-output="` + rollback.value + `">A<xsl:sequence select="error()"/><xsl:catch>B</xsl:catch></xsl:try>`
		result = append(result, variableScopeCase{"try rollback " + rollback.value, "", body, rollback.want, true})
	}

	return result
}

func TestXSLTVariableScopes(t *testing.T) {
	for _, test := range variableScopeCases() {
		t.Run(test.name, func(t *testing.T) {
			for _, processor := range []transform.XSLTVersion{transform.XSLT20, transform.XSLT30} {
				if test.modern && processor == transform.XSLT20 {
					continue
				}

				version := version20
				if test.modern {
					version = version30
				}

				source := sheet(version, test.declarations+`<xsl:template name="start">`+test.body+`</xsl:template>`)
				e := engine(t, transform.Config{})
				compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: processor})
				dynamicError := strings.HasPrefix(test.want, "XTDE")
				if comparisonErrorCode(test.want) && !dynamicError {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != test.want {
						t.Fatal(processor, "compile", err, "want", test.want)
					}
					continue
				}

				if err != nil {
					t.Fatal(processor, err)
				}

				result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
				if dynamicError {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != test.want {
						t.Fatal(processor, "execute", result, err, test.want)
					}
					continue
				}

				if err != nil || string(result.Primary) != test.want {
					t.Fatal(processor, result, err, test.want)
				}
			}
		})
	}

	for _, version := range []string{version10, "17.0"} {
		for _, processor := range []transform.XSLTVersion{transform.XSLT10, transform.XSLT20, transform.XSLT30} {
			for _, reached := range []bool{false, true} {
				name := "unused"
				if reached {
					name = nameStart
				}

				source := sheet(version, `<xsl:template name="`+name+`"><xsl:value-of select="$missing"/></xsl:template>`)
				if !reached {
					source = sheet(version, `<xsl:template name="start">ok</xsl:template><xsl:template name="unused"><xsl:value-of select="$missing"/></xsl:template>`)
				}

				e := engine(t, transform.Config{})
				compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: processor})
				if processor >= transform.XSLT20 {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != "XPST0008" {
						t.Fatal(version, processor, reached, "compile", err)
					}
					continue
				}

				if err != nil {
					t.Fatal(version, processor, reached, "compile", err)
				}

				result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
				if reached {
					if err == nil || !strings.Contains(err.Error(), "undefined variable") {
						t.Fatal(version, processor, "evaluate", result, err)
					}
				} else if err != nil || string(result.Primary) != "ok" {
					t.Fatal(version, processor, "unused", result, err)
				}
			}
		}
	}
}

func TestXSLTStaticModuleCompilation(t *testing.T) {
	for _, test := range staticModuleCompilationCases() {
		t.Run(test.name, func(t *testing.T) {
			reads := 0
			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
				reads++
				if uri != "module.xsl" {
					return nil, transform.ErrResource
				}
				return io.NopCloser(strings.NewReader(test.module)), ctx.Err()
			})})
			for _, nested := range []bool{false, true} {
				got, err := resourceStylesheetResult(t, e, test.source, nested)
				if comparisonErrorCode(test.want) {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != test.want {
						t.Fatal(nested, got, err, test.want)
					}
				} else if err != nil || got != test.want {
					t.Fatal(nested, got, err, test.want)
				}
			}
			if strings.Contains(test.name, "static future") {
				if reads != 0 {
					t.Fatal("future module read", reads)
				}
			} else if reads != 2 {
				t.Fatal("module reads", reads)
			}
		})
	}
}

func simplifiedStylesheetCases() []struct {
	name   string
	source string
	want   string
} {
	return []struct {
		name   string
		source string
		want   string
	}{
		{"preserved whitespace", `<out xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xsl:version="3.0" xml:space="preserve"> <n xml:space="default"> </n> </out>`, "  "},
		{"alternate prefix", `<out xmlns:t="http://www.w3.org/1999/XSL/Transform" t:version="3.0">ok</out>`, "ok"},
		{"root exclusion", `<out xmlns:t="http://www.w3.org/1999/XSL/Transform" t:version="3.0" t:use-when="false()"><t:element type="missing"/></out>`, ""},
		{"original source", `<out xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xsl:version="3.0"><xsl:value-of select="concat(local-name(document('')/*),document('')/*/@xsl:version)"/></out>`, "out3.0"},
		{"relative base", `<out xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xsl:version="3.0" xml:base="relative/"><xsl:value-of select="static-base-uri()"/></out>`, "https://example.test/styles/relative/"},
		{"local conditional type namespace", `<out xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xsl:version="3.0" xsl:xpath-default-namespace="http://www.w3.org/2001/XMLSchema" xsl:use-when="1 instance of integer"><xsl:value-of select="1 instance of integer"/></out>`, nameTrue},
	}
}

func simplifiedStylesheetExpression(source string) string {
	return `string(transform(map{'stylesheet-text':'` + strings.ReplaceAll(source, "'", "''") + `','stylesheet-base-uri':'https://example.test/styles/main.xsl','source-node':parse-xml('<r/>')})?output)`
}

func TestSimplifiedStylesheets(t *testing.T) {
	e := engine(t, transform.Config{})
	input, err := e.Parse(t.Context(), []byte(`<r/>`))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range simplifiedStylesheetCases() {
		t.Run(test.name, func(t *testing.T) {
			compiled, err := e.CompileXSLT(t.Context(), []byte(test.source), transform.XSLTOptions{ProcessorVersion: transform.XSLT30, BaseURI: "https://example.test/styles/main.xsl"})
			if err != nil {
				t.Fatal(err)
			}
			result, err := compiled.Execute(t.Context(), input, transform.XSLTContext{ResultMode: transform.ResultDocument})
			if err != nil || text(t, result.Primary()) != test.want {
				t.Fatal(result, err, test.want)
			}
			if got := text(t, evaluate(t, e, simplifiedStylesheetExpression(test.source), transform.XPath31)); got != test.want {
				t.Fatal(got, test.want)
			}
			snapshot, err := e.Parse(t.Context(), []byte(test.source))
			if err != nil {
				t.Fatal(err)
			}
			exported, err := e.Export(t.Context(), snapshot)
			if err != nil {
				t.Fatal(err)
			}
			before, err := exported.XML(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			value, err := query(t, e, `string(transform(map{'stylesheet-node':$stylesheet,'source-node':parse-xml('<r/>')})?output)`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: variableStylesheet}: transform.Values(snapshot.Root())}})
			want := test.want
			if test.name == "relative base" {
				want = "relative/"
			}
			if err != nil || text(t, value) != want {
				t.Fatal("stylesheet-node", value, err, want)
			}
			after, err := exported.XML(t.Context())
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("compilation changed the original stylesheet", err)
			}
		})
	}
}

func TestSimplifiedStylesheetDynamicPolicy(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		e := engine(t, transform.Config{DisableXSLTDynamicEvaluation: disabled})
		source := `<out xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xsl:version="3.0"><xsl:evaluate xpath="'42'"><xsl:fallback>off</xsl:fallback></xsl:evaluate></out>`
		want := "42"
		if disabled {
			want = "off"
		}
		input, err := e.Parse(t.Context(), []byte(`<r/>`))
		if err != nil {
			t.Fatal(err)
		}
		result, err := stylesheet(t, e, source).Execute(t.Context(), input, transform.XSLTContext{})
		if err != nil || text(t, result.Primary()) != want {
			t.Fatal(disabled, result, err, want)
		}
		value, err := query(t, e, `string(transform(map{'stylesheet-text':$stylesheet,'source-node':parse-xml('<r/>')})?output)`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: variableStylesheet}: transform.Values(transform.String(source))}})
		if err != nil || text(t, value) != want {
			t.Fatal("nested", disabled, value, err, want)
		}
	}
}

func TestXSLTStaticParameterShadowImports(t *testing.T) {
	for _, relation := range []string{nameInclude, nameImport} {
		for _, nested := range []bool{false, true} {
			for _, argument := range []string{"", "41"} {
				reads := 0
				e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
					reads++
					if uri != "urn:typed-static-module" {
						return nil, errors.New("static parameter was not converted before shadow-attribute evaluation")
					}
					return io.NopCloser(strings.NewReader(sheet(version30, `<xsl:template name="module">kept</xsl:template>`))), ctx.Err()
				})})
				source := sheet(version30, `<xsl:param name="p" static="yes" as="xs:double"/><xsl:`+relation+` _href="{if($p instance of xs:double) then 'urn:typed-static-module' else 'urn:wrong-module'}"/><xsl:template name="start"><xsl:call-template name="module"/></xsl:template>`)
				got, err := staticParameterResult(t, e, source, argument, nested)
				if argument == "" {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != "XTDE0050" || reads != 0 {
						t.Fatal(relation, nested, reads, err)
					}
				} else if err != nil || got != nameKept || reads == 0 {
					t.Fatal(relation, nested, reads, got, err)
				}
			}
		}
	}
}

func TestDynamicXPathBudgets(t *testing.T) {
	source := sheet(version30, `<xsl:param name="code"/><xsl:template name="start"><xsl:evaluate xpath="$code"/></xsl:template>`)
	for _, limits := range []transform.Limits{{MaxProgramBytes: 512}, {MaxOperations: 512}} {
		e := engine(t, transform.Config{Limits: limits})
		compiled := stylesheet(t, e, source)
		result, err := compiled.CallTemplate(t.Context(), nil, transform.Name{Local: nameStart}, transform.XSLTContext{Parameters: transform.Bindings{{Local: "code"}: transform.Values(transform.String("1" + strings.Repeat(" ", 1000)))}})
		if result != nil || !errors.Is(err, transform.ErrLimit) {
			t.Fatal(limits, result, err)
		}
	}
}

func TestDynamicXPathDocumentIdentity(t *testing.T) {
	reads := 0
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
		if uri != "urn:document" {
			return nil, errors.New("unexpected resource")
		}
		reads++
		return io.NopCloser(strings.NewReader(`<r/>`)), ctx.Err()
	})})
	source := sheet(version30, `<xsl:template name="start"><xsl:variable name="a" select="doc('urn:document')"/><xsl:variable name="b" as="node()"><xsl:evaluate xpath="'doc(''urn:document'')'"/></xsl:variable><xsl:sequence select="$a is $b"/></xsl:template>`)
	for _, nested := range []bool{false, true} {
		before := reads
		got, err := resourceStylesheetResult(t, e, source, nested)
		if err != nil || got != nameTrue || reads != before+1 {
			t.Fatal(nested, got, err, reads, before)
		}
	}
}

func TestDynamicEvaluationPackagePolicy(t *testing.T) {
	library := packageSheet(`name="urn:dynamic-library"`, `<xsl:function name="p:f" visibility="public"><xsl:evaluate xpath="'42'"><xsl:fallback>package disabled</xsl:fallback></xsl:evaluate></xsl:function>`)
	source := packageSheet(`name="urn:dynamic-user"`, `<xsl:use-package name="urn:dynamic-library"/><xsl:template name="start" visibility="public"><xsl:sequence select="p:f()"/></xsl:template>`)
	for _, disabled := range []bool{false, true} {
		e := engine(t, transform.Config{DisableXSLTDynamicEvaluation: disabled, PackageResolver: transform.PackageResolverFunc(func(ctx context.Context, name, version string) (transform.PackageResource, error) {
			if name != "urn:dynamic-library" {
				return transform.PackageResource{}, errors.New("unexpected package")
			}
			return transform.PackageResource{BaseURI: name, Reader: io.NopCloser(strings.NewReader(library))}, ctx.Err()
		})})
		want := "42"
		if disabled {
			want = "package disabled"
		}
		for _, nested := range []bool{false, true} {
			got, err := resourceStylesheetResult(t, e, source, nested)
			if err != nil || got != want {
				t.Fatal(disabled, nested, got, err, want)
			}
		}
	}
}

func TestMapMergeWorkBudget(t *testing.T) {
	e := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 4000}})
	for _, call := range []string{"map:merge", "(map:merge#1)", "function-lookup(QName('http://www.w3.org/2005/xpath-functions/map','merge'),1)"} {
		for _, repetitions := range []string{"1", "100"} {
			expression := `let $m := map:merge(for $i in 1 to 100 return map{$i:$i}) return map:size(` + call + `(for $i in 1 to ` + repetitions + ` return $m))`
			result, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			if repetitions == "1" {
				if err != nil || text(t, result) != "100" {
					t.Fatal(call, result, err)
				}
			} else if !errors.Is(err, transform.ErrLimit) {
				t.Fatal("map entries bypassed shared work budget", call, result, err)
			}
		}
	}
}

func TestMapMergeIntermediateSizeLimit(t *testing.T) {
	e := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: 32, MaxOperations: 4000}})
	for _, distinct := range []bool{false, true} {
		second := `$a`
		if distinct {
			second = `map:merge(for $i in 21 to 40 return map{$i:$i})`
		}
		expression := `let $a := map:merge(for $i in 1 to 20 return map{$i:$i}) return map:size(map:merge(($a,` + second + `)))`
		value, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if distinct {
			if !errors.Is(err, transform.ErrLimit) {
				t.Fatal("intermediate XPath map exceeded size limit", value, err)
			}
		} else if err != nil || text(t, value) != "20" {
			t.Fatal(value, err)
		}
		maps := `$a`
		if distinct {
			maps = `map:merge(for $i in 21 to 40 return map{$i:$i})`
		}
		source := mapInstructionSheet(`<xsl:variable name="a" select="map:merge(for $i in 1 to 20 return map{$i:$i})"/><xsl:map><xsl:sequence select="$a,`+maps+`"/></xsl:map>`, `map:size($m)`)
		// Repeated keys are rejected by xsl:map; the successful control uses one map.
		if !distinct {
			source = mapInstructionSheet(`<xsl:map><xsl:sequence select="map:merge(for $i in 1 to 20 return map{$i:$i})"/></xsl:map>`, `map:size($m)`)
		}
		for _, nested := range []bool{false, true} {
			got, err := resourceStylesheetResult(t, e, source, nested)
			if distinct {
				if !errors.Is(err, transform.ErrLimit) {
					t.Fatal("intermediate XSLT map exceeded size limit", nested, got, err)
				}
			} else if err != nil || got != "20" {
				t.Fatal(nested, got, err)
			}
		}
	}
}

func TestMapMergeCombinedValueBudgets(t *testing.T) {
	for _, test := range []struct {
		name        string
		limit       transform.Limits
		repetitions string
		count       string
	}{
		{"size", transform.Limits{MaxNodes: 32, MaxOperations: 4000}, "2", "20"},
		{"copy work", transform.Limits{MaxOperations: 4000}, "100", "100"},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := engine(t, transform.Config{Limits: test.limit})
			for _, repeats := range []string{"1", test.repetitions} {
				expression := `let $m := map:entry('k',1 to ` + test.count + `) return map:size(map:merge(for $i in 1 to ` + repeats + ` return $m,map{'duplicates':'combine'}))`
				result, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
				if repeats == "1" {
					if err != nil || text(t, result) != "1" {
						t.Fatal(result, err)
					}
				} else if !errors.Is(err, transform.ErrLimit) {
					t.Fatal("combined values bypassed shared budget", result, err)
				}
			}
		})
	}
}

func mapMergeCombinedExpressions() []struct {
	name       string
	expression string
} {
	return []struct {
		name       string
		expression string
	}{
		{"singleton values", `let $v := map:merge((1 to 2000)!map:entry('z',.),map{'duplicates':'combine'})?z return count($v) eq 2000 and $v[1] eq 1 and $v[last()] eq 2000`},
		{"input ownership", `let $a := map:entry('k',1 to 3), $b := map:merge(for $i in 1 to 2000 return $a,map{'duplicates':'combine'}) return deep-equal($a?k,1 to 3) and deep-equal($b?k,for $i in 1 to 2000 return 1 to 3)`},
	}
}

func TestMapMergeManyCombinedValues(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range mapMergeCombinedExpressions() {
		if got := text(t, evaluate(t, e, test.expression, transform.XPath31)); got != nameTrue {
			t.Fatal(test.name, got)
		}
	}
}

func TestConditionalContentBudgets(t *testing.T) {
	e := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 1000}})
	for _, size := range []int{8, 4000} {
		value := transform.Array(make([]transform.Sequence, size)...)
		for _, filter := range []bool{false, true} {
			body := `<xsl:sequence select="0"/>`
			if filter {
				body = `<xsl:where-populated><xsl:sequence select="$v"/></xsl:where-populated><xsl:sequence select="0"/>`
			}
			source := sheet(version30, `<xsl:param name="v"/><xsl:template name="start">`+body+`</xsl:template>`)
			result, err := stylesheet(t, e, source).Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, Parameters: transform.Bindings{{Local: "v"}: transform.Values(value)}})
			if filter && size == 4000 {
				if !errors.Is(err, transform.ErrLimit) {
					t.Fatal(size, filter, result, err)
				}
			} else if err != nil || text(t, result.Primary()) != "0" {
				t.Fatal(size, filter, result, err)
			}
		}
	}
}

func TestConditionalContentResources(t *testing.T) {
	requests := 0
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
		requests++
		if uri != "mem://suite/style/alternate/payload.txt" {
			t.Fatalf("deferred action lost its static base URI: %s", uri)
		}
		return io.NopCloser(strings.NewReader("payload")), nil
	})})
	source := sheet(version30, `<xsl:param name="run"/><xsl:template name="start"><xsl:on-non-empty xml:base="alternate/" select="unparsed-text('payload.txt')"/><xsl:sequence xml:base="other/" select="if ($run) then 'body' else ()"/></xsl:template>`)
	compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{BaseURI: "mem://suite/style/main.xsl"})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []transform.ResultMode{transform.ResultDefault, transform.ResultRaw, transform.ResultDocument} {
		for _, run := range []bool{false, true, false} {
			before := requests
			result, err := compiled.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}, ResultMode: mode, Parameters: transform.Bindings{{Local: "run"}: transform.Values(transform.Boolean(run))}})
			if err != nil {
				t.Fatal(mode, run, err)
			}
			output, err := result.Serialize(t.Context())
			want := ""
			if run {
				want = "payload body"
			}
			if err != nil || string(output.Primary) != want || requests-before != map[bool]int{false: 0, true: 1}[run] {
				t.Fatal(mode, run, output, requests-before, err)
			}
		}
	}
}

func TestCatchControlFailures(t *testing.T) {
	bounded := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: 500}})
	canceled := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) { return nil, context.Canceled })})
	for _, rollback := range []string{"yes", "no"} {
		for _, prefix := range []string{"", `<xsl:text>partial</xsl:text>`} {
			source := sheet(version30, `<xsl:template name="start"><xsl:try rollback-output="`+rollback+`">`+prefix+`<xsl:sequence select="sum(1 to 10000)"/><xsl:catch/></xsl:try></xsl:template>`)
			_, err := resourceStylesheetResult(t, bounded, source, false)
			if !errors.Is(err, transform.ErrLimit) {
				t.Fatal(rollback, prefix, err)
			}
			source = sheet(version30, `<xsl:template name="start"><xsl:try rollback-output="`+rollback+`">`+prefix+`<xsl:sequence select="doc('urn:canceled')"/><xsl:catch/></xsl:try></xsl:template>`)
			_, err = resourceStylesheetResult(t, canceled, source, false)
			if !errors.Is(err, context.Canceled) {
				t.Fatal(rollback, prefix, err)
			}
		}
	}
}

func TestCatchModuleMetadata(t *testing.T) {
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
		if uri != "mem://errors/child.xsl" {
			t.Fatal(uri)
		}
		return io.NopCloser(strings.NewReader(sheet(version30, `<xsl:template name="child"><xsl:sequence select="error()"/></xsl:template>`))), nil
	})})
	source := sheet(version30, `<xsl:include href="child.xsl"/><xsl:template xmlns:err="http://www.w3.org/2005/xqt-errors" name="start"><xsl:try><xsl:call-template name="child"/><xsl:catch select="$err:module"/></xsl:try></xsl:template>`)
	compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{BaseURI: "mem://errors/main.xsl"})
	if err != nil {
		t.Fatal(err)
	}
	result, err := compiled.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
	if err != nil || text(t, result.Primary()) != "mem://errors/child.xsl" {
		t.Fatal(result, err)
	}
}

func TestXSLTCollectionTreePreprocessing(t *testing.T) {
	loader := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(`<r xmlns:p="urn:p" id="root"> <a/> <b/> </r>`)), ctx.Err()
	})})
	members := evaluate(t, loader, `doc('urn:shared-input')`, transform.XPath31)
	bindings := transform.XPathContext{Variables: transform.Bindings{{Local: "document"}: members}}
	selections := make(map[string]transform.Sequence)
	for uri, expression := range map[string]string{
		"urn:whole":  `($document,$document)`,
		"urn:nodes":  `($document/r/a,$document/r/b,$document/r/a,$document/r/text())`,
		"urn:leaves": `($document/r/@id,$document/r/namespace::p)`,
	} {
		seq, err := query(t, loader, expression, transform.XPath31).Evaluate(t.Context(), nil, bindings)
		if err != nil {
			t.Fatal(err)
		}
		selections[uri] = seq
	}
	loads := 0
	cfg := transform.Config{CollectionResolver: collectionResolverFixture{collection: func(ctx context.Context, uri string) (transform.Sequence, error) {
		return selections[uri], ctx.Err()
	}}}
	body := `<xsl:variable name="docs" select="collection('urn:whole')"/><xsl:variable name="nodes" select="collection('urn:nodes')"/><xsl:variable name="leaves" select="collection('urn:leaves')"/><xsl:value-of select="count($docs),$docs[1] is $docs[2],empty($docs//text()),count($nodes),$nodes[1] is $nodes[3],every $n in ($nodes,$leaves) satisfies root($n) is $docs[1],doc('urn:shared-input') is $docs[1]" separator="|"/>`
	for _, allowResolver := range []bool{false, true} {
		if allowResolver {
			cfg.Resolver = transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				loads++
				return nil, transform.ErrResource
			})
		}
		e := engine(t, cfg)
		for _, nested := range []bool{false, true} {
			got, err := resourceStylesheetResult(t, e, sheet(version30, `<xsl:strip-space elements="*"/><xsl:template name="start">`+body+`</xsl:template>`), nested)
			if err != nil || got != "2|true|true|3|true|true|true" || loads != 0 {
				t.Fatal(allowResolver, nested, got, err, loads)
			}
		}
	}
	if got := text(t, evaluate(t, loader, `count(doc('urn:shared-input')//text())`, transform.XPath31)); got != "3" {
		t.Fatal("collection input was mutated", got)
	}
}

type packageCollectionViewCase struct {
	name    string
	library string
	source  string
	want    string
}

func packageCollectionViewCases() []packageCollectionViewCase {
	cases := make([]packageCollectionViewCase, 0, 6)
	for _, call := range []struct {
		name       string
		binding    string
		expression string
	}{
		{"direct", "", `collection('collection.cxn')`},
		{"named", `<xsl:variable name="read" select="collection#1"/>`, `$read('collection.cxn')`},
		{"lookup", `<xsl:variable name="read" select="function-lookup(QName('http://www.w3.org/2005/xpath-functions','collection'),1)"/>`, `$read('collection.cxn')`},
	} {
		read := call.binding + `<xsl:value-of select="string-length(` + call.expression + `/doc/a)"/>`
		library := packageSheet(`name="urn:collection-view"`, `<xsl:strip-space elements="*"/><xsl:template name="p:read" visibility="public">`+read+`</xsl:template>`)
		for _, libraryFirst := range []bool{false, true} {
			first, second, want := read, `<xsl:call-template xmlns:p="urn:components" name="p:read"/>`, "1|0|1|0"
			if libraryFirst {
				first, second, want = second, first, "0|1|0|1"
			}
			// A separate local scope for each read also permits named function
			// controls to bind the same variable in both repetitions.
			body := `<xsl:for-each select="1">` + first + `</xsl:for-each>|<xsl:for-each select="1">` + second + `</xsl:for-each>|<xsl:for-each select="1">` + first + `</xsl:for-each>|<xsl:for-each select="1">` + second + `</xsl:for-each>`
			source := sheet(version30, `<xsl:use-package name="urn:collection-view"/><xsl:preserve-space elements="*"/><xsl:template name="start">`+body+`</xsl:template>`)
			cases = append(cases, packageCollectionViewCase{call.name + "/" + strconv.FormatBool(libraryFirst), library, source, want})
		}
	}
	return cases
}

func TestXSLTPackageCollectionViews(t *testing.T) {
	const original = `<doc><a> </a><b> </b></doc>`
	loader := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(original)), ctx.Err()
	})})
	members := evaluate(t, loader, `doc('mem://views/input.xml')`, transform.XPath31)
	for _, test := range packageCollectionViewCases() {
		t.Run(test.name, func(t *testing.T) {
			e := engine(t, transform.Config{CollectionResolver: collectionResolverFixture{collection: func(ctx context.Context, _ string) (transform.Sequence, error) {
				return members, ctx.Err()
			}}, PackageResolver: transform.PackageResolverFunc(func(ctx context.Context, _, _ string) (transform.PackageResource, error) {
				return transform.PackageResource{BaseURI: "mem://views/library.xsl", Reader: io.NopCloser(strings.NewReader(test.library))}, ctx.Err()
			})})
			compiled, err := e.CompileXSLT(t.Context(), []byte(test.source), transform.XSLTOptions{BaseURI: "mem://views/main.xsl"})
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
				if err != nil {
					t.Fatal(err)
				} else if string(result.Primary) != test.want {
					t.Fatal(string(result.Primary), err, test.want)
				}
			}
		})
	}
	if got := text(t, evaluate(t, loader, `string(doc('mem://views/input.xml')/doc/a)`, transform.XPath31)); got != " " {
		t.Fatal("package-specific collection view mutated the supplied tree", got)
	}
}

func TestXSLTPreparedInputFunctionContext(t *testing.T) {
	loads := 0
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		loads++
		return io.NopCloser(strings.NewReader(`<r> <a/> </r>`)), ctx.Err()
	})})
	input := evaluate(t, e, `doc('urn:input-context')`, transform.XPath31)
	root, err := input.Single()
	if err != nil {
		t.Fatal(err)
	}
	source := sheet(version30, `<xsl:strip-space elements="*"/><xsl:variable name="global" select="."/><xsl:function xmlns:f="urn:f" name="f:check"><xsl:sequence select="empty($global//text()) and $global is doc(document-uri($global))"/></xsl:function><xsl:template name="start"><xsl:sequence select="function-lookup(QName('urn:f','check'),0)"/></xsl:template>`)
	result, err := stylesheet(t, e, source).CallTemplate(t.Context(), nil, transform.Name{Local: nameStart}, transform.XSLTContext{ContextItem: &root, ResultMode: transform.ResultRaw})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		value, err := query(t, e, `$check()`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "check"}: result.Primary()}})
		if err != nil || text(t, value) != nameTrue || loads != 1 {
			t.Fatal(value, err, loads)
		}
	}
}

func rootXMLBaseCases() []transformExpressionCase {
	const base = "https://example.test/modules/main.xsl"
	cases := make([]transformExpressionCase, 0, 12)
	for _, test := range []struct {
		reference string
		want      string
	}{
		{"dir/", "https://example.test/modules/dir/"},
		{"other.xsl", "https://example.test/modules/other.xsl"},
		{"../", "https://example.test/"},
		{".", "https://example.test/modules/"},
		{"?query", base + "?query"},
		{"#fragment", base + "#fragment"},
		{"/shared/", "https://example.test/shared/"},
		{"urn:module", "urn:module"},
	} {
		program := `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0" xml:base="` + test.reference + `"><xsl:output method="text"/><xsl:template name="start"><xsl:value-of select="static-base-uri()"/></xsl:template></xsl:stylesheet>`
		cases = append(cases, transformExpressionCase{test.reference, `transform(map{'stylesheet-text':'` + program + `','stylesheet-base-uri':'` + base + `','initial-template':QName('', 'start'),'delivery-format':'serialized'})?output`, test.want})
	}
	program := `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0" xml:base=""><xsl:output method="text"/><xsl:template name="start"><xsl:value-of select="static-base-uri()"/></xsl:template></xsl:stylesheet>`
	cases = append(cases, transformExpressionCase{"empty with fragment", `transform(map{'stylesheet-text':'` + program + `','stylesheet-base-uri':'` + base + `#fragment','initial-template':QName('', 'start'),'delivery-format':'serialized'})?output`, base})
	for _, ref := range []string{"?query", "#fragment", ""} {
		program := `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0" xml:base="` + ref + `"><xsl:output method="text"/><xsl:template name="start"><xsl:value-of select="static-base-uri()"/></xsl:template></xsl:stylesheet>`
		cases = append(cases, transformExpressionCase{"file " + ref, `transform(map{'stylesheet-text':'` + program + `','stylesheet-base-uri':'file:///modules/main.xsl','initial-template':QName('', 'start'),'delivery-format':'serialized'})?output`, "file:///modules/main.xsl" + ref})
	}
	return cases
}

func TestXSLTRootXMLBase(t *testing.T) {
	e := engine(t, transform.Config{})
	for _, test := range rootXMLBaseCases() {
		t.Run(test.name, func(t *testing.T) {
			value, err := query(t, e, test.expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			if err != nil || text(t, value) != test.want {
				t.Fatal(value, err, test.want)
			}
		})
	}
	for _, version := range []transform.XSLTVersion{transform.XSLT20, transform.XSLT30} {
		versionText := version20
		if version == transform.XSLT30 {
			versionText = version30
		}
		for _, directive := range []string{"include", "import"} {
			reads := 0
			module := sheet(versionText, `<xsl:template name="start"><xsl:value-of select="static-base-uri()"/></xsl:template>`)
			module = strings.Replace(module, `version="`, `xml:base="../leaf/" version="`, 1)
			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
				reads++
				if uri != "https://example.test/modules/dir/library.xsl" {
					t.Error(uri)
					return nil, transform.ErrResource
				}
				return io.NopCloser(strings.NewReader(module)), ctx.Err()
			})})
			program := sheet(versionText, `<xsl:`+directive+` href="library.xsl"/>`)
			// Imports precede the helper's xsl:output declaration.
			if directive == "import" {
				program = strings.Replace(program, `<xsl:output method="text"/><xsl:import href="library.xsl"/>`, `<xsl:import href="library.xsl"/><xsl:output method="text"/>`, 1)
			}
			program = strings.Replace(program, `version="`, `xml:base="dir/" version="`, 1)
			compiled, err := e.CompileXSLT(t.Context(), []byte(program), transform.XSLTOptions{Version: version, BaseURI: "https://example.test/modules/main.xsl"})
			if err != nil {
				t.Fatal(version, directive, err)
			}
			result, err := compiled.CallTemplate(t.Context(), nil, transform.Name{Local: nameStart}, transform.XSLTContext{ResultMode: transform.ResultDocument})
			if err != nil || text(t, result.Primary()) != "https://example.test/modules/leaf/" || reads != 1 {
				t.Fatal(version, directive, result, err, reads)
			}
		}
	}
}

func TestLanguageDTDResources(t *testing.T) {
	const base = "https://example.test/input/doc.xml"
	const source = `<!DOCTYPE r SYSTEM "defs/root.dtd" [<!ENTITY own "internal">]><r>&own;&ext;<n key="n1" refs="n1"/></r>`
	resources := map[string]string{
		base: source,
		"https://example.test/input/defs/root.dtd":      `<!ENTITY own "external"><!ENTITY ext SYSTEM "../entities/value.ent"><!ATTLIST n key ID #REQUIRED refs IDREFS #IMPLIED flag CDATA "default">`,
		"https://example.test/input/entities/value.ent": `<?xml version="1.0" encoding="UTF-8"?><v xml:base="sub/">value</v>`,
	}
	for _, expression := range []string{`parse-xml($source)`, `doc('` + base + `')`} {
		var readers []*lifecycleReader
		reads := make(map[string]int)
		e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
			data, ok := resources[uri]
			if !ok {
				return nil, transform.ErrResource
			}
			reads[uri]++
			reader := &lifecycleReader{Reader: strings.NewReader(data)}
			readers = append(readers, reader)
			return reader, ctx.Err()
		})})
		q, err := e.CompileXPath(t.Context(), `let $d:=`+expression+` return string-join((string($d/r),string(count(id('n1',$d))),string(count(idref('n1',$d))),string($d/r/n/@flag),string(base-uri($d/r/v))),'|')`, transform.XPathOptions{Version: transform.XPath31, BaseURI: base})
		if err != nil {
			t.Fatal(err)
		}
		value, err := q.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: sourceName}: transform.Values(transform.String(source))}})
		if err != nil || text(t, value) != "internalvalue|1|1|default|https://example.test/input/entities/sub/" {
			t.Fatal(expression, value, err)
		}
		for uri, count := range reads {
			if count != 1 {
				t.Fatal("entity fetched repeatedly", uri, count)
			}
		}
		for _, reader := range readers {
			if !reader.closed {
				t.Fatal("entity reader not closed")
			}
		}
	}
}

func TestLanguageDTDStylesheets(t *testing.T) {
	const base = "https://example.test/style.xsl"
	const source = `<!DOCTYPE xsl:stylesheet SYSTEM "style.dtd"><xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0"><xsl:output method="text"/><xsl:template name="start">&body;</xsl:template></xsl:stylesheet>`
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
		if uri != "https://example.test/style.dtd" {
			return nil, transform.ErrResource
		}
		return io.NopCloser(strings.NewReader(`<!ENTITY body "<xsl:text>ready</xsl:text>">`)), ctx.Err()
	})})
	for _, reader := range []bool{false, true} {
		var compiled *transform.Stylesheet
		var err error
		if reader {
			compiled, err = e.CompileXSLTReader(t.Context(), strings.NewReader(source), transform.XSLTOptions{BaseURI: base})
		} else {
			compiled, err = e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{BaseURI: base})
		}
		if err != nil {
			t.Fatal(reader, err)
		}
		got, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
		if err != nil || string(got.Primary) != "ready" {
			t.Fatal(reader, got, err)
		}
	}
	expression := `transform(map{'stylesheet-text':$source,'stylesheet-base-uri':'` + base + `','initial-template':QName('','start'),'delivery-format':'serialized'})?output`
	got, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: sourceName}: transform.Values(transform.String(source))}})
	if err != nil || text(t, got) != "ready" {
		t.Fatal(got, err)
	}
}

func TestLanguageDTDUnparsedEntities(t *testing.T) {
	const x = `<!DOCTYPE r [<!NOTATION binary SYSTEM "urn:notation"><!ENTITY image PUBLIC "  identifier   value " "images/a.bin" NDATA binary>]><r/>`
	selectValue := `parse-xml('` + strings.ReplaceAll(x, "'", "''") + `')`
	body := `<xsl:template name="start"><xsl:for-each select="` + strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;").Replace(selectValue) + `"><xsl:value-of select="concat(unparsed-entity-uri('image'),'|',unparsed-entity-public-id('image'),'|',unparsed-entity-uri('missing'))"/></xsl:for-each></xsl:template>`
	e := engine(t, transform.Config{})
	compiled, err := e.CompileXSLT(t.Context(), []byte(sheet(version30, body)), transform.XSLTOptions{BaseURI: "https://example.test/style.xsl"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := compiled.Execute(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
	if err != nil || text(t, got.Primary()) != "https://example.test/images/a.bin|identifier value|" {
		t.Fatal(got, err)
	}
}

func TestLanguageDTDFailures(t *testing.T) {
	const expression = `parse-xml('<!DOCTYPE r [<!ENTITY e SYSTEM "urn:entity">]><r>&e;</r>')`
	failure := errors.New("entity stream failure")
	for _, stage := range []string{"resolve", "read", "close"} {
		t.Run(stage, func(t *testing.T) {
			reader := &dtdFailureReader{Reader: strings.NewReader(`<n/>`)}
			if stage == "read" {
				reader.readError = failure
			}
			if stage == "close" {
				reader.closeError = failure
			}
			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				if stage == "resolve" {
					return reader, failure
				}
				return reader, nil
			})})
			value, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
			if !errors.Is(err, failure) || !reader.closed || value != (transform.Sequence{}) {
				t.Fatal(stage, value, err, reader.closed)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reader := &cancelReadResource{Reader: strings.NewReader(`<n/>`), cancel: cancel}
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) { return reader, nil })})
	value, err := query(t, e, expression, transform.XPath31).Evaluate(ctx, nil, transform.XPathContext{})
	if !errors.Is(err, context.Canceled) || !reader.closed || value != (transform.Sequence{}) {
		t.Fatal("entity cancellation", value, err, reader.closed)
	}

	// A prefetched n>0/error pair must survive a prolog probe that stops at
	// the root tag; the original stream must never be retried past that error.
	program := sheet(version30, `<xsl:template name="start">ok</xsl:template>`)
	e = engine(t, transform.Config{})
	_, err = e.CompileXSLTReader(t.Context(), &dtdFailureReader{Reader: strings.NewReader(program), readError: failure}, transform.XSLTOptions{})
	if !errors.Is(err, failure) {
		t.Fatal("prolog probe lost source error", err)
	}

	for _, source := range []string{
		`<!DOCTYPE r [<!ENTITY a "xxxxxxxxxxxxxxxx"><!ENTITY b "&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;">]><r>&c;&c;&c;&c;</r>`,
		`<!DOCTYPE r [<!ENTITY a "v"><!ENTITY b "&a;"><!ENTITY c "&b;"><!ENTITY d "&c;"><!ENTITY e "&d;">]><r>&e;</r>`,
	} {
		e = engine(t, transform.Config{Limits: transform.Limits{MaxInputBytes: 256, MaxDepth: 4}})
		value, err = query(t, e, `parse-xml($source)`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: sourceName}: transform.Values(transform.String(source))}})
		if !errors.Is(err, transform.ErrLimit) || value != (transform.Sequence{}) {
			t.Fatal("entity expansion budget", value, err)
		}
	}
}

func languageDTDExternalFixtures() map[string][]byte {
	utf16XML := func(text string) []byte {
		result := []byte{0xff, 0xfe}
		for _, unit := range utf16.Encode([]rune(text)) {
			result = binary.LittleEndian.AppendUint16(result, unit)
		}
		return result
	}
	fixtures := map[string][]byte{
		"doc.xml":         utf16XML(`<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE r SYSTEM "root.dtd"><r>&external;</r>`),
		"root.dtd":        []byte(`<?xml encoding="UTF-8"?><!ENTITY % definitions SYSTEM "nested/defs.dtd">%definitions;`),
		"nested/defs.dtd": []byte(`<!ENTITY % enabled "INCLUDE"><![%enabled;[<!ENTITY external SYSTEM "../parts/value.ent"><!ATTLIST n identity ID #IMPLIED refs IDREFS #IMPLIED flag CDATA "ready">]]><![IGNORE[invalid markup <![ nested ]]> ignored]]>`),
		"parts/value.ent": utf16XML("<?xml encoding=\"UTF-16\"?><?p ready?><n identity=\"a\" refs=\"a\">é\r\nvalue</n>"),
	}
	for name, body := range map[string]string{
		"static":  `<xsl:variable name="b" static="yes" select="static-base-uri()"/><xsl:template name="start" use-when="ends-with($b,'parts/static.ent')">ready</xsl:template>`,
		"runtime": `<xsl:template name="start"><xsl:value-of select="ends-with(static-base-uri(),'parts/runtime.ent')"/></xsl:template>`,
		"include": `<xsl:include href="leaf.xsl"/>`,
	} {
		source := `<!DOCTYPE xsl:stylesheet [<!ENTITY body SYSTEM "parts/` + name + `.ent">]><xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0" xml:base="wrong/"><xsl:output method="text"/>&body;</xsl:stylesheet>`
		fixtures[name+".xsl"] = []byte(source)
		fixtures["parts/"+name+".ent"] = []byte(body)
	}
	fixtures["parts/leaf.xsl"] = []byte(sheet(version30, `<xsl:template name="start">ready</xsl:template>`))
	return fixtures
}

func languageDTDExternalExpression(base string) string {
	return `let $d:=doc('` + base + `doc.xml') return string-join((string($d/r),string(count(id('a',$d))),string(count(idref('a',$d))),string($d/r/n/@flag),string(ends-with(base-uri($d/r/n),'parts/value.ent')),string(ends-with(base-uri($d/r/processing-instruction()),'parts/value.ent'))),'|')`
}

func TestLanguageDTDExternalEntities(t *testing.T) {
	const base = "https://example.test/"
	fixtures := languageDTDExternalFixtures()
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
		path, ok := strings.CutPrefix(uri, base)
		if !ok {
			return nil, transform.ErrResource
		}
		data, ok := fixtures[path]
		if !ok {
			return nil, transform.ErrResource
		}
		return io.NopCloser(bytes.NewReader(data)), ctx.Err()
	})})
	got, err := query(t, e, languageDTDExternalExpression(base), transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
	if err != nil || text(t, got) != "é\nvalue|1|1|ready|true|true" {
		t.Fatal(got, err)
	}
	for _, test := range languageDTDExternalStylesheets(base) {
		got, err := query(t, e, test.expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{})
		if err != nil || text(t, got) != test.want {
			t.Fatal(test.name, got, err, test.want)
		}
	}
}

func languageDTDExternalStylesheets(base string) []languageDTDCase {
	result := make([]languageDTDCase, 0, 3)
	for _, name := range []string{"static", "runtime", "include"} {
		expression := `transform(map{'stylesheet-location':'` + base + name + `.xsl','initial-template':QName('','start'),'delivery-format':'serialized'})?output`
		want := "ready"
		if name == "runtime" {
			want = "true"
		}
		result = append(result, languageDTDCase{name, expression, want})
	}
	return result
}

func TestSerializationOutputBudgets(t *testing.T) {
	e := engine(t, transform.Config{Limits: transform.Limits{MaxOutputBytes: 64 << 10}})
	variables := transform.Bindings{
		{Local: "input"}:       transform.Values(transform.String(strings.Repeat("a", 4096))),
		{Local: "replacement"}: transform.Values(transform.String(strings.Repeat("b", 4096))),
	}
	for _, method := range []string{"xml", "html", "xhtml", "text", "json", "adaptive"} {
		t.Run(method, func(t *testing.T) {
			expression := `serialize($input,map{'method':'` + method + `','use-character-maps':map{'a':$replacement}})`
			got, err := query(t, e, expression, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: variables})
			if !errors.Is(err, transform.ErrLimit) || got != (transform.Sequence{}) {
				t.Fatal(got, err)
			}
		})
	}
}

// compilerClauseCases covers static rules shared by modern XSLT processors.
func compilerClauseCases() []struct {
	name   string
	source string
	want   string
} {
	const ascii = "http://www.w3.org/2005/xpath-functions/collation/html-ascii-case-insensitive"
	const codepoint = "http://www.w3.org/2005/xpath-functions/collation/codepoint"
	source := func(attributes, body string) string {
		return strings.Replace(sheet(version20, body), `<xsl:stylesheet `, `<xsl:stylesheet `+attributes+` `, 1)
	}

	return []struct {
		name   string
		source string
		want   string
	}{
		{"empty root version", strings.Replace(sheet(version20, `<xsl:template name="start"/>`), `version="2.0"`, `version=""`, 1), "XTSE0110"},
		{"empty include URI", strings.Replace(sheet(version20, `<xsl:include href=""/><xsl:template name="start"/>`), `<xsl:output method="text"/>`, "", 1), "XTSE0180"},
		{"empty import URI", strings.Replace(sheet(version20, `<xsl:import href=""/><xsl:template name="start"/>`), `<xsl:output method="text"/>`, "", 1), "XTSE0210"},
		{"non XML whitespace version", strings.Replace(sheet(version20, `<xsl:template name="start">ok</xsl:template>`), `version="2.0"`, "version=\"\u00a02.0\u00a0\"", 1), "XTSE0110"},
		{"XML whitespace version", strings.Replace(sheet(version20, `<xsl:template name="start">ok</xsl:template>`), `version="2.0"`, `version="&#x9;2.0&#xA;"`, 1), "ok"},
		{"reserved XML function", sheet(version20, `<xsl:function name="xml:f"><xsl:sequence select="42"/></xsl:function><xsl:template name="start">ok</xsl:template>`), "XTSE0080"},
		{"empty nested version", sheet(version20, `<xsl:template name="start" version="">ok</xsl:template>`), "XTSE0110"},
		{"empty literal version", sheet(version20, `<xsl:template name="start"><out xsl:version=""/></xsl:template>`), "XTSE0110"},
		{"ignored data extension designation", sheet(version20, `<d:data xmlns:d="urn:data" xsl:extension-element-prefixes="missing"><xsl:template/></d:data><xsl:template name="start">ok</xsl:template>`), "ok"},
		{"ignored data descendants", sheet(version20, `<d:data xmlns:d="urn:data"><xsl:variable name="v" select="missing()"/><xsl:template bogus="ignored"/></d:data><xsl:template name="start">ok</xsl:template>`), "ok"},
		{"empty root default collation", source(`default-collation=""`, `<xsl:template name="start">ok</xsl:template>`), "XTSE0125"},
		{"unknown template default collation", sheet(version20, `<xsl:template name="start" default-collation="urn:unsupported">ok</xsl:template>`), "XTSE0125"},
		{"unknown unused default collation", sheet(version20, `<xsl:template name="unused" default-collation="urn:unsupported"/><xsl:template name="start">ok</xsl:template>`), "XTSE0125"},
		{"unknown instruction default collation", sheet(version20, `<xsl:template name="start"><xsl:if test="true()" default-collation="urn:unsupported">ok</xsl:if></xsl:template>`), "XTSE0125"},
		{"unknown literal default collation", sheet(version20, `<xsl:template name="start"><out xsl:default-collation="urn:unsupported"/></xsl:template>`), "XTSE0125"},
		{"relative default collation", source(`xml:base="http://www.w3.org/2005/xpath-functions/collation/" default-collation="codepoint"`, `<xsl:template name="start"><xsl:value-of select="default-collation()"/></xsl:template>`), codepoint},
		{"first supported default collation", source(`default-collation="urn:unsupported `+ascii+` `+codepoint+`"`, `<xsl:template name="start"><xsl:value-of select="compare('A','a')"/></xsl:template>`), "0"},
		{"global lexical collation", sheet(version20, `<xsl:variable name="v" select="default-collation()"/><xsl:template name="start" default-collation="`+ascii+`"><xsl:value-of select="$v"/></xsl:template>`), codepoint},
		{"function lexical collation", sheet(version20, `<xsl:function xmlns:f="urn:f" name="f:collation"><xsl:sequence select="default-collation()"/></xsl:function><xsl:template name="start" default-collation="`+ascii+`"><xsl:value-of xmlns:f="urn:f" select="f:collation()"/></xsl:template>`), codepoint},
		{"function local collation", sheet(version20, `<xsl:function xmlns:f="urn:f" name="f:collation" default-collation="`+ascii+`"><xsl:sequence select="compare('A','a')"/></xsl:function><xsl:template name="start"><xsl:value-of xmlns:f="urn:f" select="f:collation()"/></xsl:template>`), "0"},
		{"pattern lexical collation", sheet(version20, `<xsl:template name="start"><xsl:variable name="v"><r/></xsl:variable><xsl:apply-templates select="$v/r"/></xsl:template><xsl:template match="r[compare('A','a') eq 0]" default-collation="`+ascii+`">matched</xsl:template>`), "matched"},
		{"otherwise text namespaces", sheet(version30, `<xsl:template name="start" expand-text="yes"><xsl:choose><xsl:when test="false()"/><xsl:otherwise xmlns:p="urn:local">{namespace-uri-from-QName(xs:QName('p:n'))}</xsl:otherwise></xsl:choose></xsl:template>`), "urn:local"},
		{"otherwise text default namespace", sheet(version30, `<xsl:template name="start" expand-text="yes"><xsl:variable name="v"><n xmlns="urn:local"/></xsl:variable><xsl:choose><xsl:when test="false()"/><xsl:otherwise xpath-default-namespace="urn:local">{count($v/n)}</xsl:otherwise></xsl:choose></xsl:template>`), "1"},
		{"merge action text namespaces", sheet(version30, `<xsl:template name="start" expand-text="yes"><xsl:merge><xsl:merge-source select="1"><xsl:merge-key select="."/></xsl:merge-source><xsl:merge-action xmlns:p="urn:local">{namespace-uri-from-QName(xs:QName('p:n'))}</xsl:merge-action></xsl:merge></xsl:template>`), "urn:local"},
		{"boolean lexical collation", sheet(version20, `<xsl:template name="start"><xsl:if default-collation="`+ascii+`" test="compare('A','a') eq 0">matched</xsl:if></xsl:template>`), "matched"},
		{"escaped function collation", sheet(version30, `<xsl:function xmlns:f="urn:f" xmlns:fn="http://www.w3.org/2005/xpath-functions" name="f:compare" default-collation="`+ascii+`"><xsl:sequence select="fn:compare#2"/></xsl:function><xsl:template name="start"><xsl:variable xmlns:f="urn:f" name="f" select="f:compare()"/><xsl:value-of select="$f('A','a')"/></xsl:template>`), "0"},
		{"backwards missing math function", sheet(version10, `<xsl:template name="start" xmlns:m="http://www.w3.org/2005/xpath-functions/math"><xsl:value-of select="m:missing()"/></xsl:template>`), "XTDE1425"},
		{"backwards missing map function", sheet(version10, `<xsl:template name="start" xmlns:m="http://www.w3.org/2005/xpath-functions/map"><xsl:value-of select="m:missing()"/></xsl:template>`), "XTDE1425"},
		{"backwards missing array function", sheet(version10, `<xsl:template name="start" xmlns:m="http://www.w3.org/2005/xpath-functions/array"><xsl:value-of select="m:missing()"/></xsl:template>`), "XTDE1425"},
		{"backwards constructor arity", sheet(version10, `<xsl:template name="start"><xsl:value-of select="xs:integer()"/></xsl:template>`), "XTDE1425"},
		{"backwards declared function arity", sheet(version10, `<xsl:function xmlns:f="urn:function" name="f:f"><xsl:param name="x"/><xsl:sequence select="$x"/></xsl:function><xsl:template name="start"><xsl:value-of xmlns:f="urn:function" select="f:f()"/></xsl:template>`), "XTDE1425"},
		{"backwards named foreign reference", sheet(version30, `<xsl:template name="start" version="1.0" xmlns:m="http://www.w3.org/2005/xpath-functions/math"><xsl:value-of select="m:missing#0()"/></xsl:template>`), "XTDE1425"},
		{"backwards partial constructor", sheet(version30, `<xsl:template name="start" version="1.0"><xsl:variable name="f" select="xs:integer(?,?)"/><xsl:value-of select="$f(1,2)"/></xsl:template>`), "XTDE1425"},
		{"backwards named declared arity", sheet(version30, `<xsl:function xmlns:f="urn:function" name="f:f"><xsl:param name="x"/><xsl:sequence select="$x"/></xsl:function><xsl:template name="start" version="1.0"><xsl:value-of xmlns:f="urn:function" select="f:f#0()"/></xsl:template>`), "XTDE1425"},
		{"backwards lookup stays unavailable", sheet(version30, `<xsl:template name="start" version="1.0"><xsl:value-of select="empty(function-lookup(QName('http://www.w3.org/2005/xpath-functions/math','missing'),0))"/></xsl:template>`), nameTrue},
		{"strict evaluate missing foreign function", sheet(version30, `<xsl:template name="start"><xsl:evaluate xmlns:p="urn:missing" xpath="&quot;p:missing()&quot;"/></xsl:template>`), "XTDE3160"},
		{"required built in constructors", sheet(version20, `<xsl:template name="start"><xsl:value-of select="xs:string('s') instance of xs:string and xs:boolean('true') instance of xs:boolean and xs:decimal('1.1') instance of xs:decimal and xs:integer('1') instance of xs:integer and xs:double('1') instance of xs:double and xs:float('1') instance of xs:float and xs:date('2000-01-01') instance of xs:date and xs:time('12:00:00') instance of xs:time and xs:dateTime('2000-01-01T12:00:00') instance of xs:dateTime and xs:duration('P1D') instance of xs:duration and xs:yearMonthDuration('P1Y') instance of xs:yearMonthDuration and xs:dayTimeDuration('P1D') instance of xs:dayTimeDuration and xs:QName('x') instance of xs:QName and xs:anyURI('urn:x') instance of xs:anyURI and xs:gDay('---01') instance of xs:gDay and xs:gMonthDay('--01-01') instance of xs:gMonthDay and xs:gMonth('--01') instance of xs:gMonth and xs:gYearMonth('2000-01') instance of xs:gYearMonth and xs:gYear('2000') instance of xs:gYear and xs:base64Binary('YQ==') instance of xs:base64Binary and xs:hexBinary('61') instance of xs:hexBinary and xs:untypedAtomic('s') instance of xs:untypedAtomic"/></xsl:template>`), nameTrue},
		{"required built in type availability", sheet(version20, `<xsl:template name="start"><xsl:value-of select="every $t in ('xs:string','xs:boolean','xs:decimal','xs:integer','xs:double','xs:float','xs:date','xs:time','xs:dateTime','xs:duration','xs:yearMonthDuration','xs:dayTimeDuration','xs:QName','xs:anyURI','xs:gDay','xs:gMonthDay','xs:gMonth','xs:gYearMonth','xs:gYear','xs:base64Binary','xs:hexBinary','xs:anyType','xs:anySimpleType','xs:anyAtomicType','xs:untyped','xs:untypedAtomic') satisfies type-available($t)"/></xsl:template>`), nameTrue},
		{"final tree disable output escaping", strings.Replace(sheet(version20, `<xsl:template name="start"><r xsl:exclude-result-prefixes="xs"><xsl:text disable-output-escaping="yes">&lt;n/&gt;</xsl:text></r></xsl:template>`), `<xsl:output method="text"/>`, `<xsl:output method="xml" omit-xml-declaration="yes"/>`, 1), "<r><n/></r>"},
		{"temporary tree ignores output escaping", strings.Replace(sheet(version20, `<xsl:template name="start"><xsl:variable name="v"><xsl:text disable-output-escaping="yes">&lt;n/&gt;</xsl:text></xsl:variable><r xsl:exclude-result-prefixes="xs"><xsl:copy-of select="$v/node()"/></r></xsl:template>`), `<xsl:output method="text"/>`, `<xsl:output method="xml" omit-xml-declaration="yes"/>`, 1), "<r>&lt;n/&gt;</r>"},
		{"string value ignores output escaping", strings.Replace(sheet(version20, `<xsl:template name="start"><xsl:variable name="v" as="xs:string"><xsl:text disable-output-escaping="yes">&lt;n/&gt;</xsl:text></xsl:variable><r xsl:exclude-result-prefixes="xs"><xsl:value-of select="$v"/></r></xsl:template>`), `<xsl:output method="text"/>`, `<xsl:output method="xml" omit-xml-declaration="yes"/>`, 1), "<r>&lt;n/&gt;</r>"},
		{"static collation stays codepoint", source(`default-collation="`+ascii+`"`, `<xsl:template name="start"><xsl:text use-when="compare('A','a') ne 0">ok</xsl:text></xsl:template>`), "ok"},
	}
}

func TestXSLTCompilerClauseContracts(t *testing.T) {
	for _, test := range compilerClauseCases() {
		t.Run(test.name, func(t *testing.T) {
			for _, processor := range []transform.XSLTVersion{transform.XSLT20, transform.XSLT30} {
				if processor == transform.XSLT20 && strings.Contains(test.source, `version="3.0"`) {
					continue
				}

				e := engine(t, transform.Config{})
				compiled, err := e.CompileXSLT(t.Context(), []byte(test.source), transform.XSLTOptions{ProcessorVersion: processor, BaseURI: "https://example.invalid/principal.xsl"})
				if comparisonErrorCode(test.want) && !strings.HasPrefix(test.want, "XTDE") {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != test.want {
						t.Fatal(processor, err, test.want)
					}
					continue
				}

				if err != nil {
					t.Fatal(processor, err)
				}

				result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
				if strings.HasPrefix(test.want, "XTDE") {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != test.want {
						t.Fatal(processor, "execute", result, err, test.want)
					}
					continue
				}

				if err != nil || string(result.Primary) != test.want {
					t.Fatal(processor, result, err, test.want)
				}
			}
		})
	}
}

func TestXSLTReservedComponentNames(t *testing.T) {
	for _, processor := range []transform.XSLTVersion{transform.XSLT20, transform.XSLT30} {
		for _, namespace := range []struct {
			uri    string
			modern bool
		}{
			{"http://www.w3.org/1999/XSL/Transform", false},
			{"http://www.w3.org/2005/xpath-functions", false},
			{"http://www.w3.org/XML/1998/namespace", false},
			{"http://www.w3.org/2001/XMLSchema", false},
			{"http://www.w3.org/2001/XMLSchema-instance", false},
			{"http://www.w3.org/2005/xpath-functions/math", true},
			{"http://www.w3.org/2005/xpath-functions/map", true},
			{"http://www.w3.org/2005/xpath-functions/array", true},
			{"http://www.w3.org/2005/xqt-errors", true},
		} {
			declarations := []string{
				`<xsl:template name="r:object"/>`,
				`<xsl:function name="r:object"><xsl:sequence select="42"/></xsl:function>`,
				`<xsl:variable name="r:object" select="1"/>`,
				`<xsl:param name="r:object" select="1"/>`,
				`<xsl:attribute-set name="r:object"/>`,
				`<xsl:key name="r:object" match="n" use="@id"/>`,
				`<xsl:decimal-format name="r:object"/>`,
				`<xsl:output name="r:object"/>`,
				`<xsl:character-map name="r:object"/>`,
				`<xsl:template match="n" mode="r:object"/>`,
			}
			if processor >= transform.XSLT30 {
				declarations = append(declarations, `<xsl:mode name="r:object"/>`, `<xsl:accumulator name="r:object" as="xs:integer" initial-value="0"><xsl:accumulator-rule match="*" select="$value+1"/></xsl:accumulator>`)
			}

			for _, declaration := range declarations {
				prefix := `xmlns:r="` + namespace.uri + `"`
				if namespace.uri == "http://www.w3.org/XML/1998/namespace" {
					prefix = ""
					declaration = strings.ReplaceAll(declaration, "r:object", "xml:object")
				}

				source := strings.Replace(sheet(version20, declaration+`<xsl:template name="start">ok</xsl:template>`), `<xsl:stylesheet `, `<xsl:stylesheet `+prefix+` `, 1)
				e := engine(t, transform.Config{})
				compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: processor})
				if !namespace.modern || processor >= transform.XSLT30 {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != "XTSE0080" {
						t.Fatal(processor, namespace.uri, declaration, err)
					}
					continue
				}

				if err != nil {
					t.Fatal(processor, namespace.uri, declaration, err)
				}

				result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
				if err != nil || string(result.Primary) != "ok" {
					t.Fatal(processor, namespace.uri, declaration, result, err)
				}
			}
		}
	}
	for _, namespace := range []string{"http://www.w3.org/2005/xpath-functions/math", "http://www.w3.org/2005/xpath-functions/map", "http://www.w3.org/2005/xpath-functions/array"} {
		for _, forward := range []bool{false, true} {
			declaration := `<xsl:function name="p:f"><xsl:param name="n"/><xsl:sequence select="$n + 1"/></xsl:function>`
			invocation := `<xsl:template name="start"><xsl:value-of select="p:f(41)"/></xsl:template>`
			body := declaration + invocation
			if forward {
				body = invocation + declaration
			}

			source := strings.Replace(sheet(version20, body), `<xsl:stylesheet `, `<xsl:stylesheet xmlns:p="`+namespace+`" `, 1)
			e := engine(t, transform.Config{})
			compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: transform.XSLT20})
			if err != nil {
				t.Fatal(namespace, forward, err)
			}

			result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
			if err != nil || string(result.Primary) != "42" {
				t.Fatal(namespace, forward, result, err)
			}
		}
	}
}

func TestXSLTCompilerControlFailures(t *testing.T) {
	for _, limit := range []int{16, 32, 64} {
		e := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: limit}})
		expression := strings.Repeat("1 + ", 1000) + "1"
		_, err := e.CompileXSLT(t.Context(), []byte(sheet(version30, `<xsl:template name="start"><xsl:value-of select="`+expression+`"/></xsl:template>`)), transform.XSLTOptions{})
		var detail *transform.Error
		if !errors.Is(err, transform.ErrLimit) || errors.As(err, &detail) && detail.Code != "" {
			t.Fatal(limit, err)
		}
	}

	for _, failure := range []error{context.Canceled, context.DeadlineExceeded, transform.ErrLimit} {
		e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
			return nil, failure
		})})
		_, err := e.CompileXSLT(t.Context(), []byte(sheet(version30, `<xsl:include href="urn:module"/><xsl:template name="start"/>`)), transform.XSLTOptions{})
		var detail *transform.Error
		if !errors.Is(err, failure) || errors.As(err, &detail) && detail.Code != "" {
			t.Fatal(failure, err)
		}
	}
}

func TestXSLTResourceReferenceEscaping(t *testing.T) {
	for _, reference := range []struct {
		value   string
		escaped string
	}{
		{"module space.xsl", "module%20space.xsl"},
		{"module-ü.xsl", "module-%C3%BC.xsl"},
		{"module-%c3%bc%20space.xsl", "module-%c3%bc%20space.xsl"},
		{`module&lt;&gt;&quot;{}|\^` + "`" + `.xsl`, "module%3C%3E%22%7B%7D%7C%5C%5E%60.xsl"},
		{"module.xsl?name=ü&amp;space=a b", "module.xsl?name=%C3%BC&space=a%20b"},
	} {
		for _, kind := range []string{nameInclude, nameImport, "parameter-document"} {
			for _, absolute := range []bool{false, true} {
				href := reference.value
				if absolute {
					href = "https://example.test/styles/" + href
				}

				reads := 0
				e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
					reads++
					if uri != "https://example.test/styles/"+reference.escaped {
						t.Fatalf("%s %t: URI %q", kind, absolute, uri)
					}

					module := sheet(version30, `<xsl:template name="module">ok</xsl:template>`)
					if kind == "parameter-document" {
						module = `<serialization-parameters xmlns="http://www.w3.org/2010/xslt-xquery-serialization"><method value="text"/></serialization-parameters>`
					}

					return io.NopCloser(strings.NewReader(module)), ctx.Err()
				})})
				declaration := `<xsl:` + kind + ` href="` + href + `"/>`
				body := `<xsl:call-template name="module"/>`
				if kind == "parameter-document" {
					declaration = `<xsl:output parameter-document="` + href + `"/>`
					body = "ok"
				}

				source := declaration + `<xsl:template name="start">` + body + `</xsl:template>`
				source = sheet(version30, source)
				// In2.0 import must be the first module element; keep this source
				// layout portable to independent processors as well.
				source = strings.Replace(source, `<xsl:output method="text"/>`, "", 1)
				compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{BaseURI: "https://example.test/styles/main.xsl"})
				if err != nil {
					t.Fatal(reference, kind, absolute, err)
				}

				result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
				if err != nil || string(result.Primary) != "ok" || reads != 1 {
					t.Fatal(reference, kind, absolute, result, reads, err)
				}
			}
		}
	}

	for _, test := range []struct {
		expression string
		resource   string
		want       string
	}{
		{`string(doc('data ü.xml')/r)`, `<r>ok</r>`, "ok"},
		{`string(document('data ü.xml')/r)`, `<r>ok</r>`, "ok"},
		{`doc-available('data ü.xml')`, `<r>ok</r>`, nameTrue},
		{`unparsed-text('data ü.xml')`, "ok", "ok"},
		{`unparsed-text-lines('data ü.xml')[1]`, "ok", "ok"},
		{`unparsed-text-available('data ü.xml')`, "ok", nameTrue},
		{`json-doc('data ü.xml')?value`, `{"value":"ok"}`, "ok"},
		{`doc('data ü.xml') is doc('data%20%C3%BC.xml')`, `<r/>`, nameTrue},
	} {
		reads := 0
		e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, uri string) (io.ReadCloser, error) {
			reads++
			if uri != "https://example.test/styles/data%20%C3%BC.xml" {
				t.Fatalf("%s URI %q", test.expression, uri)
			}

			return io.NopCloser(strings.NewReader(test.resource)), ctx.Err()
		})})
		compiled, err := e.CompileXSLT(t.Context(), []byte(sheet(version30, `<xsl:template name="start"><xsl:value-of select="`+test.expression+`"/></xsl:template>`)), transform.XSLTOptions{BaseURI: "https://example.test/styles/main.xsl"})
		if err != nil {
			t.Fatal(test.expression, err)
		}

		result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
		if err != nil || string(result.Primary) != test.want || reads != 1 {
			t.Fatal(test.expression, result, reads, err)
		}
	}

	for _, kind := range []string{nameInclude, nameImport} {
		e := engine(t, transform.Config{})
		source := strings.Replace(sheet(version20, `<xsl:`+kind+` href="main%20%C3%BC.xsl"/><xsl:template name="start"/>`), `<xsl:output method="text"/>`, "", 1)
		_, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{BaseURI: "https://example.test/main ü.xsl"})
		want := "XTSE0180"
		if kind == nameImport {
			want = "XTSE0210"
		}

		var detail *transform.Error
		if !errors.As(err, &detail) || detail.Code != want {
			t.Fatal(kind, err, want)
		}
	}
}

func groupingCopyRegressionCases() []struct {
	name   string
	source string
	want   string
} {
	const ascii = "http://www.w3.org/2005/xpath-functions/collation/html-ascii-case-insensitive"
	cases := []struct {
		name    string
		version string
		body    string
		want    string
	}{
		{"group typed date timezone", version20, `<xsl:for-each-group select="(xs:dateTime('2000-01-01T12:00:00Z'),xs:dateTime('2000-01-01T14:00:00+02:00'))" group-by="."><xsl:value-of select="concat(count(current-group()),':',current-grouping-key() instance of xs:dateTime)"/></xsl:for-each-group>`, "2:true"},
		{"adjacent typed date timezone", version20, `<xsl:for-each-group select="(xs:dateTime('2000-01-01T12:00:00Z'),xs:dateTime('2000-01-01T14:00:00+02:00'))" group-adjacent="."><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, "2"},
		{"group implicit timezone", version20, `<xsl:variable name="d" select="xs:dateTime('2000-01-01T12:00:00')"/><xsl:for-each-group select="($d,adjust-dateTime-to-timezone($d,implicit-timezone()))" group-by="."><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, "2"},
		{"group QName prefix aliases", version20, `<xsl:for-each-group select="(QName('urn:key','a:n'),QName('urn:key','b:n'))" group-by="."><xsl:value-of select="concat(count(current-group()),':',current-grouping-key() instance of xs:QName)"/></xsl:for-each-group>`, "2:true"},
		{"group collation excludes QName", version20, `<xsl:for-each-group select="(QName('urn:key','a:A'),QName('urn:key','b:a'))" group-by="." collation="` + ascii + `"><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, "11"},
		{"group collation excludes mixed types", version20, `<xsl:for-each-group select="(1,'1',xs:anyURI('1'),xs:untypedAtomic('1'))" group-by="."><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, "13"},
		{"group untyped key conversion", version20, `<xsl:for-each-group select="xs:untypedAtomic('v')" group-by="."><xsl:value-of select="current-grouping-key() instance of xs:string and not(current-grouping-key() instance of xs:untypedAtomic)"/></xsl:for-each-group>`, nameTrue},
		{"group binary lexical aliases", version20, `<xsl:for-each-group select="(xs:hexBinary('0A'),xs:hexBinary('0a'))" group-by="."><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, "2"},
		{"group numeric nontransitivity", version20, `<xsl:for-each-group select="(xs:float('1'),xs:decimal('1.0000000000100000000001'),xs:double('1.00000000001'))" group-by="."><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, "21"},
		{"adjacent numeric predecessor", version20, `<xsl:for-each-group select="(xs:float('1'),xs:decimal('1.0000000000100000000001'),xs:double('1.00000000001'))" group-adjacent="."><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, "3"},
		{"group numeric NaN", version20, `<xsl:for-each-group select="(xs:float('NaN'),xs:double('NaN'))" group-by="."><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, "2"},
		{"group relative collation declaration base", version20, `<xsl:for-each-group select="('A','a')" group-by="." xml:base="http://www.w3.org/2005/xpath-functions/collation/" collation="html-ascii-case-insensitive"><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, "2"},
		{"composite typed key distinction", version30, `<xsl:for-each-group select="(1,'1')" group-by="." composite="yes"><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, "11"},
		{"composite string collation", version30, `<xsl:for-each-group select="('A','a')" group-by="(.,2)" composite="yes" collation="` + ascii + `"><xsl:value-of select="concat(count(current-group()),':',count(current-grouping-key()))"/></xsl:for-each-group>`, "2:2"},
		{"composite empty grouping key", version30, `<xsl:for-each-group select="(1,2)" group-by="()" composite="yes"><xsl:value-of select="concat(count(current-group()),':',empty(current-grouping-key()))"/></xsl:for-each-group>`, "2:true"},
		{"adjacent composite empty grouping key", version30, `<xsl:for-each-group select="(1,2)" group-adjacent="()" composite="yes"><xsl:value-of select="concat(count(current-group()),':',empty(current-grouping-key()))"/></xsl:for-each-group>`, "2:true"},
		{"group array key atomization", version30, `<xsl:for-each-group select="(1,2)" group-by="[1,2]"><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, "22"},
		{"adjacent singleton array key", version30, `<xsl:for-each-group select="(1,2)" group-adjacent="[1]"><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, "2"},
		{"adjacent empty array key", version30, `<xsl:for-each-group select="1" group-adjacent="[]"><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, "XTTE1100"},
		{"adjacent multiple array key", version30, `<xsl:for-each-group select="1" group-adjacent="[1,2]"><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, "XTTE1100"},
		{"nonatomizable grouping key", version30, `<xsl:for-each-group select="1" group-by="map{}"><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, "FOTY0013"},
		{"composite nested array key", version30, `<xsl:for-each-group select="(1,2)" group-by="[[1,2],[]]" composite="yes"><xsl:value-of select="concat(count(current-group()),':',count(current-grouping-key()))"/></xsl:for-each-group>`, "2:2"},
		{"function copied namespace identity", version30, `<xsl:variable name="d" select="parse-xml('&lt;r xmlns:p=&quot;urn:copy&quot;/>')"/><xsl:variable name="n" select="$d/r/namespace::p"/><xsl:variable name="c" select="copy-of($n)"/><xsl:value-of select="($c instance of namespace-node()) and empty($c/parent::node()) and name($c) eq 'p' and string($c) eq 'urn:copy' and not($c is $n)"/>`, nameTrue},
		{"function copied document identity", version30, `<xsl:variable name="d" select="parse-xml('&lt;r>&lt;n>v&lt;/n>&lt;/r>')"/><xsl:variable name="c" select="copy-of($d)"/><xsl:value-of select="deep-equal($d,$c) and not($d is $c) and $c instance of document-node()"/>`, nameTrue},
		{"function copied document entities", version30, `<xsl:variable name="d" select="parse-xml('&lt;!DOCTYPE r [&lt;!NOTATION n SYSTEM &quot;urn:n&quot;>&lt;!ENTITY image PUBLIC &quot;identifier&quot; &quot;urn:image&quot; NDATA n>]>&lt;r/>')"/><xsl:variable name="c" select="copy-of($d)"/><xsl:for-each select="$c"><xsl:value-of select="concat(unparsed-entity-uri('image'),'|',unparsed-entity-public-id('image'))"/></xsl:for-each>`, "urn:image|identifier"},
	}
	result := make([]struct {
		name   string
		source string
		want   string
	}, 0, len(cases))
	for _, test := range cases {
		result = append(result, struct {
			name   string
			source string
			want   string
		}{test.name, sheet(test.version, `<xsl:template name="start">`+test.body+`</xsl:template>`), test.want})
	}
	return result
}

func TestXSLTGroupingAndCopyRegressions(t *testing.T) {
	for _, test := range groupingCopyRegressionCases() {
		t.Run(test.name, func(t *testing.T) {
			for _, processor := range []transform.XSLTVersion{transform.XSLT20, transform.XSLT30} {
				if processor == transform.XSLT20 && strings.Contains(test.source, `version="3.0"`) {
					continue
				}
				e := engine(t, transform.Config{})
				compiled, err := e.CompileXSLT(t.Context(), []byte(test.source), transform.XSLTOptions{ProcessorVersion: processor})
				var result *transform.Output
				if err == nil {
					result, err = compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
				}
				if comparisonErrorCode(test.want) {
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != test.want {
						t.Fatal(processor, err, test.want)
					}
					continue
				}
				if err != nil || string(result.Primary) != test.want {
					t.Fatal(processor, result, err, test.want)
				}
			}
		})
	}
}

func TestXSLTGroupingAndCopyBudgets(t *testing.T) {
	for _, test := range []struct {
		name   string
		body   string
		limits transform.Limits
	}{
		{"numeric comparisons", `<xsl:for-each-group select="(xs:decimal('0'),1 to 100)" group-by="."><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, transform.Limits{MaxOperations: 2000}},
		{"group memberships", `<xsl:for-each-group select="1 to 20" group-by="1 to 20"><xsl:value-of select="count(current-group())"/></xsl:for-each-group>`, transform.Limits{MaxNodes: 200}},
		{"copied document trees", `<xsl:variable name="d" select="parse-xml(concat('&lt;r>',string-join(for $i in 1 to 20 return '&lt;n/>',''),'&lt;/r>'))"/><xsl:for-each select="1 to 30"><xsl:sequence select="copy-of($d)"/></xsl:for-each>`, transform.Limits{MaxNodes: 200}},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := engine(t, transform.Config{Limits: test.limits})
			compiled, err := e.CompileXSLT(t.Context(), []byte(sheet(version30, `<xsl:template name="start">`+test.body+`</xsl:template>`)), transform.XSLTOptions{})
			if err != nil {
				t.Fatal("compile", err)
			}
			_, err = compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
			if !errors.Is(err, transform.ErrLimit) {
				t.Fatal("expected bounded grouping/copy failure", err)
			}
			var detail *transform.Error
			if errors.As(err, &detail) && detail.Code != "" {
				t.Fatal("budget became a language error", err)
			}
		})
	}
}

func TestXPathDocumentAvailabilitySnapshots(t *testing.T) {
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, stage := range []string{"open", "read", "parse", "close"} {
			t.Run(strconv.Itoa(int(version))+"/"+stage, func(t *testing.T) {
				loads := 0
				failure := errors.New("document snapshot failure")
				e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					loads++
					if loads != 1 {
						return io.NopCloser(strings.NewReader(`<r>second</r>`)), nil
					}
					if stage == "open" {
						return nil, failure
					}
					reader := &dtdFailureReader{Reader: strings.NewReader(`<r>first</r>`)}
					switch stage {
					case "read":
						reader.readError = failure
					case "parse":
						reader.Reader = strings.NewReader(`<r>`)
					case "close":
						reader.closeError = failure
					}
					return reader, nil
				})})
				compiled := query(t, e, `string-join(for $uri in ('urn:snapshot','urn:snapshot') return string(doc-available($uri)), '|')`, version)
				for invocation, want := range []string{"false|false", "true|true"} {
					publishedProofVector(t, want)
					result, err := compiled.Evaluate(t.Context(), nil, transform.XPathContext{})
					if err != nil || text(t, result) != want || loads != invocation+1 {
						t.Fatal(invocation, result, err, loads, want)
					}
				}
			})
		}
		t.Run(strconv.Itoa(int(version))+"/availability then doc", func(t *testing.T) {
			publishedProofVector(t, "FODC0002")
			loads := 0
			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				loads++
				if loads == 1 {
					return nil, errors.New("document unavailable")
				}
				return io.NopCloser(strings.NewReader(`<r/>`)), nil
			})})
			_, err := query(t, e, `(doc-available('urn:snapshot'), doc('urn:snapshot'))`, version).Evaluate(t.Context(), nil, transform.XPathContext{})
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != "FODC0002" || loads != 1 {
				t.Fatal(err, loads)
			}
		})
	}
}

func TestXSLTDocumentAvailabilitySnapshots(t *testing.T) {
	for _, version := range []string{version20, version30} {
		for _, test := range []struct {
			name    string
			body    string
			want    string
			missing bool
		}{
			{"repeated unavailable", `<xsl:value-of select="doc-available('urn:snapshot')"/><xsl:text>|</xsl:text><xsl:value-of select="doc-available('urn:snapshot')"/>`, "false|false", true},
			{"unavailable then doc", `<xsl:value-of select="doc-available('urn:snapshot')"/><xsl:value-of select="doc('urn:snapshot')/r"/>`, "FODC0002", true},
			{"available then doc", `<xsl:value-of select="doc-available('urn:snapshot')"/><xsl:text>|</xsl:text><xsl:value-of select="doc('urn:snapshot')/r"/>`, "true|first", false},
			{"doc then available", `<xsl:value-of select="doc('urn:snapshot')/r"/><xsl:text>|</xsl:text><xsl:value-of select="doc-available('urn:snapshot')"/>`, "first|true", false},
		} {
			for _, nested := range []bool{false, true} {
				t.Run(version+"/"+test.name+"/nested="+strconv.FormatBool(nested), func(t *testing.T) {
					loads := 0
					e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
						loads++
						if (loads == 1) == test.missing {
							return nil, errors.New("document unavailable")
						}
						return io.NopCloser(strings.NewReader(`<r>first</r>`)), nil
					})})
					source := sheet(version, `<xsl:template name="start">`+test.body+`</xsl:template>`)
					var got string
					var err error
					if nested {
						got, err = resourceStylesheetResult(t, e, source, true)
					} else {
						processor := transform.XSLT30
						if version == version20 {
							processor = transform.XSLT20
						}
						var compiled *transform.Stylesheet
						compiled, err = e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: processor})
						if err == nil {
							var result *transform.Output
							result, err = compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
							if err == nil {
								got = string(result.Primary)
							}
						}
					}
					if comparisonErrorCode(test.want) {
						var detail *transform.Error
						if !errors.As(err, &detail) || detail.Code != test.want {
							t.Fatal(got, err, test.want)
						}
					} else if err != nil || got != test.want {
						t.Fatal(got, err, test.want)
					}
					if loads != 1 {
						t.Fatal("document pool was reloaded", loads)
					}
				})
			}
		}
	}
}

func TestDocumentAvailabilityControls(t *testing.T) {
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		for _, cause := range []error{transform.ErrLimit, context.Canceled, context.DeadlineExceeded} {
			t.Run(strconv.Itoa(int(version))+"/"+cause.Error(), func(t *testing.T) {
				e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					return nil, cause
				})})
				result, err := query(t, e, `doc-available('urn:snapshot')`, version).Evaluate(t.Context(), nil, transform.XPathContext{})
				var detail *transform.Error
				wantCode := ""
				if errors.Is(cause, transform.ErrLimit) && version != transform.XPath20 {
					wantCode = "XPDY0130"
				}
				if !errors.Is(err, cause) || result != (transform.Sequence{}) || !errors.As(err, &detail) || detail.Code != wantCode {
					t.Fatal(result, err, cause, wantCode)
				}
			})
		}
		t.Run(strconv.Itoa(int(version))+"/parser byte limit", func(t *testing.T) {
			e := engine(t, transform.Config{Limits: transform.Limits{MaxResourceBytes: 8}, Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(`<r>too large</r>`)), nil
			})})
			result, err := query(t, e, `doc-available('urn:snapshot')`, version).Evaluate(t.Context(), nil, transform.XPathContext{})
			var detail *transform.Error
			wantCode := ""
			if version != transform.XPath20 {
				wantCode = "XPDY0130"
			}
			if !errors.Is(err, transform.ErrLimit) || result != (transform.Sequence{}) || !errors.As(err, &detail) || detail.Code != wantCode {
				t.Fatal(result, err, wantCode)
			}
		})
	}
}

func TestDocumentSnapshotCanonicalURIsAndFunctions(t *testing.T) {
	for _, version := range []transform.XPathVersion{transform.XPath20, transform.XPath30, transform.XPath31} {
		calls := []string{"doc-available($u)"}
		if version != transform.XPath20 {
			calls = append(calls, "(doc-available#1)($u)", "function-lookup(xs:QName('fn:doc-available'),1)($u)", "(function(){doc-available($u)})()")
		}
		for _, call := range calls {
			t.Run(strconv.Itoa(int(version))+"/"+call, func(t *testing.T) {
				loads := 0
				e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					loads++
					if loads == 1 {
						return nil, errors.New("document unavailable")
					}
					return io.NopCloser(strings.NewReader(`<r/>`)), nil
				})})
				compiled, err := e.CompileXPath(t.Context(), `string-join(for $u in ('missing.xml','./missing.xml') return string(`+call+`), '|')`, transform.XPathOptions{Version: version, BaseURI: "https://example.test/docs/main.xml"})
				if err != nil {
					t.Fatal(err)
				}
				result, err := compiled.Evaluate(t.Context(), nil, transform.XPathContext{})
				if err != nil || text(t, result) != "false|false" || loads != 1 {
					t.Fatal(result, err, loads)
				}
			})
		}
	}
}

func TestXSLTDocumentSnapshotInvocationScope(t *testing.T) {
	for _, processor := range []transform.XSLTVersion{transform.XSLT20, transform.XSLT30} {
		t.Run(strconv.Itoa(int(processor)), func(t *testing.T) {
			loads := 0
			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				loads++
				if loads == 1 {
					return nil, errors.New("document unavailable")
				}
				return io.NopCloser(strings.NewReader(`<r/>`)), nil
			})})
			source := sheet(version20, `<xsl:template name="start"><xsl:value-of select="doc-available('urn:snapshot')"/><xsl:text>|</xsl:text><xsl:value-of select="doc-available('urn:snapshot')"/></xsl:template>`)
			compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: processor})
			if err != nil {
				t.Fatal(err)
			}
			for invocation, want := range []string{"false|false", "true|true"} {
				result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
				if err != nil || string(result.Primary) != want || loads != invocation+1 {
					t.Fatal(invocation, result, err, loads, want)
				}
			}
		})
	}
}

func TestDocumentSnapshotLiveReadPolicy(t *testing.T) {
	for _, nested := range []bool{false, true} {
		t.Run(strconv.FormatBool(nested), func(t *testing.T) {
			loads := 0
			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				loads++
				return nil, errors.New("document unavailable")
			})})
			body := `<xsl:template name="start"><xsl:value-of select="doc-available('urn:snapshot')"/><xsl:result-document href="urn:snapshot"><r/></xsl:result-document><xsl:value-of select="doc-available('urn:snapshot')"/></xsl:template>`
			got, err := resourceStylesheetResult(t, e, sheet(version30, body), nested)
			var detail *transform.Error
			if !errors.As(err, &detail) || detail.Code != "XTDE1500" || got != "" || loads != 1 {
				t.Fatal(got, err, loads)
			}
		})
	}
}

func TestXSLTParameterDocumentContracts(t *testing.T) {
	for _, test := range parameterDocumentHostCases() {
		for _, route := range []string{"output", "primary", "secondary", "dynamic"} {
			t.Run(route+"/"+test.name, func(t *testing.T) {
				publishedProofVector(t, test.want)
				source := parameterDocumentHostSheet(route, "urn:params", test)
				got, err := evaluateParameterDocumentHost(t, route, source, serializeParameterDocument(test.parameters))
				want, code := test.want, ""
				if comparisonErrorCode(want) {
					want, code = "", want
				}
				assertSerializationResult(t, test.name, got, err, want, code)
			})
		}
	}
}

func TestXSLTParameterDocumentSchemaBridge(t *testing.T) {
	for _, test := range serializeEditionCases() {
		for _, route := range []string{"output", "primary", "secondary", "dynamic"} {
			t.Run(route+"/"+test.name, func(t *testing.T) {
				want, code := test.want31, ""
				if comparisonErrorCode(want) {
					want, code = "", want
				}
				publishedProofVector(t, test.want31)
				fixture := parameterDocumentHostCase{attributes: `omit-xml-declaration="yes"`, body: `<xsl:sequence select="'x'"/>`}
				source := parameterDocumentHostSheet(route, "urn:params", fixture)
				got, err := evaluateParameterDocumentHost(t, route, source, serializeParameterDocument(test.parameters))
				assertSerializationResult(t, test.name, got, err, want, code)
			})
		}
	}
}

func TestXSLTDocumentAvailabilityControls(t *testing.T) {
	for _, processor := range []transform.XSLTVersion{transform.XSLT20, transform.XSLT30} {
		for _, cause := range []error{transform.ErrLimit, context.Canceled, context.DeadlineExceeded} {
			t.Run(strconv.Itoa(int(processor))+"/"+cause.Error(), func(t *testing.T) {
				e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) { return nil, cause })})
				source := sheet(version20, `<xsl:template name="start"><xsl:value-of select="doc-available('urn:snapshot')"/></xsl:template>`)
				compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: processor})
				if err != nil {
					t.Fatal(err)
				}
				result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
				var detail *transform.Error
				if !errors.Is(err, cause) || result != nil || !errors.As(err, &detail) || detail.Code != "" {
					t.Fatal(result, err, cause)
				}
			})
		}
	}
}

func TestXSLTParameterDocumentResources(t *testing.T) {
	for _, route := range []string{"output", "primary", "secondary", "dynamic"} {
		for _, kind := range []string{"missing", "permission", "cancelled", "malformed", "wrong root", "budget"} {
			t.Run(route+"/"+kind, func(t *testing.T) {
				var cause error
				var code string
				parameters := serializeParameterDocument(`<method value="text"/>`)
				switch kind {
				case "missing":
					cause = fs.ErrNotExist
				case "permission":
					cause = fs.ErrPermission
				case "cancelled":
					cause = context.Canceled
				case "malformed":
					parameters, code = `<broken>`, errCodeSEPM0017
				case "wrong root":
					parameters, code = `<wrong/>`, errCodeSEPM0017
				case "budget":
					parameters += strings.Repeat(" ", 1000)
				}
				expected := code
				if expected == "" {
					switch kind {
					case "missing":
						expected = "x"
					case "permission", "cancelled":
						expected = cause.Error()
					case "budget":
						expected = "ErrLimit"
					}
				}
				publishedProofVector(t, expected)
				config := transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
					if cause != nil {
						return nil, cause
					}
					return io.NopCloser(strings.NewReader(parameters)), nil
				})}
				if kind == "budget" {
					config.Limits.MaxResourceBytes = 256
				}
				e := engine(t, config)
				fixture := parameterDocumentHostCase{attributes: `method="text"`, body: `x`}
				source := parameterDocumentHostSheet(route, "urn:params", fixture)
				compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: transform.XSLT30})
				var output *transform.Output
				if err == nil {
					output, err = compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
				}
				switch kind {
				case "missing":
					if err != nil {
						t.Fatal(err)
					}
					got := string(output.Primary)
					if route == "secondary" || route == "dynamic" {
						got = string(output.Secondary["urn:result"])
					}
					if got != "x" {
						t.Fatal(got)
					}
				case "permission", "cancelled":
					if !errors.Is(err, cause) {
						t.Fatal(err, cause)
					}
				case "budget":
					if !errors.Is(err, transform.ErrLimit) {
						t.Fatal(err)
					}
				default:
					var detail *transform.Error
					if !errors.As(err, &detail) || detail.Code != code {
						t.Fatal(err, code)
					}
				}
			})
		}
	}
}

func xsltAdditionalFunctionProofCases() []hostFunctionCase {
	return []hostFunctionCase{
		{"property inventory invariants", "", `<xsl:variable name="p" select="available-system-properties()"/><xsl:value-of select="(every $n in $p satisfies $n instance of xs:QName) and count($p)=count(distinct-values($p)) and deep-equal($p,available-system-properties())"/>`, errCodeXPST0017, nameTrue},
		{"property namespace inventory", "", `<xsl:variable name="p" select="available-system-properties()"/><xsl:value-of select="empty($p[namespace-uri-from-QName(.)='http://www.w3.org/1999/XSL/Transform' and not(local-name-from-QName(.)=('version','vendor','vendor-url','product-name','product-version','is-schema-aware','supports-serialization','supports-backwards-compatibility','supports-namespace-axis','supports-streaming','supports-dynamic-evaluation','supports-higher-order-functions','xpath-version','xsd-version'))])"/>`, errCodeXPST0017, nameTrue},
		{"identifier alphabet", `<xsl:variable name="d"><r a="v">text</r></xsl:variable>`, `<xsl:value-of select="every $n in ($d,$d/r,$d/r/@a,$d/r/text(),$d/r/namespace::xml) satisfies matches(generate-id($n),'^[A-Za-z][A-Za-z0-9]*$')"/>`, nameTrue, nameTrue},
		{"missing entity values and types", `<xsl:variable name="d"><r/></xsl:variable>`, `<xsl:for-each select="$d"><xsl:value-of select="unparsed-entity-uri('missing') eq '' and unparsed-entity-uri('missing') instance of xs:anyURI and unparsed-entity-public-id('missing') eq '' and unparsed-entity-public-id('missing') instance of xs:string"/></xsl:for-each>`, nameTrue, nameTrue},
		{"negative and unmatched captured groups", "", `<xsl:analyze-string select="'a'" regex="(a)(b)?"><xsl:matching-substring><xsl:value-of select="regex-group(0)='a' and regex-group(1)='a' and regex-group(2)='' and regex-group(3)='' and regex-group(-1)=''"/></xsl:matching-substring></xsl:analyze-string>`, nameTrue, nameTrue},
		{"current outer item and predicate focus", "", `<xsl:for-each select="(10,20)"><xsl:value-of select="string-join(for $n in (1,2)[. lt current()] return string($n),'')"/></xsl:for-each>`, "1212", "1212"},
	}
}

func TestXSLTImplicitTextEncodingErrors(t *testing.T) {
	for _, test := range []struct {
		name      string
		data      string
		mediaType string
		encoding  string
		code20    string
	}{
		{"implicit UTF8", "\xff", "", "", "XTDE1200"},
		{"explicit UTF8", "\xff", "", "UTF-8", "XTDE1190"},
		{"invalid XML character", "\x00", "", "", "XTDE1190"},
		{"UTF8 BOM", "\xef\xbb\xbf\xff", "", "", "XTDE1190"},
		{"external charset", "\xff", "text/plain; charset=UTF-8", "", "XTDE1190"},
		{"XML media type", "\xff", "application/xml", "", "XTDE1190"},
		{"XML declaration", `<?xml version="1.0" encoding="UTF-8"?>` + "\xff", "", "", "XTDE1190"},
	} {
		for _, processor := range []transform.XSLTVersion{transform.XSLT20, transform.XSLT30} {
			for _, cached := range []bool{false, true} {
				t.Run(test.name+"/"+strconv.Itoa(int(processor))+"/cached="+strconv.FormatBool(cached), func(t *testing.T) {
					loads := 0
					e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
						loads++
						return &typedTextReader{Reader: strings.NewReader(test.data), mediaType: test.mediaType}, nil
					})})
					arguments := `'urn:text'`
					if test.encoding != "" {
						arguments += `,'` + test.encoding + `'`
					}
					expression := `unparsed-text(` + arguments + `)`
					if cached {
						expression = `if (unparsed-text-available(` + arguments + `)) then 'unexpected availability' else ` + expression
					}
					source := sheet(version20, `<xsl:template name="start">`+valueOfExpression(expression)+`</xsl:template>`)
					compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: processor})
					if err != nil {
						t.Fatal(err)
					}
					result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
					code := test.code20
					if processor == transform.XSLT30 {
						code = textEncodingError
					}
					publishedProofVector(t, code)
					var detail *transform.Error
					if result != nil || !errors.As(err, &detail) || detail.Code != code || loads != 1 {
						t.Fatal(result, err, code, loads)
					}
				})
			}
		}
	}
}

func resourceStylesheetResult(t *testing.T, e *transform.Engine, source string, nested bool, assertions ...bool) (string, error) {
	t.Helper()

	if nested {
		option := ""
		if len(assertions) > 0 && assertions[0] {
			option = ",'enable-assertions':true()"
		}

		q := query(t, e, `transform(map{'stylesheet-text':$stylesheet,'initial-template':QName('', 'start'),'delivery-format':'serialized'`+option+`})?output`, transform.XPath31)

		result, err := q.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: variableStylesheet}: transform.Values(transform.String(source))}})
		if err != nil {
			return "", err
		}

		return text(t, result), nil
	}

	compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{})
	if err != nil {
		return "", err
	}

	result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
	if err != nil {
		return "", err
	}

	return string(result.Primary), nil
}

func documentFunctionContractCases() []struct {
	expression string
	want       string
} {
	tests := make([]struct {
		expression string
		want       string
	}, 0, 24)
	for _, call := range []string{`doc`, `(doc#1)`, `function-lookup(QName('http://www.w3.org/2005/xpath-functions','doc'),1)`, `doc(?)`} {
		for _, test := range []struct {
			argument string
			want     string
		}{
			{`42`, errCodeXPTY0004},
			{`('urn:shared','urn:other')`, errCodeXPTY0004},
			{`'urn:shared#id'`, "FODC0005"},
			{`':/'`, "FODC0005"},
			{`[]`, ""},
			{`xs:untypedAtomic('urn:shared')`, "1"},
		} {
			tests = append(tests, struct {
				expression string
				want       string
			}{call + `(` + test.argument + `)/r`, test.want})
		}
	}
	return tests
}

func valueOfExpression(expression string) string {
	var escaped strings.Builder
	_ = xml.EscapeText(&escaped, []byte(expression))
	return `<xsl:value-of select="` + escaped.String() + `"/>`
}

type typedTextReader struct {
	lifecycleReader
	mediaType string
}

func (r *typedTextReader) MediaType() string { return r.mediaType }

type lifecycleReader struct {
	io.Reader
	closed bool
}

func (r *lifecycleReader) Close() error {
	r.closed = true
	return nil
}

type cancelReadResource struct {
	lifecycleReader
	cancel context.CancelFunc
	reads  int
}

func (r *cancelReadResource) Read(p []byte) (int, error) {
	r.reads++
	n, err := r.Reader.Read(p)
	r.cancel()

	return n, err
}

type trackedReader struct {
	io.Reader
	closed *bool
}

func (r trackedReader) Close() error { *r.closed = true; return nil }

type dtdFailureReader struct {
	io.Reader
	readError  error
	closeError error
	closed     bool
}

func (r *dtdFailureReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 && r.readError != nil {
		return n, r.readError
	}
	return n, err
}

func (r *dtdFailureReader) Close() error { r.closed = true; return r.closeError }

type parameterDocumentHostCase struct {
	name         string
	parameters   string
	attributes   string
	declarations string
	body         string
	want         string
}

func parameterDocumentHostCases() []parameterDocumentHostCase {
	const xmlOutput = `method="xml" omit-xml-declaration="yes"`
	const root = `<r><a/></r>`
	return []parameterDocumentHostCase{
		{"XHTML method retained", `<method value="xhtml"/><omit-xml-declaration value="yes"/>`, `method="text"`, "", `<r/>`, `<r></r>`},
		{"URI escaping false overrides true", `<method value="html"/><escape-uri-attributes value="false"/>`, `escape-uri-attributes="yes"`, "", `<a href="café">x</a>`, `<a href="café">x</a>`},
		{"absent URI escaping inherits true", `<method value="html"/>`, `escape-uri-attributes="yes"`, "", `<a href="café">x</a>`, `<a href="caf%C3%A9">x</a>`},
		{"normalization none overrides NFC", `<method value="text"/><normalization-form value="none"/>`, `normalization-form="NFC"`, "", "e\u0301", "e\u0301"},
		{"fully normalized stays byte host supported", `<method value="text"/><normalization-form value="fully-normalized"/>`, "", "", "e\u0301", "é"},
		{"fully normalized leading combining", `<method value="text"/><normalization-form value="fully-normalized"/>`, "", "", `<xsl:sequence select="codepoints-to-string(769)"/>`, "SERE0012"},
		{"extension method rejected by host choice", `<method value="Q{urn:unsupported}method"/>`, `omit-xml-declaration="yes"`, "", `x`, errCodeSEPM0016},
		{"method beats direct attribute", `<method value="text"/>`, xmlOutput, "", `<r>x</r>`, "x"},
		{"false beats true", `<indent value="false"/>`, xmlOutput + ` indent="yes"`, "", root, root},
		{"BOM survives byte host", `<method value="text"/><byte-order-mark value="true"/>`, `byte-order-mark="no"`, "", `x`, "\ufeffx"},
		{"empty separator beats attribute", `<method value="text"/><item-separator value=""/>`, `item-separator="|"`, "", `<xsl:sequence select="(1,2)"/>`, "12"},
		{"separator beats absent", `<method value="text"/><item-separator value="-"/>`, `item-separator="#absent"`, "", `<xsl:sequence select="(1,2)"/>`, "1-2"},
		{"empty doctype removes inherited", `<doctype-system value=""/>`, xmlOutput + ` doctype-system="old.dtd"`, "", `<r/>`, `<r/>`},
		{"QName list union", `<cdata-section-elements xmlns:p="urn:node" value="p:a"/>`, xmlOutput + ` cdata-section-elements="b"`, "", `<r><p:a xmlns:p="urn:node">x&lt;y</p:a><b>x&lt;y</b></r>`, `<r><p:a xmlns:p="urn:node"><![CDATA[x<y]]></p:a><b><![CDATA[x<y]]></b></r>`},
		{"parameter namespace default", `<cdata-section-elements value="a"/>`, xmlOutput, "", `<a>x&lt;y</a>`, `<a>x&lt;y</a>`},
		{"QName parameter binding", `<cdata-section-elements xmlns:p="urn:node" value="p:a"/>`, xmlOutput, "", `<r><p:a xmlns:p="urn:node">x&lt;y</p:a><b>x&lt;y</b></r>`, `<r><p:a xmlns:p="urn:node"><![CDATA[x<y]]></p:a><b>x&lt;y</b></r>`},
		{"QName list absent preserves local", `<indent value="no"/>`, xmlOutput + ` cdata-section-elements="b"`, "", `<r><p:a xmlns:p="urn:node">x&lt;y</p:a><b>x&lt;y</b></r>`, `<r><p:a xmlns:p="urn:node">x&lt;y</p:a><b><![CDATA[x<y]]></b></r>`},
		{"foreign character map ignored", `<method value="text"/><use-character-maps><e:character-map xmlns:e="urn:foreign" character="x" map-string="BAD"/></use-character-maps>`, "", "", `x`, "x"},
		{"QName unknown prefix", `<cdata-section-elements value="missing:a"/>`, xmlOutput, "", root, errCodeSEPM0017},
		{"character map namespace and precedence", `<use-character-maps><character-map character="x" map-string="P"/></use-character-maps>`, `method="text" use-character-maps="m"`, `<xsl:character-map name="m"><xsl:output-character character="x" string="D"/></xsl:character-map>`, `x`, "P"},
		{"empty character map clears direct", `<use-character-maps/>`, `method="text" use-character-maps="m"`, `<xsl:character-map name="m"><xsl:output-character character="x" string="D"/></xsl:character-map>`, `x`, "x"},
		{"invalid boolean", `<indent value="perhaps"/>`, `method="text"`, "", `x`, errCodeSEPM0017},
		{"duplicate scalar", `<method value="text"/><method value="xml"/>`, "", "", `x`, errCodeSEPM0019},
		{"duplicate character", `<method value="text"/><use-character-maps><character-map character="x" map-string="a"/><character-map character="x" map-string="b"/></use-character-maps>`, "", "", `x`, errCodeSEPM0018},
		{"unknown attribute", `<method value="text" extra="invalid"/>`, "", "", `x`, errCodeSEPM0017},
		{"inherited output method", `<method value="text"/>`, `omit-xml-declaration="yes"`, `<xsl:output method="xml"/>`, `<r>x</r>`, "x"},
		{"default host XML declaration", `<method value="xml"/>`, "", "", `<r/>`, `<?xml version="1.0" encoding="UTF-8"?><r/>`},
	}
}

func parameterDocumentHostSheet(route, href string, test parameterDocumentHostCase) string {
	output := `<xsl:output ` + test.attributes + ` parameter-document="` + href + `"/>`
	body := test.body
	if route != "output" {
		output = `<xsl:output omit-xml-declaration="yes"/>`
		if test.name == "default host XML declaration" {
			output = `<xsl:output/>`
		}
		attribute := href
		if route == "dynamic" {
			attribute = `{$parameterURI}`
		}
		resultURI := ""
		if route == "secondary" || route == "dynamic" {
			resultURI = ` href="urn:result"`
		}
		body = `<xsl:result-document` + resultURI + ` ` + test.attributes + ` parameter-document="` + attribute + `">` + body + `</xsl:result-document>`
	}
	return sheetStart + version30 + `" exclude-result-prefixes="xs"><xsl:param name="parameterURI" select="'` + href + `'"/>` + test.declarations + output + `<xsl:template name="start">` + body + `</xsl:template></xsl:stylesheet>`
}

func evaluateParameterDocumentHost(t *testing.T, route, source, parameters string) (string, error) {
	t.Helper()
	e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(ctx context.Context, _ string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(parameters)), ctx.Err()
	})})
	compiled, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{ProcessorVersion: transform.XSLT30})
	if err != nil {
		return "", err
	}
	result, err := compiled.Transform(t.Context(), nil, transform.XSLTContext{Template: transform.Name{Local: nameStart}})
	if err != nil {
		return "", err
	}
	if route == "secondary" || route == "dynamic" {
		return string(result.Secondary["urn:result"]), nil
	}
	return string(result.Primary), nil
}

const integrationTransformOptions = `map{'stylesheet-text':$s,'initial-template':QName('','start'),'delivery-format':'serialized'}`

func integrationStyle(body string) string {
	return `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0"><xsl:output method="text"/><xsl:template name="start">` + body + `</xsl:template></xsl:stylesheet>`
}

func integrationResolver(value string, loads *atomic.Int32) transform.ResolverFunc {
	return func(_ context.Context, uri string) (io.ReadCloser, error) {
		loads.Add(1)
		body := value
		if uri == "urn:doc" {
			body = "<r>" + value + "</r>"
		}
		return io.NopCloser(strings.NewReader(body)), nil
	}
}

func integrationSavedXPath(t *testing.T, e *transform.Engine, expression, base string) transform.Sequence {
	t.Helper()
	q, err := e.CompileXPath(t.Context(), expression, transform.XPathOptions{BaseURI: base})
	if err != nil {
		t.Fatal(err)
	}
	f, err := q.Evaluate(t.Context(), nil, transform.XPathContext{})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func integrationTransformCall(t *testing.T, e *transform.Engine, f transform.Sequence, style, options, base string) (transform.Sequence, error) {
	t.Helper()
	q, err := e.CompileXPath(t.Context(), `$f(`+options+`)?output`, transform.XPathOptions{BaseURI: base})
	if err != nil {
		t.Fatal(err)
	}
	return q.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{
		{Local: "f"}: f, {Local: "s"}: transform.Values(transform.String(style)),
	}})
}

func TestIntegrationSavedTransformCallerResources(t *testing.T) {
	style := integrationStyle(`<xsl:value-of select="unparsed-text('urn:data')"/>`)
	for _, expression := range []string{`transform#1`, `function($o){transform($o)}`, `function-lookup(QName('http://www.w3.org/2005/xpath-functions','transform'),1)`, `transform(?)`} {
		t.Run(expression, func(t *testing.T) {
			var aLoads, bLoads atomic.Int32
			a := engine(t, transform.Config{Resolver: integrationResolver("producer", &aLoads)})
			f := integrationSavedXPath(t, a, expression, "")
			b := engine(t, transform.Config{Resolver: integrationResolver("consumer", &bLoads)})
			got, err := integrationTransformCall(t, b, f, style, integrationTransformOptions, "")
			if err != nil || text(t, got) != "consumer" || aLoads.Load() != 0 || bLoads.Load() != 1 {
				t.Fatal(got, err, aLoads.Load(), bLoads.Load())
			}
			denied := engine(t, transform.Config{})
			got, err = integrationTransformCall(t, denied, f, style, integrationTransformOptions, "")
			if err == nil || got != (transform.Sequence{}) || aLoads.Load() != 0 {
				t.Fatal("denied caller retained producer resolver", got, err, aLoads.Load())
			}
		})
	}
}

func TestIntegrationTransformCallerLimitsAndStaticBase(t *testing.T) {
	style := integrationStyle(`<xsl:value-of select="unparsed-text('payload.txt')"/>`)
	for _, tc := range []struct {
		name                        string
		producerMax, callerMax      int
		producerResolver, wantLimit bool
	}{
		{name: "caller grants resolver"},
		{name: "caller narrows bytes", callerMax: 8, producerResolver: true, wantLimit: true},
		{name: "caller expands bytes", producerMax: 64, callerMax: 4096, producerResolver: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var aLoads, bLoads atomic.Int32
			config := transform.Config{Limits: transform.Limits{MaxInputBytes: tc.producerMax}}
			if tc.producerResolver {
				config.Resolver = integrationResolver(strings.Repeat("p", 64), &aLoads)
			}
			a := engine(t, config)
			f := integrationSavedXPath(t, a, `transform#1`, "https://producer.invalid/base/query.xq")
			b := engine(t, transform.Config{Limits: transform.Limits{MaxInputBytes: tc.callerMax}, Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
				bLoads.Add(1)
				if uri != "https://producer.invalid/base/payload.txt" {
					t.Errorf("static base changed: %q", uri)
				}
				return io.NopCloser(strings.NewReader(strings.Repeat("c", 64))), nil
			})})
			options := `map{'stylesheet-text':$s,'stylesheet-base-uri':'./nested.xsl','initial-template':QName('','start'),'delivery-format':'serialized'}`
			got, err := integrationTransformCall(t, b, f, style, options, "https://consumer.invalid/other/query.xq")
			if tc.wantLimit {
				if !errors.Is(err, transform.ErrLimit) || got != (transform.Sequence{}) {
					t.Fatal(got, err)
				}
				return
			}
			if err != nil || text(t, got) != strings.Repeat("c", 64) || aLoads.Load() != 0 || bLoads.Load() != 1 {
				t.Fatal(got, err, aLoads.Load(), bLoads.Load())
			}
		})
	}
}

type integrationCollection string

func (c integrationCollection) ResolveCollection(context.Context, string) (transform.Sequence, error) {
	return transform.Values(transform.String(string(c))), nil
}

func (c integrationCollection) ResolveURICollection(context.Context, string) ([]string, error) {
	return []string{string(c)}, nil
}

func integrationSecondaryPolicy(kind, value string, allowed bool, loads *atomic.Int32) transform.Config {
	cfg := transform.Config{}
	switch kind {
	case "collection", "uri-collection":
		if allowed {
			cfg.CollectionResolver = integrationCollection(value)
		}
	case "package":
		if allowed {
			cfg.PackageResolver = transform.PackageResolverFunc(func(context.Context, string, string) (transform.PackageResource, error) {
				loads.Add(1)
				source := `<xsl:package xmlns:xsl="http://www.w3.org/1999/XSL/Transform" name="urn:p" package-version="1.0" version="3.0"><xsl:output method="text"/><xsl:template name="start" visibility="public">` + value + `</xsl:template></xsl:package>`
				return transform.PackageResource{Reader: io.NopCloser(strings.NewReader(source)), BaseURI: "urn:p"}, nil
			})
		}
	case "encoding":
		cfg.AllowSingleByteEncodings = allowed
		cfg.Resolver = integrationResolver("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><r>\xe9</r>", loads)
	default:
		if allowed {
			cfg.Resolver = integrationResolver(value, loads)
		}
	}
	return cfg
}

func integrationSecondaryBody(kind string) string {
	switch kind {
	case "uri-collection":
		return `<xsl:value-of select="uri-collection('urn:c')"/>`
	case "DTD":
		return `<xsl:value-of select="parse-xml('&lt;!DOCTYPE r [&lt;!ENTITY e SYSTEM &quot;urn:e&quot;>]>&lt;r>&amp;e;&lt;/r>')/r"/>`
	case "encoding":
		return `<xsl:value-of select="doc('urn:d')/r"/>`
	default:
		return `<xsl:value-of select="collection('urn:c')"/>`
	}
}

func TestIntegrationTransformCallerSecondaryPolicies(t *testing.T) {
	for _, kind := range []string{"collection", "uri-collection", "package", "DTD", "encoding"} {
		for _, producerAllowed := range []bool{true, false} {
			name := kind + "/caller grants"
			if producerAllowed {
				name = kind + "/caller denies"
			}
			t.Run(name, func(t *testing.T) {
				var aLoads, bLoads atomic.Int32
				a := engine(t, integrationSecondaryPolicy(kind, "producer", producerAllowed, &aLoads))
				f := integrationSavedXPath(t, a, `transform#1`, "")
				b := engine(t, integrationSecondaryPolicy(kind, "consumer", !producerAllowed, &bLoads))
				options := integrationTransformOptions
				if kind == "package" {
					options = `map{'package-name':'urn:p','initial-template':QName('','start'),'delivery-format':'serialized'}`
				}
				got, err := integrationTransformCall(t, b, f, integrationStyle(integrationSecondaryBody(kind)), options, "")
				if producerAllowed {
					if err == nil || got != (transform.Sequence{}) || aLoads.Load() != 0 {
						t.Fatal("caller denial ignored", got, err, aLoads.Load())
					}
					return
				}
				want := "consumer"
				if kind == "encoding" {
					want = "é"
				}
				if err != nil || text(t, got) != want || aLoads.Load() != 0 {
					t.Fatal(got, err, aLoads.Load(), bLoads.Load())
				}
			})
		}
	}
}

func integrationSavedXSLT(t *testing.T, e *transform.Engine, body string) transform.Sequence {
	t.Helper()
	source := `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:f="urn:f" version="3.0"><xsl:function name="f:read" as="xs:string" xml:base="func/"><xsl:sequence select="unparsed-text('urn:data')"/></xsl:function><xsl:function name="f:relative" xml:base="func/"><xsl:sequence select="unparsed-text('payload.txt')"/></xsl:function><xsl:function name="f:nested" xml:base="func/"><xsl:sequence select="transform#1"/></xsl:function><xsl:template name="start" xml:base="entry/"><xsl:sequence select="` + body + `"/></xsl:template></xsl:stylesheet>`
	sheet, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{BaseURI: "https://producer.invalid/base/main.xsl"})
	if err != nil {
		t.Fatal(err)
	}
	result, err := sheet.CallTemplate(t.Context(), nil, transform.Name{Local: "start"}, transform.XSLTContext{})
	if err != nil {
		t.Fatal(err)
	}
	return result.Primary()
}

func TestIntegrationSavedXSLTFunctionCallerResources(t *testing.T) {
	for _, tc := range []struct{ name, body, call string }{
		{"user text", "f:read#0", "string($f())"},
		{"inline text", `function(){unparsed-text('urn:data')}`, "string($f())"},
		{"builtin text", `unparsed-text#1`, "string($f('urn:data'))"},
		{"builtin doc", `doc#1`, "string($f('urn:doc'))"},
		{"inline doc", `function(){doc('urn:doc')}`, "string($f())"},
		{"builtin document", `document#1`, "string($f('urn:doc'))"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var aLoads, bLoads atomic.Int32
			a := engine(t, transform.Config{Resolver: integrationResolver("producer", &aLoads)})
			f := integrationSavedXSLT(t, a, tc.body)
			b := engine(t, transform.Config{Resolver: integrationResolver("consumer", &bLoads)})
			q := query(t, b, tc.call, transform.XPath31)
			got, err := q.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "f"}: f}})
			if err != nil || text(t, got) != "consumer" || aLoads.Load() != 0 || bLoads.Load() != 1 {
				t.Fatal(got, err, aLoads.Load(), bLoads.Load())
			}
		})
	}
}

func TestIntegrationEscapedDocumentConcurrentCallers(t *testing.T) {
	var loads [3]atomic.Int32
	engines := []*transform.Engine{
		engine(t, transform.Config{Resolver: integrationResolver("A", &loads[0])}),
		engine(t, transform.Config{Resolver: integrationResolver("B", &loads[1])}),
		engine(t, transform.Config{Resolver: integrationResolver("C", &loads[2])}),
	}
	f := integrationSavedXSLT(t, engines[0], `doc#1`)
	queries := make([]*transform.XPath, len(engines))
	for i, e := range engines {
		queries[i] = query(t, e, `string($f('urn:doc'))`, transform.XPath31)
	}
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			index := i % len(queries)
			got, err := queries[index].Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "f"}: f}})
			value, _ := got.Text()
			if err != nil || value != string(rune('A'+index)) {
				t.Errorf("caller%d got %q,%v", index, value, err)
			}
		})
	}
	wg.Wait()
	for i := range loads {
		if loads[i].Load() != 4 {
			t.Errorf("caller%d loads%d want4", i, loads[i].Load())
		}
	}
}

func TestIntegrationCallbackInputWork(t *testing.T) {
	for _, shape := range []string{"sequence", "map"} {
		for _, tc := range []struct {
			name                     string
			items, calls, operations int
			wantLimit                bool
		}{
			{"small", 2, 20, 500, false}, {"first callback blocked", 100, 1, 50, true}, {"cumulative", 100, 20, 500, true},
		} {
			t.Run(shape+"/"+tc.name, func(t *testing.T) {
				values := make([]transform.Value, tc.items)
				entries := make([]transform.MapEntry, tc.items)
				for i := range values {
					values[i] = transform.Integer(int64(i))
					entries[i] = transform.MapEntry{Key: values[i]}
				}
				argument := transform.Values(values...)
				if shape == "map" {
					m, err := transform.Map(entries...)
					if err != nil {
						t.Fatal(err)
					}
					argument = transform.Values(m)
				}
				calls := 0
				e := engine(t, transform.Config{Limits: transform.Limits{MaxOperations: tc.operations, MaxNodes: 1000}, Functions: []transform.Function{{Name: transform.Name{Space: "urn:cb", Local: "discard"}, Arity: 1, Call: func(context.Context, []transform.Sequence) (transform.Sequence, error) {
					calls++
					return transform.Sequence{}, nil
				}}}})
				q := query(t, e, `count(for $i in 1 to $n return Q{urn:cb}discard($m))`, transform.XPath31)
				got, err := q.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "m"}: argument, {Local: "n"}: transform.Values(transform.Integer(int64(tc.calls)))}})
				if tc.wantLimit {
					if !errors.Is(err, transform.ErrLimit) || got != (transform.Sequence{}) || calls >= tc.calls || tc.name == "cumulative" && calls == 0 {
						t.Fatal(got, err, calls)
					}
					return
				}
				if err != nil || text(t, got) != "0" || calls != tc.calls {
					t.Fatal(got, err, calls)
				}
			})
		}
	}
}

func TestIntegrationCallbackCallerNodeBudget(t *testing.T) {
	values := make([]transform.Value, 11)
	for i := range values {
		values[i] = transform.String("x")
	}
	a := engine(t, transform.Config{Functions: []transform.Function{{Name: transform.Name{Space: "urn:cb", Local: "large"}, Arity: 0, Call: func(context.Context, []transform.Sequence) (transform.Sequence, error) {
		return transform.Values(values...), nil
	}}}})
	f := integrationSavedXPath(t, a, `Q{urn:cb}large#0`, "")
	for _, limit := range []int{10, 11} {
		b := engine(t, transform.Config{Limits: transform.Limits{MaxNodes: limit}})
		q := query(t, b, `count($f())`, transform.XPath31)
		got, err := q.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "f"}: f}})
		if limit == 10 {
			if !errors.Is(err, transform.ErrLimit) || got != (transform.Sequence{}) {
				t.Fatal(got, err)
			}
			continue
		}
		if err != nil || text(t, got) != "11" {
			t.Fatal(got, err)
		}
	}
}

func TestIntegrationEscapedTransformStaticBase(t *testing.T) {
	style := integrationStyle(`<xsl:value-of select="unparsed-text('payload.txt')"/>`)
	for _, expression := range []string{`transform#1`, `function($o){transform($o)}`, `function-lookup(QName('http://www.w3.org/2005/xpath-functions','transform'),1)`, `transform(?)`} {
		t.Run(expression, func(t *testing.T) {
			var loads atomic.Int32
			config := transform.Config{Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
				loads.Add(1)
				if uri != "https://producer.invalid/base/entry/payload.txt" {
					t.Errorf("lost definition xml:base: %q", uri)
				}
				return io.NopCloser(strings.NewReader("ok")), nil
			})}
			a := engine(t, config)
			f := integrationSavedXSLT(t, a, expression)
			b := engine(t, config)
			options := `map{'stylesheet-text':$s,'stylesheet-base-uri':'./nested.xsl','initial-template':QName('','start'),'delivery-format':'serialized'}`
			for _, caller := range []*transform.Engine{a, b} {
				got, err := integrationTransformCall(t, caller, f, style, options, "https://consumer.invalid/other/query.xq")
				if err != nil || text(t, got) != "ok" {
					t.Fatal(got, err)
				}
			}
			if loads.Load() != 2 {
				t.Fatal(loads.Load())
			}
		})
	}
}

func TestIntegrationNestedTransformSharedBudgets(t *testing.T) {
	var aLoads atomic.Int32
	a := engine(t, transform.Config{Resolver: integrationResolver("producer", &aLoads)})
	f := integrationSavedXPath(t, a, `transform#1`, "")
	for _, tc := range []struct {
		name      string
		limits    transform.Limits
		prefix    string
		payload   int
		wantLimit bool
	}{
		{name: "per-resource overflow", limits: transform.Limits{MaxInputBytes: 256}, payload: 257, wantLimit: true},
		{name: "per-resource exact", limits: transform.Limits{MaxInputBytes: 257}, payload: 257},
		{name: "shared load count", limits: transform.Limits{MaxResources: 1}, prefix: `unparsed-text('urn:before') || `, payload: 32, wantLimit: true},
		{name: "shared aggregate overflow", limits: transform.Limits{MaxResourceBytes: 63}, prefix: `unparsed-text('urn:before') || `, payload: 32, wantLimit: true},
		{name: "shared aggregate exact", limits: transform.Limits{MaxResourceBytes: 64}, prefix: `unparsed-text('urn:before') || `, payload: 32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var bLoads atomic.Int32
			b := engine(t, transform.Config{Limits: tc.limits, Resolver: integrationResolver(strings.Repeat("c", tc.payload), &bLoads)})
			q := query(t, b, tc.prefix+`$f(`+integrationTransformOptions+`)?output`, transform.XPath31)
			style := integrationStyle(`<xsl:value-of select="unparsed-text('urn:data')"/>`)
			got, err := q.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "f"}: f, {Local: "s"}: transform.Values(transform.String(style))}})
			if tc.wantLimit {
				if !errors.Is(err, transform.ErrLimit) || got != (transform.Sequence{}) {
					t.Fatal(got, err, bLoads.Load())
				}
				return
			}
			want := tc.payload
			if tc.prefix != "" {
				want *= 2
			}
			if err != nil || text(t, got) != strings.Repeat("c", want) {
				t.Fatal(got, err, bLoads.Load())
			}
		})
	}
	if aLoads.Load() != 0 {
		t.Fatal("producer resource capabilities retained", aLoads.Load())
	}
}

func TestIntegrationNestedTransformExecutionLimits(t *testing.T) {
	a := engine(t, transform.Config{})
	f := integrationSavedXPath(t, a, `transform#1`, "")
	for _, tc := range []struct {
		name, style string
		limits      transform.Limits
	}{
		{name: "program", limits: transform.Limits{MaxProgramBytes: 256}, style: integrationStyle(strings.Repeat("x", 257))},
		{name: "operations", limits: transform.Limits{MaxOperations: 500}, style: integrationStyle(`<xsl:value-of select="count(for $i in 1 to 2000 return ())"/>`)},
		{name: "depth", limits: transform.Limits{MaxDepth: 4}, style: `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="3.0"><xsl:template name="start"><xsl:call-template name="start"/></xsl:template></xsl:stylesheet>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := engine(t, transform.Config{Limits: tc.limits})
			got, err := integrationTransformCall(t, b, f, tc.style, integrationTransformOptions, "")
			if !errors.Is(err, transform.ErrLimit) || got != (transform.Sequence{}) {
				t.Fatal(got, err)
			}
		})
	}
}

func TestIntegrationEscapedResourceControlCauses(t *testing.T) {
	a := engine(t, transform.Config{})
	f := integrationSavedXPath(t, a, `transform#1`, "")
	style := integrationStyle(`<xsl:value-of select="unparsed-text('urn:data')"/>`)
	for _, cause := range []error{transform.ErrLimit, context.Canceled, context.DeadlineExceeded} {
		t.Run(cause.Error(), func(t *testing.T) {
			b := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) { return nil, cause })})
			got, err := integrationTransformCall(t, b, f, style, integrationTransformOptions, "")
			if !errors.Is(err, cause) || got != (transform.Sequence{}) {
				t.Fatal(got, err, cause)
			}
		})
	}
}

func TestIntegrationCallbackCallerValueLimits(t *testing.T) {
	nested := transform.Values(transform.String("x"))
	for range 3 {
		nested = transform.Values(transform.Array(nested))
	}
	for _, tc := range []struct {
		name   string
		value  transform.Sequence
		limits transform.Limits
	}{
		{name: "bytes", value: transform.Values(transform.String(strings.Repeat("x", 11))), limits: transform.Limits{MaxOutputBytes: 10}},
		{name: "depth", value: nested, limits: transform.Limits{MaxDepth: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := engine(t, transform.Config{Functions: []transform.Function{{Name: transform.Name{Space: "urn:cb", Local: "value"}, Arity: 0, Call: func(context.Context, []transform.Sequence) (transform.Sequence, error) { return tc.value, nil }}}})
			f := integrationSavedXPath(t, a, `Q{urn:cb}value#0`, "")
			b := engine(t, transform.Config{Limits: tc.limits})
			got, err := query(t, b, `count($f())`, transform.XPath31).Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "f"}: f}})
			if !errors.Is(err, transform.ErrLimit) || got != (transform.Sequence{}) {
				t.Fatal(got, err)
			}
		})
	}
}

func TestIntegrationXSLTFunctionDefinitionBase(t *testing.T) {
	for _, tc := range []struct{ name, body, call string }{
		{"user function", `f:relative#0`, `string($f())`},
		{"nested transform reference", `f:nested()`, `$f(map{'stylesheet-text':$s,'stylesheet-base-uri':'./nested.xsl','initial-template':QName('','start'),'delivery-format':'serialized'})?output`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := engine(t, transform.Config{})
			f := integrationSavedXSLT(t, a, tc.body)
			var loads atomic.Int32
			b := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
				loads.Add(1)
				if uri != "https://producer.invalid/base/func/payload.txt" {
					t.Errorf("lost function definition base: %q", uri)
				}
				return io.NopCloser(strings.NewReader("ok")), nil
			})})
			q, err := b.CompileXPath(t.Context(), tc.call, transform.XPathOptions{BaseURI: "https://consumer.invalid/other/query.xq"})
			if err != nil {
				t.Fatal(err)
			}
			style := integrationStyle(`<xsl:value-of select="unparsed-text('payload.txt')"/>`)
			got, err := q.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "f"}: f, {Local: "s"}: transform.Values(transform.String(style))}})
			if err != nil || text(t, got) != "ok" || loads.Load() != 1 {
				t.Fatal(got, err, loads.Load())
			}
		})
	}
}

func TestIntegrationApprovalCapabilitiesStaySeparate(t *testing.T) {
	var resources, callbacks atomic.Int32
	cfg := transform.Config{Resolver: integrationResolver("allowed", &resources), Functions: []transform.Function{{Name: transform.Name{Space: "urn:cb", Local: "value"}, Arity: 0, Call: func(context.Context, []transform.Sequence) (transform.Sequence, error) {
		callbacks.Add(1)
		return transform.Values(transform.String("app")), nil
	}}}}
	for _, body := range []string{
		`<xsl:include href="urn:import"/>`,
		`<xsl:template match="/"><xsl:value-of select="document('urn:data')"/></xsl:template>`,
		`<xsl:template match="/"><xsl:value-of xmlns:c="urn:cb" select="c:value()"/></xsl:template>`,
	} {
		cfg.AllowedPrograms = []reference.Transform{style(body)}
		if _, err := transform.NewEngine(cfg); err == nil {
			t.Fatal("language capability approved XMLDSig program", body)
		}
	}
	tr := style(`<xsl:output method="text"/><xsl:template match="/">safe</xsl:template>`)
	cfg.AllowedPrograms = []reference.Transform{tr}
	e := engine(t, cfg)
	for _, route := range []string{"Apply", "WriteTransform"} {
		t.Run(route, func(t *testing.T) {
			source := `<!DOCTYPE r [<!ENTITY e SYSTEM "urn:e">]><r>&e;</r>`
			if route == "Apply" {
				got, err := e.Apply(t.Context(), tr, reference.Octets([]byte(source)), reference.ExtensionContext{})
				if err == nil {
					t.Fatal("XMLDSig input accepted DTD", got, err)
				}
				requireInvalidReferenceResult(t, got)
				return
			}
			var output strings.Builder
			err := e.WriteTransform(t.Context(), &output, strings.NewReader(source), tr, reference.ExtensionContext{})
			if err == nil || output.Len() != 0 {
				t.Fatal("XMLDSig reader input accepted DTD", output.String(), err)
			}
		})
	}
	if resources.Load() != 0 || callbacks.Load() != 0 {
		t.Fatal("preflight/security parse invoked capabilities", resources.Load(), callbacks.Load())
	}
	if got := text(t, evaluate(t, e, `Q{urn:cb}value()`, transform.XPath31)); got != "app" {
		t.Fatal(got)
	}
	if err := e.Validate(t.Context(), xp(trueExpression)); !errors.Is(err, reference.ErrPolicy) {
		t.Fatal("standalone capability approved another program", err)
	}
}

func TestIntegrationResourceBinderPreservesIntrospectionTypes(t *testing.T) {
	a := engine(t, transform.Config{})
	b := engine(t, transform.Config{})
	for _, tc := range []struct{ expression, signature string }{
		{`system-property#1`, `function(xs:string) as xs:string`},
		{`element-available#1`, `function(xs:string) as xs:boolean`},
		{`function-lookup(QName('http://www.w3.org/2005/xpath-functions','system-property'),1)`, `function(xs:string) as xs:string`},
		{`function-lookup(QName('http://www.w3.org/2005/xpath-functions','element-available'),1)`, `function(xs:string) as xs:boolean`},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			f := integrationSavedXSLT(t, a, tc.expression)
			q := query(t, b, `$f instance of `+tc.signature+` and not($f instance of function(xs:integer) as item()*) and not($f instance of function(xs:string) as xs:integer)`, transform.XPath31)
			got, err := q.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "f"}: f}})
			if err != nil || text(t, got) != "true" {
				t.Fatal("resource binder changed non-resource function metadata", got, err)
			}
		})
	}
}

func TestIntegrationCallbackNumericCopyBudget(t *testing.T) {
	large := transform.BigInteger(new(big.Int).SetBit(new(big.Int), 511, 1))
	pair := transform.Values(large, large)
	m, err := transform.Map(transform.MapEntry{Key: transform.String("a"), Value: pair})
	if err != nil {
		t.Fatal(err)
	}
	decimal, err := transform.Decimal(new(big.Int).SetBit(new(big.Int), 511, 1).String())
	if err != nil {
		t.Fatal(err)
	}
	a := engine(t, transform.Config{})
	floats := integrationSavedXPath(t, a, `let $v:=xs:double('1.5') return ($v,$v)`, "")
	for _, tc := range []struct {
		name         string
		argument     transform.Sequence
		calls, bytes int
		limit, zero  bool
	}{
		{"singleton occurrence", transform.Values(large), 32, 1024, true, false},
		{"flat copies cumulative", pair, 32, 1024, true, false},
		{"flat copies fit", pair, 2, 1024, false, false},
		{"per-call input blocked", pair, 1, 127, true, true},
		{"first copy blocked", pair, 1, 129, true, true},
		{"small ints shared", transform.Values(transform.Integer(1), transform.Integer(2)), 32, 1024, false, false},
		{"immutable strings shared", transform.Values(transform.String(strings.Repeat("x", 64)), transform.String(strings.Repeat("y", 64))), 32, 1024, false, false},
		{"immutable map shared", transform.Values(m), 32, 1024, false, false},
		{"immutable array shared", transform.Values(transform.Array(pair)), 32, 1024, false, false},
		{"decimal copies cumulative", transform.Values(decimal, decimal), 32, 1024, true, false},
		{"decimal copies fit", transform.Values(decimal, decimal), 2, 1024, false, false},
		{"float pointer fit", floats, 2, 1024, false, false},
		{"float pointer cumulative", floats, 80, 1024, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			e := engine(t, transform.Config{Limits: transform.Limits{MaxOutputBytes: tc.bytes, MaxOperations: 5000}, Functions: []transform.Function{{Name: transform.Name{Space: "urn:cb", Local: "discard"}, Arity: 1, Call: func(context.Context, []transform.Sequence) (transform.Sequence, error) {
				calls++
				return transform.Sequence{}, nil
			}}}})
			q := query(t, e, `count(for $i in 1 to $n return Q{urn:cb}discard($v))`, transform.XPath31)
			got, err := q.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "v"}: tc.argument, {Local: "n"}: transform.Values(transform.Integer(int64(tc.calls)))}})
			if tc.limit {
				if !errors.Is(err, transform.ErrLimit) || got != (transform.Sequence{}) || calls >= tc.calls || tc.zero && calls != 0 || !tc.zero && calls == 0 {
					t.Fatal(got, err, calls, tc.calls)
				}
				return
			}
			if err != nil || text(t, got) != "0" || calls != tc.calls {
				t.Fatal(got, err, calls, tc.calls)
			}
		})
	}
}

func TestIntegrationCallbackNonNumericCopyBudget(t *testing.T) {
	a := engine(t, transform.Config{})
	for _, tc := range []struct{ name, expression string }{
		{"binary", `let $v:=xs:base64Binary('` + strings.Repeat("QUFB", 21) + `QQ==') return ($v,$v)`},
		{"duration", `let $v:=xs:dayTimeDuration('PT0.` + strings.Repeat("1", 72) + `S') return ($v,$v)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := integrationSavedXPath(t, a, tc.expression, "")
			first, ok := pair.At(0)
			if !ok {
				t.Fatal("missing atomic value")
			}
			canonical, err := first.Text()
			if err != nil {
				t.Fatal(err)
			}
			m, err := transform.Map(transform.MapEntry{Key: transform.String("a"), Value: pair})
			if err != nil {
				t.Fatal(err)
			}
			for _, vector := range []struct {
				name         string
				argument     transform.Sequence
				calls, bytes int
				limit, zero  bool
			}{
				{"flat copies cumulative", pair, 32, 1024, true, false},
				{"flat copies fit", pair, 2, 1024, false, false},
				{"per-call input blocked", pair, 1, 2*len(canonical) - 1, true, true},
				{"immutable strings shared", transform.Values(transform.String(canonical), transform.String(canonical)), 32, 1024, false, false},
				{"immutable map shared", transform.Values(m), 32, 1024, false, false},
				{"immutable array shared", transform.Values(transform.Array(pair)), 32, 1024, false, false},
			} {
				t.Run(vector.name, func(t *testing.T) {
					calls := 0
					b := engine(t, transform.Config{Limits: transform.Limits{MaxOutputBytes: vector.bytes, MaxOperations: 5000}, Functions: []transform.Function{{Name: transform.Name{Space: "urn:cb", Local: "discard"}, Arity: 1, Call: func(context.Context, []transform.Sequence) (transform.Sequence, error) {
						calls++
						return transform.Sequence{}, nil
					}}}})
					q := query(t, b, `count(for $i in 1 to $n return Q{urn:cb}discard($v))`, transform.XPath31)
					got, err := q.Evaluate(t.Context(), nil, transform.XPathContext{Variables: transform.Bindings{{Local: "v"}: vector.argument, {Local: "n"}: transform.Values(transform.Integer(int64(vector.calls)))}})
					if vector.limit {
						if !errors.Is(err, transform.ErrLimit) || got != (transform.Sequence{}) || calls >= vector.calls || vector.zero && calls != 0 || !vector.zero && calls == 0 {
							t.Fatal(got, err, calls, vector.calls)
						}
						return
					}
					if err != nil || text(t, got) != "0" || calls != vector.calls {
						t.Fatal(got, err, calls, vector.calls)
					}
				})
			}
		})
	}
}
