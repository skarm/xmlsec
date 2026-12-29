package transform_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXSLTPackageErrorBoundaries(t *testing.T) {
	t.Parallel()

	// An arity suffix belongs to the selector in @names, never to the
	// component kind or to the EQName declaring a function.
	const accept = `<xsl:accept component="function" names="p:f#0" visibility="public"/>`
	const use = `<xsl:use-package name="urn:library" package-version="1.0.0">` + accept + `</xsl:use-package>`
	const declaration = `<xsl:function name="p:f" visibility="public"/>`

	for _, tc := range []struct {
		name, using, library, code string
		resolved                   bool
	}{
		{"quoted range", strings.Replace(use, "1.0.0", "'1.0.0'", 1), declaration, errCodeXTSE0020, false},
		{"unmatched range", strings.Replace(use, "1.0.0", "2.0.0", 1), declaration, "XTSE3000", true},
		{"arity on kind", strings.Replace(use, `component="function"`, `component="function#0"`, 1), declaration, errCodeXTSE0020, false},
		{"arity on declaration", use + use, strings.Replace(declaration, "p:f", "p:f#0", 1), errCodeXTSE0020, true},
		{"accepted twice", use + use, declaration, "XTSE3050", true},
		{"accepted once", use, declaration, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var resolved bool
			e := engine(t, transform.Config{PackageResolver: transform.PackageResolverFunc(func(ctx context.Context, _, _ string) (transform.PackageResource, error) {
				resolved = true
				library := packageSheet(`name="urn:library" package-version="1.0.0"`, tc.library)
				return transform.PackageResource{BaseURI: "urn:library", Reader: io.NopCloser(strings.NewReader(library))}, ctx.Err()
			})})
			_, err := e.CompileXSLT(t.Context(), []byte(packageSheet(`name="urn:client"`, tc.using)), transform.XSLTOptions{})
			if resolved != tc.resolved {
				t.Fatalf("resolver called = %t, want %t", resolved, tc.resolved)
			}
			if tc.code == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != tc.code {
				t.Fatalf("got %v, want %s", err, tc.code)
			}
		})
	}
}

func TestXSLTExtensionFallbackNamespace(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	const body = `<xsl:template name="start" xmlns:ext="urn:vendor" extension-element-prefixes="ext">
 <ext:action><xsl:fallback>fallback</xsl:fallback></ext:action>
 </xsl:template>`

	// A fallback handles an unavailable instruction only after the
	// extension namespace itself has passed the static checks.
	for _, nested := range []bool{false, true} {
		got, err := resourceStylesheetResult(t, e, sheet(version30, body), nested)
		if err != nil || got != "fallback" {
			t.Fatal(nested, got, err)
		}
		reserved := strings.Replace(body, "urn:vendor", "http://www.w3.org/2001/XMLSchema", 1)
		_, err = resourceStylesheetResult(t, e, sheet(version30, reserved), nested)
		if detail, ok := errors.AsType[*transform.Error](err); !ok || detail.Code != "XTSE0085" {
			t.Fatal(nested, err)
		}
	}
}

func TestXSLTCatchAttributeSetCycles(t *testing.T) {
	t.Parallel()
	e := engine(t, transform.Config{})
	const body = `<xsl:template name="start" xmlns:err="http://www.w3.org/2005/xqt-errors">
 <xsl:variable name="v" select="parse-xml('&lt;doc/>')/doc"/>
 <xsl:for-each select="$v">
  <xsl:try>
   <xsl:copy use-attribute-sets="a"/>
   <xsl:catch errors="err:XTDE0640">copy;</xsl:catch>
  </xsl:try>
  <xsl:try>
   <xsl:element name="e" use-attribute-sets="a"/>
   <xsl:catch errors="err:XTDE0640">element;</xsl:catch>
  </xsl:try>
 </xsl:for-each>
 </xsl:template>`
	for _, sets := range []string{cyclicAttributeSets, `<xsl:attribute-set name="a" use-attribute-sets="a"/>`} {
		for _, nested := range []bool{false, true} {
			got, err := resourceStylesheetResult(t, e, sheet(version30, sets+body), nested)
			if err != nil || got != "copy;element;" {
				t.Fatal(sets, nested, got, err)
			}
		}
	}
}
