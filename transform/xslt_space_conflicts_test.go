package transform_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/transform"
)

func TestXSLTSpaceWildcardOrder(t *testing.T) {
	t.Parallel()
	const local = `<xsl:strip-space elements="*:r"/>`
	const ns = `<xsl:preserve-space elements="p:*" xmlns:p="urn:r"/>`
	const exact = `<xsl:strip-space elements="Q{urn:r}r"/>`
	const value = `<xsl:template match="/"><xsl:value-of select="count(/*/text())"/></xsl:template>`
	e := engine(t, transform.Config{})
	doc, err := e.Parse(t.Context(), []byte(`<r xmlns="urn:r"> </r>`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, version, rules, want string }{
		{"2.0 recovery", version20, local + ns, "1"},
		{"last preserve", version30, local + ns, "1"},
		{"last strip", version30, ns + local, "0"},
		{"exact wins", version30, exact + local + ns, "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := stylesheet(t, e, sheet(tc.version, tc.rules+value))
			out, err := s.Transform(t.Context(), doc, transform.XSLTContext{})
			if err != nil {
				t.Fatal(err)
			}
			if got := string(out.Primary); got != tc.want {
				t.Fatalf("text count = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestXSLTSpaceImportConflict(t *testing.T) {
	t.Parallel()
	const source = `<xsl:stylesheet version="3.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:import href="urn:rules"/><xsl:strip-space elements="*"/></xsl:stylesheet>`
	for _, tc := range []struct {
		name, rules string
		conflict    bool
	}{
		{"aliased name", `<xsl:strip-space xmlns:p="urn:r" elements="p:r"/><xsl:preserve-space elements="Q{urn:r}r"/>`, true},
		{"aliased wildcard", `<xsl:strip-space xmlns:p="urn:r" elements="p:*"/><xsl:preserve-space elements="Q{urn:r}*"/>`, true},
		{"different precedence", `<xsl:preserve-space elements="*"/>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := engine(t, transform.Config{Resolver: transform.ResolverFunc(func(context.Context, string) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(sheet(version30, tc.rules))), nil
			})})
			_, err := e.CompileXSLT(t.Context(), []byte(source), transform.XSLTOptions{})
			if tc.conflict {
				var detail *transform.Error
				if !errors.As(err, &detail) || detail.Code != "XTSE0270" {
					t.Fatalf("want XTSE0270, got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}
