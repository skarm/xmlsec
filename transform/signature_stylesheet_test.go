package transform_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/internal/transformxml"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
)

const (
	signatureStyle = `<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:output method="text"/><xsl:template match="/"><xsl:value-of select="/r/value"/></xsl:template></xsl:stylesheet>`
	signatureInput = `<r><value>SGk=</value></r>`
)

func signatureProgram(t *testing.T, child string) (reference.Transform, error) {
	t.Helper()
	d := parse(t, `<ds:Transform xmlns:ds="`+ds+`" Algorithm="`+reference.XSLT+`">`+child+`</ds:Transform>`)
	return transformxml.ParseProgram(t.Context(), tree.Root(d), d)
}

func signatureOutput(t *testing.T, decode bool) string {
	t.Helper()
	tr, err := signatureProgram(t, signatureStyle)
	if err != nil {
		t.Fatal(err)
	}
	opts := reference.DefaultOptions()
	opts.Extension = newProcessor(t, tr)
	opts.AllowedTransforms = append(opts.AllowedTransforms, reference.XSLT)
	chain := []reference.Transform{tr}
	if decode {
		chain = append(chain, reference.Transform{Algorithm: reference.Base64})
	}
	out, err := reference.Process(t.Context(), reference.Octets([]byte(signatureInput)), chain, opts)
	if err != nil {
		t.Fatal(err)
	}
	return string(out.Bytes())
}

func TestSignatureStylesheet(t *testing.T) {
	for _, child := range []string{"", signatureStyle + signatureStyle, strings.Replace(signatureStyle, "http://www.w3.org/1999/XSL/Transform", "urn:wrong", 1), `<stylesheet version="1.0"/>`, signatureStyle + "<extra/>"} {
		if _, err := signatureProgram(t, child); err == nil {
			t.Errorf("accepted %q", child)
		}
	}
	if got := signatureOutput(t, true); got != "Hi" {
		t.Fatal(got)
	}
	tr, err := signatureProgram(t, signatureStyle)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := signatureProgram(t, strings.Replace(signatureStyle, "/r/value", "/r", 1))
	if err != nil {
		t.Fatal(err)
	}
	if err := newProcessor(t, tr).Validate(t.Context(), changed); !errors.Is(err, reference.ErrPolicy) {
		t.Fatal(err)
	}
}
