package xsd_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/resource"
	"github.com/skarm/xmlsec/xsd"
)

func TestLegacyPatternClasses(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
 <xs:element name="v"><xs:simpleType><xs:restriction base="xs:string">
 <xs:length value="1"/><xs:pattern value="`
	const tail = `"/></xs:restriction></xs:simpleType></xs:element></xs:schema>`
	for _, tc := range []struct {
		pattern, value string
		modern, legacy bool
	}{
		{`\p{Lu}`, "A", true, true},
		{`\p{Lu}`, "\U0001D7A8", true, false},
		{`\P{Lu}`, "\U0001D7A8", false, true},
		{`[\p{Lu}-[A]]`, "\U0001D7A8", true, false},
		{`[\p{Lu}-[A]]`, "A", false, false},
		{`[\P{Lu}]`, "\U0001D7A8", false, true},
		{`\p{IsPrivateUse}`, "\U000F0000", true, false},
		{`\p{IsPrivateUse}`, "\uE000", true, true},
		{`\p{IsEmoticons}`, "\U0001F600", true, true},
		{`\d`, "\U0001D7FF", true, false},
		{`\D`, "\U0001D7CD", true, false},
		{`[\d]`, "\U0001D7FF", true, false},
		{`[\D]`, "\U0001D7CD", true, false},
		{`\D`, "x", true, true},
		{`\p{IsUnknownBlock}`, "x", true, true},
		{`[\p{IsUnknownBlock}]`, "x", true, true},
	} {
		// Recompile the same source after switching policy to exercise the shared cache.
		for _, legacy := range []bool{false, true, false} {
			s := schema(t, head+tc.pattern+tail, xsd.CompileOptions{Version: xsd.Version11, UseLegacyPatternClasses: legacy})
			want := tc.modern
			if legacy {
				want = tc.legacy
			}
			_, err := s.Validate(t.Context(), xml(t, "<v>"+tc.value+"</v>"))
			if want && err != nil || !want && !errors.Is(err, xsd.ErrValidation) {
				t.Errorf("legacy=%t %s %q expected valid=%t got %v", legacy, tc.pattern, tc.value, want, err)
			}
		}
	}
}

func TestLegacyPatternGrammar(t *testing.T) {
	const head = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
 <xs:element name="v"><xs:simpleType><xs:restriction base="xs:string">
 <xs:pattern value="`
	const tail = `"/></xs:restriction></xs:simpleType></xs:element></xs:schema>`
	for _, pattern := range []string{`\p{IsPrivate Use}`, `\p{Is}`, `\p{Greek}`, `[^]`} {
		_, err := xsd.Compile(t.Context(), xml(t, head+pattern+tail), xsd.CompileOptions{Version: xsd.Version11, UseLegacyPatternClasses: true})
		if !errors.Is(err, xsd.ErrSchema) {
			t.Errorf("accepted malformed pattern %s: %v", pattern, err)
		}
	}
}

func TestImportedLegacyPatternClasses(t *testing.T) {
	const src = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:p="urn:p">
 <xs:import namespace="urn:p" schemaLocation="letters.xsd"/>
 <xs:element name="v" type="p:Letter"/></xs:schema>`
	const imported = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:p">
 <xs:simpleType name="Letter"><xs:restriction base="xs:string">
 <xs:pattern value="\p{Lu}"/></xs:restriction></xs:simpleType></xs:schema>`
	for _, v := range []xsd.Version{xsd.Version10, xsd.Version11} {
		for _, legacy := range []bool{true, false} {
			s := schema(t, src, xsd.CompileOptions{Version: v, UseLegacyPatternClasses: legacy, BaseURI: "https://schemas.test/main.xsd", Resolver: resource.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
				if uri != "https://schemas.test/letters.xsd" {
					return nil, resource.ErrPolicy
				}
				return io.NopCloser(strings.NewReader(imported)), nil
			})})
			_, err := s.Validate(t.Context(), xml(t, "<v>&#x1D7A8;</v>"))
			want := v == xsd.Version11 && !legacy
			if want && err != nil || !want && !errors.Is(err, xsd.ErrValidation) {
				t.Errorf("%v legacy=%t expected valid=%t got %v", v, legacy, want, err)
			}
		}
	}
}
