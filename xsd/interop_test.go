package xsd_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xsd"
)

const identitySchema = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
 <xs:element name="inventory">
   <xs:complexType><xs:sequence>
     <xs:element name="item" maxOccurs="unbounded"><xs:complexType><xs:attribute name="id" type="xs:integer" use="required"/></xs:complexType></xs:element>
     <xs:element name="purchase"><xs:complexType><xs:attribute name="item" type="xs:integer" use="required"/></xs:complexType></xs:element>
   </xs:sequence></xs:complexType>
   <xs:key name="itemID"><xs:selector xpath="item"/><xs:field xpath="@id"/></xs:key>
   <xs:keyref name="validItem" refer="itemID"><xs:selector xpath="purchase"/><xs:field xpath="@item"/></xs:keyref>
 </xs:element>
</xs:schema>`

func TestIdentityConstraintsAgainstLibxml(t *testing.T) {
	t.Parallel()

	binary, err := exec.LookPath("xmllint")
	if err != nil {
		t.Skip("xmllint is unavailable")
	}

	dir := t.TempDir()
	schemaPath := filepath.Join(dir, "inventory.xsd")

	if err := os.WriteFile(schemaPath, []byte(identitySchema), 0o600); err != nil {
		t.Fatal(err)
	}

	s := schema(t, identitySchema, xsd.CompileOptions{})
	for _, tc := range []struct {
		name  string
		body  string
		valid bool
	}{
		{"existing numeric key", `<item id="02"/><purchase item="2"/>`, true},
		{"missing key", `<item id="1"/><purchase item="2"/>`, false},
		{"duplicate value", `<item id="2"/><item id="02"/><purchase item="2"/>`, false},
		{"bad content order", `<purchase item="2"/><item id="2"/>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			instance := "<inventory>" + tc.body + "</inventory>"
			_, err := s.Validate(t.Context(), xml(t, instance))
			if (err == nil) != tc.valid {
				t.Fatalf("Go validation = %v, valid %t", err, tc.valid)
			}

			cmd := exec.CommandContext(t.Context(), binary, "--nonet", "--noout", "--schema", schemaPath, "-")
			cmd.Stdin = strings.NewReader(instance)
			data, err := cmd.CombinedOutput()

			var status *exec.ExitError
			if tc.valid && err != nil || !tc.valid && (!errors.As(err, &status) || status.ExitCode() != 3) {
				t.Fatalf("libxml2 validation = %v, valid %t: %s", err, tc.valid, data)
			}
		})
	}
}

func TestQualifiedQNameDefaultsAndGlobalAttributes(t *testing.T) {
	t.Parallel()

	const declaration = `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:t="urn:subject" xmlns:f="urn:fixed" targetNamespace="urn:subject" attributeFormDefault="qualified">
  <xs:attribute name="mode" type="xs:QName" fixed="f:enabled"/>
  <xs:element name="subject"><xs:complexType><xs:attribute ref="t:mode"/><xs:attribute name="local" type="xs:QName" default="free"/></xs:complexType></xs:element>
</xs:schema>`
	mode := document.Name{Space: "urn:subject", Local: "mode"}
	desired := document.Name{Space: "urn:fixed", Local: "enabled"}
	s := schema(t, declaration, xsd.CompileOptions{Version: xsd.Version11})
	d := xml(t, `<subject xmlns="urn:subject" xmlns:f="urn:unrelated"/>`)
	result, err := s.Validate(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}

	root := result.AugmentedDocument().Root()
	if lexical, ok := root.Attribute(mode); ok && lexical == "f:enabled" {
		t.Fatalf("default used the namespace of an already-bound prefix: %q", lexical)
	}

	a, ok := result.Attribute(root, mode)
	if !ok || len(a.Values) != 1 || a.Values[0].QName != desired {
		t.Fatalf("qualified default: %+v, %t", a, ok)
	}

	local := document.Name{Space: "urn:subject", Local: "local"}
	value, _ := result.Attribute(root, local)

	if ns, _ := root.Namespace(""); ns != "" || value.Values[0].QName != (document.Name{Local: "free"}) {
		t.Fatalf("unqualified QName default was not preserved: default namespace %q, value %+v", ns, value)
	}

	published, err := result.AugmentedDocument().XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if _, err := s.Validate(t.Context(), xml(t, string(published))); err != nil {
		t.Fatalf("augmented defaults do not round-trip: %v\n%s", err, published)
	}

	same, err := s.ValidateAttribute(t.Context(), mode, "p:enabled", map[string]string{"p": "urn:fixed"})
	if err != nil || len(same.Values) != 1 || same.Values[0].QName != desired {
		t.Fatalf("standalone value-space equality: %+v, %v", same, err)
	}

	if _, err := s.ValidateAttribute(t.Context(), mode, "p:enabled", map[string]string{"p": "urn:unrelated"}); !errors.Is(err, xsd.ErrValidation) {
		t.Fatalf("standalone mismatched namespace: %v", err)
	}
}
