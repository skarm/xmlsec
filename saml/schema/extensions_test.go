package schema_test

import (
	"os"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/saml/schema"
)

func extensionCases() []schemaCase {
	const ns = ` xmlns:c="urn:test:accounts" xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"`
	const id = `<a:BaseID` + ns + ` xsi:type="c:Account"><c:Key>alice</c:Key></a:BaseID>`
	const query = `<c:Lookup` + ns + ` Version="2.0" ID="_account" IssueInstant="2026-01-01T00:00:00Z"><a:Subject>` + id + `</a:Subject><c:Key>role</c:Key></c:Lookup>`
	return []schemaCase{{id, true}, {query, true}, {strings.Replace(id, "alice", "1bad", 1), false}, {strings.Replace(id, "c:Account", "c:LookupType", 1), false}, {strings.Replace(query, "<c:Key>role</c:Key>", "", 1), false}, {strings.Replace(query, "_account", "1bad", 1), false}}
}

func TestSchemaExtension(t *testing.T) {
	files := sources(t)
	raw, err := os.ReadFile("testdata/application.xsd")
	if err != nil {
		t.Fatal(err)
	}
	set, err := schema.CompileWithExtension(t.Context(), files, raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range extensionCases() {
		d, err := document.Parse(t.Context(), []byte(tc.raw), document.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := set.Validate(t.Context(), d); (err == nil) != tc.valid {
			t.Errorf("%s: %v", tc.raw, err)
		}
	}
	for _, bad := range []string{"", strings.ReplaceAll(string(raw), "urn:test:accounts", "urn:oasis:names:tc:SAML:2.0:assertion"), strings.Replace(string(raw), "saml-schema-protocol-2.0.xsd", "https://external.test/a.xsd", 1), strings.Replace(string(raw), "xs:import", "xs:redefine", 1)} {
		if _, err := schema.CompileWithExtension(t.Context(), files, []byte(bad)); err == nil {
			t.Error("accepted invalid extension")
		}
	}
}
