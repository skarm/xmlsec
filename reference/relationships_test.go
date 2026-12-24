package reference_test

import (
	"strings"
	"testing"

	"github.com/skarm/xmlsec/reference"
)

func TestOPCRelationships(t *testing.T) {
	const namespace = "http://schemas.openxmlformats.org/package/2006/relationships"
	const input = `<Relationships xmlns="` + namespace + `"><Relationship Id="A" Target="a" Type="urn:test"/></Relationships>`
	const want = `<Relationships xmlns="` + namespace + `"><Relationship Id="A" Target="a" TargetMode="Internal" Type="urn:test"></Relationship></Relationships>`
	tr := reference.Transform{Algorithm: reference.RelationshipTransform, Relationships: []reference.RelationshipSelector{{SourceID: "a"}, {SourceType: "urn:test"}}}
	opt := reference.DefaultOptions()
	opt.AllowedTransforms = append(opt.AllowedTransforms, reference.RelationshipTransform)
	result, err := reference.Process(t.Context(), reference.Octets([]byte(input)), []reference.Transform{tr}, opt)
	if err != nil || string(result.Bytes()) != want {
		t.Fatal(err, result)
	}
	for _, x := range []string{
		strings.Replace(input, "Id=", "Wrong=", 1),
		strings.Replace(input, namespace, "urn:wrong", 1),
		strings.Replace(input, "/>", ` TargetMode="Unspecified"/>`, 1),
		strings.Replace(input, "/>", `/><Relationship Id="A" Target="b" Type="urn:x"/>`, 1),
		strings.Replace(input, "/>", `><foo/></Relationship>`, 1),
	} {
		if _, err := reference.Process(t.Context(), reference.Octets([]byte(x)), []reference.Transform{tr}, opt); err == nil {
			t.Fatal(x)
		}
	}
	for _, bad := range []reference.Transform{
		{Algorithm: reference.Base64, Relationships: tr.Relationships},
		{Algorithm: reference.RelationshipTransform},
		{Algorithm: reference.RelationshipTransform, Relationships: []reference.RelationshipSelector{{SourceID: "not an ID"}}},
		{Algorithm: reference.RelationshipTransform, Relationships: []reference.RelationshipSelector{{SourceID: "id", SourceType: "urn:test"}}},
		{Algorithm: reference.RelationshipTransform, Relationships: make([]reference.RelationshipSelector, reference.MaxRelationshipSelectors+1)},
	} {
		if reference.ValidateTransforms([]reference.Transform{bad}, opt) == nil {
			t.Fatal("invalid selector accepted")
		}
	}
	opt.MaxNodeVisits = 1
	if _, err := reference.Process(t.Context(), reference.Octets([]byte(input)), []reference.Transform{tr}, opt); err == nil {
		t.Fatal("visit limit")
	}
}
