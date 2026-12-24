package xades_test

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xades"
	"github.com/skarm/xmlsec/xmldsig"
)

func checkCreationCommitments(t *testing.T) (testcert.Chain, map[string][]byte) {
	t.Helper()
	chain := testcert.New(t)
	signer := &creationRecorder{Signer: chain.LeafKey}
	source := input(t)
	raw := []byte("urn:commit:approve\nurn:commit:origin")
	spec := xades.ObjectIdentifier{Identifier: "urn:format:uri-list"}
	explicit := xades.ObjectIdentifier{Identifier: "urn:policy:commitments"}
	policy := xades.CommitmentPolicy{ID: xades.CreationPolicyID{Identifier: explicit.Identifier}, DocumentSHA256: sha256.Sum256(raw), Allowed: []string{"urn:commit:approve", "urn:commit:origin"}}
	properties := xades.BaselineProperties{
		SigningTime:     testcert.Now(),
		ProductionPlace: &xades.ProductionPlace{City: "Almaty", CountryName: "KZ"},
		ClaimedRoles:    []xades.PropertyValue{{Text: "author"}},
		Policy:          &xades.SignaturePolicy{Identifier: explicit, Qualifiers: []xades.PolicyQualifier{{Specification: &spec}}},
		DataObjects:     []xades.DataObjectFormat{{ObjectReference: "#data", MIMEType: "application/xml"}},
		Commitments: []xades.CommitmentType{
			{Identifier: xades.ObjectIdentifier{Identifier: "urn:commit:approve"}, ObjectReferences: []string{"#data"}, Qualifiers: []xades.PropertyValue{{Text: "approved"}}},
			{Identifier: xades.ObjectIdentifier{Identifier: "urn:commit:origin"}, All: true},
		},
	}
	options := xades.BaselineSignOptions{Template: xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{ID: "data", URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}}}, Properties: properties, PolicyStore: &xades.PolicyStore{Specification: spec}, Validation: xades.BaselineVerifyOptions{PolicyDocument: raw}}
	docs := map[string][]byte{}
	for _, tc := range []string{"valid", "other", "wrongDocument", "wrongID", "empty"} {
		local := policy
		switch tc {
		case "wrongDocument":
			local.DocumentSHA256 = sha256.Sum256([]byte("other rules"))
		case "wrongID":
			local.ID.Identifier = "urn:policy:other"
		case "empty":
			local.Allowed = nil
		case "other":
			options.Properties.Commitments[1].Identifier.Identifier = "urn:commit:other"
		}
		before := signer.calls
		doc, result, err := local.SignBaseline(t.Context(), source, source.Root(), signer, chain.Leaf.Raw, options)
		if tc == "valid" {
			if err != nil || result == nil || signer.calls != before+1 || len(result.Commitments()) != 2 {
				t.Fatal(tc, err)
			}
			docs[tc] = mustXML(t, doc)
			continue
		}
		if !errors.Is(err, xades.ErrCommitmentPolicy) || doc != nil || result != nil || before != signer.calls {
			t.Fatal(tc, err)
		}
		if tc == "other" {
			other, _, err := xades.SignBaseline(t.Context(), source, source.Root(), chain.LeafKey, chain.Leaf.Raw, options)
			if err != nil {
				t.Fatal(err)
			}
			docs[tc] = mustXML(t, other)
			options.Properties.Commitments[1].Identifier.Identifier = "urn:commit:origin"
		}
	}
	return chain, docs
}

func TestAdESCreationCommitments(t *testing.T) {
	t.Parallel()
	checkCreationCommitments(t)
}
