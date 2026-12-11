package xsd //nolint:testpackage // The tests inspect internal snapshot ownership and annotations.

import (
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
)

func TestDefaultFreeValidationBorrowsSnapshotNodes(t *testing.T) {
	ctx := t.Context()
	source, err := document.Parse(ctx, []byte(`<!-- before --><root><child/></root>`), document.Limits{})
	if err != nil {
		t.Fatal(err)
	}

	checked, err := (&Schema{}).validationDocument(ctx, source)
	if err != nil {
		t.Fatal(err)
	}

	_, original := tree.Unwrap(source.Root())
	if tree.Root(checked.Snapshot()) != original {
		t.Fatal("validation view copied the root")
	}
	if err := checked.DocumentElement().SetAttribute("unexpected", "value"); err == nil {
		t.Fatal("validation view allowed writes to the borrowed snapshot")
	}
}
