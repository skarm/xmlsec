package xades

import (
	"bytes"
	"crypto/sha256"
	"slices"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/xmldsig"
)

// Only authenticated Reference digest inputs are eligible for indirect proof.
// Canonicalization used by the enclosing archive can differ from XMLDSig.
func (b *historicalArchiveBuilder) linkReferenceGroup(container [sha256.Size]byte, refs []xmldsig.ReferenceResult, start int) error {
	if start < 0 || len(refs) > len(b.objects.references)-start {
		return historical.ErrInput
	}

	object := &b.objects.objects[b.objects.index[container]]

	for i, ref := range refs {
		hash, err := historicalHash(ref.DigestMethod())
		if err != nil {
			return err
		}

		addHistoricalBinding(object, historical.HashReference{Hash: hash, Digest: ref.Digest(), Target: b.objects.references[start+i]})
	}

	return nil
}

func addHistoricalBinding(object *historical.Object, ref historical.HashReference) {
	if !slices.ContainsFunc(object.Refs, func(existing historical.HashReference) bool {
		return existing.Hash == ref.Hash && existing.Target == ref.Target && bytes.Equal(existing.Digest, ref.Digest)
	}) {
		object.Refs = append(object.Refs, ref)
	}
}

// Link only signed, local Manifests contained in the exact archived Object.
// A transformed or external Manifest has no inferred containment edge.
func (b *historicalArchiveBuilder) linkManifestGroup(container [sha256.Size]byte, object document.Element) error {
	_, parent := tree.Unwrap(object)
	sig := b.baseline.Basic().Signature()
	start := len(sig.References())

	for _, manifest := range sig.Manifests() {
		refs := manifest.References()

		_, target := tree.Unwrap(manifest.Target())
		if target != nil && target.Parent == parent && manifest.ResourceURI() == "" && !manifest.Transformed() {
			if err := b.linkReferenceGroup(container, refs, start); err != nil {
				return err
			}
		}

		start += len(refs)
	}

	return nil
}
