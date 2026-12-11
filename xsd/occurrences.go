// Derived from github.com/lestrrat-go/helium v0.12.0. Copyright (c) 2015 lestrrat.
// MIT License; see licenses/MIT-helium.txt at the repository root.

package xsd

import (
	"context"
	"errors"

	"github.com/skarm/xmlsec/internal/transform/xdm"
)

// A document parsed without entity substitution keeps each general entity
// reference as an EntityRef node whose expansion (the referenced entity's own
// children, owned by the DTD) holds the replacement's text and elements. XML
// Schema validates the tree entity substitution would build, so the validator
// reads an EntityRef child as its expansion spliced into the host at the
// reference: its elements are element children of the host in document order,
// and its character data is character data of the host (xdm.DirectCharacterData).
//
// An entity referenced more than once shares one set of element nodes across
// its references. Every reference is validated as its own occurrence, but the
// per-node PSVI maps (type annotations, nilled elements, is-id nodes) hold one
// entry per node, which the last occurrence validated writes.
//
// Diagnostics about an element inside an expansion report the line of the
// outermost reference that reached it (validationContext.entityLine), which is
// the line a SubstituteEntities(true) parse gives every node of that expansion.

// enterEntityLine makes line the line reported for every diagnostic until the
// caller restores the returned previous value. A zero line keeps the current
// one, so entering a child that is not entity-borne changes nothing.
func (vc *validationContext) enterEntityLine(line int) int {
	prev := vc.entityLine
	if line != 0 {
		vc.entityLine = line
	}

	return prev
}

// restoreEntityLine restores the line enterEntityLine returned. It exists so a
// caller can restore it with defer.
func (vc *validationContext) restoreEntityLine(prev int) {
	vc.entityLine = prev
}

// elementOccurrence is one element occurrence visited by walkOccurrences.
// index numbers the occurrences in document order and parent is the index of
// the element holding this one (the host of the reference for an element
// inside an expansion), or -1 for an element child of the document. An element
// shared by two references is two occurrences.
type elementOccurrence struct {
	elem   *xdm.Element
	index  int
	parent int
}

// occurrenceVisitor is called by walkOccurrences for each element occurrence.
type occurrenceVisitor interface {
	visitOccurrence(ctx context.Context, occ elementOccurrence)
}

// occurrenceWalk is the state of one walkOccurrences run.
type occurrenceWalk struct {
	visitor occurrenceVisitor
	next    int
	// onPath holds the elements on the current descent path, so an element
	// reached again below itself (a corrupt child-pointer cycle) ends the walk.
	onPath map[*xdm.Element]struct{}
}

// walkOccurrences visits the elements of the expanded XML tree in document order.
func (vc *validationContext) walkOccurrences(ctx context.Context, doc *xdm.Document, visitor occurrenceVisitor) error {
	w := &occurrenceWalk{visitor: visitor, onPath: make(map[*xdm.Element]struct{})}
	return w.children(ctx, doc, -1)
}

// children visits the element occurrences among parent's children. host is
// the element the children belong to after entity substitution (nil for the
// document), and hostIndex its occurrence index.
func (w *occurrenceWalk) children(ctx context.Context, parent xdm.Node, hostIndex int) error {
	var guard nodeCycleGuard

	for child := parent.FirstChild(); child != nil; child = ownedNext(parent, child) {
		if err := ctx.Err(); err != nil {
			return err
		}

		if guard.step(child) {
			return errWalkCycle
		}

		if child.Type() == xdm.ElementNode {
			elem, ok := xdm.AsNode[*xdm.Element](child)
			if !ok {
				continue
			}

			if err := w.element(ctx, elem, hostIndex); err != nil {
				return err
			}
		}
	}

	return nil
}

// element visits the occurrence of elem, then the occurrences below it.
func (w *occurrenceWalk) element(ctx context.Context, elem *xdm.Element, parentIndex int) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if _, cyclic := w.onPath[elem]; cyclic {
		return errWalkCycle
	}

	occ := elementOccurrence{elem: elem, index: w.next, parent: parentIndex}
	w.next++
	w.visitor.visitOccurrence(ctx, occ)
	w.onPath[elem] = struct{}{}
	err := w.children(ctx, elem, occ.index)
	delete(w.onPath, elem)

	return err
}

// nodeCycleGuard detects a sibling list that loops back on itself with Brent's
// algorithm, without allocating: step reports true once the list is proven
// cyclic, within a small multiple of the loop length.
type nodeCycleGuard struct {
	tortoise xdm.Node
	power    int
	lam      int
}

func (g *nodeCycleGuard) step(cur xdm.Node) bool {
	if g.tortoise == nil {
		g.tortoise = cur
		g.power = 1

		return false
	}

	if g.tortoise == cur {
		return true
	}

	g.lam++
	if g.lam == g.power {
		g.power *= 2
		g.lam = 0
		g.tortoise = cur
	}

	return false
}

var errWalkCycle = errors.New("cycle detected during tree traversal")
