// Derived from github.com/lestrrat-go/helium v0.12.0. Copyright (c) 2015 lestrrat.
// MIT License; see licenses/MIT-helium.txt at the repository root.

package xsd

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
	"github.com/skarm/xmlsec/internal/transform/xdm/lexical"
	"github.com/skarm/xmlsec/internal/transform/xpath"
)

// idcTable holds key-sequences collected during IDC evaluation for a single constraint.
type idcTable struct {
	idc        *idConstraint
	keys       []idcEntry
	keyMissing bool // an xs:key selected node had an absent field (cvc-identity-constraint.4.2.1)
	fieldError bool // a field XPath selected more than one node (cvc-identity-constraint.3)
	fieldType  bool // a field selected a node whose type is not simple (cvc-identity-constraint.3)
}

// idcEntry holds a single key-sequence value and the node that produced it.
type idcEntry struct {
	values []string     // raw field values (for human-readable error display)
	canon  []string     // value-space canonical field values (for key comparison)
	node   xdm.Node     // the node selected by the selector
	elem   *xdm.Element // the element (for line number reporting)
}

// validateIDConstraints evaluates identity constraints declared on the given element.
// It collects key-sequences from selector/field XPath expressions and checks
// uniqueness (unique/key) and referential integrity (keyref).
func (vc *validationContext) validateIDConstraints(ctx context.Context, elem *xdm.Element, edecl *elementDeclaration) error {
	if len(edecl.IDCs) == 0 {
		return nil
	}

	// Evaluate all constraints declared on this element and collect their
	// key-sequence tables. The tables are scoped to THIS element OCCURRENCE: an
	// xs:key/xs:unique table built here is visible only to keyrefs declared on the
	// SAME occurrence. This matches the XSD identity-constraint scope (and
	// xmllint): a keyref resolves against the key table built for its own host
	// occurrence, so two sibling occurrences of a repeating host never leak key
	// spaces into each other.
	var lastErr error

	// keyTables holds this occurrence's evaluated key/unique tables, indexed by
	// the constraint's full QName identity, for resolving same-occurrence keyrefs.
	keyTables := make(map[schemaQName]*idcTable)
	// keyRefs collects this occurrence's keyrefs to resolve after every key/unique
	// on the same occurrence has been evaluated (a keyref may be declared before
	// the key it refers to in document order).
	var keyRefs []pendingKeyRef

	for _, idc := range edecl.IDCs {
		// Use the schema's namespace context for XPath evaluation.
		ev := xpath.NewEvaluator(xpath.EvalBorrowing).Namespaces(idc.Namespaces).XPath10Compat().DocOrderCache(vc.idcDocOrder)

		table, err := vc.evaluateIDC(ctx, ev, elem, edecl, idc)
		if err != nil {
			// A selector/field XPath that fails to compile or evaluate must NOT be
			// swallowed: doing so silently disables the constraint and lets an
			// otherwise-invalid document validate. Report it as a validity error.
			// (Malformed XPaths are also rejected at schema compile time, so this
			// path normally fires only on a genuine evaluation failure.)
			msg := fmt.Sprintf("Failed to evaluate identity-constraint '%s': %s", idc.Name, err)
			vc.reportValidityError(ctx, vc.filename, elem.Line(), elemDisplayName(elem), msg)

			lastErr = err

			continue
		}

		// A key with an absent field was already reported during
		// evaluation; surface it as a validation failure.
		if table.keyMissing {
			lastErr = errors.New("missing key field")
		}

		// A field that selected more than one node was already reported during
		// evaluation; surface it as a validation failure.
		if table.fieldError {
			lastErr = errors.New("field evaluates to more than one node")
		}

		// A field that selected a node with a non-simple type was already
		// reported during evaluation; surface it as a validation failure.
		if table.fieldType {
			lastErr = errors.New("field evaluates to a node whose type is not simple")
		}

		if idc.Kind == idcKeyRef {
			// Defer keyref resolution until every key/unique on this occurrence is
			// evaluated, so a keyref declared before its key (document order) still
			// resolves.
			keyRefs = append(keyRefs, pendingKeyRef{idc: idc, table: table})
			continue
		}

		// Register the key/unique key-sequences under the constraint's full QName
		// identity, scoped to THIS occurrence, for same-occurrence keyref
		// resolution.
		keyTables[idc.QName] = table

		// Check unique/key uniqueness immediately.
		if err := vc.checkUniqueness(ctx, table, idc); err != nil {
			lastErr = err
		}
	}

	// Resolve this occurrence's keyrefs against the key/unique tables in scope for
	// this host occurrence. A keyref whose referenced constraint is declared on the
	// host itself resolves against the host's own table only. Otherwise, per XSD
	// identity-constraint scope, a key/unique table declared on a DESCENDANT
	// element propagates UP to the keyref's host node, so the referenced
	// key-sequences are those of every descendant occurrence in the host's OWN
	// SUBTREE (subtreeKeyScope). This keeps the scope tight: a key on a SIBLING (or
	// on a different occurrence of a repeating host) is OUTSIDE this subtree and so
	// does NOT satisfy the keyref — matching xmllint, which rejects those — while a
	// key on a child element (bug322411) correctly does.
	for _, pending := range keyRefs {
		var refs refKeySet
		if refTable := keyTables[pending.idc.ReferQName]; refTable != nil {
			refs = newTableKeySet(refTable)
		} else {
			idx, span := vc.subtreeKeyScope(ctx, elem, pending.idc.ReferQName)
			refs = scopedKeySet{idx: idx, span: span}
		}

		if err := vc.checkKeyRef(ctx, pending.table, refs, pending.idc); err != nil {
			lastErr = err
		}
	}

	return lastErr
}

// refKeySet answers whether a formatKeySequence key is among the key-sequences
// a keyref resolves against.
type refKeySet interface {
	has(key string) bool
}

// tableKeySet is the refKeySet of a key/unique table declared on the keyref's
// host itself.
type tableKeySet map[string]struct{}

// newTableKeySet builds the membership set of table's value-space canonical
// key-sequences.
func newTableKeySet(table *idcTable) tableKeySet {
	set := make(tableKeySet, len(table.keys))
	for _, entry := range table.keys {
		set[formatKeySequence(entry.canon)] = struct{}{}
	}

	return set
}

func (s tableKeySet) has(key string) bool {
	_, ok := s[key]
	return ok
}

// scopedKeySet is the refKeySet of a keyref host that does not declare the
// referenced constraint: the key-sequences of every descendant occurrence of
// that constraint strictly inside the host's subtree.
type scopedKeySet struct {
	idx  *subtreeKeyIndex
	span hostSpan
}

// has reports whether some descendant occurrence inside span produced key.
// Positions strictly greater than span.pre exclude the host itself, so only
// descendants count.
func (s scopedKeySet) has(key string) bool {
	positions := s.idx.byKey[key]
	i, _ := slices.BinarySearch(positions, s.span.pre+1)

	return i < len(positions) && positions[i] <= s.span.end
}

// subtreeKeyIndex indexes every gathered key-sequence of one key/unique QName
// by the DFS position of the descendant occurrence that produced it, so a
// keyref host resolves a key-sequence by an interval test over its own
// subtree's positions instead of re-walking the subtree and copying every
// descendant table. One index per referenced QName lives on the per-run
// validationContext (vc.idcSubtreeIndex).
//
// Positions are handed out in DFS order from a counter that only grows, so
// every byKey list is ascending even when a later DFS indexes another subtree.
// A keyref host's subtree occupies the interval (pre, end] of the DFS that
// visited it; the pass-2 walk is pre-order, so the outermost host of a nested
// chain indexes its whole subtree once and every nested host inside it reuses
// the span recorded for it.
//
// Every key/unique occurrence contributes all of its key-sequences, in the same
// set today's descendant gathering sees: no conflict dropping between children
// and no own-entry precedence, so a key-sequence present in two children still
// satisfies the keyref.
type subtreeKeyIndex struct {
	referQN schemaQName
	next    int                       // DFS position counter, monotonic across builds
	byKey   map[string][]int          // formatKeySequence(canon) → ascending DFS positions
	hosts   map[*xdm.Element]hostSpan // keyref host → its (pre, end] interval
}

// hostSpan is the DFS interval of a keyref host's subtree: pre is the host's
// own position and end the last position of its descendants, so its strict
// descendants occupy (pre, end].
type hostSpan struct {
	pre int
	end int
}

// subtreeKeyScope returns the index for referQN and the span of host within
// it, indexing host's subtree first when no earlier DFS recorded host. The
// host's own key/unique tables are NOT gathered: the caller resolves against
// them directly when host declares referQN, and a host's own entries fall
// outside its (pre, end] interval anyway.
func (vc *validationContext) subtreeKeyScope(ctx context.Context, host *xdm.Element, referQN schemaQName) (*subtreeKeyIndex, hostSpan) {
	idx := vc.idcSubtreeIndex[referQN]
	if idx == nil {
		idx = &subtreeKeyIndex{
			referQN: referQN,
			byKey:   make(map[string][]int),
			hosts:   make(map[*xdm.Element]hostSpan),
		}
		if vc.idcSubtreeIndex == nil {
			vc.idcSubtreeIndex = make(map[schemaQName]*subtreeKeyIndex)
		}

		vc.idcSubtreeIndex[referQN] = idx
	}

	if span, ok := idx.hosts[host]; ok {
		return idx, span
	}

	pre := idx.next
	idx.next++
	vc.indexSubtreeChildren(ctx, idx, host)
	span := hostSpan{pre: pre, end: idx.next - 1}
	idx.hosts[host] = span

	return idx, span
}

// indexSubtreeChildren indexes every element child of parent, in document
// order and with the elements of an entity reference child's expansion
// spliced in, with indexSubtreeKeys.
func (vc *validationContext) indexSubtreeChildren(ctx context.Context, idx *subtreeKeyIndex, parent *xdm.Element) {
	for child := range xdm.Children(parent) {
		if child.Type() == xdm.ElementNode {
			ce, ok := xdm.AsNode[*xdm.Element](child)
			if !ok {
				continue
			}

			vc.indexSubtreeKeys(ctx, idx, ce)
		}
	}
}

// indexSubtreeKeys assigns elem the next DFS position, records the
// key-sequences of every key/unique of idx.referQN declared on elem at that
// position, recurses into elem's children, and records elem's span when elem
// hosts a keyref referring to idx.referQN.
//
// Each occurrence's table comes from gatherIDCTable, memoized and evaluated
// with diagnostics suppressed; elem's own pass-2 visit reports its errors.
func (vc *validationContext) indexSubtreeKeys(ctx context.Context, idx *subtreeKeyIndex, elem *xdm.Element) {
	pre := idx.next
	idx.next++

	isHost := false

	if decl := vc.idcHostDecl(elem); decl != nil {
		for _, idc := range decl.IDCs {
			if idc.Kind == idcKeyRef {
				if idc.ReferQName == idx.referQN {
					isHost = true
				}

				continue
			}

			if idc.QName != idx.referQN {
				continue
			}

			table := vc.gatherIDCTable(ctx, elem, decl, idc)
			if table == nil {
				continue
			}

			for _, entry := range table.keys {
				key := formatKeySequence(entry.canon)
				positions := idx.byKey[key]
				// A key-sequence repeated within one occurrence needs one position.
				if n := len(positions); n > 0 && positions[n-1] == pre {
					continue
				}

				idx.byKey[key] = append(positions, pre)
			}
		}
	}

	vc.indexSubtreeChildren(ctx, idx, elem)

	if isHost {
		idx.hosts[elem] = hostSpan{pre: pre, end: idx.next - 1}
	}
}

// idcOccurrenceKey identifies one evaluation of one identity-constraint
// declaration on one element OCCURRENCE (not declaration): two occurrences of
// the same xs:key/xs:unique declaration (e.g. two repeated "items" elements)
// hold different values, so the memo must key on the element pointer, never
// the declaration alone.
type idcOccurrenceKey struct {
	elem *xdm.Element
	idc  *idConstraint
}

// gatherIDCTable evaluates a descendant key/unique constraint for use by
// indexSubtreeKeys's ancestor keyref gathering, memoizing the result per
// idcOccurrenceKey on vc.idcGathered so a descendant occurrence that more than
// one index build visits is evaluated at most once per run. Returns nil
// when evaluation fails (cached as nil, distinguished from "not yet gathered"
// by the two-value map read).
//
// Suppress diagnostics during gathering: this descendant constraint is ALSO
// evaluated by its own pass-2 walk, which is the canonical place any cvc
// field/key-missing error is reported. Without suppression those would be
// double-reported. We only need the key-sequence VALUES here.
func (vc *validationContext) gatherIDCTable(ctx context.Context, ce *xdm.Element, decl *elementDeclaration, idc *idConstraint) *idcTable {
	key := idcOccurrenceKey{elem: ce, idc: idc}
	if cached, ok := vc.idcGathered[key]; ok {
		return cached
	}

	ev := xpath.NewEvaluator(xpath.EvalBorrowing).Namespaces(idc.Namespaces).XPath10Compat().DocOrderCache(vc.idcDocOrder)
	vc.suppressDepth++
	table, err := vc.evaluateIDC(ctx, ev, ce, decl, idc)
	vc.suppressDepth--

	if err != nil {
		table = nil
	}

	if vc.idcGathered == nil {
		vc.idcGathered = make(map[idcOccurrenceKey]*idcTable)
	}

	vc.idcGathered[key] = table

	return table
}

// idcHostDecl returns the declaration whose identity constraints apply to an
// element instance. It uses the declaration recorded during pass-1 for ANY
// non-ref local match — including one that carries zero IDCs — because a local
// element that merely shadows a same-named global declaration must NOT inherit
// the global's identity constraints. It falls back to the GLOBAL lookup only
// when no declaration was recorded or the recorded one is a ref (a
// `<xs:element ref="g"/>` correctly resolves to global g and its IDCs). This
// mirrors the selection logic in the pass-2 walk so subtree key-table gathering
// sees the same constraints pass-2 evaluates per element.
func (vc *validationContext) idcHostDecl(elem *xdm.Element) *elementDeclaration {
	decl := vc.actualElemDecl[elem]
	if decl != nil && !decl.IsRef {
		return decl
	}

	return lookupElemDecl(elem, vc.schema)
}

// evaluateIDC evaluates the selector and field XPaths for a single IDC.
func (vc *validationContext) evaluateIDC(ctx context.Context, ev xpath.Evaluator, elem *xdm.Element, edecl *elementDeclaration, idc *idConstraint) (*idcTable, error) {
	// Evaluate selector XPath using pre-compiled expression when available. The
	// selector's resolved @xpathDefaultNamespace (XSD 1.1) governs unprefixed
	// element name tests; attributes are never affected.
	selEv := ev.Namespaces(idcNamespaces(idc.Namespaces, idc.SelectorDefaultNS))

	var (
		selectorResult *xpath.Result
		err            error
	)
	if idc.SelectorExpr != nil {
		selectorResult, err = selEv.Evaluate(ctx, idc.SelectorExpr, elem)
	} else {
		compiled, compErr := compileIDCExpression(idc.Selector)
		if compErr != nil {
			return nil, fmt.Errorf("xsd: IDC selector XPath failed: %w", compErr)
		}

		selectorResult, err = selEv.Evaluate(ctx, compiled, elem)
	}

	if err != nil {
		return nil, fmt.Errorf("xsd: IDC selector XPath failed: %w", err)
	}

	if !selectorResult.IsNodeSet() {
		return nil, errors.New("selector did not return a node-set")
	}

	nodes, err := selectorResult.Nodes()
	if err != nil {
		return nil, fmt.Errorf("xsd: IDC selector XPath failed: %w", err)
	}

	table := &idcTable{idc: idc}

	for _, node := range nodes {
		// In XSD 1.1 skipped subtrees have no assessed values for a constraint.
		if _, skip := vc.skipContentNodes[node]; skip {
			continue
		}

		entry, qualified, err := vc.evaluateIDCEntry(ctx, ev, elem, edecl, table, node)
		if err != nil {
			return nil, err
		}

		if qualified {
			table.keys = append(table.keys, entry)
		}
	}

	return table, nil
}

func (vc *validationContext) evaluateIDCEntry(ctx context.Context, ev xpath.Evaluator, elem *xdm.Element, edecl *elementDeclaration, table *idcTable, node xdm.Node) (idcEntry, bool, error) {
	entry := idcEntry{node: node}
	if e, ok := node.(*xdm.Element); ok {
		entry.elem = e
	}

	idc := table.idc
	allPresent := true

	for i, fieldXPath := range idc.Fields {
		result, err := evaluateIDCField(ctx, ev, idc, node, i, fieldXPath)
		if err != nil {
			return idcEntry{}, false, err
		}

		field, err := vc.readIDCFieldResult(result)
		if err != nil {
			return idcEntry{}, false, fmt.Errorf("xsd: IDC field XPath %q failed to evaluate: %w", idcDiagnosticExcerpt(fieldXPath), err)
		}

		switch field.kind {
		case idcFieldWrongType, idcFieldMultiple:
			vc.reportIDCFieldViolation(ctx, entry.elem, table, fieldXPath, field.kind)

			return idcEntry{}, false, nil
		case idcFieldMissing:
			allPresent = false
		}

		entry.values = append(entry.values, field.value)
		fieldTD := vc.resolveFieldType(field.node, elem, edecl, vc.schema)
		entry.canon = append(entry.canon, vc.canonicalFieldKey(ctx, field.value, field.node, fieldTD))
	}

	if !allPresent && idc.Kind == idcKey && entry.elem != nil {
		table.keyMissing = true
		idcName := idcDisplayName(idc, vc.schema)
		msg := fmt.Sprintf("Not all fields of key identity-constraint '%s' evaluate to a node.", idcName)
		vc.reportValidityError(ctx, vc.filename, entry.elem.Line(), elemDisplayName(entry.elem), msg)
	}

	return entry, allPresent, nil
}

func evaluateIDCField(ctx context.Context, ev xpath.Evaluator, idc *idConstraint, node xdm.Node, index int, source string) (*xpath.Result, error) {
	if index < len(idc.FieldDefaultNS) {
		ev = ev.Namespaces(idcNamespaces(idc.Namespaces, idc.FieldDefaultNS[index]))
	}

	var expression *xpath.Expression
	if index < len(idc.FieldExprs) {
		expression = idc.FieldExprs[index]
	}

	if expression == nil {
		compiled, err := compileIDCExpression(source)
		if err != nil {
			return nil, fmt.Errorf("xsd: IDC field XPath %q failed to compile: %w", idcDiagnosticExcerpt(source), err)
		}

		expression = compiled
	}

	result, err := ev.Evaluate(ctx, expression, node)
	if err != nil {
		return nil, fmt.Errorf("xsd: IDC field XPath %q failed to evaluate: %w", idcDiagnosticExcerpt(source), err)
	}

	return result, nil
}

type idcFieldResultKind uint8

const (
	idcFieldValue idcFieldResultKind = iota
	idcFieldMissing
	idcFieldWrongType
	idcFieldMultiple
)

type idcFieldResult struct {
	kind  idcFieldResultKind
	value string
	node  xdm.Node
}

func (vc *validationContext) readIDCFieldResult(result *xpath.Result) (idcFieldResult, error) {
	if !result.IsNodeSet() {
		if str, ok := result.IsString(); ok {
			return idcFieldResult{kind: idcFieldValue, value: str}, nil
		}

		number, _ := result.IsNumber()

		return idcFieldResult{kind: idcFieldValue, value: fmt.Sprintf("%v", number)}, nil
	}

	nodes, err := result.Nodes()
	if err != nil {
		return idcFieldResult{}, err
	}

	var governed xdm.Node

	governedCount := 0
	// A type violation takes priority over cardinality, including when it
	// occurs after two governed nodes. Skipped nodes contribute no value.
	for _, node := range nodes {
		switch vc.classifyFieldNode(node) {
		case fieldSkipped:
		case fieldViolation:
			return idcFieldResult{kind: idcFieldWrongType}, nil
		default:
			governedCount++

			if governed == nil {
				governed = node
			}
		}
	}

	switch governedCount {
	case 0:
		return idcFieldResult{kind: idcFieldMissing}, nil
	case 1:
		return idcFieldResult{kind: idcFieldValue, value: nodeStringValue(governed), node: governed}, nil
	default:
		return idcFieldResult{kind: idcFieldMultiple}, nil
	}
}

func (vc *validationContext) reportIDCFieldViolation(ctx context.Context, elem *xdm.Element, table *idcTable, fieldXPath string, kind idcFieldResultKind) {
	reason := "a node-set with more than one member"

	if kind == idcFieldWrongType {
		table.fieldType = true
		reason = "a node whose type is not simple"
	} else {
		table.fieldError = true
	}

	if elem != nil {
		idc := table.idc
		msg := fmt.Sprintf("The XPath '%s' of a field of %s identity-constraint '%s' evaluates to %s.",
			idcDiagnosticExcerpt(fieldXPath), idcKindName(idc.Kind), idcDisplayName(idc, vc.schema), reason)
		vc.reportValidityError(ctx, vc.filename, elem.Line(), elemDisplayName(elem), msg)
	}
}

// nodeStringValue returns the string value of a node (text content for elements, value for attributes).
func nodeStringValue(n xdm.Node) string {
	switch v := n.(type) {
	case *xdm.Element:
		return xdm.DirectCharacterData(v)
	case *xdm.Attribute:
		return v.Value()
	default:
		return xdm.DirectCharacterData(n)
	}
}

// checkUniqueness checks that all key-sequences in the table are unique.
func (vc *validationContext) checkUniqueness(ctx context.Context, table *idcTable, idc *idConstraint) error {
	seen := make(map[string]struct{})

	var lastErr error

	for _, entry := range table.keys {
		key := formatKeySequence(entry.canon)
		if _, dup := seen[key]; dup {
			elemName := entryDisplayName(entry)
			idcName := idcDisplayName(idc, vc.schema)

			msg := fmt.Sprintf("Duplicate key-sequence %s in unique identity-constraint '%s'.",
				formatKeyDisplay(entry.values), idcName)
			if entry.elem != nil {
				vc.reportValidityError(ctx, vc.filename, entry.elem.Line(), elemName, msg)
			}

			lastErr = errors.New("duplicate key-sequence")
		}

		seen[key] = struct{}{}
	}

	return lastErr
}

// checkKeyRef checks that every key-sequence in the keyref table is among the
// referenced key-sequences refs (value-space canonical).
func (vc *validationContext) checkKeyRef(ctx context.Context, keyrefTable *idcTable, refs refKeySet, idc *idConstraint) error {
	var lastErr error

	for _, entry := range keyrefTable.keys {
		key := formatKeySequence(entry.canon)
		if !refs.has(key) {
			elemName := entryDisplayName(entry)
			idcName := idcDisplayName(idc, vc.schema)

			msg := fmt.Sprintf("No match found for key-sequence %s of keyref '%s'.",
				formatKeyDisplay(entry.values), idcName)
			if entry.elem != nil {
				vc.reportValidityError(ctx, vc.filename, entry.elem.Line(), elemName, msg)
			}

			lastErr = errors.New("keyref not found")
		}
	}

	return lastErr
}

// canonicalFieldKey maps a raw IDC field value to a value-space canonical key
// using the field's resolved *TypeDef and the field node's namespace context.
// A nil typeDef (unresolved type) falls back to the raw value, preserving the
// previous lexical-only behavior for that field.
//
// Unlike a flat builtin-base-local reduction, this honours the full type:
//   - QName/NOTATION fields resolve the lexical prefix against the field node's
//     in-scope namespaces to a {uri, local} key, so "p:a" and "q:a" bound to the
//     same URI compare equal (and to different URIs compare distinct).
//   - list fields canonicalize each whitespace-separated item in the item type's
//     value space, so "5 6" and "+5 06" compare equal for itemType="xs:integer".
//   - union fields resolve the active member (first member the value validates
//     against, per validateUnionValue) and canonicalize in that member's value
//     space, so a value whose active member is xs:string stays lexically distinct.
func (vc *validationContext) canonicalFieldKey(ctx context.Context, raw string, fieldNode xdm.Node, typeDef *typeDefinition) string {
	if typeDef == nil {
		return raw
	}

	return vc.canonicalValueKey(ctx, raw, fieldNode, typeDef)
}

// canonicalValueKey canonicalizes raw in the value space of td, dispatching on
// the type's variety (atomic / list / union). fieldNode supplies the namespace
// context needed to resolve QName/NOTATION prefixes; it may be nil, in which case
// only the field node's own bindings are unavailable and lexical-only fallback
// applies for QName-family types.
func (vc *validationContext) canonicalValueKey(ctx context.Context, raw string, fieldNode xdm.Node, td *typeDefinition) string {
	// Dispatch on the RESOLVED variety, walking restriction derivations: a
	// restriction whose base is an inline list/union keeps Variety==Atomic on the
	// derived TypeDef, so switching on td.Variety alone would mis-route it to the
	// atomic path and lose value-space canonicalization. resolveVariety (the same
	// helper validateValue uses) finds the effective variety through the base
	// chain, and resolveItemType / resolveUnionMembers resolve item/member types
	// through that same chain.
	switch resolveVariety(td) {
	case typeVarietyList:
		defer vc.scopeLegacyGMonth(td)()

		item := resolveItemType(td)
		if item == nil {
			return raw
		}

		return vc.canonicalListKey(ctx, raw, fieldNode, item)
	case typeVarietyUnion:
		defer vc.scopeLegacyGMonth(td)()

		// The active member of a union value is the first DIRECT member
		// (declaration order, descending nested unions only when the value
		// validates against the wrapper) the value actually VALIDATES against —
		// full lexical+facet+nested-union validation, mirroring validateUnionValue's
		// ordered active-member resolution — NOT the first member whose lexical
		// space alone accepts it. So a member whose facets reject the value is
		// skipped and the value falls through to the next member; a nested-union
		// member is validated AS-IS (its wrapper facets included), never pre-
		// flattened to a leaf that would drop those facets. Once the active member
		// is chosen, canonicalize the value in THAT member's space by recursing
		// through canonicalValueKey, so a list member canonicalizes item-by-item
		// and a nested-union member resolves its own active member. So
		// memberTypes="xs:string xs:integer" keeps "5" and "+5" distinct (both
		// active member xs:string), "xs:integer xs:string" collapses them, and
		// memberTypes="intList xs:string" (intList = xs:list itemType="xs:integer")
		// collapses "5 6" and "+5 06".
		if m := vc.unionActiveMember(ctx, raw, fieldNode, td); m != nil {
			return vc.canonicalValueKey(ctx, raw, fieldNode, m)
		}

		return raw
	default:
		if item := vc.builtinListItemType(td); item != nil {
			return vc.canonicalListKey(ctx, raw, fieldNode, item)
		}

		return vc.canonicalAtomicKey(raw, fieldNode, td)
	}
}

func (vc *validationContext) canonicalListKey(ctx context.Context, raw string, fieldNode xdm.Node, item *typeDefinition) string {
	fields := lexical.XSDFields(raw)
	// XSD 1.1 (cvc-identity-constraint / §3.11.4): an IDC field's actual value is a
	// SEQUENCE, so a one-item list is the SAME sequence as the atomic value of that
	// item — a singleton keyref list equals an atomic key (W3C saxonData Id id022).
	// Unwrap a single-item list to its item's atomic key so it collides with the
	// equal atomic value; a multi-item list keeps the length-tagged list key and
	// can never equal an atomic (or a differently-sized list). Version11-gated: XSD
	// 1.0 keeps the list wrapper for every list (byte-identical to origin).
	if vc.version == Version11 && len(fields) == 1 {
		return vc.canonicalValueKey(ctx, fields[0], fieldNode, item)
	}

	var b strings.Builder
	b.WriteString("list")
	b.WriteString(primitiveKeySeparator)
	b.WriteString(strconv.Itoa(len(fields)))

	for _, f := range fields {
		key := vc.canonicalValueKey(ctx, f, fieldNode, item)

		b.WriteString(primitiveKeySeparator)
		b.WriteString(strconv.Itoa(len(key)))
		b.WriteByte(':')
		b.WriteString(key)
	}

	return b.String()
}

func (vc *validationContext) builtinListItemType(td *typeDefinition) *typeDefinition {
	local := builtinListItem(builtinBaseLocal(td))
	if local == "" {
		return nil
	}

	if vc.schema != nil {
		if item := vc.schema.types[schemaQName{NS: lexicon.NamespaceXSD, Local: local}]; item != nil {
			return item
		}
	}

	return &typeDefinition{Name: schemaQName{NS: lexicon.NamespaceXSD, Local: local}, ContentType: contentTypeSimple}
}

// primitiveKeySeparator separates the PRIMITIVE-type tag from the canonical value
// in an atomic IDC key. It is a control character absent from every primitive
// local name (all NCNames) and from formatKeySequence's field separator (\x00), so
// primitiveTag + separator + canonicalValue splits unambiguously: two atomic keys
// are equal iff they share the same primitive AND the same canonical value.
const primitiveKeySeparator = "\x01"

// canonicalAtomicKey canonicalizes raw for an atomic type td, tagged with the
// value's XSD PRIMITIVE datatype so cross-primitive values that share a lexical/
// canonical form do NOT collide. cvc-identity-constraint value equality is "same
// value in the same primitive datatype", so a boolean `1`, an xs:decimal `1`, an
// xs:float `1` and an xs:string `1` are four distinct keys. The tag is the
// PRIMITIVE base (atomicPrimitiveLocal), not the exact derived type, so two types
// sharing a primitive still compare by value — an xs:int `1` and an xs:integer `1`
// both tag `decimal` and collide, matching the spec.
//
// The value is first whitespace-processed per td's effective whiteSpace facet
// (resolveWhiteSpace — the same helper the validator uses), so a restriction of
// xs:string with whiteSpace="collapse" makes "a b" and "a  b" collide. QName/
// NOTATION then resolve the prefix against fieldNode's in-scope namespaces to a
// Clark-name key; everything else delegates to lexical.CanonicalKey on the builtin
// base local, which returns a value-space canonical form for value-comparable
// types and the whitespace-processed lexical value for lexical-only ones (xs:string
// family, anyURI, …). An unresolvable type or QName falls back to the raw value
// (untagged — it can only collide with other equally-unresolvable raw values).
func (vc *validationContext) canonicalAtomicKey(raw string, fieldNode xdm.Node, td *typeDefinition) string {
	builtinLocal := builtinBaseLocal(td)
	if builtinLocal == "" {
		return raw
	}

	primitive := atomicPrimitiveLocal(builtinLocal)
	normalized := lexical.NormalizeWhiteSpace(raw, resolveWhiteSpace(td))

	if builtinLocal == lexicon.TypeQName || builtinLocal == lexicon.TypeNotation {
		ns := fieldNodeNSContext(fieldNode)
		// normalized is already whitespace-processed by normalizeWhiteSpace above
		// (QName/NOTATION have whiteSpace="collapse", so leading/trailing XSD
		// whitespace is gone). Resolve it directly, re-trimming with no
		// strings.TrimSpace, which strips Unicode whitespace (e.g. NBSP) that is
		// NOT XSD whitespace and would corrupt the canonical key — producing false
		// duplicate/keyref diagnostics for QName values containing such characters.
		//
		// resolveNotationOrQNameValue applies the unprefixed-NOTATION
		// default-namespace resolution (ns[""]) so two NOTATION values whose
		// canonical names agree — a prefixed p:jpeg and an unprefixed jpeg under a
		// default namespace urn:p — collide on the same key and an xs:unique/xs:key
		// duplicate is caught, consistent with the facet comparison paths. xs:QName
		// keeps the no-default value-space rule (the helper's TypeNotation gate
		// leaves the QName branch on resolveLexicalQName). xs:QName and xs:NOTATION
		// are DISTINCT primitives, so the tag keeps their same-Clark-name values apart.
		qn, err := resolveNotationOrQNameValue(normalized, builtinLocal, ns)
		if err != nil {
			return raw
		}

		return primitive + primitiveKeySeparator + xdm.ClarkName(qn.NS, qn.Local)
	}

	if current, ok := xsd10LegacyGMonthCurrentLexicalForType(normalized, builtinLocal, td, vc.allowXSD10LegacyGMonthInstance, vc.version); ok {
		normalized = current
	}

	key, _ := lexical.CanonicalKey(normalized, builtinLocal)

	return primitive + primitiveKeySeparator + key
}

// unionActiveMember resolves the active member type of a union value: the first
// DIRECT member (declaration order) the value fully VALIDATES against — matching
// validateUnionValue's active-member semantics. Members are NOT pre-flattened:
// each direct member (resolved through the base chain via resolveUnionMembers) is
// validated AS-IS via the validator's full path (typeAcceptsValue → validateValue:
// lexical space AND the member's own facets AND, for a nested-union member, that
// union's wrapper facets and its own member resolution). So a nested-union member
// whose wrapper restriction rejects the value by FACET is correctly skipped — a
// pre-flattened leaf would lose that wrapper facet and falsely accept the value.
// A member that is itself a list or union is returned as-is; the caller then
// canonicalizes it by recursing through canonicalValueKey, so list/union members
// are handled in their own value space, and never as opaque atoms.
//
// fieldNode supplies the namespace context threaded into member validation so a
// QName/NOTATION member with a QName-valued facet (e.g. an enumeration of
// prefixed names) resolves its prefixes against the field node's in-scope
// namespaces. Returns nil when no member accepts raw (the caller then falls back
// to the raw value).
func (vc *validationContext) unionActiveMember(ctx context.Context, raw string, fieldNode xdm.Node, td *typeDefinition) *typeDefinition {
	for _, m := range resolveUnionMembers(td) {
		if m == nil {
			continue
		}

		if vc.typeAcceptsValue(ctx, m, raw, fieldNode) {
			return m
		}
	}

	return nil
}

// typeAcceptsValue reports whether a value is valid against a simple type using
// the validator's full validation path (lexical space, facets, list/union
// varieties), suppressing all diagnostics. It mirrors what validateValue does in
// the content validator, so IDC active-member selection cannot diverge from
// validation. fieldNode's in-scope namespaces are passed as the value's namespace
// context so QName/NOTATION facets (e.g. enumerations of prefixed names) resolve
// against the same bindings the instance value uses.
func (vc *validationContext) typeAcceptsValue(ctx context.Context, td *typeDefinition, raw string, fieldNode xdm.Node) bool {
	// Thread the live validation's VERSION and SCHEMA into the diagnostic-
	// suppressing throwaway context so IDC union active-member selection resolves
	// exactly as the main content validator did: a 1.1-only lexical form (e.g.
	// "+INF" for xs:float/xs:double, year "0000", xs:dateTimeStamp) is accepted as
	// its member under Version11 and rejected under Version10, and a schema-aware
	// cast in a member's facet/assertion (castable as t:T) resolves against the
	// real schema. Mirrors the compile-time throwaway contexts that reach
	// validateValue (built with schema: c.schema).
	tvc := &validationContext{
		errorHandler:                   discardDiagnostics{},
		suppressDepth:                  1,
		version:                        vc.version,
		schema:                         vc.schema,
		allowXSD10LegacyGMonthInstance: vc.allowXSD10LegacyGMonthInstance,
	}

	return validateValue(ctx, raw, fieldNodeNSContext(fieldNode), td, "", "", 0, tvc) == nil
}

// fieldNodeNSContext returns the in-scope namespace bindings visible at an IDC
// field node, used to resolve lexical QName/NOTATION prefixes. For an attribute
// node it uses the owning element's context.
func fieldNodeNSContext(n xdm.Node) map[string]string {
	switch v := n.(type) {
	case *xdm.Element:
		return xdm.LexicalNamespaceBindings(v)
	case *xdm.Attribute:
		if owner, ok := v.Parent().(*xdm.Element); ok {
			return xdm.LexicalNamespaceBindings(owner)
		}
	}

	return map[string]string{}
}

// fieldNodeClass classifies an identity-constraint <xs:field> result node per
// cvc-identity-constraint.3 / XSD 1.1 §3.11.4.
type fieldNodeClass int

const (
	// fieldGoverned: the node was genuinely SCHEMA-ASSESSED with a simple (or
	// simple-content) type — it contributes its typed value to the key sequence.
	fieldGoverned fieldNodeClass = iota
	// fieldSkipped: the node contributes NO value; it drops out of the qualified
	// node-set. In XSD 1.1 this covers EVERY unassessed field node — a
	// processContents="skip" wildcard-matched element, an attribute admitted only
	// by a skip/lax-without-global wildcard or whose ancestor element is skipped,
	// and any node whose type could not be assessed.
	fieldSkipped
	// fieldViolation: cvc-identity-constraint.3 is violated — a genuinely-assessed
	// COMPLEX element (element-only/mixed/empty content), or, in XSD 1.0 (which has
	// no skipped-node relaxation), any unassessed/unresolved node.
	fieldViolation
)

// classifyFieldNode classifies a single IDC field-result node. The determination
// is based ONLY on GENUINE ASSESSMENT records — assessedElemType for elements and
// assessedAttrs for attributes, both written exclusively at real pass-1 assessment
// sites — never on the canonicalization-only actualElemType map or a schema-
// declaration fallback. So a skip-content element, an attribute whose ancestor is
// skipped or that was admitted only by a skip/lax-without-global wildcard, and any
// node with no PSVI type are all UNASSESSED and classified version-aware
// (unassessedFieldClass); a wildcard-admitted UNTYPED global attribute
// (xs:anySimpleType) and an untyped declared attribute use ARE assessed and stay
// GOVERNED.
func (vc *validationContext) classifyFieldNode(n xdm.Node) fieldNodeClass {
	switch v := n.(type) {
	case *xdm.Attribute:
		// XSD 1.1 §3.2.4 gives the four xsi attributes built-in
		// declarations even without a corresponding attribute use.
		// A skipped subtree has no assessed owner.
		if vc.version == Version11 && v.URI() == InstanceNamespace && isKnownXsiProcessorAttr(v.LocalName()) {
			owner, _ := v.Parent().(*xdm.Element)
			if vc.assessedElemType[owner] != nil {
				return fieldGoverned
			}
		}

		if _, ok := vc.assessedAttrs[v]; ok {
			// Every assessed attribute has a SIMPLE type (an untyped use is
			// xs:anySimpleType); an attribute can never be complex-typed.
			return fieldGoverned
		}

		return vc.unassessedFieldClass()
	case *xdm.Element:
		td, ok := vc.assessedElemType[v]
		if !ok {
			return vc.unassessedFieldClass()
		}
		// A simple type definition, or a complex type with SIMPLE content.
		if !td.IsComplex || td.ContentType == contentTypeSimple {
			return fieldGoverned
		}

		return fieldViolation
	default:
		return fieldGoverned
	}
}

// unassessedFieldClass classifies a field node carrying no genuine assessment
// record. XSD 1.1 §3.11.4 treats it as skipped (no value); XSD 1.0 has no such
// relaxation, so an unassessed/unresolved node is a cvc-identity-constraint.3
// violation.
func (vc *validationContext) unassessedFieldClass() fieldNodeClass {
	if vc.version == Version11 {
		return fieldSkipped
	}

	return fieldViolation
}

// resolveFieldType resolves the *TypeDef of an IDC field node. host/hostDecl are
// the element the constraint is declared on, used to descend the schema content
// model down to the field node. Returns nil when the type cannot be determined,
// in which case the caller falls back to raw-string comparison for that field.
func (vc *validationContext) resolveFieldType(n xdm.Node, host *xdm.Element, hostDecl *elementDeclaration, schema *Schema) *typeDefinition {
	switch v := n.(type) {
	case *xdm.Element:
		return vc.resolveElemType(v, host, hostDecl, schema)
	case *xdm.Attribute:
		return vc.resolveAttrType(v, host, hostDecl, schema)
	default:
		return nil
	}
}

// resolveAttrType resolves the *TypeDef of an attribute's declared type,
// preferring the owning element's complex-type attribute uses and falling back
// to a matching global attribute declaration.
func (vc *validationContext) resolveAttrType(attr *xdm.Attribute, host *xdm.Element, hostDecl *elementDeclaration, schema *Schema) *typeDefinition {
	aqn := schemaQName{Local: attr.LocalName(), NS: attr.URI()}

	if vc.version == Version11 && aqn.NS == InstanceNamespace {
		if name, ok := xsiProcessorAttrBuiltinType(aqn.Local); ok {
			td, _ := schema.typeDeclaration(name.Local, name.NS)
			return td
		}

		if aqn.Local == attrSchemaLocation {
			item, _ := schema.typeDeclaration(lexicon.TypeAnyURI, lexicon.NamespaceXSD)
			return &typeDefinition{Variety: typeVarietyList, ItemType: item}
		}
	}

	if owner, ok := attr.Parent().(*xdm.Element); ok {
		if td := vc.resolveElemType(owner, host, hostDecl, schema); td != nil {
			if at := attrUseType(td, aqn, schema); at != nil {
				return at
			}
		}
	}

	if ga, ok := schema.globalAttrs[aqn]; ok {
		if td := attrUseTypeDef(ga, schema); td != nil {
			return td
		}
	}

	return nil
}

// resolveElemType resolves the schema type of an instance element. It first
// consults the actual-type map recorded during pass-1 content validation (which
// already accounts for any xsi:type override). Failing that, it descends the
// host element's content model along the element's ancestor chain. The element
// must be a descendant of host (true for IDC selector/field results). Falls back
// to a global element declaration lookup.
func (vc *validationContext) resolveElemType(target, host *xdm.Element, hostDecl *elementDeclaration, schema *Schema) *typeDefinition {
	if td := vc.actualElemType[target]; td != nil {
		return td
	}

	if target == host {
		if hostDecl != nil {
			return hostDecl.Type
		}

		return nil
	}

	// Build the ancestor chain from host's child down to target, tracking
	// whether the walk actually reaches host. If it doesn't (target is not in
	// host's subtree as far as the element ancestry shows), descending host's
	// content model would match unrelated names and yield a wrong type, so fall
	// back to the global element declaration instead.
	var chain []*xdm.Element

	reached := false

	for cur := target; cur != nil; {
		if cur == host {
			reached = true
			break
		}

		chain = append(chain, cur)

		parent, ok := cur.Parent().(*xdm.Element)
		if !ok {
			break
		}

		cur = parent
	}

	if !reached {
		return resolveElemTypeFallback(target, schema)
	}

	td := hostType(host, hostDecl, schema)
	// Descend from host's type through each level (outermost ancestor last in chain).
	for _, node := range slices.Backward(chain) {
		if td == nil {
			break
		}

		qn := schemaQName{Local: node.LocalName(), NS: node.URI()}

		decl := childElemDecl(td, qn, schema)
		if decl == nil {
			return resolveElemTypeFallback(target, schema)
		}

		td = decl.Type
	}

	if td != nil {
		return td
	}

	return resolveElemTypeFallback(target, schema)
}

func resolveElemTypeFallback(target *xdm.Element, schema *Schema) *typeDefinition {
	decl := lookupElemDecl(target, schema)
	if decl == nil {
		return nil
	}

	return decl.Type
}

// hostType returns the type of the host element, preferring its declaration.
func hostType(host *xdm.Element, hostDecl *elementDeclaration, schema *Schema) *typeDefinition {
	if hostDecl != nil && hostDecl.Type != nil {
		return hostDecl.Type
	}

	decl := lookupElemDecl(host, schema)
	if decl == nil {
		return nil
	}

	return decl.Type
}

// childElemDecl finds a child element declaration matching qn within a type's
// content model (walking the base-type chain), resolving substitution-group
// members through global declarations as a fallback.
func childElemDecl(td *typeDefinition, qn schemaQName, schema *Schema) *elementDeclaration {
	for cur := range baseChain(td) {
		if decl := findElemDeclInGroup(cur.ContentModel, qn); decl != nil {
			return decl
		}
	}

	if decl, ok := schema.elementDeclaration(qn.Local, qn.NS); ok {
		return decl
	}

	return nil
}

// findElemDeclInGroup searches a model group recursively for an element
// declaration matching qn.
func findElemDeclInGroup(mg *modelGroup, qn schemaQName) *elementDeclaration {
	if mg == nil {
		return nil
	}

	for _, p := range mg.Particles {
		switch term := p.Term.(type) {
		case *elementDeclaration:
			if term.Name == qn {
				return term
			}
		case *modelGroup:
			if decl := findElemDeclInGroup(term, qn); decl != nil {
				return decl
			}
		}
	}

	return nil
}

// attrUseType walks a complex type's base chain to find the declared type of an
// attribute use matching the given QName.
func attrUseType(td *typeDefinition, aqn schemaQName, schema *Schema) *typeDefinition {
	for cur := range baseChain(td) {
		for _, au := range cur.Attributes {
			if au.Name != aqn {
				continue
			}

			return attrUseTypeDef(au, schema)
		}
	}

	return nil
}

// attrUseTypeDef resolves the effective simple type for an attribute use,
// mirroring validationContext.attrUseType: an inline anonymous <xs:simpleType>
// (au.Type) takes precedence over a named type reference (au.TypeName).
func attrUseTypeDef(au *attributeUse, schema *Schema) *typeDefinition {
	if au.Type != nil {
		return au.Type
	}

	if td, ok := schema.types[au.TypeName]; ok {
		return td
	}

	return nil
}

// attrUseEffectiveTypeDef resolves an attribute use's effective simple type,
// defaulting an ABSENT type to the registered xs:anySimpleType. Per XSD §3.2.2.1
// an attribute declaration with no <xs:simpleType> and no @type has {type
// definition} = xs:anySimpleType (the simple ur-type). Unlike attrUseTypeDef
// (which returns nil so the IDC canonical-key path can fall back to raw-string
// comparison), this never returns nil, so the restriction-derivation check treats
// an untyped derived attribute as the ur-type — a SUPERTYPE — and correctly
// rejects it as a WIDENING of a narrower base attribute type.
func attrUseEffectiveTypeDef(au *attributeUse, schema *Schema) *typeDefinition {
	if td := attrUseTypeDef(au, schema); td != nil {
		return td
	}

	return schema.types[schemaQName{Local: lexicon.TypeAnySimpleType, NS: lexicon.NamespaceXSD}]
}

// formatKeySequence creates a unique string key from a sequence of values (for map lookups).
func formatKeySequence(values []string) string {
	return strings.Join(values, "\x00")
}

// formatKeyDisplay formats key values for display in error messages: ['v1', 'v2'].
func formatKeyDisplay(values []string) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = "'" + v + "'"
	}

	return "[" + strings.Join(parts, ", ") + "]"
}

// entryDisplayName returns the display name of the element for an IDC entry.
func entryDisplayName(entry idcEntry) string {
	if entry.elem != nil {
		return elemDisplayName(entry.elem)
	}

	return ""
}

// idcKindName returns the XSD keyword for an IDC kind ("unique", "key",
// "keyref"), used in validity-error designations.
func idcKindName(kind idcKind) string {
	switch kind {
	case idcKey:
		return elemKey
	case idcKeyRef:
		return elemKeyRef
	default:
		return elemUnique
	}
}

// idcDisplayName returns the namespace-qualified display name of an IDC.
func idcDisplayName(idc *idConstraint, schema *Schema) string {
	if schema.targetNamespace != "" {
		return xdm.ClarkName(schema.targetNamespace, idc.Name)
	}

	return idc.Name
}
