// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package xdm

import (
	"cmp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

// StreamedNodeKey identifies a node across snapshots of a single input.
// Elements sort before their namespace and attribute nodes.
type StreamedNodeKey struct {
	element uint64
	entry   int
	prefix  string
}

const (
	streamedElementEntry   = -2
	streamedNamespaceEntry = -1
)

// StreamedNodeOrder returns the document-order key for a tracked element,
// namespace node or attribute.
func StreamedNodeOrder(node Node) (StreamedNodeKey, bool) {
	var key StreamedNodeKey

	switch n := node.(type) {
	case *Element:
		key.element = tree.RecordElementOrder(n.doc.native, n.raw)
		key.entry = streamedElementEntry
	case *Attribute:
		key.element = tree.RecordElementOrder(n.owner.doc.native, n.owner.raw)
		key.entry = n.attributeIndex
	case *NamespaceNodeWrapper:
		owner, ok := AsNode[*Element](n.Parent())
		if !ok {
			return key, false
		}

		key.element = tree.RecordElementOrder(owner.doc.native, owner.raw)
		key.entry = streamedNamespaceEntry
		key.prefix = n.Name()
	}

	return key, key.element != 0
}

// CompareStreamedNodeKeys orders keys from the same streamed input.
func CompareStreamedNodeKeys(a, b StreamedNodeKey) int {
	if a.element != b.element {
		return cmp.Compare(a.element, b.element)
	}

	if a.entry == streamedNamespaceEntry && b.entry == streamedNamespaceEntry {
		return compareNamespacePrefixes(a.prefix, b.prefix)
	}

	return cmp.Compare(a.entry, b.entry)
}

// Cached positions leave one virtual namespace slot after each real node.
// Stack capacity is a starting node count, not an admission limit. Unknown
// document registration and within-tree position retain separate sentinel roles.
const (
	docOrderPositionStride    = 2
	namespacePositionOffset   = 1
	initialDocOrderStackNodes = 256
	unknownDocumentOrder      = -1
	unknownNodePosition       = -1
)

// DocOrderCache caches document-order positions for nodes grouped by
// document root. Built lazily on first use and shared across an evaluation.
//
// A single DocOrderCache may be shared across concurrent Evaluate calls, so all
// access to its maps is guarded by mu.
//
// The cached positions describe the tree as it was when first indexed. Callers
// MUST call Reset after mutating any document this cache describes (inserting,
// removing, or moving nodes), otherwise order results may be stale. Subsequent
// lookups after Reset recompute order from the current tree.
type DocOrderCache struct {
	// mu guards document registration and cached node positions across evaluations.
	mu sync.Mutex
	// keys holds one entry per indexed node across every indexed document, so
	// a position lookup costs a single hash probe with no parent-chain walk.
	keys map[Node]sortKey
	// documents records the registration order of each indexed document root.
	// It is consulted when indexing a new document and when comparing two
	// nodes of which at least one is not indexed.
	documents map[Node]int
	// reserved holds the document roots that own a registration order in
	// documents but are not indexed yet (see ReserveDocument). The first
	// lookup that needs one of their positions indexes them.
	reserved map[Node]struct{}
}

// Reset clears all cached document-order state so the same cache value can be
// safely reused after the underlying document(s) are mutated. Subsequent
// lookups recompute order from the current tree.
//
// Callers MUST call Reset after mutating a document this cache describes, or
// order results may be stale.
func (c *DocOrderCache) Reset() {
	c.mu.Lock()

	c.keys = nil
	c.documents = nil
	c.reserved = nil
	c.mu.Unlock()
}

// Position returns the document-order position of a node, or -1 if unknown.
//
// Namespace nodes of an element are virtual (the namespace axis creates a
// fresh NamespaceNodeWrapper on each traversal) so they cannot be indexed
// during BuildFrom. They receive position parent_pos + 1, which is a dedicated slot between the
// parent element and its first attribute/child (indexWalk uses stride 2).
// Namespace prefixes break ties between same-parent namespace nodes in the
// comparisons and sorting paths. Namespace nodes
// of an element are deduplicated by NamespaceNodeKey in DeduplicateNodes/MergeNodeSets,
// so duplicates from different union branches are already eliminated.
func (c *DocOrderCache) Position(n Node) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.lookupSortKeyLocked(n).position
}

// ReserveDocument gives the document of n its registration order, as indexing
// it would, without indexing it. Reserving an already registered document is
// a no-op. A reserved document is indexed, under the reserved order, by the
// first lookup that needs a position in it. Registering the document at the
// same point where indexing would have registered it keeps the relative order
// of nodes from different documents unchanged.
func (c *DocOrderCache) ReserveDocument(n Node) {
	root := DocumentRoot(n)

	c.mu.Lock()
	defer c.mu.Unlock()

	c.reserveRootLocked(root)
}

// BuildFrom populates the cache by walking the tree rooted at root.
// No-op if that root is already indexed.
func (c *DocOrderCache) BuildFrom(root Node) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.buildFromLocked(DocumentRoot(root))
}

// Compare returns the relative document order of a and b.
// A negative result means a comes before b, a positive result means a comes
// after b, and zero means their indexed positions are equal or unknown.
func (c *DocOrderCache) Compare(a, b Node) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	ka := c.lookupSortKeyLocked(a)

	kb := c.lookupSortKeyLocked(b)
	if ka.docOrder >= 0 && kb.docOrder >= 0 {
		return compareNodeSortKeys(a, b, ka, kb)
	}

	// At least one node is not described by any indexed document. Resolve the
	// roots the long way so an unknown node keeps comparing as it always has.
	ra := DocumentRoot(a)

	rb := DocumentRoot(b)
	if ra == rb {
		return cmp.Compare(ka.position, kb.position)
	}

	oa, oka := c.documents[ra]

	ob, okb := c.documents[rb]
	if !oka || !okb {
		return 0
	}

	return cmp.Compare(oa, ob)
}

// Less reports whether the first node precedes the second in the cache's document
// order. Reset the cache after mutating indexed trees.
func (c *DocOrderCache) Less(a, b Node) bool {
	return c.Compare(a, b) < 0
}

// sortKeyLocked returns the sort key of n from the already-indexed state,
// without indexing anything. The caller must hold c.mu.
func (c *DocOrderCache) sortKeyLocked(n Node) sortKey {
	if k, ok := c.keys[n]; ok {
		return k
	}

	if n.Type() != NamespaceNode {
		return unknownSortKey()
	}
	// The namespace axis creates its wrappers fresh on every traversal, so
	// they are never indexed. They take the odd slot the stride-2 walk leaves
	// right after their parent element. (A parentless wrapper is a root, which
	// ensureSortKeyLocked indexes as its own document.)
	parent := n.Parent()
	if parent == nil {
		return unknownSortKey()
	}

	pk := c.sortKeyLocked(parent)
	if pk.position < 0 {
		return unknownSortKey()
	}

	return sortKey{docOrder: pk.docOrder, position: pk.position + namespacePositionOffset}
}

// ensureSortKeyLocked returns the sort key of n, indexing n's document first if
// it is not indexed yet. The caller must hold c.mu.
func (c *DocOrderCache) ensureSortKeyLocked(n Node) sortKey {
	if k, ok := c.keys[n]; ok {
		return k
	}

	if n.Type() == NamespaceNode {
		if parent := n.Parent(); parent != nil {
			pk := c.ensureSortKeyLocked(parent)
			if pk.position < 0 {
				return unknownSortKey()
			}

			return sortKey{docOrder: pk.docOrder, position: pk.position + namespacePositionOffset}
		}
	}
	// A parentless namespace wrapper resolves to itself as a root, so it is
	// indexed as its own document like any other root, and this first lookup
	// returns the same key every later one does.
	c.buildFromLocked(DocumentRoot(n))

	if k, ok := c.keys[n]; ok {
		return k
	}

	return unknownSortKey()
}

// indexSortKeys returns the sort key of every node in a followed by every node
// in b, indexing any document not yet described by the cache. b may be nil.
// It takes c.mu once for the whole batch instead of once per node.
func (c *DocOrderCache) indexSortKeys(a, b []Node) []sortKey {
	keys := make([]sortKey, 0, len(a)+len(b))

	c.mu.Lock()
	defer c.mu.Unlock()

	for _, n := range a {
		keys = append(keys, c.ensureSortKeyLocked(n))
	}

	for _, n := range b {
		keys = append(keys, c.ensureSortKeyLocked(n))
	}

	return keys
}

// indexInDocOrder indexes the document of every node in nodes and reports
// whether the nodes are already strictly increasing in document order. It
// visits every node even once the answer is known to be false, because
// document registration order depends on where each document first appears.
// Unlike indexSortKeys it keeps no per-node key, so the common already-ordered
// node-set costs no sort-key buffer at all.
func (c *DocOrderCache) indexInDocOrder(nodes []Node) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	ordered := true

	previous := nodes[0]

	prev := c.ensureSortKeyLocked(previous)
	for _, n := range nodes[1:] {
		key := c.ensureSortKeyLocked(n)
		if ordered && compareNodeSortKeys(previous, n, prev, key) >= 0 {
			ordered = false
		}

		previous = n
		prev = key
	}

	return ordered
}

// lookupSortKeyLocked returns the sort key of n like sortKeyLocked, but first
// indexes n's document when that document is reserved and not yet indexed.
// The caller must hold c.mu.
func (c *DocOrderCache) lookupSortKeyLocked(n Node) sortKey {
	k := c.sortKeyLocked(n)
	if k.position >= 0 || len(c.reserved) == 0 {
		return k
	}

	root := DocumentRoot(n)
	if _, ok := c.reserved[root]; !ok {
		return k
	}

	c.buildFromLocked(root)

	return c.sortKeyLocked(n)
}

// reserveDocumentOf registers the document of n the way resolving the sort
// key of n would (ensureSortKeyLocked), without indexing it: it does nothing
// when n is already indexed and otherwise reserves the document of n
// (ReserveDocument). n must not be a namespace node.
func (c *DocOrderCache) reserveDocumentOf(n Node) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, ok := c.keys[n]; ok {
		return
	}

	c.reserveRootLocked(DocumentRoot(n))
}

// reserveRootLocked reserves root, a DocumentRoot result, unless it is
// already registered. The caller must hold c.mu.
func (c *DocOrderCache) reserveRootLocked(root Node) {
	if _, ok := c.documents[root]; ok {
		return
	}

	if c.documents == nil {
		c.documents = make(map[Node]int)
	}

	if c.reserved == nil {
		c.reserved = make(map[Node]struct{})
	}

	c.documents[root] = len(c.documents)
	c.reserved[root] = struct{}{}
}

// buildFromLocked indexes the tree rooted at root, which must already be a
// DocumentRoot result. The caller must hold c.mu.
func (c *DocOrderCache) buildFromLocked(root Node) {
	if c.documents == nil {
		c.documents = make(map[Node]int)
	}

	order, ok := c.documents[root]
	if ok {
		if _, isReserved := c.reserved[root]; !isReserved {
			return
		}

		delete(c.reserved, root)
	} else {
		order = len(c.documents)
		c.documents[root] = order
	}

	if c.keys == nil {
		c.keys = make(map[Node]sortKey)
	}

	pos := 0
	c.indexWalk(root, order, &pos)
}

func (c *DocOrderCache) indexWalk(cur Node, order int, pos *int) {
	if cur == nil {
		return
	}

	stack := make([]Node, 0, initialDocOrderStackNodes)
	stack = append(stack, cur)
	// childBuf is reused across stack iterations to collect a node's owned
	// children before pushing them in reverse.
	var childBuf []Node

	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		c.keys[n] = sortKey{docOrder: order, position: *pos}
		// Stride 2: each node occupies an even slot, leaving odd slots
		// for virtual namespace nodes (position = parent + 1).
		*pos += docOrderPositionStride

		if elem, ok := n.(*Element); ok {
			elem.ForEachAttribute(func(attr *Attribute) bool {
				c.keys[Node(attr)] = sortKey{docOrder: order, position: *pos}
				*pos += docOrderPositionStride

				return true
			})
		}

		// Push children in reverse so traversal assigns positions in document order.
		childBuf = childBuf[:0]
		for child := range Children(n) {
			childBuf = append(childBuf, child)
		}

		for _, child := range slices.Backward(childBuf) {
			stack = append(stack, child)
		}
	}
}

// NSNodeKey identifies a namespace node of an element by that parent element
// and its prefix (see NamespaceNodeKey).
// NamespaceNodeWrapper objects are created fresh each time the namespace axis
// is traversed, so pointer-based identity fails for deduplication.
type NSNodeKey struct {
	// Parent is the namespace node's logical owner element.
	Parent Node
	// Prefix distinguishes namespace nodes on the same owner.
	Prefix string
}

// NamespaceNodeKey returns the identity of n when n is a namespace node of an
// element: that parent element and n's prefix. The namespace axis builds a
// fresh NamespaceNodeWrapper on every traversal, so two wrappers with the same
// key are the same node. ok is false for every other node, a parentless
// namespace node (built once by xsl:namespace or a copy) included, whose
// identity is its pointer.
func NamespaceNodeKey(n Node) (NSNodeKey, bool) {
	if n.Type() != NamespaceNode {
		return NSNodeKey{}, false
	}

	parent := n.Parent()
	if parent == nil {
		return NSNodeKey{}, false
	}

	return NSNodeKey{Parent: parent, Prefix: n.Name()}, true
}

// DocumentRegistered reports whether the document of n has a registration
// order in c, whether it is indexed or only reserved. Registering it again
// would change nothing.
func DocumentRegistered(c *DocOrderCache, n Node) bool {
	root := DocumentRoot(n)

	c.mu.Lock()

	_, ok := c.documents[root]
	c.mu.Unlock()

	return ok
}

// SameNode reports whether a and b are the same node (XPath 3.1 §3.7.3 node
// comparisons, XDM 3.1 §2.3 node identity): the same pointer, or two namespace nodes with the same
// NamespaceNodeKey.
func SameNode(a, b Node) bool {
	if a == b {
		return true
	}

	if a == nil || b == nil {
		return false
	}

	ka, ok := NamespaceNodeKey(a)
	if !ok {
		return false
	}

	kb, ok := NamespaceNodeKey(b)

	return ok && ka == kb
}

// DeduplicateNodes removes duplicate nodes and sorts by document order.
// Returns ErrNodeSetLimit if the result exceeds maxNodes.
func DeduplicateNodes(nodes []Node, cache *DocOrderCache, maxNodes int) ([]Node, error) {
	if len(nodes) <= 1 {
		return nodes, nil
	}
	// Index every input node's document up front, under a single lock.
	// Document registration order follows first appearance in the input, which
	// is the order the deduplicated result would have produced. A strictly
	// increasing key sequence proves the input is already pairwise distinct and
	// in document order — every indexed node owns a unique position, so two
	// equal keys mean either a repeat or a pair the sort would have to settle.
	if cache.indexInDocOrder(nodes) && len(nodes) <= maxNodes {
		// Both the dedup pass and the sort are no-ops. Clamp the capacity so the
		// returned slice never shares spare capacity with the caller's buffer.
		return nodes[:len(nodes):len(nodes)], nil
	}

	keys := cache.indexSortKeys(nodes, nil)
	// Cap the seen-map and result allocations at the limit (plus one slot to
	// detect overflow) so a large, duplicate-heavy input does not over-allocate
	// buffers sized to the full input when the deduplicated result fits well
	// within maxNodes.
	seen := make(map[Node]struct{}, boundedCap(len(nodes), maxNodes))

	var nsKeys map[NSNodeKey]struct{}

	result := make([]Node, 0, boundedCap(len(nodes), maxNodes))

	resultKeys := make([]sortKey, 0, boundedCap(len(nodes), maxNodes))
	for i, n := range nodes {
		if _, ok := seen[n]; ok {
			continue
		}

		if key, ok := NamespaceNodeKey(n); ok {
			if nsKeys == nil {
				nsKeys = make(map[NSNodeKey]struct{})
			}

			if _, ok := nsKeys[key]; ok {
				continue
			}

			nsKeys[key] = struct{}{}
		}

		seen[n] = struct{}{}
		result = append(result, n)
		resultKeys = append(resultKeys, keys[i])

		if len(result) > maxNodes {
			return nil, ErrNodeSetLimit
		}
	}

	sortByPrecomputedKeys(result, resultKeys)

	return result, nil
}

// DeduplicateNodesPreserveOrder removes duplicate nodes while preserving
// the input order (no document-order sort). Used when the caller has
// explicitly ordered the sequence (e.g. fn:reverse, fn:sort).
// Returns ErrNodeSetLimit if the result exceeds maxNodes.
func DeduplicateNodesPreserveOrder(nodes []Node, maxNodes int) ([]Node, error) {
	if len(nodes) <= 1 {
		return nodes, nil
	}
	// Cap the seen-map and result allocations at the limit (plus one slot to
	// detect overflow) so a large, duplicate-heavy input does not over-allocate
	// buffers sized to the full input when the deduplicated result fits well
	// within maxNodes.
	seen := make(map[Node]struct{}, boundedCap(len(nodes), maxNodes))

	var nsKeys map[NSNodeKey]struct{}

	result := make([]Node, 0, boundedCap(len(nodes), maxNodes))
	for _, n := range nodes {
		if _, ok := seen[n]; ok {
			continue
		}

		if key, ok := NamespaceNodeKey(n); ok {
			if nsKeys == nil {
				nsKeys = make(map[NSNodeKey]struct{})
			}

			if _, ok := nsKeys[key]; ok {
				continue
			}

			nsKeys[key] = struct{}{}
		}

		seen[n] = struct{}{}

		result = append(result, n)
		if len(result) > maxNodes {
			return nil, ErrNodeSetLimit
		}
	}

	return result, nil
}

// CompareNodeOrder compares nodes within one rooted tree by walking ancestor
// and sibling chains. It returns -1 if a comes before b, +1 if after, and 0
// for the same logical node, nil inputs, or nodes from different roots. Use
// DocOrderCache to establish an order spanning multiple trees.
func CompareNodeOrder(a, b Node) int {
	if IsNilNode(a) || IsNilNode(b) || a == b {
		return 0
	}

	if DocumentRoot(a) != DocumentRoot(b) {
		return 0
	}

	// Handle attribute nodes: attributes come after their parent element
	// but before the element's children.
	aIsAttr := a.Type() == AttributeNode
	bIsAttr := b.Type() == AttributeNode

	aIsNS := a.Type() == NamespaceNode
	bIsNS := b.Type() == NamespaceNode

	aElem, bElem := a, b
	if aIsAttr || aIsNS {
		aElem = a.Parent()
	}

	if bIsAttr || bIsNS {
		bElem = b.Parent()
	}

	// If both are attrs/ns of the same element
	if aElem == bElem && (aIsAttr || aIsNS) && (bIsAttr || bIsNS) {
		return compareOwnedEntryOrder(a, b, aElem)
	}

	// If one is an attr/ns of the other's element
	if aElem == b && (aIsAttr || aIsNS) {
		return 1 // attr/ns comes after its element
	}

	if bElem == a && (bIsAttr || bIsNS) {
		return -1
	}

	// Compare the element-level ancestors
	if aElem != bElem {
		if order := compareElementOrder(aElem, bElem); order != 0 {
			return order
		}
	}

	// Same element, one is attr/ns and the other is the element itself
	if aIsAttr || aIsNS {
		return 1
	}

	if bIsAttr || bIsNS {
		return -1
	}

	return 0
}

// MergeNodeSets merges two node slices, deduplicates, and sorts by document order.
func MergeNodeSets(a, b []Node, cache *DocOrderCache, maxNodes int) ([]Node, error) {
	// Resolve every input node's sort key up front, under a single lock, and
	// index any document the cache does not describe yet. Document
	// registration order follows first appearance across a then b, which is the
	// order the deduplicated result would have produced.
	keys := cache.indexSortKeys(a, b)
	return mergeNodeSetsWithKeys(a, b, keys, maxNodes)
}

// DocumentRoot returns the owning Document or the topmost ancestor.
// Namespace node wrappers may not have OwnerDocument set, so we
// resolve via Parent first for those.
func DocumentRoot(n Node) Node {
	// Namespace node wrappers are created fresh and may lack
	// OwnerDocument; start from the parent element instead.
	if n.Type() == NamespaceNode {
		if p := n.Parent(); p != nil {
			n = p
		}
	}
	// Walk up the parent chain to find the root. If the topmost node is
	// a document node, return it. Otherwise return the topmost element
	// (parentless node — e.g. elements created in sequence mode).
	// We avoid returning OwnerDocument() directly because parentless
	// elements may be owned by a temporary document they are not rooted in.
	top := n
	for top.Parent() != nil {
		top = top.Parent()
	}

	if top.Type() == DocumentNode {
		return top
	}
	// If the topmost ancestor is not a document and OwnerDocument exists,
	// check if the topmost node is actually a child of that document.
	if doc := n.OwnerDocument(); doc != nil {
		for c := doc.FirstChild(); c != nil; c = c.NextSibling() {
			if c == top {
				return doc
			}
		}
	}

	return top
}

// unknownSortKey is the key of a node no indexed document describes.
func unknownSortKey() sortKey {
	return sortKey{docOrder: unknownDocumentOrder, position: unknownNodePosition}
}

func compareOwnedEntryOrder(a, b, owner Node) int {
	// Namespace nodes come before attribute nodes.
	if a.Type() == NamespaceNode && b.Type() == AttributeNode {
		return -1
	}

	if a.Type() == AttributeNode && b.Type() == NamespaceNode {
		return 1
	}

	if a.Type() != AttributeNode {
		return compareNamespacePrefixes(a.Name(), b.Name())
	}

	element, ok := AsNode[*Element](owner)
	if !ok {
		return 0
	}

	// Attribute order within an element is implementation-defined. Use the
	// stored order, as DocOrderCache does; attributes have no NextSibling chain.
	for _, attribute := range element.Attributes() {
		if attribute == a {
			return -1
		}

		if attribute == b {
			return 1
		}
	}

	return 0
}

func compareElementOrder(a, b Node) int {
	if a == b {
		return 0
	}

	depthA := nodeDepth(a)
	depthB := nodeDepth(b)

	// Walk both to the same depth
	ancA, ancB := a, b

	dA, dB := depthA, depthB
	for dA > dB {
		ancA = ancA.Parent()
		dA--
	}

	for dB > dA {
		ancB = ancB.Parent()
		dB--
	}

	// If they converge, one is an ancestor of the other
	if ancA == ancB {
		// The deeper original node is a descendant
		if depthA < depthB {
			return -1 // a is ancestor of b
		}

		return 1 // b is ancestor of a
	}

	// Walk up until we find siblings under a common parent
	for ancA.Parent() != ancB.Parent() {
		ancA = ancA.Parent()
		ancB = ancB.Parent()
	}

	// ancA and ancB are siblings; determine order by interleaved
	// forward/backward search. This is O(distance) between them,
	// well under O(total_siblings).
	return compareSiblingOrder(ancA, ancB)
}

// compareSiblingOrder determines the order of two sibling nodes by
// walking forward and backward from both simultaneously. This is
// O(distance) between the two nodes, well under O(total_siblings).
func compareSiblingOrder(a, b Node) int {
	// Interleave: walk NextSibling from a and PrevSibling from a.
	// Also walk NextSibling from b and PrevSibling from b.
	fwdA := a.NextSibling()

	fwdB := b.NextSibling()
	for fwdA != nil || fwdB != nil {
		if fwdA == b {
			return -1 // a comes before b
		}

		if fwdB == a {
			return 1 // b comes before a
		}

		if fwdA != nil {
			fwdA = fwdA.NextSibling()
		}

		if fwdB != nil {
			fwdB = fwdB.NextSibling()
		}
	}
	// Should not reach here if a and b are truly siblings
	return 0
}

// nodeDepth returns the depth of a node in the tree (0 for root).
func nodeDepth(n Node) int {
	depth := 0
	for p := n.Parent(); p != nil; p = p.Parent() {
		depth++
	}

	return depth
}

// mergeNodeSetsWithKeys is MergeNodeSets over the sort keys of a followed by
// those of b, already resolved by indexSortKeys.
func mergeNodeSetsWithKeys(a, b []Node, keys []sortKey, maxNodes int) ([]Node, error) {
	// Cap the seen-map and result allocations at the limit (plus one slot to
	// detect overflow) so a large, duplicate-heavy input does not over-allocate
	// buffers sized to the full input when the deduplicated result fits well
	// within maxNodes.
	total := len(a) + len(b)
	seen := make(map[Node]struct{}, boundedCap(total, maxNodes))

	var nsKeys map[NSNodeKey]struct{}

	result := make([]Node, 0, boundedCap(total, maxNodes))
	resultKeys := make([]sortKey, 0, boundedCap(total, maxNodes))

	addNode := func(n Node, key sortKey) error {
		if _, ok := seen[n]; ok {
			return nil
		}

		if nsk, ok := NamespaceNodeKey(n); ok {
			if nsKeys == nil {
				nsKeys = make(map[NSNodeKey]struct{})
			}

			if _, ok := nsKeys[nsk]; ok {
				return nil
			}

			nsKeys[nsk] = struct{}{}
		}

		seen[n] = struct{}{}
		result = append(result, n)
		resultKeys = append(resultKeys, key)
		// Early-exit as soon as the result exceeds the limit so we neither
		// process the rest of the input nor grow the result buffer past the
		// bounded capacity.
		if len(result) > maxNodes {
			return ErrNodeSetLimit
		}

		return nil
	}

	for i, n := range a {
		if err := addNode(n, keys[i]); err != nil {
			return nil, err
		}
	}

	for i, n := range b {
		if err := addNode(n, keys[len(a)+i]); err != nil {
			return nil, err
		}
	}

	sortByPrecomputedKeys(result, resultKeys)

	return result, nil
}

// sortKey holds precomputed sort information for a node, avoiding
// repeated map lookups during the O(n log n) sort phase.
type sortKey struct {
	docOrder int // document registration order (for cross-tree comparison)
	position int // position within the document
}

func compareNodeSortKeys(a, b Node, ka, kb sortKey) int {
	if ka.docOrder != kb.docOrder {
		return cmp.Compare(ka.docOrder, kb.docOrder)
	}

	if ka.position != kb.position {
		return cmp.Compare(ka.position, kb.position)
	}

	if ka.position >= 0 && a.Type() == NamespaceNode && b.Type() == NamespaceNode {
		return compareNamespacePrefixes(a.Name(), b.Name())
	}

	return 0
}

// Namespace order is implementation-dependent, but every path must use the
// same total order. Keep the implicit xml binding first.
func compareNamespacePrefixes(a, b string) int {
	if a == b {
		return 0
	}

	if a == lexicon.PrefixXML {
		return -1
	}

	if b == lexicon.PrefixXML {
		return 1
	}

	return strings.Compare(a, b)
}

// sortByPrecomputedKeys sorts result by precomputed sort keys, avoiding
// repeated map lookups during the O(n log n) sort phase.
// Uses SliceStable to preserve input order for equal positions.
func sortByPrecomputedKeys(result []Node, keys []sortKey) {
	// Check if already sorted (common case for single-axis traversals).
	sorted := true

	for i := 1; i < len(keys); i++ {
		if compareNodeSortKeys(result[i-1], result[i], keys[i-1], keys[i]) > 0 {
			sorted = false
			break
		}
	}

	if sorted {
		return
	}

	// Build an index array and sort that; then permute result in-place.
	n := len(result)

	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}

	sort.SliceStable(idx, func(i, j int) bool {
		a, b := idx[i], idx[j]
		return compareNodeSortKeys(result[a], result[b], keys[a], keys[b]) < 0
	})
	// Apply the permutation to result.
	tmp := make([]Node, n)
	for i, j := range idx {
		tmp[i] = result[j]
	}

	copy(result, tmp)
}

// boundedCap returns a capacity for a dedup buffer (result or seen map) that is
// bounded by the node-set limit so duplicate-heavy input does not over-allocate
// proportional to the full input length. The returned capacity is min(n,
// maxNodes+1): never more than one slot past the limit (the extra slot lets the
// callers detect overflow before returning ErrNodeSetLimit).
//
// This bounds allocation only; it does not enforce the limit. Enforcement is the
// caller's job via the len(result) > maxNodes checks below, which reject any
// result that exceeds the limit. Every caller of DeduplicateNodes,
// DeduplicateNodesPreserveOrder, and MergeNodeSets passes a positive maxNodes
// (DefaultMaxNodeSetLength or a config override), so the limit is always active.
// maxNodes <= 0 is treated as "no allocation cap" here purely as a defensive
// fallback for sizing; it is not a supported "unlimited" mode, because the
// enforcement checks below would reject a non-empty result in that case.
// maxNodes+1 is guarded against integer overflow.
func boundedCap(n, maxNodes int) int {
	if maxNodes <= 0 {
		return n
	}

	limit := maxNodes + 1
	if limit < maxNodes { // overflow: maxNodes was math.MaxInt
		return n
	}

	if n < limit {
		return n
	}

	return limit
}
