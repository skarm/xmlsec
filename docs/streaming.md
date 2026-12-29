# Streaming and memory

Reader/writer APIs avoid complete byte slices where an operation permits it.
They do not imply constant memory or early output. Caller-owned streams remain
open; resolver/transport streams are closed. Blocking adapters must arrange
cancellation themselves. See [common contracts](usage.md#common-contracts).

## Parsing and ownership

`document.ParseReader` and `Engine.ParseReader` parse incrementally but retain
complete trees and current lexical tokens. Large tags, comments or unfinished
references can require token-sized storage.

`document.ParseOptions{Profile: document.DTDProfile}`, `CompileXSLTReader` and language
resource parsing can additionally retain bounded decoded and DTD-expanded input
buffers, even when the caller supplies a reader. External entity text can remain
cached during parsing. See the [DTD/encoding profile](transforms.md#xml-input-profiles).

Node handles retain their owner document. `Result.Document(ctx)` detaches one
selected element into an independent snapshot. Small string views can retain a
large backing string; use `strings.Clone` when needed. Parsed CMS/timestamp
objects retain encoded data. Text/JSON retrieval also materializes values.

## Independent XML records

`document.ReadRecords` processes selected subtrees in callbacks.
`Stylesheet.WriteRecords` transforms independent records with one compiled stylesheet:

```go
_, err := sheet.WriteRecords(ctx, destination, source, transform.StreamOptions{
    Records: document.RecordOptions{
        Path: []document.Name{{Local: "feed"}, {Local: "item"}},
        MaxInputBytes: 64 << 20,
        MaxRecords: 10_000,
    },
    Separator: "\n",
    MaxOutputBytes: 64 << 20,
})
if err != nil { return err } // Earlier output may already have been written.
```

Paths start at the document root and use expanded names. Each record owns its
snapshot and inherited namespace/XML context; enclosing XML is validated too.
Storage includes the current record, lexical token, ancestor context, resources
and result. Retaining records or collecting output retains those bytes.

Each record gets a fresh invocation budget. Record limits bound record/token
storage; `MaxDepth` also bounds ancestors. Stream byte/count/output limits apply
when configured, and the timeout covers the entire operation.

Cross-record navigation, grouping, sorting and keys are unavailable. This is not
W3C `streamable="yes"` execution. Results are separated, not wrapped in a new XML
root; declarations/DOCTYPE/BOM belong to each result. Secondary results are
rejected. A later failure does not roll back prior output or callbacks.
See the [record example](../examples/streaming/main.go).

## Guaranteed-streamable forward selection

`Engine.CompileStreamableXSLT` admits a selected XSLT 3.0 stylesheet form.
Its default mode has `streamable="yes"`. A single template matching `/`
selects an absolute path of expanded child names with `xsl:for-each`;
`xsl:apply-templates select="copy-of(.)"` grounds each result before handing
it to an ordinary rendering mode. The stylesheet uses text output and can
write literal text before and after the loop. The renderer supports
`xsl:text`, `xsl:value-of`, `xsl:if` and grounded `xsl:for-each` with
selected pure XPath functions.

Any path step accepts predicates that test the presence of a named attribute
outside the XML namespace, including `boolean(@a)`, `exists(@a)` and `empty(@a)`.
Comparisons with a string literal support `=`, `eq`, `!=` and `ne` in either
operand order. Combine these predicates with `and`, `or` and `not()`.
For example, `/feed/row[@label and not(@state = 'closed')]` includes labelled
rows with no state. Using `@state != 'closed'` excludes rows with no state.

On any step, combine integer predicates such as `[2]` with attribute
tests and comparisons of `position()` to a nonnegative integer in either
operand order. The reader also supports a positive integer modulus
(`[position() mod 2 = 1]`) and general comparisons against literal integer
ranges (`[position() = 2 to 5]`, `[position() mod 5 = 0 to 2]`). It compares
the bounds directly. A comparison succeeds if any value in the interval
matches, so `[position() != 1 to 2]` accepts every item. An empty interval
always yields false.

Each predicate counts only siblings that passed the previous predicates,
starting at one for each parent. For example, `/feed/g[@open][2]/row[@id][2]`
selects the second row with an ID in the second open group. An empty open
group counts toward the group index. Exchanging the last two predicates
tests whether the second row has an ID.

To select the last copy across **all** groups, move `copy-of` to the loop
selection. The rendering mode then receives the grounded context item.

```xml
<xsl:for-each select="copy-of(/feed/g[@open]/row[@id])[last()]">
  <xsl:apply-templates select="." mode="render"/>
</xsl:for-each>
```

Predicates on `copy-of(...)` use a single position across parent groups.
For example, `copy-of(/feed/g/row)[@id][2]` selects the second identified
row in the document. `copy-of(/feed/g/row[@id][2])` selects the second
identified row of each group.

A chain of copy predicates may contain multiple `[last()]`, `[last()-N]` or
comparison of either expression with `position()`, in either order. N is
an integer literal from zero through seven. For example,
`[position() ge last()-2][2]` keeps the second of the final three copies.
Filters before the size test determine its input population. Later filters
restart their own positions at one.

Inside a copy predicate, size comparisons can combine with position and
attribute tests using `and`, `or` and `not()`. For example,
`[position() eq 1 or (position() eq last() and @active)]` selects the first
copy and an active final copy. Both branches use the same positions.
`[position() = last()-2 to last()-1]` and `[last()-position() = 1 to 2]`
select the two copies immediately before the final one. Descending ranges
are empty. Bare `[last()-N]` remains a numeric position test at the top
level only.

Each size-dependent predicate reserves N+1 copies for its largest offset
N. Branches of that predicate share the window. Separate predicates
reserve separate windows with a combined maximum of eight.
The reader drains these windows in filter order. For example,
`[position() ne last()][last()-1]` drops the final item and selects the
penultimate item of what remains. This reserves three copies. For `[position() ne last()]`
it emits a copy as soon as the next one arrives. It only flushes the
remaining window after the complete input passes parsing. A child step
such as `/feed/g/row[last()]` would require a streamed sibling context
size and is still rejected.

Compilation checks predicate nesting against `MaxDepth`. The reader caches
each ancestor attribute decision while that element remains open and skips
grounding rows under rejected ancestors. Every evaluated predicate chain
reserves operations for all its branches, including short-circuited tests.
The record count and size limits apply before the final step's predicates.
All input remains subject to XML checks and the input byte limit.

`TestCompareSaxonStreamableSiblingFocus` and
`TestCompareSaxonStreamablePrefixChains` compare the output of the forward
reader with grounded Saxon-HE execution. The test checks selection semantics
independently of the W3C streaming diagnostics described below.

`StreamableStylesheet.Write` checks the complete incoming XML and can deliver
each rendered result before reading the rest. Input and output bytes, record
count, record size and execution remain bounded by the selected options and
engine limits. Storage includes one grounded subtree and its result, parser
tokens, ancestor context, per-step counters and at most eight deferred
subtrees for a copy window. Record limits apply to each subtree separately.
Partial output can precede a later input or output error. Unsupported
stylesheet forms fail at compilation.

## Bounded streaming profile

See the [streaming case register](xslt-open-cases.md#streaming-28) for
remaining W3C differences and execution evidence.

Set `XSLTOptions.Streaming` for XSLT 3.0 to enable static checks, report
`yes` for `xsl:supports-streaming`, and refuse materialized fallback for
streamable resources. Use `ExecuteStream` for a streamed principal input.
The default input limit is 10 MiB. Explicit limits still apply.
The basic profile reports `no` even with static checks enabled.

## Static streamability checks

Set `XSLTOptions.CheckStreamability` to check streamable declarations during
stylesheet compilation. The compiler considers XPath posture and sweep,
operand use, template modes, and separate streaming scopes introduced by
`xsl:source-document`. It reports proven violations as `XTSE3430`. A successful
check does not guarantee that the streaming executor supports every
construct used by the stylesheet.

With only `CheckStreamability` set, every sequence branch of `xsl:fork`
must be grounded ([§19.8.4.20](https://www.w3.org/TR/2017/REC-xslt-30-20170608/#streamability-xsl-fork)).
The `Streaming` profile also allows a final transmitting branch after
motionless grounded branches. The executor can emit the prefix before
consuming that branch. This is an optimization under [§19.10](https://www.w3.org/TR/2017/REC-xslt-30-20170608/#streamability-guarantees).

For `fold-left`, `for-each` and `for-each-pair`, a known atomic callback
parameter allows absorption of the corresponding input. The output planner
projects one consuming population and retains the XPath call to handle
conversion, pairing and empty input. Projected values can be buffered.
`fold-right` requires reverse navigation.

An inline function cannot capture a streamed node parameter. A parameter
with the same expanded name declared inside the function shadows the
outer binding. For `xsl:merge`, expressions supplying items or source URIs
must be grounded and motionless in the containing focus. With neither
attribute present, the same restriction applies to `select`. Analysis of
a separate streamed merge source uses its own document focus.

## Streamed principal input

`Stylesheet.ExecuteStream` applies a streamable initial mode to an XML reader.
The bounded profile can dispatch document and root element rules, then
process the root's children in order through `xsl:apply-templates`. Within
the current subtree, template rules can apply the same mode to descendants
and attributes. Forward selections over absolute child paths support
`xsl:apply-templates`, `xsl:for-each`, `xsl:iterate` and `xsl:for-each-group` with supported
motionless predicates. Each selected subtree is grounded separately.
`xsl:iterate` can carry atomic values and detached copies between records.
Template bodies can open independent `xsl:source-document` streams,
including one with the principal input URI. The result API returns the
complete principal and secondary results.

The caller supplies the input reader and can supply its absolute URI. A
global context item, when needed, is supplied separately. The processor checks
the remaining input even after the last selected element. The default XML
profile rejects document type declarations. With DTD support enabled, a
plan using unparsed entity metadata can read a limited internal subset in
the first 64 KiB. It does not resolve external subsets or expand references.

`ValidateStreamedPrincipal` requests strict validation for supported
schema envelopes. The validator checks each child record and completes
the envelope before publishing the result. A failure during global
initialization with absent focus can report `StreamedGlobalContextFailure`
before any principal input was read. It does not count as a streamed read.
`RequireStreamedSourceDocuments` can
separately require bounded reading for a nested source.

## Streamed source documents

`xsl:source-document streamable="yes"` reads supported XML resources through
the stylesheet resolver. It can count named elements or their text nodes,
test whether a selection is empty, make a shallow element copy, or ground
disjoint subtrees for `xsl:copy-of`. The source can also use the same
document and root rule dispatch and forward path execution as the principal
input. Simple nested source instructions can reopen a resource
independently for each outer record. The parser checks the entire XML source.
During execution it retains the open ancestors, the current parser token and
any subtree currently being grounded. The transform still retains its result.

A single-parameter `shallow-descent` function called on the source document
can return the parameter directly or repeat it with a simple map over a
local sequence. Both forms retain one document snapshot. Memory for the
snapshot scales with input size and the result includes each requested copy.

A constructor can use a supported count or existence test in
`xsl:value-of`, or atomize a forward element selection with `data()`.
An independent conditional can select that projection, a `copy-of()`
projection or the empty sequence. In `xsl:value-of`, a simple map over
a forward element selection can evaluate a record-local atomic expression
for each matching element. A forward loop can project attributes from each
matching element after applying a supported predicate to the element.
An independent conditional can also choose between two forward paths for a
loop or an aggregate. `sum()`, `avg()`, `min()` and `max()` can reduce
untyped elements one record at a time, including element selections with a
supported intermediate predicate. If the condition tests for the presence of elements and both
arms are grounded, only start tags are needed for the test.
General comparisons can read one forward element selection record by record
against a grounded operand. An intermediate predicate can select the record
whose remaining location steps are evaluated locally. After a match, a plain
path can validate the remaining XML without grounding more records. When
comparing with a numeric literal, a child path can end in a local
attribute or text selection, optionally filtered, or a local atomic computation.
The evaluator finishes these selections before reporting a comparison error
or returning a match.
`some` and `every` can test a forward element selection, its string values
or its typed values one record at a time. The test retains the source
document focus and stops evaluating once the result is determined.
A loop over the document element can construct one temporary result element
with `xsl:element` or a literal result element, copy its source children in
order, and inspect the temporary tree with an `instance of` test. The reader
holds one source child at a time. The constructed result is grounded and
uses the ordinary result validation, including checks spanning several
children. The scalar result is available after the entire XML input has
been checked.

A result element constructed from the document element's streamed
children can run inside a rollback-enabled `xsl:try`. Its catch clauses
handle errors from the constructor and result validation. Errors in the
source XML propagate to an enclosing catch outside `xsl:source-document`.

A temporary binding can also copy the entire document with `xsl:copy`
or `xsl:copy-of`, then test the type of the copied root. The reader builds
the grounded result from the source events and runs result validation
after reading the document. Document-level comments, processing
instructions and ID/IDREF checks are preserved.

A binding declared as `node()` can construct an element per detached
`copy-of(/*/*)` record, then inspect the singleton result with
`instance of`. Each result is constructed and validated in input order
before checking the binding's cardinality. The reader retains at most one
completed result between records and checks the rest of the XML before
reporting a construction error.

An `xsl:where-populated` wrapper can filter the output of one streamed
`xsl:for-each` iteration, such as a loop over `head(//item)`. The first
matching element is retained for its constructor. The reader checks the
rest of the source before reporting a validation error from the result. An
enclosing try must allow output rollback for this path.
Union, intersection and difference can combine two forward element paths
from the same input. Each path can include a single descendant step, even
between child steps. Counts and existence tests use start tags. Copying,
atomizing and numeric aggregation ground the selected subtrees and visit
each matching node once in document order.
Guarded source documents support shallow `xsl:copy` on a root start tag
and positional copies of its children. A forward selection can supply
`xsl:on-non-empty` or `xsl:result-document` inside a constructor. The
executor finishes parsing before replaying the constructor, so conditional
content sees the actual sequence and malformed input takes priority over
secondary output. Selected values, copied subtrees and buffered output
can grow with the size of the result.

Streamed output constructors can project a forward selection for `treat as`,
`instance of`, `deep-equal()` and `subsequence()`. Type checks preserve node
kinds. A subsequence over an ancestor path uses document order after duplicate
removal. Literal result elements, `xsl:document` and `xsl:try` can consume
these projections. Selected sequences may be buffered, and explicit `doc()`
calls still use ordinary document loading.

Conditional selections can choose a forward path before reading input or
evaluate the condition on projected values. General comparisons retain both
operand positions. Attribute names, namespaces, separators and values can
use a single forward projection. An absorbing stylesheet function may run
once per record or once on the selected sequence. In a streamed template,
a child iteration still validates the remaining XML after `xsl:break`.

`snapshot()` retains ancestor metadata for the selected nodes. A document
snapshot builds the entire result document from events. A root selection
can likewise require storage proportional to the input.

For `boolean()` and `not()`, a run of selected elements contributes its
presence at the original position in the sequence. A leading atomic item
followed by a node still raises `FORG0006`. The output planner also supports
`unordered()`, `trace()` and `fold-left()` with a named binary function.
The projected population may be buffered before XPath runs the reducer.
Tracing an ancestor before extracting its name requires the ancestor's
complete string value. With an external trace writer the name-only plan
declines that selection.

An `xsl:iterate` over `outermost()` can process records one at a time.
Other iterations can use snapshots with ancestor metadata or a sequence
of projected names. A principal document can supply text nodes to a
leading variable before iteration over its derived values.

Square array constructors can mix a forward projection with local members.
A sequence in one member stays together through lookup and filtering.
Ancestor names and attributes are deduplicated by node identity before
mapping. Computed elements can use a projected name or namespace, or
construct content from the selected records.

Set operations can also combine a forward `copy-of()` selection with a
grounded operand. The XPath evaluator applies set membership, ordering
and any supported filter or simple map to the resulting copies.
Forward selections can also combine with an independent node variable.
The stream precedes the variable in cross-document order. Set membership
uses node identity, including when two nodes have equal string values.
Cached source documents that can share identity with the variable require
ordinary tree evaluation. Selected elements can feed a local child path,
a bounded loop or a streamable template mode. The constructor retains
their output until the input has been checked.

For child or descendant text sets, the reader grounds the matching parent
subtree and visits its text nodes in document order. For ancestor names and
attributes it reads start tags, matches each operand separately and retains
projected values keyed by source element ordinal and node kind or attribute
index. This allows different records to share an ancestor without duplicating
it in the result.
Computed elements, attributes, namespaces and processing instructions
can use supported projections for their names or content. Documents and
comments can wrap streamed results. The ordinary constructor still
applies name, namespace and simple-content rules.
Element and document constructors can also copy element selections emitted
by `xsl:sequence`. This includes relative child paths and an intermediate
predicate evaluated at the correct sibling position. The result retains
the copied nodes.
A two-operand comma expression or `insert-before()` with a literal integer
position can combine a forward path and an independent node variable in
either order. The reader counts selected items before applying an outer
filter or map. Repeated nodes retain their positions. A simple map (`!`)
preserves insertion order, while a child path (`/`) returns distinct nodes
in document order. For ancestor attributes, a final `/data(@name)` can
supply values after shared ancestors have been deduplicated.

An atomic projection or explicit detached copy can supply a member of a
square array or an operand of a comma expression. XPath evaluates the
remaining expression with the resulting sequence, including array lookups,
filters, simple maps and XPath type expressions. A streamed element
selection can also be checked with `instance of` one record at a time.
Terminal text and attribute selections are evaluated against the current
parent record. `xsl:try` can catch errors from a supported projection
after the input XML has been validated.
`head()`, `tail()`, `remove()` and `subsequence()` support bounded
positions over forward element paths. The parser can skip an omitted
subtree while still checking the rest of the XML. Boolean and existence
tests on plain element paths need only the start tags.
`one-or-more()` checks for a match during the same scan as its enclosing
copy, value construction or aggregate. It accepts plain child-element
paths and a single descendant step. Count and existence tests can also
use a leading descendant search followed by child steps.
With a plain child-element selection, `xsl:for-each` and compatible
`xsl:apply-templates` modes can stream the result of `one-or-more()`.
Projections and template selections can include positive integer
predicates on intermediate child steps. Positions are counted among
matching siblings for each parent. A child-path template pattern can
inspect retained ancestor names.
Local grouping uses ordinary execution when a mode requires these ancestor
copies for pattern matching or the selection has an intermediate position.
Inside selected element records, `one-or-more()` also supports counting,
copying and atomically mapping child or descendant text. Filters on copied
text use positions across the complete selection. This path retains a
complete outermost matching record at a time, including for `count()`.
When the matching record is the document element, it retains that
element's entire subtree.
Forward selections can also inspect `ancestor`, `ancestor-or-self` or
`parent` through start tags. The projection can count the matched nodes,
read their attributes or return their names. Repeated matches of a source
node contribute once. Distinct nodes with equal names or values each
contribute in document order.
The projection keeps a key per distinct node until the scan completes.
Only the selected names or attribute values are retained alongside keys.
The `namespace::` axis reads in-scope bindings from the retained start
tags. Inherited bindings belong to each element separately. A simple map
can run `count()`, `exists()` or `empty()` over a local ancestor,
attribute or namespace selection for every matching element. It emits
one result per matching element in document order.
`head()`, `tail()`, `remove()` and `subsequence()` apply their supported
positions after duplicate ancestors or attributes have been removed.
For attribute values, `remove()` and `subsequence()` can take positions
and lengths from grounded variables.
An empty selection raises `FORG0004` after the source has been checked
for well-formedness. This path requires fallback when a surrounding
`xsl:try` disables output rollback or when a catch in the source
constructor encloses the selection.
A constructor confined to a single record can use
`xsl:where-populated`, `xsl:on-empty` and `xsl:on-non-empty` before the
executor advances to the next record.
Projections can read ancestor names, attributes and base URIs from shallow
ancestor copies. A variable can retain the grounded result of a projection
for use by subsequent expressions in the constructor.
In streamed template dispatch, an `xsl:for-each` can walk ancestors and
inspect their names, attributes and namespaces in document order. Its
local focus has the full position and size of the selection. Streamed
templates can use `lang()` to inspect inherited `xml:lang`.
Within a retained input record, `xsl:apply-templates` can dispatch
`text()` or `text() ! snapshot(.)` to a separate mode with local
template rules. These rules can call `xsl:next-match` on the same text node.
Templates can use `xsl:choose` within a retained record. Attribute value
templates can read the retained attributes of ancestors. An `xsl:sequence`
directly inside a literal result element can append descendants of the
record, including a selection guarded by an XPath conditional.
On an open element, `xsl:apply-templates` can select a relative path over
named child elements in the same mode. A step can use a fixed position,
or the last step can use a motionless, non-numeric predicate.
The executor reads one immediate child record at a time and computes
`position()` across the selected sequence. In a strictly validated source,
predicates see the schema-typed record.
A document selection of the form `outermost(//name)` can dispatch each
outermost matching record in document order. Templates can repeat this
selection relative to the retained record. XPath filters evaluated
locally have their own focus size, so a filter such as
`tokenize(., '\s+')[last()]` can use `last()`.
An `xsl:if` with a grounded condition can guard a single projection. When
the condition is false, the executor checks XML well-formedness without
evaluating the branch's projection.

`XSLTContext.RequireStreamedSourceDocuments` requires execution to reach a
supported source and returns `ErrSourceStreamingUnavailable` if a streamed
source needs another execution path. It covers validation of each selected
copy with a schema. It also permits strict or named-type validation of an
attribute-free source root containing one repeated global simple element.
That path validates every child, including children outside the selection.
For a descendant element type test, the source can also have nested ordered
sequences of distinct global particles. The parser checks each enclosing
sequence and validates each grounded record against the schema. Document
IDs and references share an index charged to the invocation budget.
Template dispatch also supports `validation="strict"` for ordered
source envelopes whose children can be validated independently against
global declarations. This also covers a locally declared child when a global
declaration can validate it equivalently. Within a complete record,
`xs:any processContents="skip"` skips schema assessment for the matched
subtree. Its `xml:id` values still participate in the document-wide ID checks.
Within a complete untyped record, `generate-id()` and `generate-id(.)` identify
the current node consistently across template calls.
Within a complete validated record, an atomic `xsl:sequence` can construct
content, and `base-uri()` sees the document URL and inherited `xml:base`.
A variable with an explicit type can capture atomic sequences such as the
items in a schema list value. The open root can copy its attributes after
a union, intersection or difference of attribute selections.
An attribute value template on an untyped open root can use `sum()`,
`avg()` or `starts-with()` over an independent downward element path.
The evaluator visits one direct-child subtree at a time and combines
matches in document order. `starts-with()` accepts zero or one match.
This path requires output rollback and a mode without active accumulators.
An explicitly typed variable can collect shallow element and attribute
copies from a downward path on the open root, in document order.
An `xsl:for-each` on an untyped open root can construct result elements from
an independent downward element path, including an `outermost()` selection.
Positions count matches across all direct-child subtrees in document order.
Element paths in a union, intersection or difference can filter child
positions by a literal index, a literal integer range, or a remainder
comparison with a positive literal divisor. A named attribute can also be
compared with a string literal under the codepoint collation. Both operands match each physical element
in document order. A filter or an atomic map on the result uses positions
in the combined sequence.

An `xsl:value-of` can combine grounded values and atomics computed per
streamed record using `!` with comma, a square array, or `insert-before()`.
The map retains its values without retaining the source records. Text
combination and atomization still take place in the ordinary value-of
instruction.
Comma expressions, square arrays and `insert-before()` can also combine a
streamed operand with independent operands. Any error in an earlier operand
is raised before an XPath error in the streamed operand.

An `xsl:value-of` on an untyped open root can use a general comparison
between an independent downward path ending in an `xs:date()` conversion
and `current-date()`, or between an attribute path ending in an
`xs:decimal()` conversion and a numeric literal. Later conversion errors
and XML parsing errors are still reported after a matching pair.
An untyped open root can match a single-step element pattern with a
`has-children()` or `has-children(.)` predicate, including its negation.
The dispatcher looks at the first child retained after whitespace stripping
and replays it during normal processing. This path requires output rollback
and a mode without active accumulators or nested fork envelopes.
In an untyped streamed mode, `xsl:apply-templates` can dispatch a map in
the same mode when its entries contain literals or schema conversions of
attributes on the current element. Map rules can construct untyped output
from `map:get()` and literal values. The ordinary dispatcher selects the rule
and applies the mode's built-in behavior when no rule matches.
Within a complete untyped record from `xsl:source-document`, an
`xsl:apply-templates` instruction can use another mode for
`copy-of(@*)` or the default child selection. The target rules stay within
the copied attributes or complete record. This path requires output
rollback and a stylesheet without accumulators.
A template can capture a complete streamed element in a temporary document
with `xsl:copy-of select="."`, preserving its schema types when requested.
It can dispatch child paths rooted at that copy in a different mode. Those
rules can construct untyped output and apply the same mode to children.
The temporary document and its schema annotations are released on return.
Within a validated record, an attribute value template can inspect ancestor
names, types, attributes, and nilled state. `generate-id()` for an open
ancestor, its attributes, and the document stays stable across records.
A temporary document can hold copies of the current element's children
for local inspection and releases their annotations on return.
Templates for `xsl:source-document` can bind parameters on the open root
and pass arithmetic on literals and already bound values to child
templates. This path requires output rollback.
A document template can collect element copies from a separate source
using a literal `doc()` URI or a nested streamable `xsl:source-document`.
It can pass those copies as a tunnel parameter to templates that insert
them into literal result elements. The outer stream keeps its own reader
position, and relative URIs use the declaration site of the active template.
Local variables can construct temporary documents when their mode only
builds untyped output. Template rules in that mode still see the validated
source annotations.
A template can construct a result document with one literal result element
from a complete record. On an untyped open root, one output attribute can
consume a supported projection, including a child count or a replacement
on the root string value. The latter buffers the text under the string
budget. A document template can also send the default child application
directly to a secondary result. A source evaluated inside
`xsl:try` uses the ordinary tree path for these result-document templates,
so a failure late in the input cannot leave partial secondary results.
The root can have supported `xs:string` and
`xs:integer` attributes. Each record is validated before its templates run,
and skipped records still contribute to validation and the document-wide
ID and IDREF checks. A result element on the open envelope can use one
aggregate AVT over a named attribute of the selected child elements.
`sum()` and `avg()` accumulate integer and decimal values exactly, and
`count(data(...))` counts the atomic items in list-valued attributes.
The aggregate also includes schema-defaulted attributes.
`xsl:value-of` can apply `min()` or `max()` to integer or decimal items
from a downward element path, including schema list values. It can add
an integer or decimal literal after the input items and format the result.
`distinct-values(.//@name)` can also read integer or decimal attribute
items, including schema lists. It retains each value in first-occurrence
order and supports an explicit motionless output separator.
XSD 1.1 assertions that impose an upper bound on the number of named
children use the sequence counter. Other assertions on an envelope,
scoped identity constraints and alternate governing types require
the tree validator.
For a supported envelope of simple global elements, a forward `data()`
projection publishes the schema-typed values after the whole XML source
has parsed and validated.

The accumulator path can apply locality-checked shallow-copy template rules
to the children of a source envelope. It retains accumulator values across
records and keeps node snapshots only for the current record. The scalar
accumulator path can finish reading after an `exists()` result is known so
that a following `accumulator-after()` sees the final value.

On the principal input, a mode using accumulators can also run without an
explicit streaming declaration when its rules pass the record checks.
A request for the final accumulator value consumes any unread records.
Selected copies and snapshots retain accumulator values when requested.
An accumulator can hold a growing map or sequence, subject to resource limits.

A streamable mode can use compatible accumulators
while dispatching records to fork branches. Every input record advances the
accumulators, even when no branch selects it. Detached copies used for
grouping keep their own before and after values.

For supported forward selections, `xsl:for-each-group` can use
`group-adjacent`, `group-starting-with` and `group-ending-with`. The selection
can include attributes, text or the immediate child nodes of a streamed
root. The executor retains the active group and reads ahead by one item
when it needs to decide where a group ends. Group bodies can use
`current-group()`, `current-grouping-key()` and the group's `position()`.

A grouping instruction directly inside `xsl:fork` can group the stream
by key or sort groups. Grouping and sorting also work over populations
grounded with supported `copy-of()` selections. These forms retain the
selected population within the invocation's node budget and use the same
grouping and ordering rules as ordinary execution.

The population can also combine a forward selection with grounded operands
before and after it. An absorbing stylesheet function can group its input
directly from the stream when its first parameter is used only as the
population of that grouping.

## Forking a streamed input

Multiple `xsl:fork` branches can consume the same input in one XML pass, on
the principal input or within a streamed `xsl:source-document`. Supported
branches can select different element paths, accumulate scalar aggregates,
copy records, apply local template rules or run bounded loops. Matching
branches share each grounded record, preserving node identity. The
executor buffers branch results and emits them in stylesheet order.
The branch results and the largest selected subtree count toward
execution limits.

## Merging streamed resources

With `XSLTContext.DisallowStreamedResourceFallback`, `xsl:merge` can merge
sorted, unvalidated XML sources selected by forward element paths. Each
cursor retains one waiting row, and the executor retains the current
merge group. Row snapshots include shallow ancestors, so keys and actions
can inspect ancestor attributes, namespaces and base URIs. The available
key comparison must be fixed before reading the streams.
An ordinary source can participate in the same merge. Its population can
be sorted before merging, while XML cursors advance over their pre-sorted rows.
A merge cursor can carry scalar accumulator state through selected and
skipped nodes. An action can read before and after values for the active row,
and before values for its open ancestors. The action constructs output from
these values or copies the nodes without accumulator metadata.
A document rule that only uses the principal input URI to open merge
sources can validate the principal input without retaining its tree.

Arbitrary XPath source selections, schema validation and accumulator
grants for streamed merge rows still require a different execution path.

## Serialization

`Result.WriterTo(ctx)` and `WriteSecondary` serialize a chosen result;
`Stylesheet.Write` combines execution and primary serialization and rejects
secondary results. Returned byte counts include accepted output on failure.

Ordinary XSLT retains its input and complete result before serialization starts.
Common XML/HTML/text/JSON escaping and encoding conversion write incrementally;
XHTML, disable-output-escaping and some normalization paths may retain additional
trees or bytes. Exact Unicode normalization may retain an entire unfinished
combining sequence within operation budgets.

Writer errors may follow a valid prefix. Stage output when atomic publication
is required. `Result.Serialize` / `Stylesheet.Transform` collect complete output
and return no partial value on error.

## Cryptographic and protocol APIs

- `reference.Write` / `WriteReader` stream approved transform output to a writer
  or hash. Raw/Base64 paths use bounded buffers; XML/XPath/XSLT retain trees/results.
  `WriteDigestInput` replays approved transforms and rejects changed external input.
- RSA/ECDSA/PSS, HMAC and Ed25519ph hash incrementally. Ed25519, Ed25519ctx,
  Ed448 and Ed448ph retain a complete bounded message. The Ed448ph backend
  performs its SHAKE256 prehash internally.
- CMS reader APIs can hash detached content without retaining it. Embedded
  content, parsed models and normalized BER/DER remain materialized.
  Timestamp imprint/request reader APIs hash incrementally; tokens retain DER.
- SAML POST writers encode directly; decoding and metadata parsing retain XML.
  Redirect signing produces a complete query. Key, PKIX, KeyInfo and XAdES APIs
  retain bounded cryptographic/evidence models.
- `evidence.Observation` retains complete bytes. `evidence.Store` / `CollectTo`
  use private temporary files; close records and stores. Open record readers
  remain caller-owned. Parsing stored records still builds models.
- XML Encryption retains complete bounded messages and releases GCM plaintext
  only after authentication. XML edits retain source and result snapshots.
- CLI file output uses a same-directory temporary file and rename after success.
  Application stdout buffers output to avoid publishing a serialization prefix;
  JSON encoding can also retain a complete encoded value.

## Measuring memory

Input/output/work limits do not specify total live heap or RSS. Trees, indexes,
simultaneous representations and runtime overhead add storage. `B/op` and
`TotalAlloc` measure allocation volume; sampled heap can miss peaks and includes
uncollected garbage. Measure RSS separately. See [performance](performance.md)
for benchmark/profile commands.
