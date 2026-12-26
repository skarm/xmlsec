# Open XSLT 3.0 cases

The [pinned W3C suite](../build/w3c-suites.json) at
`fddf1cf920087e791f13315d68dfbe874d97dc56` has 75 remaining differences
against original assertions in these two profiles. The review covers all 47
schema-aware and 28 streaming cases. The controls explain the differences
while keeping publisher results visible.
The previous 78 also included `validation-0201`, `override-f-020` and
`number-0902`, which now pass the original assertions.

## Basic diagnostics and mode declarations

The Basic processor now passes the original `context-item-903` assertion.
It resolves the name in `element(*, my:percentage)` first and reports
[XPST0008](https://www.w3.org/TR/xpath-31/#ERRXPST0008) for the unknown
annotation. Known types such as `xs:integer` still trigger
[XTSE1660](https://www.w3.org/TR/xslt-30/#err-XTSE1660) in an element
test requiring a typed node.

Two other Basic cases have independent static prerequisites.
`json-to-xml-typed-010` imports a schema unconditionally (XTSE1650).
`mode-1439` requires `typed="yes"` (XTSE1660). With schema awareness
enabled, the latter reaches the original XTTE3100 on untyped input.
Saxon-HE 12.10 also reports XTTE3100 on this stylesheet with a minimal
untyped document and initial mode `s`.

`TestXSLTTypedModePrecedence` exercises both execution paths with a
shallow-copy mode. Separate declarations can specify streaming and typing.
Only an explicit `typed` at higher import precedence resolves a conflict.
Equivalent boolean spellings agree. Conflicting values at the winning
precedence raise [XTSE0545](https://www.w3.org/TR/xslt-30/#err-XTSE0545).
Saxon-HE 12.10 confirmed the conflict for `no` and `yes` and accepted
`no` and `false`. This comparison checks compilation only.

### Catalog execution time

The Basic case `catalog-007` reads stylesheets across the suite and checks
element and attribute pairs. Its default deadline is 20 seconds. The
45-second XML 1.0 deadline applies only with schema awareness enabled.
Use `-sets='^catalog$' -match='^catalog-007$'` with the Basic run to repeat
this check under the same resource limits.

XSLT execution scopes now check their parent's cancellation channel directly
and preserve the parent's error and shared budget. XPath scans function
arguments and results by index and checks expanded map function names
without constructing a string for each call. Three targeted Basic runs
passed the original assertion with two Go processors. Host load still
affects elapsed time. `BenchmarkExecutionScopeErr` and
`BenchmarkFunctionSequenceChecks` isolate the two hot paths from file I/O.

## Schema-aware (47)

8,761 passed, 47 failed, 5,793 outside the profile.

The controls below cover all 47 differences. They exercise the original
fixtures and isolate causes in memory. Keep the original failures visible
when reporting conformance. The separate reviewed profile passes 8,808 cases.

### Error codes and execution phase (8)

- `error-0720a`, `error-0720b`, `error-0720c` and `error-0720d` reach direct
  or indirect attribute-set cycles. The 3.0 processor reports
  [XTDE0640](https://www.w3.org/TR/xslt-30/#err-XTDE0640). Removing only the
  use from the executing instruction leaves the cycle declared and produces
  the expected element. Selecting 2.0 reproduces the catalog's XTSE0720.
- `error-1370a` and `error-1380a` call the one-argument unparsed entity
  functions inside a stylesheet function with no context item. This gives
  XPDY0002. Supplying a parentless element reproduces
  [XTDE1370](https://www.w3.org/TR/xslt-30/#err-XTDE1370) and
  [XTDE1380](https://www.w3.org/TR/xslt-30/#err-XTDE1380), respectively.
  A document node without the named entity yields an empty string.
- `evaluate-042` has an undeclared variable in the target XPath expression.
  XPST0008 is the underlying error. The enclosing `xsl:evaluate` reports
  [XTDE3160](https://www.w3.org/TR/xslt-30/#err-XTDE3160). Binding `p2`
  produces all nine expected numbers.
- `extension-functions-0105` designates the reserved XML Schema namespace
  for extensions. [XTSE0085](https://www.w3.org/TR/xslt-30/#err-XTSE0085)
  applies. Binding the prefix to an application namespace produces an empty
  `out` element.

### Typed source documents (2)

The [catalog validation attribute](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/admin/catalog-schema.xsd#L2657-L2670)
is omitted in both environments. Importing the declarations leaves the
input untyped. The controls enable strict validation on the context source.

- In `type-functions-0101`, all six type checks change from false to true
  and the entire publisher assertion passes.
- In `type-functions-0401`, the years stay −12 and 1992. The three type
  checks become true, but two explicit `xsl:text` line feeds remain.
  Removing just those instructions from the validated control satisfies
  the original compact XML assertion.

### Packages and visibility (5)

- `accumulator-038` requests private template `main` and gets XTDE0040.
  Making it public exposes the expected XPTY0004.
- `expose-926` matches `p:f1` without an arity under the published
  [exposure rules](https://www.w3.org/TR/2017/REC-xslt-30-20170608/#element-expose).
  The initial template emits `<wrong/>`. An unmatched arity selector
  `p:f1#99` reproduces XTSE3020.
- `package-021err` appends `#0` to two function declaration names.
  `package-022err` uses `function#0` as a component kind. Both yield
  XTSE0020. Fixing those attributes in the secondary modules exposes
  the expected XTSE3050 conflicts.
- `package-200` includes literal apostrophes in its version range.
  Removing them resolves XTSE0020 and selects the supplied package,
  yielding `<ok/>`. The original assertion expects XTSE3000.

### Formatting, serialization and optional features (6)

- In `number-0111`, converting the three large integers through `number()`
  rounds them to one binary64 value before the position-specific
  `start-at` adjustments. Saxon confirms the explicit formula. With
  10 as the base, all three formatted numbers represent 1003.
- In `format-date-011`, only 2006-01-30 differs among 48 dates. The
  Thursday of its ISO week is February 2, placing it in week 1 of
  February. Changing 5 to 1 in that cell satisfies the XML assertion.
- `output-0724` and `attribute-0301` escape HTML `INPUT/@value` under
  [Serialization 3.1 Appendix D](https://www.w3.org/TR/2017/REC-xslt-xquery-serialization-31-20170321/#list-of-uri-attributes).
  Disabling URI escaping restores `✈` and `père` respectively.
- `type-available-0151` finds `xs:dateTimeStamp` in the built-in type
  inventory. Substituting an unknown namespace gives the expected false.
- In `evaluate-048`, lookup of `document#1` in the dynamic XPath library
  returns an empty sequence. Invoking it raises XPTY0004. The control
  finds `doc#1` and reads the declared local stylesheet.

### Parameter controls (5)

The `binding` subtests of `TestXSLTResidualCauses` use XSLT 3.0 with schema
awareness enabled. The original cases remain open. Direct Saxon HE 12.10
runs produced the catalog codes in all five cases, including the optional
diagnostic discussed below.

- `static-012` and `error-0610d` omit global integer parameters with no
  explicit default. Both are [implicitly mandatory](https://www.w3.org/TR/xslt-30/#err-XTDE0050).
  The native result is XTDE0050. Supplying 111 before static analysis in
  `static-012` yields 1110. Supplying 1 for `records` in `error-0610d`
  produces one book in `1.xml`. Moving the same declaration into the initial
  template reproduces the catalog's [XTDE0700](https://www.w3.org/TR/xslt-30/#err-XTDE0700).
- `static-013` has an explicit date default. With no override, converting
  the date to the required integer fails with [XTTE0590](https://www.w3.org/TR/xslt-30/#err-XTTE0590).
  The catalog expects XTDE0050. Supplying integer 111 yields 110889.
- `static-013c` uses that same stylesheet. In the pinned
  [catalog schema](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/admin/catalog-schema.xsd#L268-L279),
  parameter `as` is documentation only. XPath `111` supplies an integer.
  The native result is 110889. The neighboring `static-013a` and
  `static-013b` use the same literal with integer and untypedAtomic
  annotations. Both accept 110889 under the original assertions.
  Saxon reports XTTE0590 on the unused date
  default, which [section 9.2.2](https://www.w3.org/TR/xslt-30/#default-values-of-parameters)
  permits. With a valid default of 0, both engines yield 110889. Changing
  the caller expression to `xs:string(111)` produces native XTTE0590 even
  with that valid default.
- `error-0600a` defaults a template parameter to decimal 3.5. The native
  XSLT 3.0 processor applies [parameter conversion](https://www.w3.org/TR/xslt-30/#err-XTTE0590)
  to the default and reports XTTE0590. Selecting the 2.0 processor reproduces
  the catalog's XTTE0600. Changing the default to integer 7 yields 7.

### Whitespace controls (14)

The 14 cases below differ before serialization. The native tests count
whitespace-only text nodes in the result tree with XPath. The separate
`saxon` subtests compare XML tokens, including text, against Saxon HE 12.10
with indentation disabled. All 14 comparisons agree. No whitespace is
ignored by the suite runner.

- **Six expected documents contain extra indentation.** In `as-1303`,
  `as-1304`, `attribute-set-1508`, `attribute-set-1509`, `function-1701` and
  `type-0114`, the result has zero whitespace-only text nodes. Removing only
  those nodes from the expected XML yields matching tokens, both with and
  without namespace expansion. This agrees with [stylesheet whitespace
  stripping](https://www.w3.org/TR/xslt-30/#stylesheet-stripping).
- **Seven principal inputs retain layout.** The result contains five
  whitespace-only nodes in `for-each-group-085`, four each in
  `on-non-empty-004` and `on-non-empty-005`, and three each in
  `use-package-170`, `use-package-171`, `use-package-172` and `use-package-173`.
  Removing inter-element
  whitespace from an in-memory copy of the input reduces each count to
  zero and satisfies the unchanged assertion with the original stylesheet.
- **Two secondary results in one case retain layout.** In `stream-210`,
  each copied product has text before and after its `foo` child.
  `product-1-result.xml` has four whitespace-only nodes and
  `product-3-result.xml` has two. Both original assertions fail individually.
  Adding only `xsl:strip-space elements="product"` to the stylesheet in
  memory makes both pass. Saxon HE checks the output without streaming.
  The two input groups follow [source whitespace
  stripping](https://www.w3.org/TR/xslt-30/#strip).

### Schema controls (7)

The `schema-control` subtests of `TestXSLTResidualCauses` first reproduce the
original error and then edit one construct in memory. The catalog and its
assertions stay unchanged.

- In `accumulator-073`, adding `use-accumulators="f:total-price"` to the initial
  mode replaces XTDE3362 with the exact expected books, types and running totals.
- In `attribute-1506` and `attribute-1507`, declaring the document element
  `doc` as `xs:anyType` resolves XTTE1512 and exposes the expected XTTE1555.
- In `import-schema-137`, deferring validation of the local `familyname`
  element to its parent resolves XTTE1512 and exposes the expected XTTE1510.
  In `import-schema-203`, matching the imported target namespace resolves
  XTSE0220. Invocation then fails with XTDE0040 because the source has no
  principal role and the stylesheet supplies no initial template.
- In `validation-0006`, supplying 42 instead of the empty sequence resolves
  XTTE1540 and returns the integer text. In `validation-1702`, removing the
  unknown `xsi:type` resolves XTTE1515 and preserves the child with ID ABC.

## Streaming (28)

2,829 passed, 28 failed, 11,744 outside the cohort.

The `TestXSLTResidualCauses/streaming` tests reproduce all 28 mismatches
before changing one condition in memory. Among these cases, 23 show a
streamed read, four fail during compilation and one uses a grounded input.
The reviewed profile passes all 2,857 selected cases.

### Whitespace and snapshots (14)

- `sf-snapshot-0201`, `sf-snapshot-0202`, `sf-snapshot-0203`,
  `sf-snapshot-0204`, `sf-snapshot-0205`, `sf-snapshot-0206`,
  `sf-snapshot-0207`, `sf-snapshot-0208` and `sf-snapshot-0209` produce
  adjacent employee elements with no whitespace-only text nodes. Removing
  indentation from the expected XML alone satisfies every assertion.
  Only `sf-snapshot-0205` reads the input with `doc()` and has no streamed read.
  The `saxon` subtests run the nine original stylesheets with their named
  initial template and no principal input. They compare XML tokens including
  all text before the layout control. Saxon-HE grounds these source documents,
  so this comparison checks result trees only.
- `accumulator-054`, `si-for-each-807` and `su-absorbing-201` preserve
  source indentation. Adding `xsl:strip-space` for `root`, all elements,
  and `html head` respectively satisfies the original assertions, including
  the secondary document `student001.xml`.
- `si-copy-of-801` preserves one space after the verb. Removing the extra
  newline and indentation from that position in the expected paragraph
  preserves the space and satisfies the assertion.
- `su-absorbing-204` emits a line feed after each constructed element.
  Removing the explicit `xsl:text` from the recursive function produces
  the compact XML in the catalog.

### Merge and streamability (7)

- `merge-073`, `merge-081` and `si-merge-004ns` combine `for-each-item` with
  `streamable="no"`. [XTSE3195](https://www.w3.org/TR/xslt-30/#err-XTSE3195)
  requires the attribute to be absent. Omitting it satisfies the original
  assertions, including the 11,774 price keys in the last case.
- `merge-082` first reports [XTSE3300](https://www.w3.org/TR/xslt-30/#err-XTSE3300)
  for a non-streamable accumulator on the cities source. Removing that
  accumulator reference exposes XTSE3195 on the weather source.
- `merge-084` calls `last()` with an absent context size in the
  [streamed merge action](https://www.w3.org/TR/xslt-30/#xsl-merge-action).
  Removing that attribute eliminates XPDY0002 and preserves both expected
  city positions and weather values.
- `si-fork-953` groups directly inside `xsl:fork`, where the
  [grouping rules](https://www.w3.org/TR/xslt-30/#streamability-xsl-for-each-group)
  allow grouping by category and sorting by position. The author counts
  are 1, 4 and 1 with or without the sort.
- `su-shallow-descent-903` returns the input node five times. Its
  [shallow-descent](https://www.w3.org/TR/xslt-30/#category-shallow-descent)
  body is striding and motionless. The output contains five equal trees.
  Returning the parameter directly exposed a separate execution limitation.
  The same snapshot plan now handles one copy, covered independently by
  `TestXSLTStreamedShallowDescentIdentity`.

### Type annotations (4)

- `streamable-147` explicitly requests [strict source validation](https://www.w3.org/TR/xslt-30/#source-document-validation).
  Every amount tests as decimal. Switching to `strip` gives the expected false.
- `si-copy-117` and `si-copy-of-117` assign `xs:date` to an attribute whose
  value is `2.1`. The explicit type check raises
  [XTTE1540](https://www.w3.org/TR/xslt-30/#err-XTTE1540). Changing just the
  type to `xs:decimal` preserves the value.
- `si-result-document-024` expects a non-schema-aware result. Lax validation
  in this profile assigns `xs:anyType` to the undeclared description.
  Switching the secondary document to `strip` yields `xs:untyped`.

### XPath order and keys (3)

- `sf-reverse-001` reverses a sequence before a final `/@id` path step.
  That step returns nodes in document order. Using `! @id` preserves the
  reversed sequence and satisfies the original assertion.
- `si-fork-814` and `sx-MapExpr-007` duplicate the keys `country` and
  `author` respectively. These XPath map constructors raise
  [XQDY0137](https://www.w3.org/TR/xpath-31/#ERRXQDY0137). Choosing distinct
  keys produces country and book records.

## Verification and closure

Follow [suite diagnostics](language-suites.md) with `-version=3.0 -assertions
-schema-aware`. Add `-streaming-source-documents -resource-snapshots=PATH`
for the schema-aware run or `-streaming-diagnostics` for the streaming run.
Repeat both with `-corrected-expectations` as a separate control. Keep the
original and corrected reports separate and outside the repository.

The reviewed expectations yield 8,808 and 2,857 passes respectively.
Only 2,629 streaming cases have verified streaming execution. The other
dispositions are 160 static errors, two preflight errors, 60 grounded controls
and six fallback tests (`streaming-fallback-001` through `streaming-fallback-006`).
These categories do not add to the 75 failures.

For each difference, check the case rationale and normative reference in
[reviewed expectations](../build/w3c-expectations.json). For an engine defect,
add a regression, remove the obsolete correction and rerun both profiles.
For a disputed fixture, retain the original result until the publisher
resolves it. An independent run with a current licensed Saxon-EE remains
open. Historical results cover different revisions.
