# Open XSLT 3.0 cases

The [pinned W3C suite](../build/w3c-suites.json) at
`fddf1cf920087e791f13315d68dfbe874d97dc56` has 72 remaining differences
against original assertions in these two profiles. The review covers all 42
schema-aware and 30 streaming cases. The controls explain the differences
while keeping publisher results visible. The [case-by-case review](xslt-case-review.md)
links each original assertion to its observed result and the applicable
W3C rule.

Five earlier differences now pass the original assertions. These are
`validation-0201`, `override-f-020`, `number-0902`, `attribute-1506` and
`attribute-1507`.

The last two cases violate [document ID constraints](https://www.w3.org/TR/xslt-30/#err-XTTE1555)
with or without a global declaration for the root. The first repeats
an `xml:id`. The second references `ID-003` in an `xs:IDREFS` list
but defines only `ID-001` and `ID-002`. When the declaration is missing,
the processor checks the explicit root `xsi:type` on a separate copy.
Only a successful type assessment supplies annotations for the reference
check. Resolving all references leaves the missing declaration error
[XTTE1512](https://www.w3.org/TR/xslt-30/#err-XTTE1512) intact.

## Whitespace controls

The 28 layout cases cover 29 documents because `stream-210` has two
secondary results. Fifteen expectations add whitespace-only text nodes
(six schema-aware cases and nine snapshots). Eleven stylesheets preserve
source whitespace. In `si-copy-of-801` the separator between inline
elements is a single space. In `su-absorbing-204` the stylesheet writes
line feeds explicitly. The residual tests count text nodes in the
expected XML or in the result tree before serialization and retain the
original strict assertion. Removing all whitespace would also delete
the required separator in mixed content.

## Independent assertion check

The [catalog reporting rules](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/admin/catalog-schema.xsd#L2393-L2402)
allow a test expecting an error to pass with a different code.
The [W3C runner](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/runner/assert.xsl#L23-L60)
labels 19 schema-aware and two streaming outcomes `wrong-error`.
The strict reports keep all 21 failures and flag them with `wrong_error`.
Each flagged record includes the catalog branch's `expected_error_code`
and the processor's `error_code`. An `all-of` stops at the first
unsuccessful child. An `any-of` retains the last wrong code unless a
branch passes. For `evaluate-042`, `target_expression_error_code` is
`XPST0008` while the enclosing instruction raises
[XTDE3160](https://www.w3.org/TR/xslt-30/#err-XTDE3160). Only the
outer code participates in the assertion.

The [individual findings](xslt-case-review.md) cover three groups.

- Five validation and import cases distinguish explicit type validation,
  lax assessment and a schema namespace mismatch. The same code selection
  applies to `xml:id` and to a local `xsi:type` on an undeclared element.
  In the latter case [XSD assessment](https://www.w3.org/TR/xmlschema-1/#cvc-assess-elt)
  supplies a type. The XSLT instruction still requests lax validation,
  so invalid content raises [XTTE1515](https://www.w3.org/TR/xslt-30/#err-XTTE1515).
- Eight package, namespace and cycle cases include two package fixtures
  where removing misplaced arity suffixes exposes the intended duplicate
  component error. Four attribute-set cycles are catchable at run time
  under XSLT 3.0.
- Eight parameter, dynamic evaluation and context cases distinguish
  missing global bindings from missing template parameters, incompatible
  defaults from absent defaults, static errors in a target XPath from
  dynamic calls, and an absent context item from a parentless node.

Of the other 51 cases, 28 differ in whitespace text nodes, ten differ in
other values or types, ten raise an unexpected error and three produce a
result where an error was required. This leaves 23 schema-aware and 28
streaming differences under the catalog reporting convention.

We applied the pinned W3C assertion and comparison stylesheets with
Saxon-HE 12.10 to the implementation's outputs or error codes for 71 cases.
This checks the assertions independently of the Go runner. It does not
independently execute the schema-aware or streaming transformations.
For `si-result-document-024`, serialization would discard the type.
Direct inspection of the selected secondary XDM node confirmed
`xs:anyType`. The control with validation set to strip yields `xs:untyped`.

Two related regression tests cover defects outside these 72 cases.
An unknown `xml:space` value leaves inherited preservation intact in
both tree and streaming execution under [XML §2.10](https://www.w3.org/TR/xml/#sec-white-space)
and [XSLT §4.4.2](https://www.w3.org/TR/xslt-30/#strip).
After preprocessing, [xsl:use-package](https://www.w3.org/TR/xslt-30/#element-use-package)
rejects unexpected children and non-whitespace text with XTSE0010.

## Review of the original 47 cases outside wrong-error

The 28 layout cases produce 29 documents because `stream-210` has two
secondary results. An independent comparison of expanded names, attribute
values and text found only XML whitespace differences. Fifteen cases have
extra indentation in the expected results and eleven retain source layout.
The last two are `si-copy-of-801` (one space instead of an indented line
break) and `su-absorbing-204` (explicit `xsl:text`). The strict comparison
preserves these differences. The [case review](xslt-case-review.md) also
covers the nine remaining schema-aware and ten remaining streaming cases.

Checking explicit accumulator names also revealed four previously
undetected errors in the streaming cohort. In `accumulator-033s`,
`accumulator-042`, `accumulator-043` and `accumulator-069`, a grounded
mode names accumulators without streamable declarations. The strict run
now reports XTSE3300. Changing only the list to `#all` in memory
reproduces all four original XML results.

### Rechecking the four accumulator cases

[Section 18.2.2](https://www.w3.org/TR/xslt-30/#err-XTSE3300) requires
a declared-streamable accumulator for each explicit name. Whether the
initial mode is declared streamable is a separate question. In the first
three cases the catalog requests a streamed source. In `accumulator-069`
the static parameter `STREAMABLE=false()` disables streaming on the mode
and all three declarations. None of these settings exempts an explicit
list from the static check in the streaming profile.

In eight independent executions with Saxon-HE 12.10, the original
stylesheets and their `#all` variants produced the expected XML on
ordinary input. This verifies the transformation results under ordinary
execution. HE does not establish streamability. The Go regression tests
also check that an ordinary compilation followed by `ExecuteStream`
detects invalid explicit accumulator references before reading the input.

### Related regressions

The following tests exercise the distinctions on small stylesheets.

- [Whitespace declarations](https://www.w3.org/TR/xslt-30/#strip) with
  overlapping `*:local` and `prefix:*` tests use declaration order on a tie.
  Identical tests at the same import precedence still raise XTSE0270
  even if a higher precedence rule also matches.
- [Package acceptance](https://www.w3.org/TR/xslt-30/#element-accept)
  checks visibility on the winning explicit rule for each function arity.
- [Merge sources](https://www.w3.org/TR/xslt-30/#element-merge-source)
  require an NCName when named. XTSE3195 also applies during ordinary
  compilation, including when `streamable="no"` is explicitly supplied
  with `for-each-item`.
- [Accumulator lists](https://www.w3.org/TR/xslt-30/#err-XTSE3300) use
  XML whitespace and reject duplicate tokens, invalid names and mixed
  `#all` lists. Name resolution allows forward declarations. The streaming
  and static streamability profiles also check the streamable declaration
  on explicitly named accumulators. The compiler checks the lexical
  forms of `streamable` and `phase` and trims only XML whitespace.
- [Stylesheet extraction](https://www.w3.org/TR/xslt-30/#stylesheet-stripping)
  preserves inherited `xml:space` through unrecognized values in nested
  stylesheets, including simplified imports and includes.
- [Number formatting](https://www.w3.org/TR/xslt-30/#element-number)
  applies decimal padding and grouping to the digits after rebasing with
  `start-at`. The minus sign precedes the formatted magnitude, including
  for non-ASCII digits and numbers exceeding the signed 64-bit range.
  Alphabetic formats also retain grouping when a nonpositive value
  requires decimal fallback.

## Further cases passing the original assertions

- In `accumulator-038`, the rule `$value, name(.)` always contributes an
  `xs:string` on successful evaluation. Function conversion cannot turn
  that item into an `xs:integer`. [XSLT 3.0 §5.2](https://www.w3.org/TR/xslt-30/#expressions)
  permits reporting XPTY0004 during static analysis, even for an unused
  rule. Both private and public versions of `main` now get XPTY0004.
  With `string-length(name(.))`, the private template still gives XTDE0040.
- `static-013c` passes with the optional [unused default diagnostic](https://www.w3.org/TR/xslt-30/#default-values-of-parameters).
  The declared integer parameter has a date default. The compiler checks
  literals and built-in schema constructors on literals even when a value
  is supplied. The neighboring `static-013a` and `static-013b` allow the
  same XTTE0590. All three invocations supply the XPath integer 111.
  The [catalog parameter type](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/admin/catalog-schema.xsd#L268-L279)
  is descriptive. With a valid default of 0, all three yield 110889.
- In `import-schema-137`, `z:person` already has an invalid first child
  `z:title` when the constructor for `z:familyname` fails. The required
  first element is `z:first`. The processor reports [XTTE1510](https://www.w3.org/TR/xslt-30/#err-XTTE1510)
  only when the schema rules out that first child. It never checks a
  partial tree for missing trailing children.
- `si-fork-814` and `sx-MapExpr-007` duplicate the keys `country` and
  `author`. Map constructors in stylesheet expressions now report XTDE3365
  under [XSLT 3.0 §21.4](https://www.w3.org/TR/xslt-30/#map-constructors).
  Standalone XPath and the target of `xsl:evaluate` retain
  [XQDY0137](https://www.w3.org/TR/xpath-31/#ERRXQDY0137).
  Saxon-HE 12.10 reports XQDY0137 even in stylesheet expressions.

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

The schema-aware case `catalog-005b` validates stylesheets across the
suite. It exceeded its deadline during concurrent runs. A full profile
run in isolation with `GOMAXPROCS=2` passed it at the original deadline.

## Cross-checks across profiles

The [W3C comparison stylesheet](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/runner/compare.xsl)
ran under Saxon-HE 12.10 with `d:compare` and flag `F`. It confirmed
differences in all 29 documents from the 14 whitespace cases in each
profile. The count includes both secondary results of `stream-210`.
The difference in `si-copy-of-801` concerns text content. The other
comparisons found different node kinds.

Regression checks cover related compiler and execution defects that do
not change the original assertions.

- Namespace prefixes, space-stripping name tests and attribute-set
  references use XML whitespace as separators. A nonbreaking space
  cannot separate two names. Invalid tokens in `use-attribute-sets` raise
  [XTSE0710](https://www.w3.org/TR/xslt-30/#err-XTSE0710), as in
  `error-0710d`. Attribute sets resolve locally declared prefixes at the
  declaration. A child `xsl:attribute` can rebind a prefix for its name
  template and selection without affecting the next attribute.
- Accumulator rule patterns and selections see the same inherited or
  locally reset `xpath-default-namespace`.
- Streaming plans compare expanded variable names in grouping, temporary
  trees, result type tests and tunnel parameters. The regression variants
  use different prefixes bound to the same namespace. The principal
  document copy optimization also checks that the parameter admits
  any document before bypassing function argument conversion.
- `xsl:accept` and `xsl:expose` require empty content after stylesheet
  preprocessing. Preserved text triggers [XTSE0260](https://www.w3.org/TR/xslt-30/#err-XTSE0260).
- An unsupported `xsl:number` token such as `foo` falls back to `1`
  under [XSLT 3.0 §12.4](https://www.w3.org/TR/xslt-30/#convert).
  Only decimal pictures supply padding. The processor retains its
  all-zero picture extension for each decimal digit family. When a Roman
  or circled number exceeds the supported range, the decimal fallback
  preserves grouping separators, including for arbitrary-size integers.

## Schema-aware (42)

8,766 passed, 42 failed, 5,793 outside the profile.

The controls below cover all 42 differences. They exercise the original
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
  The suite records XPST0008 in `target_expression_error_code`.
  The enclosing `xsl:evaluate` reports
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

### Packages and visibility (4)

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
  `TestXSLTNumberPrecisionBeforeRebasing` checks the same conversion at
  the binary64 precision boundary. `TestXSLTNumberConversionBudget` checks
  that conversion to a large integer consumes the shared operation budget
  even inside `xsl:try` and in compatibility mode.
- In `format-date-011`, only 2006-01-30 differs among 48 dates. The
  Thursday of its ISO week is February 2, placing it in week 1 of
  February. Changing 5 to 1 in that cell satisfies the XML assertion.
  `TestXSLTISOWeekOfMonthAtMidnightGap` covers the same boundary rule
  when a local clock skips midnight at the start of a Monday.
- `output-0724` and `attribute-0301` escape HTML `INPUT/@value` under
  [Serialization 3.1 Appendix D](https://www.w3.org/TR/2017/REC-xslt-xquery-serialization-31-20170321/#list-of-uri-attributes).
  Disabling URI escaping restores `✈` and `père` respectively.
- `type-available-0151` finds `xs:dateTimeStamp` in the built-in type
  inventory. Substituting an unknown namespace gives the expected false.
- In `evaluate-048`, lookup of `document#1` in the dynamic XPath library
  returns an empty sequence. Invoking it raises XPTY0004. The control
  finds `doc#1` and reads the declared local stylesheet.

### Parameter controls (4)

The `binding` subtests of `TestXSLTResidualCauses` use XSLT 3.0 with schema
awareness enabled. The original cases remain open. Direct Saxon HE 12.10
runs produced the catalog codes in all four cases.

- `static-012` and `error-0610d` omit global integer parameters with no
  explicit default. Both are [implicitly mandatory](https://www.w3.org/TR/xslt-30/#err-XTDE0050).
  The native result is XTDE0050. Supplying 111 before static analysis in
  `static-012` yields 1110. Supplying 1 for `records` in `error-0610d`
  produces one book in `1.xml`. Moving the same declaration into the initial
  template reproduces the catalog's [XTDE0700](https://www.w3.org/TR/xslt-30/#err-XTDE0700).
- `static-013` has an explicit date default. With no override, converting
  the date to the required integer fails with [XTTE0590](https://www.w3.org/TR/xslt-30/#err-XTTE0590).
  The catalog expects XTDE0050. Replacing the default with 0 yields 0.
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

### Schema controls (4)

The `schema-control` subtests of `TestXSLTResidualCauses` first reproduce the
original error and then edit one construct in memory. The catalog and its
assertions stay unchanged.

- In `accumulator-073`, adding `use-accumulators="#all"` to the initial
  mode replaces XTDE3362 with the exact expected books, types and running totals.
  The input is unstreamed and the accumulator declares `streamable="false"`.
  Using `#all` avoids naming it in a list subject to
  [XTSE3300](https://www.w3.org/TR/xslt-30/#err-XTSE3300).
- In `import-schema-203`, matching the imported target namespace resolves
  XTSE0220. Invocation then fails with XTDE0040 because the source has no
  principal role and the stylesheet supplies no initial template.
- In `validation-0006`, supplying 42 instead of the empty sequence resolves
  XTTE1540 and returns the integer text. In `validation-1702`, removing the
  unknown `xsi:type` resolves XTTE1515 and preserves the child with ID ABC.

## Streaming (30)

2,827 passed, 30 failed, 11,744 outside the cohort.

The `TestXSLTResidualCauses/streaming` tests reproduce all 30 mismatches
before changing one condition in memory. Among these cases, 21 show a
streamed read, eight fail during compilation and one uses a grounded input.
The reviewed profile passes all 2,857 selected cases.

The [forward selection API](streaming.md#guaranteed-streamable-forward-selection)
has separate regressions for ancestor filters and sibling positions.
`TestGuaranteedStreamableSiblingFocus` checks predicate order against ordinary
tree execution. `TestCompareSaxonStreamableSiblingFocus` repeats two selections
against grounded Saxon-HE. `TestCompareSaxonStreamablePrefixChains` adds
nested filtered positions, modulo and range tests, and selection across
parent groups through chained `last()-N` filters sharing an eight-copy limit.
`TestGuaranteedStreamableTerminalLimits` and `TestGuaranteedStreamableCopyWindow`
cover early output, record limits and malformed trailing input. These checks do not
change the W3C cohort or its streaming execution counts.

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
  A second control keeps both counter expressions, marks the two
  accumulators streamable and supplies the weather URI with
  `for-each-source`. It checks actual streaming of the cities and both
  original positions (1 and 1053). The planner can compare integer and
  decimal counters exactly and bind local variables to the current group
  or a self-axis subset. It still rejects actions that return live rows.
- `merge-084` calls `last()` with an absent context size in the
  [streamed merge action](https://www.w3.org/TR/xslt-30/#merge-action).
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
  The original assertion passes in the Basic streaming profile.

### XPath order (1)

- `sf-reverse-001` reverses a sequence before a final `/@id` path step.
  That step returns nodes in document order. Using `! @id` preserves the
  reversed sequence and satisfies the original assertion.

## Verification and closure

Follow [suite diagnostics](language-suites.md) with `-version=3.0 -assertions
-schema-aware`. Add `-streaming-source-documents -resource-snapshots=PATH`
for the schema-aware run or `-streaming-diagnostics` for the streaming run.
Repeat both with `-corrected-expectations` as a separate control. Keep the
original and corrected reports separate and outside the repository.

The reviewed expectations yield 8,808 and 2,857 passes respectively.
Only 2,626 streaming cases have verified streaming execution. The other
dispositions are 164 static errors, two preflight errors, 59 grounded controls
and six fallback tests (`streaming-fallback-001` through `streaming-fallback-006`).
These categories do not add to the 72 failures.

For each difference, check the case rationale and normative reference in
[reviewed expectations](../build/w3c-expectations.json). For an engine defect,
add a regression, remove the obsolete correction and rerun both profiles.
For a disputed fixture, retain the original result until the publisher
resolves it. An independent run with a current licensed Saxon-EE remains
open. Historical results cover different revisions.
