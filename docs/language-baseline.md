# Language validation profiles

The language gate checks complete pinned QT3 and xslt30-test catalogs under
thirteen configurations. [w3c-suites.json](../build/w3c-suites.json) pins publisher
revisions; [language-suites](language-suites.md) gives commands and prerequisites.

## Native XPath 1.0 and XSLT 1.0

The 1.0 profiles use the [XPath Recommendation](https://www.w3.org/TR/1999/REC-xpath-19991116/)
and the [XSLT Recommendation](https://www.w3.org/TR/1999/REC-xslt-19991116/)
with the corrections selected in the [register](conformance.json).
They have 32 and 75 registered contracts respectively. Each contract links
a positive case and a boundary case to the matching independent comparison.
The boundary may have a valid but different result. Additional rejection
tests cover grammar, scope, types and required stylesheet errors.

Run the paired cases and verify their captured evidence from the repository root
with `xmllint` and `xsltproc` on PATH. Use a fresh directory outside the checkout.

```sh
work=$(mktemp -d)
go run ./tests/cmd/dev proof capture -out "$work/legacy.json" -- \
  -tags=interop -run='^Test(XPath10|XSLT10|CompareLibxmlXPath10|CompareLibxslt10)' ./transform
go run ./tests/cmd/dev proof merge -out "$work/events.json" "$work/legacy.json"
XMLSEC_P3_TEST_EVENTS="$work/events.json" go test -count=1 ./tests/cmd/dev \
  -run='^TestLanguageNormativeEvidence$/^N-(XP10|XPATH10|XSLT10)-'
```

The comparator checks scalar XPath results and serialized XSLT results.
For XML and HTML it tolerates an optional final newline and differences in
XML declaration spacing and explicit UTF-8 encoding. The engine's declaration
is separately checked for the XSLT E3 case. For embedded modules, libxml2
selects the element by ID before libxslt loads it. XML 1.1 inputs exercise
the engine's parser locally. The independent processor receives the equivalent
normalized XML 1.0 tree. The register records these limits.

These checks cover the selected host contracts. They do not establish full
processor conformance or expand resource resolver permissions. Modern
compatibility runs below use a different grammar and processor.

## Catalog profiles

The five primary runs use XSD 1.0, enabled XSLT assertions, default engine budgets
and the runner's default per-case deadline:

- QT3 with XPath 2.0, 3.0 and 3.1.
- xslt30-test with XSLT 2.0 and 3.0.

Run complete catalogs without filters or a case-count limit. Unsupported
mandatory behavior remains a failure. The separate schema-aware and
forward-streaming profiles have their own focused tests and capability
records.

## Required controls

Eight additional full-catalog runs select:

- XPath 3.1 and XSLT 3.0 with XSD 1.1: two runs.
- XSLT 3.0 with assertions disabled: one run.
- XPath 3.1 and XSLT 3.0 with expanded language budgets: two runs.
- XPath 2.0, 3.0 and 3.1 with XPath 1.0 compatibility: three runs.

Datatype editions do not enable schema validation. Expanded budgets retain
bounded work/depth and the per-case deadline. Compatibility runs select explicit
matching catalog dependencies. The standalone suite command exits nonzero when
no applicable case passes.

## Local XPath 2.0 compatibility check

Run `go test -count=1 -v ./tests/cmd/dev -run '^TestLocalXPath20Compatibility$'`
to exercise XPath 2.0 with the XPath 1.0 compatibility property enabled and
disabled using project-owned cases. The pinned QT3 catalog has no applicable
case for this profile: its explicit compatibility cases require XPath 3.0
through a test-set or case dependency. The complete XPath 2.0 compatibility
report still records every publisher outcome. The language gate accepts this
empty profile only after checking the pinned catalog's applicability and
confirming that both current local controls passed. Other profiles require a
passing publisher case.

## Typed values and XSLT 1.0 behavior in a 3.0 stylesheet

`TestSchemaAwareXPath` and `TestXPathTypedCardinalityAfterAtomization`
exercise [XPath atomization](https://www.w3.org/TR/xpath-31/#id-atomization)
on a validated document. A list of user-defined decimal values contributes
two atoms. A nilled element contributes none. The tests cover comparisons,
casts, aggregates, type checks, arrays and function argument conversion,
including cardinality errors.

`TestXSLTCompatibleTypedAtomization` checks the same inputs with
[`xsl:value-of`](https://www.w3.org/TR/xslt-30/#value-of) and
[`xsl:number`](https://www.w3.org/TR/xslt-30/#number). Local 1.0 behavior
selects the first value after atomization. An explicit separator on
`xsl:value-of` retains all values. `TestXSLTCompatibleArrayAtomization`
covers the Basic processor with nested arrays and empty members.
`TestCompareSaxonCompatibleArrayAtomization` checks that Basic case
independently with Saxon-HE under the `interop` build tag.

## Results and evidence

Reports bind outcomes to source, catalog and configuration identities. The
[normative register](conformance.md) separately links obligations to exact tests,
publisher cases and independent evidence. Preserve original failed assertions
and classify their causes; pass rates do not measure normative coverage.

The [executable gate](language-suites.md#executable-clause-and-failure-evidence)
rejects stale reports, skipped witnesses and unclassified failures. Keep external
inputs and generated reports outside Git.
