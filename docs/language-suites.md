# XPath and XSLT suite diagnostics

The development runner reads unmodified official [QT3](https://github.com/w3c/qt3tests)
and [xslt30-test](https://github.com/w3c/xslt30-test) checkouts, pinned in
[w3c-suites.json](../build/w3c-suites.json). It downloads nothing. HEAD must match
the pin, and tracked/untracked changes are rejected before and after execution.

These diagnostics record implementation, harness and resource failures. A passing
selection is not complete conformance; [language-baseline](language-baseline.md)
defines the thirteen full-catalog configurations.

## Inputs and licenses

Clone complete repositories outside this checkout and select the pinned revisions.
Retain publisher/contributor and file-specific notices; the pin's license URL does
not replace those notices. Upstream test files are not redistributed here.

The adapter needs Git, the repository Go toolchain and existing module dependencies.
Assertions use the public engine under test, so the adapter is not an independent
oracle for every assertion primitive.

## Run a selection

```sh
go run ./tests/cmd/dev suites -suite=qt3 -dir=/absolute/path/to/qt3tests \
  -version=3.1 -sets='^fn-subsequence$' -report=/tmp/qt3.json
go run ./tests/cmd/dev suites -suite=xslt30 -dir=/absolute/path/to/xslt30-test \
  -version=3.0 -sets='^(expand-text|deep-equal)$' -report=/tmp/xslt.json
```

QT3 versions are 2.0/3.0/3.1; XSLT versions are 1.0/2.0/3.0. `-sets` and `-match`
are regular expressions. Omit filters and leave `-limit=0` for complete catalogs.
The default per-case deadline is `-timeout=20s`.

`-xsd-version=1.0|1.1` selects the schema datatype and regex edition; suite
default is 1.0. Add `-schema-aware` to enable schema imports, source validation
and typed evaluation for the applicable XPath and XSLT cases. The default profile
keeps schema-dependent cases out. The runner compiles the schemas declared by the
test environment and respects each source's validation mode.
`-xml-version=1.0|1.1` selects the XML input and character profile, independently
of the schema datatype edition. The default is XML 1.0 Fifth Edition. Use a
separate XML 1.1 run for publisher cases that require XML 1.1 behavior.
`-xpath10-compatibility` selects explicitly matching QT3 dependencies; XSLT uses
stylesheet-local modes. `-assertions` enables direct XSLT assertions, default off.
Nested `fn:transform` retains its own assertion option.

`-limits=default` uses public budgets. `-limits=language` expands input/resource
reads to 32 MiB, aggregate resource/output budgets to 64 MiB, programs to 1 MiB,
and nodes to two million. The operation budget and case deadline come from the
default profile.

The default output and intermediate-value budget is 56 MiB. Absolute document
URIs contribute to the charge in the catalog self-checks.

For schema-aware XSLT, the runner allows 138,650,000 operations, 6,842
resource loads, 1,243,100 items and 64 MiB of output to cover the
catalog self-checks. The default case deadline is 45 seconds for XML 1.0 and
150 seconds for XML 1.1, where catalog-005 validates the stylesheets
and the runner allows 145,000,000 operations. `-timeout`
overrides that deadline.

For the large catalog and map fixtures, `-limits=stress -timeout=30s` selects
the same input and program limits as `language`, with 16,384 external loads,
256 MiB each of aggregate resources and output, five million items, 200
million operations and a depth of 512. The 30-second execution cap is finite
and the separate case timeout still applies. Use this profile alongside the
default run to distinguish size or depth limits from language discrepancies.

Reports are written before nonzero exit on applicable failures. No passing
applicable case also means failure. Outcomes are:

- `passed`: the selected assertion accepted the result or expected standard error.
- `failed`: assertion, implementation, limit, panic, dependency or harness failure;
  `kind` and `reason` identify the cause.
- `skipped`: excluded by explicit filters or case-count limits.
- `not-applicable`: a known dependency excludes the selected profile.

For original XSLT assertions, `wrong_error: true` marks a strict
failure where the [W3C runner](xslt-open-cases.md#independent-assertion-check)
would report a different error code. This flag does not change totals,
exit status or corrected expectations.

Missing mandatory implementation and unknown dependencies remain failures.
The standard profiles exclude W3C streaming and XQuery. The XSLT-only
`-streaming-source-documents` option additionally checks the publisher's
`source-document` test set through the bounded `xsl:source-document` path.
It enables static streamability checks for the streaming cases and uses
ordinary evaluation for the test set's `non-stream-*` controls. Cases that
require a broader streaming implementation remain inapplicable.
The `streamed_source_document` field identifies successful invocations that
completed bounded reading. An expected language error can pass independently.
In this probe a principal source declared with `streaming="true"` is opened
directly as a stream when it is a complete, unvalidated XML file. The
`streamed_principal_source` field records successful execution through that
entry point. A separate `xsl:source-document` can reopen the same URI.

Run the remaining streaming cohort with `-streaming-diagnostics` on XSLT
3.0. It selects the cases excluded by a positive streaming or fallback
dependency or a streamed principal source, using the bounded source-document
probe as its baseline. Other catalog constraints still apply. The schema-aware
XSD 1.0 profile selects 2,857 cases at the current pin. Use `-sets` and `-match`
to narrow the run.

Each selected case records the triggering catalog dependencies, the checked
compilation outcome and error code, the invocation path, and the execution
outcome and error code under `streaming_diagnostic`. The stream flags confirm
completed reads. The `fallback` path permits grounded execution for cases
that explicitly request fallback. The `streaming-unavailable` status identifies
an unavailable execution path or a matching result or dynamic error without
proof of streamed input. The `disposition` field and the report's
`streaming_dispositions` totals distinguish adapter input and invocation
restrictions, refusals from the engine, ordinary resource access and matching
errors without a completed read. A matching error without evidence can have
occurred after a partial read. Explicit fallback and reviewed grounded controls
can pass without setting a stream flag. The diagnostic evaluates
`xsl:supports-streaming` in the bounded streaming profile as a grounded
control. The assertion needs no source document. Explicit fallback runs
use the basic profile. When a case requests both streaming and fallback
and passes strict compilation, the runner first checks the fallback result.
It then repeats the assertion with fresh inputs and fallback disabled.
The report records the first success in `fallback_passed` and the strict
invocation in the usual evidence fields. A matched static XSLT error
has disposition `static-error` and execution `not-run`.
Static mismatches still count as failures. Diagnostic
failures produce a nonzero exit status after the report is written. The report
continues to declare `w3c_streaming=false`.

Unicode dependencies require an exact edition. The current toolchain uses
Unicode 17.0. The unicode-90 and regex-classes sets depend on 9.0 and 6.0
respectively. These sets check edition-specific character classes and counts.
[Functions and Operators](https://www.w3.org/TR/xpath-functions-31/#conformance)
allows the processor to select its Unicode edition. Historical tables are
outside this profile. Numbering ranges are also exact because boundary
cases check fallback beyond the last supported symbol.

A resource deadline cannot satisfy
an expected language error; unsupported assertions cannot pass through negation.

For an evaluated case, `applicability_issues` lists each unmatched or unresolved
condition with its origin. Malformed declarations fail even if another condition
excludes the case. Otherwise, `reason` summarizes the first known exclusion or
the unresolved dependencies. A `requires-harness` issue reports missing setup
support, such as strict source validation. Preparation still reports that error
when the case is applicable.

The runner automatically applies the reviewed, revision-bound dependency
corrections in [w3c-applicability.json](../build/w3c-applicability.json). Each
entry drops one exact inherited condition that conflicts with the exact local
condition retained for that case. Reports identify corrected cases with
`corrected_applicability` and record the manifest's SHA-256 digest. Publisher
queries, stylesheets and assertions are preserved by these dependency corrections.

## Reviewed expectations

See the [open XSLT cases](xslt-open-cases.md) for the remaining differences
by profile and the criteria for retiring corrections.

The default reports use the original publisher assertions. For XPath 3.1
and XSLT 3.0 runs, `-corrected-expectations` selects the matching
case-level replacements in [w3c-expectations.json](../build/w3c-expectations.json).
Each replacement names its case, explains the change and cites the relevant W3C
recommendation. The runner requires the matching publisher revision.
Corrections default to XSD 1.0. An explicit `xsd_version` selects one edition or
uses `"both"` for a correction that applies to XSD 1.0 and 1.1.
A `strict_source` entry enables strict validation on the named context source
in the schema-aware profile when the catalog omits its validation mode.
Reports record the correction file's SHA-256 digest, mark replacement assertions
with `corrected_expectation`, and mark source corrections with `corrected_source`.

The following commands run both complete catalogs with the reviewed expectations
and default budgets. The XSLT run uses an offline snapshot for a catalog-declared
remote fixture.

```sh
go run ./tests/cmd/dev suites -suite=qt3 -dir=/path/to/qt3tests \
  -version=3.1 -corrected-expectations -report=/tmp/qt3-corrected.json
go run ./tests/cmd/dev suites -suite=xslt30 -dir=/path/to/xslt30-test \
  -version=3.0 -assertions -corrected-expectations \
  -resource-snapshots=/path/to/manifest.json -report=/tmp/xslt-corrected.json
```

In the original XPath 3.0 catalog, `serialize-xml-025b` now passes.
[Serialization §3.1](https://www.w3.org/TR/2014/REC-xslt-xquery-serialization-30-20140408/#serparams-in-xdm-instance)
checks for duplicate expanded names across all parameter elements.
The processor reports SEPM0019 before checking the individual elements
against the parameter schema. A single foreign parameter still produces
SEPM0017 under 3.0. The full run passed 19,286 of 19,299 applicable cases.

The thirteen required baseline reports continue to use original assertions.
For a complete QT3 XML 1.1 run, add `-xml-version=1.1` to the QT3 command.
For a complete XSLT XML 1.1 run, add `-xml-version=1.1 -limits=stress -timeout=30s`
to the XSLT command. The additional XSLT catalog self-checks
require the expanded finite budgets. For XML 1.1 with `-schema-aware`,
omit the explicit timeout to allow the longer check.

## Deterministic environment and boundaries

The default clock is `2026-01-01T00:00:00Z`; `-current-time` selects another fixed
RFC 3339 instant. Timezone is UTC and the default collation is codepoint.
The default language is English. `-language=en|de|fr|it|fr-CA` selects the
language shared by the test and its assertions. English, German, French and
Italian also select matching formatting dependencies. Canadian French is
available for tests of the dynamic default language. The German and Italian
profiles recognize the catalog's named ordinal word forms. The German profile
also recognizes its grammatical suffixes for ordinal numbering.
An `xsl:number` instruction with no `lang` attribute uses English.

The XSLT runner selects the highest declared package version satisfying the
stylesheet's constraint by default. Set `-package-version-resolution=lowest`
to select the lowest matching version and its associated catalog dependencies.
Reports record both selections under `default_language` and
`package_version_resolution`.

Reports record pins, source/executable hashes, platform, versions and settings.
Source changes during execution invalidate the run.

The resolver reads local paths confined to the suite checkout. Traversal and
escaping symlinks fail. There is no network fallback or result-document filesystem
writer. Catalog/file URI references honor percent encoding and inherited
`xml:base`; resource identity is tracked separately.
The pinned checkout retains the original publisher octets, including encoding declarations.

For a catalog-declared remote file, `-resource-snapshots=/path/manifest.json`
allows an offline snapshot. The manifest is a JSON array with `url`, `file`
and lowercase hex `sha256` for each entry. Use the exact catalog file URL and
a path relative to the manifest directory. The runner verifies the bytes before
execution and records the supplied URLs and digests in `resource_snapshots_sha256`.
An optional `media_type` supplies the transport charset when the catalog
does not specify one. The report records these values separately.
For `available_documents`, only an exact URL listed by the current case
or set and present in the manifest is available. The HTTP resource and
HTTPS dependencies in unparsed-text-2002 and unparsed-text-2003 need
separate entries. The font document uses `text/html; charset=iso-8859-1`.
The manifest does not authorize requests for undeclared remote URLs.

The adapter supports scoped environments, typed parameters, sources, collections,
package/module declarations and initial XSLT calls. Unsupported preprocessing,
validation, metadata or assertions retain explicit outcomes. Confirmed engine
defects have component regressions. Use the normative register for coverage.

The XSLT catalog host enables legacy EXSLT Common `node-set()` and the Saxon 6
`saxon:output` spelling for secondary results returned in memory. It also
supports Saxon directory collection URIs with a nonrecursive `?select=` filename
glob within the checkout. The report records these host choices under
`legacy_xslt_extensions`.

## Executable clause and failure evidence

The [register](conformance.md) links obligations to exact publisher cases, positive/
negative subtests, independent processors/vectors and causal controls. The final
gate combines current test captures with all thirteen full-catalog reports.

Prepare both Saxon classpaths, `SERIALIZATION_SCHEMA_DIR`, `JSON_SCHEMA_FILE`,
`XMLSEC_QT3_DIR` and `XMLSEC_XSLT_DIR`; see [independent engines](testing.md#independent-engines).
`XMLSEC_REQUIRE_P3_PROOFS=1` makes missing required inputs fail.
Serialization schemas come from the W3C
[3.0](https://www.w3.org/TR/2014/REC-xslt-xquery-serialization-30-20140408/#serparams-schema)
and [3.1](https://www.w3.org/TR/2017/REC-xslt-xquery-serialization-31-20170321/#serparams-schema)
Recommendations, with SHA-256 pins over the downloaded bytes, including the
final newline:
`1b95a61f1f1ee5905898544542e7b283c7780ed63dd6313010c078183d626242` and
`f191b0dc69513670883c0abae97d1dab76965b8bfe3fb0b08a2df1b85d228cd3`.
For XPath 3.1, use the [F&O 3.1 Appendix C.2 JSON schema](https://www.w3.org/TR/2017/REC-xpath-functions-31-20170321/schema-for-json.xsd).
Its pin is `34407695050d165be14931c0f378f832d24abe3de682a069d2d6121f07661ec3`.
The older XSLT 3.0 Appendix B.1 schema has different attribute declarations and
does not supply these F&O 3.1 controls.

Keep inputs and generated captures/reports outside Git. Sources and register must
stay fixed across baseline runs and captures. Docker mounts need the checkout's
Git metadata and prepared inputs, with networking disabled.

```sh
XMLSEC_REQUIRE_P3_PROOFS=1 go run ./tests/cmd/dev proof capture \
  -out /tmp/native.proof.json -- -timeout=10m \
  -skip='^Test(Language(NormativeEvidence|ResidualCoverage)|(QT3|XSLT)ResidualCauses)$' ./...
XMLSEC_REQUIRE_P3_PROOFS=1 go run ./tests/cmd/dev proof capture \
  -out /tmp/interop.proof.json -- -tags=interop -timeout=20m \
  -run='^TestCompare' ./transform
XMLSEC_REQUIRE_P3_PROOFS=1 go run ./tests/cmd/dev proof capture \
  -out /tmp/residuals.proof.json -- -timeout=10m \
  -run='^Test(QT3|XSLT)ResidualCauses$' ./tests/cmd/dev
go run ./tests/cmd/dev proof merge -out /tmp/proof-events.json \
  /tmp/native.proof.json /tmp/interop.proof.json /tmp/residuals.proof.json
XMLSEC_REQUIRE_P3_PROOFS=1 XMLSEC_P3_TEST_EVENTS=/tmp/proof-events.json \
  XMLSEC_P3_SUITE_REPORTS='/tmp/qt20.json:/tmp/qt30.json:/tmp/qt31.json:...' \
  go test -count=1 -timeout=20m ./tests/cmd/dev \
  -run '^TestLanguage(NormativeEvidence|ResidualCoverage)$'
```

`proof capture` records actual process events, exit status and source/register
hashes before/after execution. `proof merge` validates each capture without
restamping it. Ordinary `go test -json` files or manually stamped envelopes are
not accepted. Supply all report paths using the platform path-list separator
(`:` on Unix); the command above abbreviates the thirteen-path list.

The gate rejects stale/mixed revisions, skipped witnesses, changed suite pins,
unclassified failures and diagnostics mislabeled as independent agreement.
It replays original assertions before causal counterfactuals. Captures prevent
accidental reuse; they do not authenticate deliberately edited artifacts.
