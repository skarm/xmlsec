# Open XSLT 3.0 cases

The [pinned W3C suite](../build/w3c-suites.json) at
`fddf1cf920087e791f13315d68dfbe874d97dc56` has 75 remaining differences
against original assertions in these two profiles. Each group below describes
what to investigate. A difference alone does not establish an engine defect.
The previous 78 also included `validation-0201`, `override-f-020` and
`number-0902`, which now pass the original assertions.

## Schema-aware (47)

8,761 passed, 47 failed, 5,793 outside the profile.

- Check whitespace in expected XML against stylesheet text stripping
  (`as-1303`, `as-1304`, `attribute-set-1508`, `attribute-set-1509`,
  `function-1701`, `type-0114`) and preserved source text
  (`for-each-group-085`, `on-non-empty-004`, `on-non-empty-005`,
  `use-package-170`, `use-package-171`, `use-package-172`, `use-package-173`,
  `stream-210`). Compare text nodes before serialization.
- Check global versus template parameter binding, supplied types and catalog
  literals in `static-012`, `static-013`, `static-013c`, `error-0600a`,
  `error-0610d`.
- Check error phase and allowed codes for circularity (`error-0720a`,
  `error-0720b`, `error-0720c`, `error-0720d`), absent focus
  (`error-1370a`, `error-1380a`), dynamic evaluation (`evaluate-042`)
  and extension declarations (`extension-functions-0105`).
- Verify schema edition, imports and attribute validation in `validation-0006`,
  `validation-1702`, `import-schema-137`, `import-schema-203`, `attribute-1506`,
  `attribute-1507`. Confirm source validation requirements for
  `type-functions-0101`, `type-functions-0401`.
- Check package visibility and component conflicts in `accumulator-038`,
  `expose-926`, `package-021err`, `package-022err`, `package-200`.
  Review accumulator semantics separately in `accumulator-073`.
- Check numbering and date formatting (`number-0111`, `format-date-011`),
  URI handling of INPUT/@value (`output-0724`, `attribute-0301`) and optional
  feature availability (`type-available-0151`, `evaluate-048`).

## Streaming (28)

2,829 passed, 28 failed, 11,744 outside the cohort.

- Trace whitespace through copying and snapshots in `accumulator-054`,
  `sf-snapshot-0201`, `sf-snapshot-0202`, `sf-snapshot-0203`,
  `sf-snapshot-0204`, `sf-snapshot-0205`, `sf-snapshot-0206`,
  `sf-snapshot-0207`, `sf-snapshot-0208`, `sf-snapshot-0209`,
  `si-copy-of-801`, `si-for-each-807`, `su-absorbing-201`, `su-absorbing-204`.
- Recheck merge source constraints and focus in `merge-073`, `merge-081`,
  `merge-082`, `merge-084`, `si-merge-004ns`. Derive posture and sweep
  for `si-fork-953` and `su-shallow-descent-903` before changing XTSE3430.
- Verify typed input and validation in `streamable-147`, `si-copy-117`,
  `si-copy-of-117`, `si-result-document-024`.
- Check document order in `sf-reverse-001` and duplicate map keys in
  `si-fork-814`, `sx-MapExpr-007`.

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
