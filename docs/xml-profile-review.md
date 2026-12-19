# Review of 194 XML requirements

The [ordered checklist](xml-profile-checks.tsv) follows the 190 XML Security,
two XML 1.1 input and two XML Schema validation entries selected from the
[normative register](conformance.json) on 2026-12-19. All 64 distinct mapped test functions passed,
including eight referenced as independent checks. The first 192 have
evidence for the stated profiles. Both XSD structures entries remain open.
The counts are for selected contracts, not certification of an entire standard.

## XML and Namespaces

Each XML Security ID has a [positive and negative input](../document/testdata/xml-contracts.json).
The local test requires successful serialization of the positive input and
rejection of the negative one. JAXP compares the original and serialized
DOMs, excluding DTD nodes, and tries the negative input independently.
Of 190 pairs, 174 gave matching trees and rejection. The checklist records
the other 16, which are asserted separately in the interop test.

- JAXP rejected both inputs in three pairs involving XML version numbers
  and ordinary errors. libxml2 completed the positive inputs.
- JAXP accepted both inputs in 13 pairs. libxml2 rejected four of these
  negative inputs. For nine, only the positive tree has agreement here.
  The local checks concern entity declarations and namespace constraints
  on DTD names. An accepted negative is never counted as peer rejection.
- The application controls for diagnostics, transport, notation lookup
  and skipped entities are checked locally. DTD validation is outside the
  selected nonvalidating profile. The default security parser rejects DTDs.
- On a validity violation with conflicting element declarations, Saxon-HE
  12.10 removes two whitespace nodes that the engine retains. With reversed
  declarations both retain two. The test checks each observed result.
- XML 1.1 input and namespace handling have separate JAXP checks.
  This does not extend the canonicalization profile to XML 1.1.

The W3C XML TS 20130923 catalog produced 2,226 matches, including 252
XML 1.1 and eight NS 1.1 recommendation entries. The driver skips 359
entries marked namespace-unaware, editions 1–4 only or type error.
It measures well-formedness, accepting both valid and invalid well-formed
documents. It does not compare the publisher's OUTPUT files. The explicit
nonvalidating configuration reports the undeclared reference in E13.
The driver corrects the catalog base for the eduni/misc files.

## XML Schema

The 81,336 observations comprise 80,494 matches, 99 differences, six XML
input errors and 737 skips. XSD 1.0 produced 39,198 matches, 42 differences,
three input errors and 365 skips. XSD 1.1 produced 41,296 matches,
57 differences, three input errors and 372 skips.

- 39 inputs were accepted against an invalid expectation.
- 30 resource loads failed, 13 other compilations failed and 17 instances
  failed validation against valid expectations.
- Of the 99 differences, 33 are marked queried and two disputed-test by
  the publisher. These flags overlap the preceding categories.
- The six input errors are three malformed XML files in both editions.
- 320 instance runs lacked a compiled schema, 168 schema cases did not
  specify exactly one primary document and 249 rows lacked an applicable
  binary expectation.

The [open cases](xsd-open-cases.tsv) list differing and unreadable inputs.
Rows are edition-specific. Unversioned groups run in both editions.
The driver uses explicit schema resources, ignores instance hints and does
not fetch from the network. A matching rejection may have a different
cause, including an unavailable dependency. The reported counts are binary
outcomes only. Some unversioned schemas use 1.1-only attributes such as
notQName. Keep those observations visible when interpreting 1.0 results.
Neither differing outcomes nor tests under publisher review automatically
establish an engine defect.

### Independent XSD 1.0 replay

For the 42 XSD 1.0 differences, libxml2 2.9.13 gave the same binary result
as the engine in 33 cases and the catalog result in 9. The last column
records this comparison with the xmllint exit code. For instance cases,
use `xmllint --nonet --noout --schema primary.xsd instance.xml`.
For schema cases, supply `<probe/>` on stdin as the instance. Exit 5
means schema compilation failed. Exit 3 on the probe means compilation
succeeded and only the probe failed validation. For real instances exit
3 means rejection. Disable external catalog mappings with
`XML_CATALOG_FILES=""`. Import handling varies and an identical result
does not establish an identical cause. No XSD 1.1 inference is made from
this comparison.

## Reproduction

Use an isolated directory D containing these inputs. The command reads
the catalogs offline. Its larger XML limits apply only to diagnostics.

- [XML TS](https://www.w3.org/XML/Test/xmlts20130923.tar.gz) unpacked to
  `xmlconf/`, SHA-256 `9b61db9f5dbffa545f4b8d78422167083a8568c59bd1129f94138f936cf6fc1f`.
- [xsdtests](https://github.com/w3c/xsdtests/tree/7bc3365c652a322f3d762021b3879eb92dae7e30)
  checked out under `xsdtests/`.
- [xlink.xsd](https://www.w3.org/XML/2008/06/xlink.xsd), SHA-256
  `c83df86c7fdc16eb9c862b83dfb53fc1b1a4bcafd6e1d1217199e0188b82f24a`.
- [xml.xsd](https://www.w3.org/2001/xml.xsd), SHA-256
  `61960fb3131e38022caad5360e2f33a3382578ab3c80cd58bd74320ede61b20c`.

```sh
(cd "$D/xmlconf" && xmllint --nonet --noent --dtdattr xmlconf.xml > ../catalog.xml)
go run ./tests/cmd/xmlprofile xml "$D" > "$D/xml.tsv"
go run ./tests/cmd/xmlprofile xsd "$D" > "$D/xsd.tsv"
go test -count=1 -tags interop ./document -run 'TestXMLContracts|TestXMLListTypesLibxml'
go test -count=1 -tags interop ./tests/interop -run TestXML11JAXP -suite portable,xmlsec
go test -count=1 ./xsd
```

Check the first field of each row. A successful command means traversal
completed. The individual outcomes are ok, FAIL, input or skip. The
register and checklist identify additional tests including Saxon comparisons.
