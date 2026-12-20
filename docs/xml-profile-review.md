# Review of 194 XML requirements

The [ordered checklist](xml-profile-checks.tsv) follows the 190 XML Security,
two XML 1.1 input and two XML Schema validation entries selected from the
[normative register](conformance.json) on 2026-12-19. All 84 distinct mapped test functions passed,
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

The offline run produced 81,226 edition-specific observations. The
[ordered replay](xsd-review-312.tsv) follows the previous 89 differences,
10 input failures and 213 skips in catalog order within each group. Its
one-based row numbers refer to the unfiltered diagnostic output. No
publisher files or expectations were edited.

- XSD 1.0 produced 39,431 matches, 11 differences, 10 input failures,
  80 unscored rows, 11 unassessed instances and 10 blocked instances.
- XSD 1.1 produced 41,552 matches, 35 differences, 10 input failures,
  59 unscored rows, 11 unassessed instances and six blocked instances.
- The total is 80,983 matches, 46 differences, 20 input failures and
  177 rows outside the binary comparison. The [open cases](xsd-open-cases.tsv)
  and [remaining exclusions](xsd-skipped.tsv) retain the edition, test set,
  file and reason. A binary match only compares acceptance or rejection.

### Changes since the 80,914-match run

The first replay resolved 45 of 89 differences. The offline resolver accounts for
29 intentional omissions and four case-sensitive path comparisons.
Seven XSD 1.0 instances have late hints. Two cases need reciprocal
redefinition and two involve abstract substitution members. In idL100.v
the XSD 1.1 key field @* selects both row and xsi:nil. The latter has a
[built-in governing declaration](https://www.w3.org/TR/xmlschema11-1/#cAttribute_Declarations)
on an assessed element. The library also compares scalar and list values
of built-in instance attributes in their type's value space.

The original ten input errors remain reproducible in both editions.
Three Sun instances are malformed XML. In addB120.i the hinted schema
places an attribute inside a sequence. In addB191.v a reference to b
crosses into the absent namespace without an import. Neither compilation
failure establishes the validity of the instance.

Of 213 former skips, 23 now agree, three differ and ten have input errors.
The other 177 have the following dispositions.

- 139 have no applicable binary result. The catalog specifies another
  edition in 91 cases, a Unicode version in two, indeterminate validity in
  30 and no applicable expectation in 16. Of these probes, 68 yielded
  a binary outcome, 66 were blocked and five had input errors.
- 22 attMd instances have no governing declaration or explicit xsi:type.
  An empty-schema rejection cannot establish the intended check of the
  misspelled attributes.
- 16 instances could not run after principal schema failure. They include
  five IBM wildcard cases using 1.1 syntax in a 1.0 run, six circular
  schema cases, two ste110 instances, particlesZ001.i, particlesZ007.i
  and over027.n01.xml.

The ten newly diagnosed input errors consist of addB063.i and addB124.i
(malformed hinted XML), addB138.i and addB139.i (prefix undeclarations in
XML 1.0), and addB181.i (undefined xs:foo in an embedded schema), in both
editions. xmllint reported the namespace errors even with exit code zero.

### Normative review of 48 differences

The [48-row review](xsd-review-48.tsv) follows the catalog in diagnostic
order. It gives the applicable clause, observed values before and after
the change, and the independent Xerces stage and outcome. All 81,226
row identities and expectations are unchanged. Only two outcomes changed.

- For anyURI_b006_1356 the XSD 1.0 validator rejects a network path with
  neither authority nor path. This follows the [test group's decision on
  issue 4048](https://www.w3.org/Bugs/Public/show_bug.cgi?id=4048) on the
  ambiguous double slash. Absolute paths and XSD 1.1 remain supported.
- For complex018.xsd the [normative schema](https://www.w3.org/TR/xmlschema11-1/#normative-schemaSchema)
  requires a particle after openContent in complexRestrictionType.
  The extension grammar permits omitting it.

The remaining 46 rows keep their original FAIL status, including 35 marked
queried. The review distinguishes five edition conflicts, seven profile
choices (five location hints and two offline URI instances), one disputed
NOTATION union and 33 retained outcomes. The last group includes 22 Unicode
tests. None of these classifications changes the expected value.

For the Unicode cases the review extracted each pattern and character
reference from the original schema and instance. It checked the categories
against [UnicodeData 17.0](https://www.unicode.org/Public/17.0.0/ucd/UnicodeData.txt)
(SHA-256 `2e1efc1dcb59c575eedf5ccae60f95229f706ee6d031835247d843c11d96470c`).
The four PrivateUse patterns use the three historical ranges listed in
[XSD 1.1 §G.4.2.3](https://www.w3.org/TR/xmlschema11-2/#cces-blockesc).
All 22 match. Separate regression tests enforce the property grammar.
They reject script names and malformed block escapes while preserving
the wildcard behavior of syntactically valid unknown blocks in 1.1.

The catalog gives e1bis.xml and e1.xml opposite results for the same
document and upa2.xsd. The local e1 declaration expects an integer.
XSD 1.0 [§4.3.2](https://www.w3.org/TR/xmlschema-1/#schema-loc) provides
no exception for a repeated identical hint after namespace use in
addB163.v. The corresponding 1.1 rules allow ignoring later hints.
The particlesZ007 union uses bare NOTATION. Its expected result conflicts
with the interpretation in simple093. The implementation retains the
stricter check. Both structures requirements remain open.

### Rechecking the 46 remaining differences

[TestXSDResidualCauses](../tests/cmd/xmlprofile/residual_test.go) checks the
publisher's expectation and reproduces each difference at compilation
(12 cases) or validation (34 cases). It then varies the edition or edits
a copy in memory. Passing this diagnostic confirms the recorded behavior.
All 46 original rows still count as FAIL.

- **22 Unicode instances.** The tested values contain 63 characters
  covering 36 distinct code points. Of the 63 characters, 32 lie outside
  the Basic Multilingual Plane. Changing one such character reverses the
  pattern result in each case.
- **Six location hints.** In addB159, 161, 162, 163, 164 and 166 the
  original instances fail in 1.0 and pass in 1.1. Removing only the last
  hint makes each instance pass in 1.0.
- **Five IBM schemas.** All compile in 1.1 and reject the supplied
  instances. Permitted names pass. In ii02 the undeclared attribute
  `d` masks the exclusions. With it removed, `c:b` passes and each
  of `b:a` and `c:a` fails independently.
- **Seven other schema cases.** The controls vary substitution group
  membership (elemZ026), occurrence bounds (particlesV020 and particlesZ001)
  and particle ambiguity (particlesZ033_g). Breaking the ste110 union cycle
  allows compilation in both editions. Using an enumerated NOTATION
  restriction in particlesZ007 allows compilation but leaves the original
  question about [direct use](https://www.w3.org/TR/xmlschema11-2/#NOTATION) open.
- **Six other instances.** A URI outside the enumeration fails in both
  editions. Removing the extra hyphens fixes both gMonth values. Omitting
  the prohibited attribute in attP031.i and supplying an integer in
  e1bis.xml each restore validity.

### Review controls

The import checks cover two distinct documents declaring the same
notation and a diamond import reaching one declaration twice. The
[XSD 1.0 restriction tests](../xsd/profile_test.go) cover identical
nested choices and the occurrence gap in particlesHa147. Repeating a
pair once or twice cannot produce three elements.

The driver checks that each listed schema is reachable from a principal
document. A disconnected cycle is an input error even if another schema
in the group can compile. Cancellation, resource limits, access errors
and unsupported features do not satisfy an expected rejection.

### Independent checks

The [295 observations](xsd-peer-results.tsv) and the [312-row replay](xsd-review-312.tsv)
preserve earlier runs. A fresh Xerces replay covered all 48 original
differences. Xerces accepted both schemas now rejected by the engine.
Of the 46 remaining differences, it agreed with the engine on 26 and
with the publisher on 18. It rejected the schemas for attP031.i and
e1bis.xml before instance validation. A separate xmllint run agreed
with the Go results for those instances and the five IBM schemas.

Xerces also reproduced six malformed instances and 14 schema compilation
failures across the 20 input rows. In 88 controls for the 22 attMd rows,
both the originals and copies without the disputed attributes failed
for a missing root declaration. Supplying xsi:type="xs:anyType" in
memory made both variants pass. The original cases remain unassessed.

The replay used XMLSchemaFactory and XMLSchema11Factory from
org.opengis.cite.xerces:xercesImpl-xsd11:2.12-beta-r1667115, Eclipse XPath
processor 1.1.5-738bb7b85d and java-cup-runtime 11b-20160615. Enable secure
processing and honour-all-schemaLocations. Supply the listed principal
files to newSchema and validate only after compilation. For embedded
schemas, compile the schema subtree and select the corresponding instance
element when present. The strict resolver stops on unavailable resources.
The offline resolver requires exact filename case and reports missing
resources via a stream raising FileNotFoundException. Neither retrieves
remote resources. The libxml2 column retains prior XSD 1.0 observations.

The Go driver combines independent roots with in-memory imports and
includes. It excludes dependencies already included, overridden or
redefined. Root location hints may select sibling files with a matching
target namespace. Internal DTDs use bounded parsing without external
entity resolution. Only the diagnostic catalog opts into treating absent
locations as contributing no components. The library does not dereference
instance hints.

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
XMLSEC_XMLPROFILE_DIR="$D" go test -count=1 -run '^TestXSDResidualCauses$' ./tests/cmd/xmlprofile
go test -count=1 -tags interop ./document -run 'TestXMLContracts|TestXMLListTypesLibxml'
go test -count=1 -tags interop ./tests/interop -run TestXML11JAXP -suite portable,xmlsec
go test -count=1 ./xsd
```

Check the first field of each row. A successful command means traversal
completed. The individual outcomes are ok, FAIL, input, skip, unassessed
or unscored. The register and checklist identify additional tests including
Saxon comparisons.
