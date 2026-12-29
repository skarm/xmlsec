# Review of 194 XML requirements

The [ordered checklist](xml-profile-checks.tsv) follows the 190 XML Security,
two XML 1.1 input and two XML Schema validation entries selected from the
[normative register](conformance.json) on 2026-12-19. The initial review passed all 84 mapped test functions,
including eight referenced as independent checks. The two XSD structures
entries now have a separate classification and a declared-root replay for
the previously unassessed configurations. This completes the evidence for
all 194 selected requirements.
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

The W3C XML TS 20130923 catalog produced 2,226 matches, including 252
XML 1.1 and eight NS 1.1 recommendation entries. The driver skips 359
entries marked namespace-unaware, editions 1–4 only or type error.
It measures well-formedness, accepting both valid and invalid well-formed
documents. It does not compare the publisher's OUTPUT files. The explicit
nonvalidating configuration reports the undeclared reference in E13.
The driver corrects the catalog base for the eduni/misc files.

### Canonicalizing XML 1.1 input

[Canonical XML 1.1](https://www.w3.org/TR/xml-c14n11/) defines an
algorithm over XML 1.0 data. The local `c14n.Options.AllowXML11` option
admits XML 1.1 through a separate preprocessing step. It applies to
octets, snapshots, elements and node sets. Without the option,
`WriteOctets` now rejects an explicit XML 1.1 declaration instead of
using the DTD parser's XML 1.0 version compatibility behavior.
The XMLDSig parser and Minimal Canonicalization keep their existing scope.

- [TestXML11Canonicalization](../c14n/xml11_test.go) checks the XML 1.1
  line-end and attribute rules, literal versus referenced NEL and line
  separator, character references, DTD defaults, entity expansion and
  default namespace reset. Canonical bytes can be processed again as
  XML 1.0. They carry no declaration.
- TestXML11CanonicalizationBoundary requires a pre-output rejection of
  characters outside [XML 1.0 Char](https://www.w3.org/TR/xml/#charsets)
  and [prefixed undeclarations](https://www.w3.org/TR/xml-names/#dt-prefix),
  even in an unselected sibling. It also checks inherited xml:lang and
  omitted xml:id under Canonical XML 1.1 and the output budget.
- TestXML11CanonicalizationOctetProfile keeps the implicit XML 1.0 line
  endings and checks rejection of illegal literals, unapproved external
  DTDs and incompatible DTD defaults.
- [TestXML11CanonicalizationJDK](../c14n/xml11_interop_test.go) feeds the
  original bytes to JAXP and the JDK canonicalizer. All 18 comparisons
  agreed across three inputs and the six algorithm URIs, with and without
  comments. This measures whole-document interoperability for these
  inputs. The admission policy and subtree checks are local.

### Local XML 1.1 fragments

The separate [XML11Fragment writer](../c14n/xml11.go) accepts XML 1.1
trees with values outside XML 1.0. It has no standard algorithm URI and
does not participate in signature processing. Its four methods accept
octets, documents, elements and node sets. They use inclusive 1.1 sorting,
inheritance and base URI handling. The output is UTF-8 without a declaration.
For a whole document, prepend `<?xml version="1.1"?>` before reparsing.

- Text and attributes use uppercase hexadecimal references for restricted
  characters, referenced NEL and line separator. Physical line endings have
  already been normalized. The writer rejects unrepresentable PI data and,
  when enabled, comment data before writing. References there are literal.
- A prefix reset appears when a rendered binding leaves scope, including
  across an omitted ancestor. An isolated subtree needs no reset for a
  binding absent from the output. Rebinding and sibling scopes are independent.
- [Fragment tests](../c14n/xml11_test.go) cover these cases, DTD defaults,
  entities, repeated serialization, exact byte limits and rejection of XML 1.0
  input. [The JAXP check](../c14n/xml11_interop_test.go) compares parsed DOMs
  for three XML 1.1 round trips separately from the 18 standard byte checks.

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

[TestXSDCatalogReview](../tests/cmd/xmlprofile/catalog_review_test.go)
replays all 81,226 observations from the pinned suite. It checks each
edition’s counts and the status, edition, set, name, expectation, path and
multiplicity of every one of the 243 observations outside the matches.
A newly failing case or a missing reviewed case fails the test even when the
totals stay constant. The separate controls below classify those observations
and exercise the missing configurations. A successful review leaves the 46
publisher disagreements and 197 non-binary assessments in the raw results.

### Optional consistency check for instance hints

[CompileOptions.RequireConsistentLocations](../xsd/schema.go) enforces an
application policy across one validation. Each namespace, including the
absent namespace, can have only one location string after XSD whitespace
collapse. A repeat is allowed subject to the existing XSD 1.0 ordering
rule unless the repeat option below is selected. Relative references
are compared as strings, without resolving
against a base or accessing the network. The check cannot establish
that two strings refer to the same resource. It disables plans that
would validate independent records without sharing the hint history.
The catalog resolver also uses XML whitespace when splitting pairs.
A non-breaking space stays part of the location.

A full replay with this policy produced **80,986 matches and 43
differences**. The 20 input failures and 177 other exclusions stayed
unchanged. All seven changed results were XSD 1.1 instances. The five
queried addB159, 161, 162, 164 and 166 now match the expected rejection.
The two stable addB156 and 158 expect acceptance despite different
locations for the same namespace. The stricter policy rejects those two
as well. [TestXSDConsistentLocations](../tests/cmd/xmlprofile/residual_test.go)
checks both policies against those seven original instances. The
[default XSD 1.1 policy](https://www.w3.org/TR/xmlschema11-1/#schema-loc)
continues to ignore later hints, and the registers above report only
that default run.

### Repeated location hints in XSD 1.0

The default 1.0 order check continues to reject hints supplied after
namespace use. For compatibility with Xerces on addB163.v, enable
`CompileOptions.AllowRepeatedLocations`. A later hint must match a
location supplied before the first use of its namespace. All earlier
hints for that namespace must agree. This includes the absent namespace.
Whitespace collapses before comparison, so `p.xsd` and `./p.xsd` remain
distinct. No reference is resolved or fetched. The option has no effect
in 1.1.

Either active location policy requires complete, nonempty lists of
namespace/location pairs in `xsi:schemaLocation`. Earlier consistency
checks silently discarded a trailing namespace and accepted empty lists.
The [location tests](../xsd/location_repeat_test.go) cover these errors,
conflicting early hints, late repeats and the need for whole-document
state. The [publisher controls](../tests/cmd/xmlprofile/residual_test.go)
check all six residual location cases in 1.0. Only addB163.v changes.

Across 81,226 observations, allowing repeats alone produced **80,984
matches and 45 differences**. With both legacy month and pattern classes,
the result was **81,008 matches and 21 differences**. All 25 changed
outcomes moved from disagreement to agreement. Enabling consistent
locations as well yielded **81,011 matches and 18 differences**, including
the two stable location regressions above. The default profile and its
open-case register are unchanged.

### Fixed values and unique keys for legacy gMonth instances

The [restricted list and union controls](../xsd/catalog_test.go) reproduced
four errors in XSD 1.0. With a facet on the enclosing type, a union of
gMonth and string selects string for `--03--`. Previously the fixed-value
comparison selected gMonth again, rejecting the identical fixed string for
both containers and accepting the list against `fixed="--03"`. The same
selection error made a unique key collide with `--03`. Both comparisons
now preserve the original choice of member. An unrestricted 1.0 list
still compares the two month spellings as equal. XSD 1.1 keeps them
distinct by default. Three additional controls cover the same error
inside nested unions and across two different list members. Comparison
now carries the restrictions from each enclosing type down to the
selected leaf. The normalized annotation retains the instance spelling
while the atomic item provides a lexical form its primitive can decode.

### Optional legacy month spelling

[CompileOptions.AllowLegacyGMonth](../xsd/schema.go) opts XSD 1.1
instances into the existing XSD 1.0 compatibility behavior. For example,
`--05---05:00` and `--05-05:00` then denote the same month. This extends
the [XSD 1.1 lexical space](https://www.w3.org/TR/xmlschema11-2/#gMonth).
The month and timezone still have to be valid. A facet on the month or
on an enclosing list or union disables this extension. Casts, schema
defaults, fixed literals and facet literals keep the standard grammar.

On the same 81,226 observations, this option alone produced **80,985
matches and 44 differences**. Only the queried XSD 1.1 instances
`gMonth002_2061.v` and `gMonth004_2063.v` changed. The
[residual replay](../tests/cmd/xmlprofile/residual_test.go) checks the
original documents in both modes. With both this option and
`RequireConsistentLocations`, the result was **80,988 matches and 41
differences**, including the two new stable differences described above.
Neither option changes the 20 input failures or the 177 exclusions.
The default register retains both month differences.

### Optional legacy pattern classes

[CompileOptions.UseLegacyPatternClasses](../xsd/schema.go) supports schemas
written for the older XSD 1.0 character tables but using 1.1 syntax.
It applies the engine's Unicode 3.0 general category ranges, limits
`IsPrivateUse` to U+E000 through U+F8FF and preserves the historical
digit rules. In this mode both `\d` and `\D` exclude supplementary
characters. Negating a general category still complements that
category's ranges. This can admit characters excluded by a modern
negative class. Use the option only for explicit compatibility needs.
The XSD 1.1 grammar, other block names and XPath expressions keep their
usual semantics. The [local controls](../xsd/legacy_pattern_test.go)
cover imports, cache separation, class subtraction and grammar errors.

Across 81,226 observations, this option alone yielded **81,005 matches
and 24 differences**. Exactly 22 queried 1.1 regex results changed,
all from disagreement to agreement. Enabling `AllowLegacyGMonth` as
well gave **81,007 matches and 22 differences**. With both options and
`RequireConsistentLocations`, there were **81,010 matches and 19
differences**, including the two stable location regressions above.
The [default register](xsd-open-cases.tsv) and the independent Xerces
results still describe the normal Unicode behavior.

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

- 139 have no applicable binary expectation. Of these probes, 67 yielded
  a binary outcome, 67 were blocked and five had input errors. The
  [unscored review](#rechecking-139-unscored-observations) accounts for
  the edition and Unicode selectors.
- 22 attMd instances have no governing declaration or explicit xsi:type.
  An empty-schema rejection cannot establish the intended check of the
  misspelled attributes.
- 16 instances could not run after principal schema failure. They include
  five IBM wildcard cases using 1.1 syntax in a 1.0 run, six conflicting
  redefinition cases, two ste110 instances, particlesZ001.i, particlesZ007.i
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
All 22 match. [TestSupplementaryPatternPartitions](../xsd/catalog_datatypes_test.go)
checks each category, the historical block and the digit escape against
their complements with a one-character length facet. These controls
run without a catalog checkout. Separate regression tests enforce the property grammar.
They reject script names and malformed block escapes while preserving
the wildcard behavior of syntactically valid unknown blocks in 1.1.

The catalog gives e1bis.xml and e1.xml opposite results for the same
document and upa2.xsd. The local e1 declaration expects an integer.
XSD 1.0 [§4.3.2](https://www.w3.org/TR/xmlschema-1/#schema-loc) provides
no exception for a repeated identical hint after namespace use in
addB163.v. The corresponding 1.1 rules allow ignoring later hints.
The particlesZ007 union uses bare NOTATION. Its expected result conflicts
with the interpretation in simple093. The implementation retains the
stricter check. [TestNotationCarriersByEdition](../xsd/catalog_test.go)
checks both bare list and union declarations in both editions. The 1.0
profile permits these declarations. The 1.1 profile follows simple092 and
simple093 and rejects both at compilation. Both editions accept an
enumerated member, reject an undeclared name in its enumeration and reject
a declared but non-enumerated value at validation. This is a profile choice
about when to reject bare use. The conflicting publisher results remain
visible.

### Edition and datatype decisions after the 48-row review

The following changes leave the original scores intact. The
[case register](xsd-review-48.tsv) distinguishes conflicts over schema
compilation from decisions about individual values.

- **NOTATION.** [XSD 1.0 §3.2.19](https://www.w3.org/TR/xmlschema-2/#NOTATION)
  limits use to enumerated restrictions. The 1.0 profile defers the
  check for bare items and members until literal validation. This is
  a compatibility choice for declarations such as particlesZ007.
  [XSD 1.1 §3.3.19](https://www.w3.org/TR/xmlschema11-2/#NOTATION)
  expressly allows the base type to check the literals defining an
  enumeration. Outside that exception the validator now rejects a bare
  NOTATION even for a declared name. Before the fix, all eight negative
  bare-type controls in [TestNotationInstanceTypes](../xsd/catalog_test.go)
  passed validation. They cover dynamic `xsi:type` in both editions and
  list items and union members in 1.0. An empty list, an integer selected
  through another union member and an enumerated notation still pass.
  TestNotationUnionFallback checks the active member in typed lists and
  attribute casts when a bare member precedes an enumerated restriction
  and a string alternative. The disputed 1.1 declaration remains a
  compilation failure.
- **Unicode.** [XSD 1.1 §G.4.2.3–4](https://www.w3.org/TR/xmlschema11-2/#cces-blockesc)
  preserves case and hyphens. The 1.1 processor now uses the shared
  Unicode 17 block table with exact names. The previous reduced table
  incorrectly treated Todhri as unknown and `basiclatin` as BasicLatin.
  [Pattern controls](../internal/transform/pattern/regex_translate_test.go)
  check membership and complements, including both escape forms for an
  unknown block. U+FFFFF belongs to SupplementaryPrivateUseArea-A but
  falls outside the historical PrivateUse ranges. XSD 1.0 keeps its
  separate compatibility table. Neither change alters the 22 disputed
  supplementary character results.
- **URI.** The offline resolver controls missing schema documents
  separately from [XSD 1.0 anyURI](https://www.w3.org/TR/xmlschema-2/#anyURI)
  and [XSD 1.1 anyURI](https://www.w3.org/TR/xmlschema11-2/#anyURI)
  value checks. In both editions the anyURI_a004 controls now also
  accept trailing whitespace after `Los%20Angeles` and reject
  `Los Angeles` against the encoded enumeration. Resolving both
  spellings to the same resource would not establish enumeration equality.
- **Edition selection.** Keep the five IBM schemas in the 1.0 diagnostics.
  [XSD 1.0 §3.10.2](https://www.w3.org/TR/xmlschema-1/#Wildcard_details)
  lacks the [1.1 wildcard exclusions](https://www.w3.org/TR/xmlschema11-1/#Wildcard_details).
  The successful 1.1 compilations and rejected instances are controls.
  They do not replace the catalog's 1.0 expectations.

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

### Rechecking 58 incomplete instance assessments

[TestXSDIncompleteAssessments](../tests/cmd/xmlprofile/blocked_test.go)
joins the [input rows](xsd-open-cases.tsv) and the [unassessed and skipped
rows](xsd-skipped.tsv) to the publisher's groups by edition, set, name
and path. All 58 expect an invalid instance. The controls change copies
in memory and leave the original scores unchanged. There are 31 observations
in 1.0 and 27 in 1.1. The 139 unscored rows have no applicable binary
expectation and are outside this review.

#### Input failures (20)

Each of these ten fixtures runs in both editions.
[TestXSDInputStagesXerces](../tests/cmd/xmlprofile/residual_xerces_test.go)
supplies the original bytes to [Xerces](../tests/cmd/xmlprofile/testdata/InputStages.java)
without external resolution. It independently checks the failure stage
for each row. Six fail while parsing the instance, eight while parsing
the hinted schema, and six while compiling a hinted or embedded schema.
No instance validation verdict follows from those failures. In addB191
the probe compiles the schema for namespace `a` with its original missing
import. It does not merge the no-namespace schema into it.

- The three Sun psContents instances have a missing end tag, a mismatched
  end-tag prefix or a misplaced quote in a date attribute. Correcting only
  the XML syntax makes all six instances pass their original schemas.
- In addB063 removing text after the schema root exposes an unqualified
  instance root. A qualified root with a typed wildcard child followed by
  e2 passes. In addB120 the instance passes after removing the attribute
  declaration from the sequence.
- In addB124 closing and correctly capitalizing whiteSpace exposes a fixed
  value on an ID in 1.0. Removing that constraint in 1.0 allows compilation.
  In both editions the decimal att8 then fails with internal whitespace
  and passes with `1.234`.
- Both addB138 and addB139 attempt to undeclare a prefix in XML 1.0.
  Removing the undeclaration suffices for addB139. In addB138 the empty
  target namespace also blocks compilation. With the target omitted and
  a local wildcard, strict assessment rejects the undeclared foo element.
  Changing the wildcard to skip accepts it.
- In addB181 replacing the unknown xsd:foo type with xsd:string leaves no
  inline instance. Adding a Lists-namespace foo element exercises validation
  successfully. In addB191 an explicit import for the no-namespace schema
  resolves b and the unchanged instance passes.

#### No governing declaration (22)

For attMd001.i through attMd011.i, both Go and Xerces reject the original
and a copy stripped of the disputed attributes for lack of a declaration
for doc. With an explicit `xsi:type="xs:anyType"` both copies pass. These
88 checks per processor isolate the missing root declaration. They give
no evidence that the disputed attributes caused a rejection.

[TestXSDDeclaredAttributes](../tests/cmd/xmlprofile/declared_test.go)
and the [Xerces comparison](../tests/cmd/xmlprofile/testdata/DeclaredAttributes.java)
repeat these cases with an explicit mixed-content declaration for doc and
its optional child e, with no attribute wildcard. Go and Xerces agree on
all 54 controls across the two editions. Both reject the 22 originals for
disallowed attributes and accept the 22 copies without them. Another ten
controls isolate the individual attributes on attMd010 and attMd011,
including the misspelled schemaLocation on e. All ten fail specifically for
a disallowed attribute. These controls supply a declaration absent from the
publisher inputs, which keep their original unassessed status.

#### Blocked by the principal schema (16)

- The five IBM instances use the 1.1 wildcard controls described above.
- For schU3, removing the competing c-g1 redefinition in module b leaves
  the one reached through d. For schU4 and schU5, removing the competing
  g-g1 in f first exposes the c-g1 conflict. Keeping one definition of
  each group allows all six original instances to pass. The schema tests
  themselves have indeterminate expectations.
- Breaking the ste110 cycle still leaves root undeclared. Declaring it
  with type st accepts the original text in both editions.
- In particlesZ001.i the narrowed 1.0 restriction rejects four element
  children and accepts one. In particlesZ007.i the enumerated NOTATION
  control exposes a gMonth error on `--01--`. A root containing only the
  declared foo alternative passes.
- The over027 schema itself is expected to be invalid in 1.1. Restricting
  NOTATION to foo and bar lets the validator reject bez in the second
  paragraph. Replacing bez with bar passes.

Xerces stops at compilation on 14 of the 16 original blocked rows. It
reaches validation on particlesZ007.i (xsd:string on all-ct) and
over027.n01.xml (bare NOTATION on the first paragraph). These two results
use different schemas from the in-memory controls.

### Rechecking 139 unscored observations

[TestXSDUnscored](../tests/cmd/xmlprofile/unscored_test.go) checks the
[register](xsd-skipped.tsv) against the diagnostic runner. It pairs editions
within a publisher group because different schemas can use the same test
name and instance path. The 80 observations in 1.0 and 59 in 1.1 include
44 accepted probes, 23 rejected probes, 67 blocked by schema compilation
and five missing files. None changes the scored totals.

- **91 edition exclusions.** 56 require 1.1 and 35 require 1.0. In the
  required edition 77 already have a binary result, including the known
  e1bis.xml difference. Two particlesZ026 entries remain indeterminate.
  The remaining 12 are in sg-abstract-edc. The group requires 1.1 and
  its instances require 1.0, so neither edition applies to both. Seven
  are blocked by edc.xsd and five reference absent files (`e1se1.xml`,
  `e1ite1s.xml`, `e1ite1t.xml`, `e1ite1.xml` and `e1ie1.xml`). The
  runner does not substitute similarly named files. The 1.0 probe of
  anyURI_b006_1356.i is now blocked by the earlier schema correction.
- **16 Unicode observations.** Only reS17.v explicitly selects Unicode 4.0
  on the instance test. The other seven fixtures specify Unicode versions
  only on their expectations, accounting for 14 rows reported as missing an
  edition expectation. All eight 1.0 probes match the Unicode 4.0 results
  and all eight 1.1 probes match the Unicode 6.0 results. The controls
  replace U+1369 through U+1371, U+0BE6 and U+023F with ASCII digits or
  punctuation to isolate the pattern behavior. Agreement on these values
  does not establish a general mapping between XSD and Unicode editions.
- **Two missing edition expectations.** attP029.v and attP031.i only have
  1.0 expectations. Their schemas fail compilation as expected in 1.1.
  In 1.0 the first instance passes and the second is a reviewed difference.
- **30 indeterminate observations.** The catalog leaves validity open.
  Both editions accept addC002, addB071, elemZ031, schA2.i, schA5.i,
  schA7.i, schG14, schZ012_a and schZ015. Both reject addB064 and addD003
  for duplicate built-in types and schU3 through schU5 for competing
  redefinitions. Renaming anyType in the first two exposes a second
  collision on string. In 1.0 particlesZ026 repeats an attribute use and
  blocks particlesZ026.v.

The elemZ031 schema specifies the same 29-digit occurrence count twice.
The former overflow handling capped the lower bound and widened the upper
bound to unbounded, creating an optional repetition before an identically
named particle. Equal numeric bounds now share the same finite cap. The
[regression test](../xsd/profile_test.go) covers leading zeros, unequal
bounds, an explicit unbounded maximum and a short instance. The processor
still uses bounded machine counts.

For the independent replay, Xerces received the catalog schemas, the
local xml.xsd for the four Additional schemas and schA7_b.xsd for the
hinted ns-b namespace. Of 67 binary probes, 52 agree. The 15 differences
cover eight Unicode results, four built-in type collisions, two elemZ031
counts outside Xerces' supported range and stZ073b.i in 1.0. For the last
case Xerces accepts an explicit integer type on a restricted union and Go
rejects it. Of 67 blocked probes Xerces stops at compilation on 66 and
rejects anyURI_b006_1356.i during validation. No peer verdict is available
for the five missing inputs.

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

[TestXSDResidualXerces](../tests/cmd/xmlprofile/residual_xerces_test.go)
replays all 46 remaining rows and checks both the processing stage and
the Xerces verdict against the [review](xsd-review-48.tsv). The
[peer](../tests/cmd/xmlprofile/testdata/ResidualCases.java) receives
copies of the original principal files and instances, including the two
local imports for the IBM ii02 case. The three anyURI references to
loopback are mapped to a missing local file. Unexpected references abort
the test. A matching peer result leaves the publisher score unchanged.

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

### Reductions for the 18 cases where Xerces agrees with the publisher

The [peer replay](../tests/cmd/xmlprofile/residual_xerces_test.go) keeps
the 46 original verdicts separate from the following controls.

- **14 Unicode category patterns.** The [Java probe](../tests/cmd/xmlprofile/testdata/ResidualCases.java)
  reads the pattern facet and the text of each original `elem`. JDK
  `Pattern` matches all 14 strings and all 53 individual code points
  (counting repetitions). It rejects `!` for every pattern. With the
  original schemas and one character per instance, Xerces accepts all 31
  BMP characters and rejects all 22 supplementary characters with
  `cvc-pattern-valid`. This isolates the difference to supplementary
  characters in these category escapes. JDK regex is an independent
  check of this common syntax only.
- **Two gMonth values.** A single XSD 1.1 element reproduces both
  disagreements. Xerces accepts the legacy suffix with and without a
  timezone. Both processors accept `--05-05:00` and reject `--13--`.
  [TestGMonthUnionAnnotation](../xsd/catalog_test.go) found a related
  XSD 1.0 error. Validation selected gMonth for the legacy values in a
  union of gMonth and string, but annotation used cast rules and reported
  string. Annotations now preserve instance selection through lists and
  unions. The compatibility rule excludes restricted lists with facets,
  schema defaults and explicit casts. XSD 1.1 retains its lexical rules.
- **addB163.v.** With a precompiled root and no network access, Xerces
  accepts both an identical and a changed late location for `foo`.
  Go rejects both in 1.0. Both accept the initial hint alone. The peer
  result supplies no evidence for a special exception based on URL equality.
- **particlesZ007.** With just a declared jpeg notation and a union
  containing only bare NOTATION, Go rejects the 1.1 schema. Xerces compiles
  it and rejects the literal `jpeg` at validation. This isolates a difference
  in rejection stage without the other union members of the original case.

The [QName controls](../xsd/qname_value_test.go) isolate a related issue
outside the catalog. An unprefixed QName uses the default namespace in
scope at its source. Enumeration and fixed values use schema bindings,
while explicit content uses instance bindings. This also applies inside
lists and unions. Identity constraints now compare inserted defaults
using the original schema literal and bindings. XSD 1.1 assertions get a
fresh prefix when a nonempty schema default namespace differs from the
instance binding. The [Xerces controls](../tests/cmd/xmlprofile/residual_xerces_test.go)
agree on all 36 fixed, enumeration and uniqueness cases across 1.0 and
1.1. These controls are separate from the catalog counts.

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
go run ./tests/cmd/xmlprofile xsd-review "$D" > "$D/review.tsv"
go run ./tests/cmd/xmlprofile xsd-consistent "$D" > "$D/consistent.tsv"
go run ./tests/cmd/xmlprofile xsd-legacy-month "$D" > "$D/legacy-month.tsv"
go run ./tests/cmd/xmlprofile xsd-consistent-legacy-month "$D" > "$D/consistent-legacy-month.tsv"
go run ./tests/cmd/xmlprofile xsd-legacy-classes "$D" > "$D/legacy-classes.tsv"
go run ./tests/cmd/xmlprofile xsd-legacy-month-legacy-classes "$D" > "$D/month-classes.tsv"
go run ./tests/cmd/xmlprofile xsd-consistent-legacy-month-legacy-classes "$D" > "$D/consistent-month-classes.tsv"
go run ./tests/cmd/xmlprofile xsd-repeat "$D" > "$D/repeat.tsv"
go run ./tests/cmd/xmlprofile xsd-legacy-month-legacy-classes-repeat "$D" > "$D/month-classes-repeat.tsv"
go run ./tests/cmd/xmlprofile xsd-consistent-legacy-month-legacy-classes-repeat "$D" > "$D/consistent-month-classes-repeat.tsv"
# Put the three Xerces replay jars listed above in D/peer and use a JDK with source-file launch.
XMLSEC_XMLPROFILE_DIR="$D" XMLSEC_XERCES_CLASSPATH="$D/peer/*" \
  go test -count=1 -v -run '^TestXSD(CatalogReview|ConsistentLocations|Residual(Causes|Xerces)|InputStagesXerces|IncompleteAssessments|Unscored|DeclaredAttributes(Xerces)?|QNameValuesXerces)$' ./tests/cmd/xmlprofile
go test -count=1 -tags interop ./c14n -run TestXML11Canonicalization
go test -count=1 -tags interop ./document -run 'TestXMLContracts|TestXMLListTypesLibxml'
go test -count=1 -tags interop ./tests/interop -run TestXML11JAXP -suite portable,xmlsec
go test -count=1 ./xsd
```

Check the first field of each row. A successful command means traversal
completed. The individual outcomes are ok, FAIL, input, skip, unassessed
or unscored. The register and checklist identify additional tests including
Saxon comparisons.
