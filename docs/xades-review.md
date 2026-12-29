# XAdES baseline property checks

Run the following checks with a JDK (tested with OpenJDK 27) on PATH.

```sh
go test -count=1 ./xades
go test -count=1 -tags interop ./xades -run '^TestBaselineJDKProperties$'
```

[The JDK comparison](../xades/testdata/BaselineProperties.java) reads signatures
produced by the [Go test](../xades/baseline_interop_test.go). Verification keys
come from separately supplied certificates. JSR 105 authenticates signed claims
and detects a changed role attribute. XMLGregorianCalendar compares precise UTC
claims including extended years and rejects invalid dates. Counter-signature
checks verify both signatures and demonstrate that changing the unsigned child
can invalidate the child while leaving the parent valid.

The [unsigned data tests](../xades/baseline_unsigned_test.go) cover the extension
carrier defined by [ETSI v1.3.1](https://forge.etsi.org/rep/esi/x19_13201_XAdES/raw/v1.3.1/1913201-XAdES01903v132.xsd).
Pass a complete container through BaselineSignOptions.UnsignedDataObjectProperties.
BaselineResult.UnsignedDataObjectProperties returns its ordered, untrusted entries.
Changing their contents preserves the JDK verification result in this enveloped
example. The historical workflow continues to reject these extensions.

These are format checks. They supply no third-party authority, trusted signing
time, recursive historical validation or general deployment assurance.

## Explicit timestamp inputs

[WriteIncludeInput](../xades/include.go) implements
[EN 319 132-1 V1.3.1 §5.1.4.4.2](https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf#page=25).
The caller pins the signature URI, authorizes parsed external snapshots, and
chooses ID attributes. A bare-name target excludes comments. For a ds:Reference
with referencedData set to true, replay uses the matching verified reference.
False or omitted values select the Reference element itself. The caller must
discard output after an error and separately validate the encompassing property
and timestamp trust. The default Baseline layout requires direct incorporation.

Run `go test -count=1 -tags interop ./xades -run '^TestExplicitIncludes'`.
The [JDK comparison](../xades/testdata/IncludeInput.java) checks canonical bytes
and reference replay across three documents, preserving order and duplicates.

## Optional schema validation

Set XADES_SCHEMA_DIR to the offline catalog used by TestXAdESBaselineFormats.
It must contain the pinned 1913201-XAdES01903v132.xsd,
1913201-XAdES01903v141.xsd and xmldsig-core-schema-2008.xsd.
Run `go test -count=1 -tags interop ./xades -run '^TestPropertySchema'`.

[CompilePropertySchemas](../xades/baseline_schema.go) checks the three
file hashes. It removes the unused external DTD from the pinned XMLDSig file
and compiles the graph with XSD 1.0. No instance location grants retrieval.
Supply the result as BaselineVerifyOptions.Schemas to check a signature before
the signer is called and on verification. The type assessment has signature
scope. XMLDSig reference resolution still uses the enclosing document.

The [JAXP comparison](../xades/testdata/BaselineSchema.java) includes both
property namespaces, typed extension elements, calendar boundaries, Base64
padding, URI and ID constraints. The ETSI AnyType attribute wildcard is strict.
The optional schema check can reject undeclared domain attributes accepted by
the format parser alone. A schema-valid claim carries no timestamp trust.

## Baseline generation

The generator now checks that a custom KeyInfo contains the exact signing
certificate before calling the signer. Specify unavailable intermediates with
Template.Certificates, including those on an application-selected Trusted List
path. The library does not discover that path or infer certificate availability.
Each explicit DataObjectFormat requires a MIME type under §6.3(l). Omitted
format lists still generate application/octet-stream for ordinary references.

[The generation tests](../xades/baseline_generation_test.go) cover the default
and all six canonicalization methods. The JDK verifies those signatures and
the intermediate certificate chain, checks the UTC claim and binds the formats
of ordinary, counter-only and mixed counter signatures.

## SignaturePolicyStore

[PolicyStore](../xades/baseline_store.go) embeds the offline policy document or
records a local URI. The URI must exactly match LocalPolicyURI. The library never
opens that path. By default verification compares embedded content with the
caller-supplied PolicyDocument. With UseEmbeddedPolicy and no supplied bytes the
embedded copy feeds the digest check. Treat it as untrusted until verification
succeeds, including inside custom digest callbacks. An implied policy cannot
authorize this store.

## OtherTimeStamp

[WriteOtherTimestampInput](../xades/other_time.go) verifies ReferenceInfo
digests against caller-supplied offline objects in order. When URI is absent
the caller selects the object by position. The result is a sequence of
canonical ReferenceInfo elements, suitable for requesting a timestamp or
checking an existing message imprint. The caller verifies the token separately.

Run `go test -count=1 -tags interop ./xades -run '^TestOtherTimestamp'` to
compare SHA-256 and ordered canonical bytes with the JDK for the default and
all six explicit algorithms.

## SignatureTimeStamp

WriteSignatureTimestampInput canonicalizes the selected SignatureValue with
the algorithm and parameters in the supplied timestamp container. Omitting
the method selects Canonical XML 1.0. VerifyBaseline now enforces one timestamp carrier per
SignatureTimeStamp under §6.3(n). The format result exposes unsigned data only.
Use a separate timestamp verifier to check the actual imprint and trust.

Run `go test -count=1 -tags interop ./xades -run 'TestOtherTimestampJDK|TestSignatureTimestampInput'`
to check all canonicalizations and malformed baseline wrappers.

Schema-enabled verification additionally restricts the unsigned signature
extension point to qualifying properties of the selected specifications.
A declared name from another part of the schema is insufficient. Without
schema mode unknown unsigned extensions remain untrusted. Direct references
to the unsigned containers or their descendants are rejected.

## Multiple content timestamp tokens

Set DataTimestampProperty.AdditionalTokensDER to append RFC 3161 tokens to
one AllDataObjectsTimeStamp or IndividualDataObjectsTimeStamp. DataTimestamps
returns one claim per token in document order. Claims from the same container
share the same Element. MaxTimestamps limits the total number of tokens.

Run `go test -count=1 -tags interop ./xades -run '^TestBaselineMultipleContentTokens'`
with a JDK and OpenSSL 3. The JDK extracts the signed reference bytes. OpenSSL
checks four tokens against both the implicit and explicit input sequences.

The role comparison verifies the public Bouncy Castle attribute-certificate
fixture and an independent authority signature over the exact signer certificate.
Replacing that certificate fails the authority check. This test has its own
assertion format. Production assertion verification remains an application
decision, separate from the XMLDSig signature over the role carriers.

## Checking imprint equality

CheckTimestampImprints supports explicit XAdESTimeStamp, OtherTimeStamp,
SignatureTimeStamp and both content forms. It compares all token digests with
one replay of the referenced input. RFC 3161 metadata comes from ParseToken.
For XMLTimeStamp the application supplies a format-specific XMLImprint
decoder. Without a decoder the XML form is rejected. The JDK example uses a
test-only XML vocabulary. Matching bytes confer no trust in the timestamp.

## Validation material

BuildValidationData constructs an unsigned AnyValidationData or
TimeStampValidationData property. After placement, call ReadValidationData
with Generating set to enforce the placement rules. The reader retains the
enclosing QualifyingProperties and separates timestamp associations from
signer material. In verification mode adjacency overrides conflicting URI
hints under EN 319 132-1 §5.5.1.2. An unresolved hint conveys no association.

The reader checks co-presence of a matching complete CRL for delta material by
issuer, scope and number range under [RFC 5280 §5.2.4](https://www.rfc-editor.org/rfc/rfc5280.html#section-5.2.4).
It does not merge lists or determine revocation status. Verify every candidate
under an independently selected trust and freshness policy.

Run `go test -count=1 -tags interop ./xades -run '^TestValidationData'` for
the Go and JDK placement comparisons and material checks.

`BaselineSignOptions.AttributeValidation` carries a caller-selected attribute authority path and status evidence in separate unsigned properties. A claimed role alone cannot authorize either carrier. `BaselineResult.AttributeValidation()` returns copies of those candidates, with no inferred issuer trust or proof of freshness. The JDK validation exchange checks the authority chain, CRL signature and assertion binding to the signer, including a different-subject control.

`BaselineVerifyOptions.ValidationReferences` selects the exact DER sets for CompleteCertificateRefsV2 and AttributeCertificateRefsV2. The same option drives baseline generation and preflight checks. The caller chooses the applicable paths, including trust anchors when certificates exist. The verifier binds every unsigned digest once and checks for required certificate copies in KeyInfo or supported validation containers. It rejects duplicate or missing references, the signer in the complete set and authority references already covered by signed or complete references. Omitted options make no assurance about unsigned reference binding. The independent JDK exchange verifies the chains, digests and core signature.

`SignerValidation` places certificates and status values in the dedicated signer properties. `AnyValidation` provides supplemental values in AnyValidationData. Baseline generation checks duplicate DER across the two, attribute material and KeyInfo certificates before the signing operation and avoids X509CRL in X509Data. The validation result keeps role candidates separate. This does not decide which certificates are trust anchors or establish evidence completeness. The JDK tests validate both placement alternatives and reject a wrong issuer key for the CRL.

`Validator.AttachArchiveTimestamps` accepts several RFC 3161 tokens for the same non-distributed v1.4.1 archive input. It checks every token with the embedded evidence and configured current-time trust policy. It requires distinct TSA certificates and counts tokens across all containers. Peers have no relative time ordering. The next archive cannot predate the latest peer. JSR 105 and the JDK canonicalizer reconstruct the two archive inputs for the OpenSSL exchange, which verifies the parallel SHA-256 and SHA-384 tokens and their renewal and rejects all mismatched inputs.

`WriteValidationTimestampInput` and `CheckTimestampImprints` process v1.4.1 ArchiveTimeStamp, SigAndRefsTimeStampV2 and RefsOnlyTimeStampV2. The former accepts an issuance draft. The latter checks all claimed imprints. Both require the verified XML signature snapshot, explicit offline bindings for indirect property documents and a complete inventory as of issuance. Distributed inputs reject missing, repeated and out-of-scope targets. Implicit inputs stop before the selected stamp. For archives every SignedInfo reference is replayed with the selected canonicalization and other Objects follow the unsigned properties. The JDK and OpenSSL exchange checks all six forms and rejects the addition of a later property. The test focuses on the input bytes, using minimal placeholder properties for protected reference data. Semantic validation of those properties, cryptographic suitability decisions and historical authority checks remain separate.

`AddRenewedDigests` appends RenewedDigestsV2 to an authenticated baseline with recursive Manifest processing. `CheckRenewedDigests` matches recomputed object digests by their canonicalized reference digest and reports entry-specific errors. The caller selects the affected original methods, chooses the stronger replacement and protects the unsigned property with the next archive timestamp. The JDK exchange verifies a raw detached object, a Base64 transform and two successive renewals. Historical suitability decisions and deprecated v1 interpretation remain separate.

`CheckLegacyRenewedDigests` implements only the deprecated Order-based check from [EN 319 132-1 V1.1.1 §5.5.3](https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.01.01_60/en_31913201v010101p.pdf#page=46). It binds the original serialized positions starting at the first SignedInfo reference to recursively verified Manifest references. Current issuance uses V2 only. The JDK exchange checks both versions and rejects duplicate positions.

`BaselineVerifyOptions.RevocationReferences` selects separate complete and attribute status sets. Signing and verification require exactly one digest per supplied CRL or full OCSPResponse and enforce in-signature copies when the relevant value containers or v1.4.1 archive are present. The caller identifies applicable evidence, excluding trust-anchor status, and checks issuer authority and freshness separately. This strict profile does not use digest-free OCSP references or opaque OtherRefs. The JDK exchange checks both roles, full response bytes and issuer-signed CRLs. The Go tests reject substitution of an inner BasicOCSPResponse digest.

`ResolveQualifyingProperties` checks the single-Object rule and pins indirect references to explicitly supplied documents, unique IDs and matching Target values. Detached SignedProperties must match the canonical replay of exactly one typed XML signature reference. Unsigned children remain untrusted. The JDK exchange independently resolves the external signed element and rejects changing its SigningTime. The high-level profile pins the order of every container and identifies one signed property root.

## Indirect XAdES properties

The default `SignBaseline` and `VerifyBaseline` profile requires direct incorporation under clause 6.3. The explicit `Indirect` option reuses the signed-claim checks for a separate XAdES format outside that Baseline clause.

1. Pass `BaselineSignOptions.Indirect` a `PropertyLocation`, for example with `SignatureURI` set to `sig.xml` and `PropertiesURI` set to `other.xml#qp`. Use local fragments such as `#invoice` in the input claims. The signer qualifies them with the signature URI.
2. Keep the signature and the XML from `result.IndirectProperties().Document` together. The latter has a single QualifyingProperties root. Only its SignedProperties subtree is authenticated by the XML signature.
3. For verification, pin the two URI strings and the parsed property document in `BaselineVerifyOptions.Indirect`. Configure XMLDSig application coverage, for example with `Signature.ExpectedURIs` containing both the payload URI and `other.xml#signed` for SignedProperties Id `signed`. Without a custom resolver the only external resource is that exact signed subtree. With a custom resolver the verified digest input must also match the pinned subtree.

The [tests](../xades/baseline_indirect_test.go) cover schema validation, changed claims, conflicting identifiers, resolver disagreement, policy selection and certificate discovery. JSR 105 independently checks the emitted signature in `TestIndirectBaselineJDK`. For distributed signatures, set `BaselineSignOptions.EvidenceLocations` to an ordered list of external roots. Leave `Indirect` nil for direct SignedProperties and local object references, or specify the external primary document as above. All locations must share the same literal signature URI and use distinct resources. The generated links occupy the same Object as the primary container or its link. The primary comes first. The external roots have no signed claims of their own.

Persist every document and its binding from `BaselineResult.IndirectProperties()`, including the ordered `Evidence` slice and each `Reserved` flag. Supply the entire snapshot on verification. Reserved roots have no property children. Populated ones carry only UnsignedProperties. The verifier rejects gaps, duplicate resources, reordered links, conflicting targets and a reserved root substituted for a populated one. The caller must protect the latest binding against rollback. XMLDSig alone does not authenticate unsigned containers. `UnsignedProperties()` describes the primary root. Use `UnsignedContainers()` or `UnsignedSignatureProperties()` to inspect the full sequence. See the [distributed tests](../xades/distributed_test.go) and [historical review](ades-review.md).

`BaselineVerifyOptions.DetachedCounterTargets` pins exact resource URIs to separately verified parent signatures. For detached CountersignedSignature typed references it checks the unique ID of the parent SignatureValue and compares its complete canonical form against the replayed signed input. JSR 105 accepts the original and rejects a substituted value. This does not confer authority on the counter-signer.

### Alternative preservation under Annex B

`Validator.SealArchivedEnveloped` applies ETSI TS 119 132-3 SealingEvidenceRecords in namespace `http://uri.etsi.org/19132/v1.1.1#`. Its children are ASN1EvidenceRecord (base64 RFC 4998) or RFC 6283 XML EvidenceRecord as selected by the configured policy. This serial operation requires an existing direct v1.4.1 archive and successful current-time verification with embedded material plus configured trust anchors. It does not import detached fallback evidence.

The sealing group includes processed references, SignedInfo, SignatureValue, KeyInfo and preceding unsigned properties with the original validation data and archive. The operation appends the seal on a new snapshot and requires historical validation of every timestamp. Unsupported legacy preservation is rejected before contacting the issuer and the original remains unchanged. The seal is not a new baseline level. The independent JDK and OpenSSL exchange checks both the earlier archive token and the serial seal and rejects a group omitting the archive.

`Validator.TimestampEnveloped` checks current signer trust and positive revocation evidence before requesting a signature timestamp. Every returned and prior token must fit the signer lifetime and trusted operation time, including declared TSA accuracy. A LevelLT validator embeds the missing signer and TSA evidence and checks it without detached fallback. An existing archive requires a separate preservation workflow. Lower-level `AddSignatureTimestamp` continues to authenticate only XML and the timestamp authority. The JDK and OpenSSL exchange checks token time and imprint, the embedded TSA certificate, adjacent status evidence and revocation and expiry controls.

`VerifyBaseline` rejects Annex D properties with `ErrDeprecatedProperty`. The separate `VerifyLegacyBaseline` entry point handles direct signatures containing the mandatory B-level claims under [TS 103 171 V2.1.1 §6.3](https://www.etsi.org/deliver/etsi_ts/103100_103199/103171/02.01.01_60/ts_103171v020101p.pdf#page=12). It checks the original SigningCertificate digest, issuer and serial against the supplied certificate and KeyInfo. `AddLegacyValidationData` adds only current AnyValidationData and verifies the resulting signature again. Legacy preservation and other unsupported claims are rejected. The JDK exchange verifies both snapshots and checks that altered signed serial numbers fail.

### Baseline property and service checks

`CheckBaselineRequirements` checks the requested column of [EN 319 132-1 table 2](https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf#page=56) on a verified direct baseline. It returns discouraged properties separately. Missing mandatory properties or prohibited combinations fail at the requested level. LT and LTA require caller-selected certificate and status data for each active role, including the actual signer certificate. The check compares supplied DER with the embedded evidence, including certificates in timestamp tokens. Status data for those tokens must be in TimeStampValidationData or AnyValidationData in this profile. Callers must establish path completeness, trust, timestamp authenticity and chronology independently. JDK verifies all four generated signatures and compares the presence rules across all sixteen combinations.

### Reference transforms

`SignBaseline` and `VerifyBaseline` use the XMLDSig processing policy. Base64 and enveloped transforms are available by default. XPath, Filter2 and XSLT require approval of the program and transform URI. For an OPC Manifest, enable recursive validation, authorize the Relationships part URI, and explicitly add `reference.RelationshipTransform` to `Processing.AllowedTransforms`. Supply `Transform.Relationships` selectors by SourceID or SourceType followed by Canonical XML 1.0.

The implementation follows ISO/IEC 29500-2:2021 §§10.5.8–10.5.10 and 10.6 for core Relationships parts. It matches selectors using ASCII case folding, sorts by case-sensitive Id, normalizes namespaces and inserts the Internal default. It rejects duplicate IDs, foreign attributes and unsupported versioning markup. The transform never fetches targets. The JDK exchange checks the signature and the signed Manifest digest, recomputes the selected relationship digest and rejects a changed selected target. A separate generated signature tests the three filtered payloads against independent expected bytes.

### Evidence for validated paths

`ValidationPath.Material` extracts the authenticated evidence used in a successful offline PKIX decision, including its original DER, any delta dependencies and the certificate chain. A delegated signer outside this chain requires an explicit path matching the authenticated signer fingerprint. `SignerValues` removes certificates already available in KeyInfo. Counter paths must be bound to the exact enclosing snapshot. `AddSignerValues` appends the selected values and rechecks the enclosing signature. Verify each child again on that new snapshot before calling `CheckSignerValues`. The latter requires exact set equality and rejects unrelated authority data. Decisions establish trust only under the caller’s original policy and validation time.

The exchange uses a base/delta CRL for the signer and a full OCSP response for a countersigner under another root. Java authenticates both XML signatures, checks the two anchors and CRLs, and rejects swapped CRL issuers. Future OtherCertificate and OtherValues extension formats remain unsupported.

## Encapsulated PKI and algorithm policy

For [EN 319 132-1 §§5.1.3 and 6.2.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf),
`EncapsulatedPKI.Document` and `DecodeEncapsulatedPKI` preserve the PKI octets
and encoding URI. Omission selects DER. Both directions enforce bounded
Base64 and call the supplied type-specific decoder with a separate buffer.
The decoder must recognize the exact encoding, consume one complete object
and reject unexpected types. The library checks DER structure independently.
A DER certificate is also valid BER. The JDK comparison covers that subset.
Other BER forms, CER, PER, XER and application-defined encodings need their
own decoder. A property that requires DER continues to require DER.

For a local SHA-2 policy, use `NewAlgorithmSchedule` with an entry for
each authorized fixed signature method and digest. Supply key minima
in bits and exclusive deadlines from the policy edition applicable to
the transaction. There is no automatic trust-list or legal qualification
decision. The schedule supports fixed RSA, RSA-PSS and ECDSA methods
and SHA-256, SHA-384 and SHA-512. MD5 cannot be selected.
Set `BaselineVerifyOptions.Algorithms` to an `AlgorithmCheck` with the schedule
and an explicit operation instant. Signing checks the template before
private-key use. Verification checks the authenticated signature, references,
manifest digests and signed property digests. The caller must independently
authorize external data before signing.

`SignatureConstraints.Validate` applies a selected current, with-time or
historical process once. It checks signed property names and counts verified
signature and archive tokens separately. Signature algorithms use the
verification instant, the authenticated proof instant or the historical
validation instant respectively. Configure certificate, revocation and TSA
algorithms on the component validators. The schedule never replaces those
checks. A failed component prevents acceptance. Additional unmet requirements
are available via `errors.As` as `ConstraintError` and `AlgorithmError`.
An indeterminate report releases no accepted result.

### Direct archive renewal

`RenewBaselineArchive` authenticates each previous RFC 3161 token and replays its imprint. Supply current PKIX decisions for the signer and each same-snapshot simple counter, an application verifier for each authority claim and the TSA policy and evidence. The operation checks that signature timestamps fall within the signer validity window. It includes missing certificates and status evidence in AnyValidationData before digest renewal and archive issuance. The private request draft carries the required empty base64 field for pinned schema checks. Only the completed archive with its verified token is returned. The callback must check issuer authority, holder binding and the actual claim. Nested or further augmented counters require a separate validation workflow.

Supply PreviousRenewals in document order and Renewal for a new Manifest rehash. When configured, the algorithm schedule must authorize the requested archive hash and replacement digest at the operation time. The caller chooses when renewal is necessary. A new archive cannot repair expired or compromised evidence retrospectively. The independent exchange uses JDK to check the assertion or counter and both status paths, then OpenSSL to verify two successive archive tokens on their own inputs and reject swapped inputs.

### Explicit past validation

`HistoricalValidator.ValidateProcess` applies [EN 319 102-1 §5.6.2](https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf#page=65) only with ProcessHistorical. ProcessCurrent keeps the supplied control time. ProcessWithTime permits a verified signature timestamp to establish the signer check time. Both limited selections reject archive recovery. Tests bind the recovered signer path to the exact CRL, certificate and signature proof hashes and compare the TSA revocation instant with the archive time at one-second boundaries. JDK confirms the original signature and status interval on matched snapshots. OpenSSL verifies the earlier token at its valid time, rejects it at the later time and rejects an archive input missing the earlier token.

### Validation data during XAdES-E-ERS sealing

Before the first seal, `SealingEvidenceRecordOptions.SignerValidation`
can supply missing CertificateValues and RevocationValues. The caller
selects the material and leaves detached signer intermediates, CRLs and
OCSP responses empty. The library appends the values in the last populated
property document, leaving reserved locations for serial seals. It rejects
duplicate containers and incomplete delta CRL sets. Combine this with
`ValidationData` for ordinary timestamps. The edited snapshot must pass
historical validation before the TSA is called. Persist the returned
signature and all updated indirect documents. The
[placement tests](../xades/historical_sealing_data_test.go) cover both
record formats and the embedded validation policy.

For XMLERS, [TS 119 132-3 §§4.3 and 5.1.2](https://www.etsi.org/deliver/etsi_ts/119100_119199/11913203/01.01.01_60/ts_11913203v010101p.pdf#page=8)
also allow validation data in the TimeStamp's CryptographicInformationList.
At issuance or renewal, use `TimestampEvidence` for explicit material or
`CollectTimestampEvidence` for the newly issued timestamp's authenticated
TSA path and status. Set `CollectPreviousEvidence` to populate the latest
timestamp of every peer before serial sealing, or just the selected record
before renewal. Automatic XML collection excludes explicit additions and
automatic SignedData collection for the same timestamp. The XML option
works without enabling SignedData revocation processing.

[Collection](../evidence/ers/collect.go) pins the full sequence of token
digests and rechecks the record without detached TSA evidence. It leaves
every RFC 3161 token intact. Only a subsequent renewal or serial seal can
protect the additions. The [lifecycle tests](../xades/historical_collect_xml_test.go)
cover CRLs and OCSP, timestamp and hash-tree renewal, and a serial seal
over parallel records. These checks complement the [SignedData and
embedded validation profiles](ades-review.md#sealing-records).

### Scheduled renewal of the final sealing property

Use `SealingRenewalPolicy` after the initial seal. The application supplies
a positive interval and optionally a minimum SHA-2 imprint algorithm and
its activation time. Choose dates early enough to renew while all required
evidence still verifies. The schedule does not infer a key's lifetime,
algorithm retirement date or certificate status.

1. Call `HistoricalResult.SealingRenewalPlan` on a verified snapshot. The
   plan contains one entry per parallel record in the final property.
   Each age deadline starts at the latest authenticated timestamp generation
   time. The deadline is inclusive. A stronger digest takes precedence
   once activated, even if a timestamp renewal was already overdue.
2. Run `HistoricalValidator.RenewDueSealingEvidenceRecords` at startup and
   at the earliest deadline, using a fresh validation instant and evidence.
   Provide the corresponding issuer for each due child by zero-based index.
   The validator recomputes the plan, checks the group timestamp budget
   and issuer list before calling a TSA, then revalidates each update.
   A current snapshot needs no issuer. A replacement already due for
   another renewal at the supplied instant fails the batch.
3. Persist the returned signature and all `Baseline().IndirectProperties()`
   together. An external renewal can leave the signature document unchanged.
   Recompute the plan after each pass and whenever policy changes. Serialize
   writers for one archive. A failed operation returns no edited document,
   but the application must account for any TSA calls already made.

`CollectPrevious` and `CollectTimestamp` select authenticated evidence for
the preceding and new timestamps of each due record. XMLERS stores it in
the timestamp list. DER uses SignedData and requires
`UseSignedDataRevocation`. Collect evidence before a serial seal makes the
previous property immutable. A later maintenance pass cannot fill gaps in
that property.

The [lifecycle tests](../xades/historical_sealing_lifecycle_test.go) cover
direct, indirect, mixed and distributed snapshots, selective timestamp
renewal, two digest upgrades, failure at the second issuer and replay from
serialized embedded evidence. The [JDK and OpenSSL check](../xades/historical_sealing_interop_test.go)
compares the prior serial property and independently verifies both parallel
timestamp renewals for DER and XMLERS. These checks cover the supported
placement rules. Complete TS 119 132-3 coverage and exchange with an
independent preservation service remain open.

For automatic scheduling, use one `SealingRenewalJob` per archive. Set
`MaxWait` to a positive upper bound for reloading policy and evidence.
`Run(ctx)` calls `Load` immediately and at the earlier of the next deadline
and the reload interval. Return a consistent `SealingSnapshot` and a
`Commit` callback bound to that revision. Include evidence for previous
timestamps before the successor is issued. An observation first obtained
after the successor may be too late to support historical replay.

Commit the signature and the returned indirect properties in one storage
transaction, checking the original revision for concurrent changes. A
no-op pass makes no archive write. Cancellation or the first failure stops the
job. Without a store, serialize writers and reconcile any issued timestamps
before retrying a failed commit.
The [scheduler tests](../xades/historical_sealing_job_test.go) exercise
two deadlines with a virtual clock, unchanged signature bytes, refreshed
external bindings and a rejected write.

### Coordinated local renewal and restart

For a local archive on Linux or macOS, set `SealingRenewalJob.Store` to a
`SealingRenewalStore` shared by all writers. Pin its unique nonzero `ID`
outside a dedicated private directory (0700), opened with `os.OpenRoot`.
Call `Initialize` once on the empty directory. Keep the directory stable
and protect the journal against deletion, tampering and rollback. Its
checksum detects accidental damage. Local advisory locks and synced
renames require a filesystem supporting both. They do not coordinate
replicas on separate hosts. The encoded journal is limited to 64 MiB.

`RunOnce(ctx)` returns the next deadline for external schedulers. Both
`Run` and `RunOnce` lock before reading the clock and loading the snapshot.
They hold the lock through validation, issuance and commit, release it
before sleeping and reject clock regression across successful passes.
Callbacks must not reenter this store. Assign each snapshot an immutable
nonzero `Revision` covering the document, external bindings, renewal policy
and issuer selection. Atomically replace that identifier with the archive
on commit. Never reuse a previous identifier. Reads must reflect committed
writes.

Before contacting a TSA the job records the peer index, exact imprint and
a random ID available through `SealingRequestID(ctx)` in the issuer. Log
the ID with the external request. The job saves returned tokens before
validation. Restarting on the same revision replays matching responses
through normal validation, including after a failed commit. The journal
is cleared only after a successful pass.

Inspect `Pending(ctx)` if interrupted. An empty token means the outcome
is unknown and automatic issuance stops with `ErrSealingPending`. Use
`Resolve(ctx, pending.Version, token)` with the recovered response. Pass
nil only after confirming that no timestamp was issued. A changed
revision also blocks replay. When `CommitStarted` is set, check the
archive transaction outcome. Use `Discard(ctx, pending.Version)` only
after reconciling every request and any commit. This clears the batch
and can permit new issuance. A lost journal requires separate external
reconciliation. The [recovery tests](../xades/historical_sealing_store_test.go)
cover process exit inside an issuer, response recovery and commit retry.

### Remote scheduling and TSA response lookup

A scheduler can use `SealingController.RunOnce` to trigger one pass on
the archive owner and receive its next UTC deadline. On the owner, set
`Store` and call `SealingRenewalJob.ServeRenewal` for each connection
on a dedicated mutual TLS 1.3 listener with client verification. Pin the
authorized controller and owner leaf certificates by SHA-256. Configure
the same archive ID at both ends and positive timeouts. The client sends
only the archive ID and a fresh challenge. The owner chooses the policy,
clock, storage, issuer and revision. Multiple schedulers must use the
same authoritative journal. A lost reply can follow a successful commit.
Retry against that owner, which checks the current revision and deadline.

Set `RecoverToken` for automatic lookup of missing responses by revision,
request ID, record index and imprint. Query a trusted TSA log under the
journal lock. Honor cancellation and never reenter this store or issue
a token in the lookup callback. Empty or failed lookups leave the batch
pending. Recovered bytes are journaled before normal replay and validation.
An invalid response requires reconciliation. Only the explicit manual
procedure above can authorize another issuance after an unknown result.
The [loopback test](../xades/historical_sealing_remote_test.go) checks
a lost TSA reply, an inconclusive lookup and recovery without reissuance.
