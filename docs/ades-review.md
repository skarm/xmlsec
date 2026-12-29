# Historical AdES validation

This review covers 31 previously open historical contracts in [the register](conformance.json).
They cover the selected historical workflow under
[EN 319 102-1 V1.4.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf).
The following checks have separate scopes.

## Signed claims

`HistoricalConfig.Claims` selects signed-property checks for clauses
5.2.8.4.2.2 through 5.2.8.4.2.4. By default the caller can inspect
`HistoricalResult.Baseline()` without additional restrictions.

- `SigningTimeFrom` and `SigningTimeThrough` set inclusive bounds. A zero
  endpoint leaves that side open. Comparison preserves fractional precision.
- `ObjectReference` and `MIMEType` require one matching format claim.
  Use the fragment identifying the signed Reference, such as `#data`.
- `CountryName` selects a literal production-place country claim.

The validator runs these checks after historical trust succeeds. It records
each unsatisfied clause and returns an indeterminate signature-constraints
failure. A plain XMLDSig countersignature supplies none of these claims.
Earlier format checks may reject malformed properties. This profile does
not implement general optional-property recovery or all SAV decision orders.

The [native tests](../xades/historical_claims_test.go) include an expired
signer and TSA with the same signature before and after archive protection.
A matching signing-time claim alone cannot restore historical trust.
The [JDK control](../xades/testdata/HistoricalClaims.java) independently
verifies the matching and mismatching signed documents, the Reference
bindings and the effect of changing each property. It does not evaluate
historical trust.

```sh
go test ./xades -run '^TestHistorical(Claim|PlainCounter)'
go test -tags interop ./xades -run '^TestHistoricalJDKClaims$'
```

## Historical PKI controls

The [DSS runner](testing.md) submits the archive pair to DSS 6.5.1 and to
the native validator. Both use the fixture CA, validation instant and exact
signed XML. The [comparison](../tests/interop/dss_historical_pki_test.go)
checks each timestamp digest, signer and generation time. The protected
input requires the same past certificate path and the same control time
for the signer and expired TSA. The comparison reads `PastSignerTrust()`
and `PastTimestampTrust(i)` independently. The index follows the report's
timestamp order. A timestamp with no accepted historical decision has no
past trust result. DSS must select the same CRL for each
certificate, including its issuer, input origin and update interval.
Removing the archive leaves both outcomes indeterminate. DSS reports
`OUT_OF_BOUNDS_NOT_REVOKED`, while the native workflow reports
`OUT_OF_BOUNDS_NO_POE`. The latter stops at the required expired TSA,
before checking the signer. The comparison now checks that TSA’s XCV
decision and the same authenticated CRL. The list predates certificate
expiry and remains current at verification. It cannot exclude a revocation
between issuance of that list and certificate expiry. The [native
control](../xades/with_time_test.go) obtains `OUT_OF_BOUNDS_NOT_REVOKED`
with a fresh post-expiry list whose signed `expiredCertsOnCRL` cutoff
includes the certificate. Neither diagnosis establishes the signature time.
[EN 319 102-1 V1.4.1, clause 5.2.6.4(7), note 8](https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf#page=52)
also allows an issuer assurance about status at signing. This profile
does not infer such an assurance from a pre-expiry list.

Eight [CRL controls](../xades/with_time_test.go) and eight
[OCSP controls](../xades/historical_ocsp_test.go) keep the signature
and timestamp fixed without an archive. The CRL covers both certificates.
The issuer signs separate OCSP responses for the TSA and signer. Each has
a different CertID. For the expired TSA, historical validation proceeds
through certificate assessment even when ordinary PKIX stops at expiry.
The DSS comparison checks the same timestamp, signed status, update
interval and certificate decision. For OCSP it also matches the issuer,
production time and archive cutoff. All sixteen outcomes are indeterminate.

- In each group both validators agree in all six post-expiry cases.
  At one second after expiry, a signed cutoff at expiry gives
  `OUT_OF_BOUNDS_NOT_REVOKED`, while a missing cutoff gives
  `CERTIFICATE_CHAIN_GENERAL_FAILURE`. With a later update the same
  rules apply. A cutoff one second earlier still retains the certificate,
  and one second later excludes it. Neither engine checks freshness
  against an unretained status.
- With `thisUpdate` one second before or exactly at expiry, DSS reports
  `OUT_OF_BOUNDS_NOT_REVOKED` in both groups. Go reports
  `OUT_OF_BOUNDS_NO_POE`. The [native check](../pki/historical_certificate.go)
  includes the expiry instant in the certificate's validity interval
  and requires an update strictly after that interval for known good
  status. A later OCSP `producedAt` alone cannot establish this.

For the alternative in note 8, `HistoricalConfig.TSAIssuerAssurances`
accepts up to 64 bindings from token SHA-256 to TSA certificate SHA-256.
The caller must independently verify the issuing CA's assurance for the
exact token before adding a binding. The validator snapshots this policy.
It requires authenticated, fresh status for the same certificate and
a generation time inside its validity interval. When the assurance
changes the expiry diagnosis, `HistoricalTimestamp.IssuerAssured` is true.

The CRL and OCSP controls simulate this extra input separately. In the
four before/at-expiry cases, the diagnosis then agrees with DSS. The
result remains indeterminate. A different token or certificate leaves
the original diagnosis intact. This control supplies no archive proof
and does not establish an assurance from the original fixtures.

The [intermediate CA test](../pki/historical_session_test.go) runs the
native certificate process with separate issuer and leaf status in CRL
and OCSP modes. At an exclusive ten-minute freshness limit, the first
slide moves back ten minutes for the CA and the second moves back ten
more for the leaf. The process excludes newer leaf evidence unavailable
at the first boundary. Proof of the leaf and its earlier status must
exist by that boundary. A delay of one nanosecond for either yields
`NO_POE` after the first slide.

The [XAdES test](../xades/historical_chain_test.go) checks the complete
signature against that two-step path in both modes. With verification
at 12:00 UTC, the archive at 11:50 proves the leaf and its earlier
status. The signature timestamp at 11:40 proves the signature by the
second boundary. Both steps identify the exact target and status,
and the signature passes with past trust at 11:40. Delaying the archive
by one second interrupts the path after the CA step with `NO_POE`.
Delaying just the signature timestamp by one second allows both steps
but prevents signature recovery. Both negative controls retain
`TRY_LATER` at signature level.

The optional [DSS chain replay](../tests/interop/dss_historical_chain_test.go)
uses the same six signed documents and only their embedded evidence.
It omits the additional newer leaf status in both engines. It sets
identical freshness limits on the signer and intermediate CA in DSS
6.5.1 and Go. The controls cover one second before, at and after
both ages (600 and 1,200 seconds). They compare the path, timestamps,
selected revocation sources and initial freshness decisions.

Initial results agree in all 36 runs. With the default archive policy,
final results agree in 28.
For limits of 599 and 600 seconds, Go requires both historical
boundaries. It reports `TRY_LATER` when either proof is late, in both
CRL and OCSP mode. DSS accepts all eight of these cases at its
long-term stage without recording a past control time. Matching
initial decisions therefore do not imply matching historical recovery.
The [offline runner](testing.md#xades-baseline-and-historical-checks)
enables these checks with `XMLSEC_DSS_CHAIN=1`.

Setting `xades.HistoricalConfig.RecheckSignerFreshness` enables
[clause 5.5.4(6)](https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf#page=63)
before archive recovery. This gives the same final indication as DSS in
all 36 runs. The validator repeats current validation on the same path,
using the earliest verified proof only for freshness of signer and CA
status. It keeps current checks for revocation, certificate validity,
algorithm constraints and delegated status signers. A successful retry
does not require proof at each archival boundary. The report retains
the original failure in `InitialCertificateAssessment()` and the proof
instant in `SignerCertificateAssessment().FreshnessAt`. The current trust
decision remains at verification time. An unsuccessful retry leaves
the original archive recovery process in place.

The following controls use a single signer slide.

The default DSS policy ignores freshness. Eight additional policies vary
only the signer freshness constraint and policy name. Both engines agree
on the initial freshness check and the final outcome in all eight cases.
The list is 48 hours and two minutes old at verification. A limit of
three days or one second more than that age passes immediately. The other
six limits give `TRY_LATER` during the initial freshness check, before
the signer calendar check under clause 5.2.6.4(4a). The initial
`CertificateAssessment.StaleEvidence` identifies that authenticated
assertion and `RetryAt` retains its nextUpdate.

Two distinct times matter for those six policies.

- Under [clause 5.6.2.2.4(2c)](https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf#page=67)
  Go slides certificate control time to the CRL's `thisUpdate`, 11:58:00 UTC
  on 8 October 2026. DSS keeps its original control time. This difference
  remains visible in the past certificate reports.
- Under [clause 5.6.2.4(5)](https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf#page=71)
  Go checks the target status again at the earliest authenticated signature
  proof, 11:59:59 UTC. The `recheck-freshness` step records that time and
  the exact source and target. Both validators return indeterminate
  `TRY_LATER` for limits of 118 and 119 seconds. Both succeed for 120
  seconds, one day, the exact verification age and one second below it.
  The native test checks the proof-age boundary to nanosecond precision.

A proof later than the calculated certificate time can qualify here only
when the same path has a single time transition for the same stale target
assertion. Signer validity, issuer proof and material constraints still
apply. A hold, CA revocation, trust sunset or additional independent
time shift cannot use this exception. The named with-time process still
requires checked retention for expiry recovery.

## Closed enveloped creation and claim checks

The [creation tests](../xades/creation_test.go) record the digest handed to
the signer. [JSR 105](../xades/testdata/AdESCreation.java) independently
replays the two transformed References, canonical SignedInfo, SHA-256 and
SHA-384 signer inputs and signing-key verification. Cases include a
different key, modified document, modified properties, reordered references,
cancellation and exhausted canonical or reference budgets. This verifies
the XML creation steps of EN 319 102-1 clauses 4.2.2–4.2.4 and 4.2.6–4.2.10.
The calling application remains responsible for signer authorization,
presentation and interaction.

`VerifyOptions.Claims` sets optional signing-time and data-format checks on
the closed profile. Time endpoints are inclusive. `ObjectReference` selects
the fragment identifying the signed Reference. `MIMEType` is compared
literally. Both claims are checked after XML signature authentication.
`ErrClaimedSigningTime` and `ErrDataObjectFormat` identify failures
independently, including when both constraints fail. The [timed
control](../xades/testdata/AdESTimed.java) reconstructs the exclusive
canonical form of this fixture's SignatureValue for OpenSSL to check the
timestamp and reject an altered imprint or expired TSA.

## Signed data and signature errors

The [DSS controls](../tests/interop/dss_historical_errors_test.go) vary one
input at a time in the archived signature. Modified data gives
`HASH_FAILURE`, a changed SignatureValue gives `SIG_CRYPTO_FAILURE` and
the unresolved signed reference gives `SIGNED_DATA_NOT_FOUND`. The latter
is indeterminate. The other two are failed. Historical reports retain the
failed URI in the underlying ReferenceError. XMLDSig verifies SignatureValue
before processing potentially external references. For local public-key
signatures, set `VerifyLocalDigestsFirst` to resolve the graph before
checking its digests and finally SignatureValue. The [JDK checks](../xades/testdata/AdESOrder.java)
separate each operation on the same input. A missing later SignedProperties
reference takes priority over an earlier digest error, and a bad digest
takes priority over a bad signature in all three modes. Local Manifests
are followed recursively under the same processing limits. This order
excludes external inputs, DTDs, custom transforms and MACs.

## Sealing records

`SealingEvidenceRecordOptions.Parallel` adds a peer to the final property.
It requires an existing property of the same format. Serial issuance still
appends a property covering the previous one. The [JDK sealing
control](../xades/testdata/AdESSealing.java) reconstructs two groups for
each of DER and XML, including the prior property in the second group.
OpenSSL verifies both parallel timestamps per group. These tests cover
direct syntax and selected coverage under
[TS 119 132-3](https://www.etsi.org/deliver/etsi_ts/119100_119199/11913203/01.01.01_60/ts_11913203v010101p.pdf).
A ninth token covers both Manifest objects and the recursively referenced
leaf. JSR 105 rejects the changed leaf. The direct groups include the
signature timestamp and its associated validation data, checked against
the original TSA certificate and CRL. Parallel issuance copies the last
container before appending, preserving the original snapshot.

For a new serial record, pass missing validation material explicitly in
`SealingEvidenceRecordOptions.ValidationData`. The library places data for
an unsigned timestamp immediately after that timestamp. For signed content
it uses the first unsigned position and a local URI referencing the
timestamp’s `Id`, selectable with `DataTimestampProperty.ID`. The issuance
check requires ordinary timestamps to validate without detached TSA status
data. Trust anchors are still explicitly configured. The caller chooses
the material to publish. The library never copies the external evidence
bundle into the document automatically. Adding ordinary timestamp properties to a parallel group
is rejected because it would change the already sealed bytes.

For [indirect XAdES](xades-review.md#indirect-xades-properties), supply the
same pinned property snapshot through `HistoricalConfig.Baseline.Indirect`.
Sealing returns the unchanged signature document. Persist the new property
document from `result.Baseline().IndirectProperties()` and bind it to the
next validator. The original validator retains the previous snapshot.
`TestIndirectSealingEvidenceRecords` checks two successive records in
each syntax and rejects changes to a preceding property.
`TestHistoricalSerialSealingRetainsExpiredPredecessorTrust` checks both
layouts with a successor issued before or after TSA expiry. Distribution
across multiple external documents uses the ordered `EvidenceLocations`
reserved at signing. Serial issuance consumes the first empty slot, then
appends to the last document after all slots have been used. Parallel
issuance edits only the existing last group. Both operations preserve
the other snapshots. Validation data is inserted in the timestamp's own
document before requesting the seal. If that document is the signature
itself, persist the returned signature as well.

The [distributed tests](../xades/distributed_test.go) exercise DER and XML,
both layouts, and historical validation of v1.4.1 archive timestamps.
Current and with-time scopes reject archive inputs. The JDK and OpenSSL
control verifies two serial groups of two DER records for each layout.
The independent reconstruction includes the Object containing only links
when SignedProperties is detached. For mixed placement the Object containing
the direct QualifyingProperties is excluded. In both cases each earlier
unsigned property contributes its canonical bytes. The control checks the
XML signature, the ordered links and the token imprints. It does not
exercise an independent full ERS renewal engine.

[RenewSealingEvidenceRecord](../xades/historical_renew.go) updates one
zero-based record in the final sealing property. A zero hash renews the
timestamp. A stronger digest starts a new hash chain. Earlier properties
remain immutable. XMLERS can attach `PreviousEvidence` to the latest stamp
before renewal and `TimestampEvidence` to the new one. DER rejects those
options. Trust and freshness still apply at each successor time.
The caller supplies the original document and pinned snapshots, then
retains the reverified result with its updated bindings.

For either record format, set
`HistoricalEvidenceRecordPolicy.UseSignedDataRevocation` to admit CRLs and
[RFC 5940](https://www.rfc-editor.org/rfc/rfc5940) OCSP responses from the
archive tokens. Supply `SealingEvidenceRecordOptions.SignedData` or
`SealingRenewalOptions.SignedData` for the newly issued token. Set
`SealingRenewalOptions.PreviousSignedData` to add missing certificates,
CRLs or complete OCSP responses to the last token of the selected record
before requesting a renewal. The incoming record must already verify.
The adapter pins the full token digest, preserves the encapsulated content
and signer information, verifies the edited record and hashes the updated
bytes. Use the returned token digests for subsequent observations.

These bags supply untrusted candidates for that record. Only a verified
successor can establish an earlier existence time for the added material.
The [SignedData tests](../xades/historical_signed_data_test.go) cover
parallel records, both renewal modes, a serial seal and replay without
detached TSA status. OpenSSL checks the original and updated CMS signatures
after the addition of a CRL and OCSP response.

For automatic collection before a serial seal, enable
`UseSignedDataRevocation` and set
`SealingEvidenceRecordOptions.CollectPreviousSignedData`. The last
property must already exist. The [collector](../xades/historical_collect.go)
checks each peer against the archived group and pins its complete ordered
sequence of token digests. It adds the selected TSA paths (excluding trust
anchors) and authenticated CRLs or OCSP responses for that peer’s timestamps
to its final SignedData. It uses only the configured offline validation
inputs and performs no retrieval. Unused candidates and observation metadata
are excluded from the additions.

Each edited peer must verify independently without detached evidence before
the entire draft is checked again with the original policy and observations.
An observation bound to a replaced token cannot be reassigned to the edited
token. Any failure discards the draft. Earlier properties and already
renewed tokens remain unchanged. Collection cannot repair an invalid
renewal or establish an earlier proof of existence. In particular, XMLERS
still needs protected historical status at renewal. For distributed layouts
persist all returned bindings, including the edited previous property and
the new seal.

For renewal, `SealingRenewalOptions.CollectPreviousSignedData` applies
the same checks to the record at `RecordIndex` only. Both timestamp and
hash-tree renewal cover the edited bytes. The other peers retain their
token identities.

Set `CollectSignedData` on either options type to collect into the newly
issued token, including on initial and parallel issuance. Both collection
flags can be enabled together. Each requires `UseSignedDataRevocation`.
Leave `SignedData` empty when collecting the new token and
`PreviousSignedData` empty when collecting the previous one. The issuer
is called at most once. The collector pins the authenticated sequence
of the issued record and embeds the paths and status selected for that
record in its newest token. It checks the complete edited record without
detached TSA evidence before historical validation of the final document
with the original inputs. Other records may still require detached data.
The next renewal or serial seal can protect these additions.

[Collection tests](../xades/historical_collect_test.go) cover both formats,
CRL and OCSP replay, stale observations, missing status and untrusted
successors. They include a peer with hash renewal and direct, indirect,
mixed and distributed snapshots. No failed issuance returns a partially
updated document. The JDK and OpenSSL control above reconstructs the
serial input after both prior peers receive the selected CRL and verifies
their timestamp signatures.

The [renewal tests](../xades/historical_renew_test.go) cover two peers, a
timestamp renewal, a SHA-384 hash renewal, a second timestamp renewal and
a subsequent serial seal, in both encodings and all three layouts.
JDK independently canonicalizes the preceding XML TimeStamp including
the newly attached status data. OpenSSL checks the new token against
that input or the preceding DER token and rejects a truncated input.
This comparison covers the timestamp renewal step.

With `HistoricalEvidenceRecordPolicy.RequireEmbeddedValidation`, the
[historical validator](../xades/historical_embedded.go) requires a seal,
the signer certificate in KeyInfo, signed SigningTime and SigningCertificateV2,
and at least one authenticated SignatureTimeStamp. Every ordinary timestamp
must pass. The upper time bound for each signature timestamp must precede
certificate expiry and any earlier authenticated revocation or invalidity
date for that signer. It cannot exceed the first seal's generation time.
Only the issuer's preflight may omit the first seal. Supply signer and TSA
trust anchors through configuration. Supply validation data in the
document, including any `SealingEvidenceRecordOptions.ValidationData` to
insert at issuance. Detached signer or TSA intermediates, CRLs and OCSP
responses are rejected even if duplicated in the document.

The [tests](../xades/historical_embedded_test.go) cover both encodings and
the expiry and revocation boundaries. The default profile can seal a signature without
a SignatureTimeStamp. Neither mode certifies complete XAdES-E-ERS coverage.
Exhaustive placement and lifecycle checks under TS 119 132-3 sections
4.3, 5.1.2 and 6 remain outside the tested subset.

```sh
go test ./xades -run '^Test(AdES|HistoricalParallel)'
go test -tags interop ./xades -run '^TestAdES'
```

## Historical content and countersignatures

`HistoricalConfig.RequireDataTimestamp` requires at least one signed
data-object timestamp and accepts only valid tokens of this kind. Individual
timestamps may cover a subset of the data. A signature timestamp cannot
substitute for a content timestamp. The report retains the token-level
imprint diagnosis and records a signature constraint failure under clause
5.2.8.4.2.5. The [JDK control](../xades/testdata/AdESContent.java) verifies
the signature, resolves the individual Include and extracts the transformed
Reference for OpenSSL to check both matching and mismatched imprints.

The [nested control](../xades/testdata/AdESCounter.java) verifies all
three signature values and the exact parent bindings at two depths.
It distinguishes an independently valid signature over a different
object and checks that a changed nested value remains detectable even
when both outer signatures still verify. Historical PKI, evidence limits
and child-result associations are checked in the native graph tests.

## Third-party attributes

The [authority test](../xades/historical_authority_interop_test.go) exercises
the application verifier interfaces for OtherAttributeCertificate and
SignedAssertion. A test-only signed authorization binds the carrier kind,
role, instant and signer certificate DER. [JCA](../xades/testdata/AdESAuthorities.java)
checks the same authority certificate, validity, CRL and role signatures.
Each foreign-holder case keeps a valid outer XML signature.
This control complements the Bouncy Castle RFC 5755 fixture. Other formats
still require a caller-supplied verifier with its own authority policy.

## Signing-certificate references

Historical validation now rejects an additional signed certificate digest
when the matching certificate lies outside the accepted signer path. A
trusted TSA certificate is one such example. Setting
`HistoricalConfig.RequireCertificatePathReferences` also requires the
signer to reference every path member, including the trust anchor. These
checks use the selected current or recovered past path. A candidate in
`BaselineVerifyOptions.CertificateValues` supplies DER for digest matching
and grants no trust. The [JDK path comparison](../xades/testdata/AdESCertificates.java)
authenticates all three XML inputs and checks the signed references against
an independently validated signer path.

The extended claim comparison uses the same fixed instant, direct issuing
CA, leaf and CRL on both sides. JCA checks the signer and CRL signatures,
validity interval and revocation entry. Separate signed cases isolate a
one-nanosecond time mismatch, a wrong MIME type, a different country and
an omitted place. The combined case requires all three constraint failures
in the native report. Unconstrained validation exposes the original claims.
These controls cover clauses 5.2.8.4.2.2 through 5.2.8.4.2.4 for inputs
accepted by the baseline parser. The strict acceptance policy rejects
malformed properties at the format boundary. It cannot discard an invalid
property and retry the signature with a reduced set of claims.

## Optional controls on enveloped signatures

The default enveloped profile requires one signing certificate digest.
For additional references set the same ordered SHA-256 digests of DER
certificates in `SignOptions.AdditionalCertificateDigests` and
`VerifyOptions.AdditionalCertificateDigests`. Duplicate values and more
than 16 extra digests are rejected. Basic verification authenticates the
configured digests. Both current-time and with-time PKI validation also
require them to identify actual members of the selected signer path.
`RequireCertificatePathReferences` requires complete coverage including
the trust anchor. The [JDK path comparison](../xades/testdata/AdESCertificates.java)
checks the same three cases as in historical validation.

`WithTimeConfig.TimestampDelay` applies the strict deadline in clause 5.5.
The claimed signing time plus the configured duration must be later than
the earliest verified upper bound including TSA accuracy. Equality fails.
A nil value leaves the policy disabled. The report retains the proof time
even when the deadline check fails.

## Current and with-time status freshness

Set `Freshness` to `&xades.RevocationFreshness{}` to require clause
5.2.5 in addition to PKI checks. With no explicit duration for a role, the
limit is the interval from thisUpdate to nextUpdate. An absent nextUpdate
fails that check. The `Signer` and `TSA` duration pointers override each
limit independently. A nil `Freshness` retains the configured PKI controls.

The comparison uses issuance time (thisUpdate for CRLs and producedAt for
OCSP) and the actual validation instant for the assertion. Equality fails.
In the [independent comparison](../xades/testdata/AdESFreshness.java),
one authenticated CRL is 60 seconds old for the current-time signer and
TSA. Its age is 50 seconds for the signer at the verified B-T proof time.
OpenSSL verifies that token and the OCSP sample without nextUpdate.

## Timestamp diagnostics

`HistoricalReport.Timestamps()` exposes the RFC 3161 message imprint
algorithm and hexadecimal digest only for passed timestamps. The DSS
comparison checks these fields separately from the token's own digest.
Current and with-time verification retain the token identity, kind,
indication and underlying cause in `TimestampValidationError`. A token
whose signed bytes were altered and a token over different input have
distinct component failures. An unspecified revocation target retains
`pki.ErrRevoked` without guessing whether the target was a CA or the TSA.

## Choosing a validation process

`ValidationProcesses.Validate` chooses the highest configured process at
or below the supplied maximum. An empty maximum uses the highest configured
process. Configure Current first, WithTime next and Historical last.
WithTime must enable `AllowEmbeddedValidationData` to consume B-LT
certificates and status data. They are untrusted candidates. External
anchors still decide trust. Archive properties require a different profile.

The selector runs before XML inspection and never retries a failed process
in a weaker mode. The report retains the selected process, the cause, any
nested report, the explicit verification time and whether signer revocation
checking was disabled. `TotalIndication()` maps the selected outcome to
TOTAL-PASSED, TOTAL-FAILED or INDETERMINATE. A successful call returns just
the selected validator's result. The individual validation processes still
have distinct scopes and limits.

The [selection controls](../xades/process_selection_test.go) cover the
process combinations and a valid current signature lacking a required
timestamp. JCA verifies the same embedded CRL for both roles at current
and proof times, and OpenSSL verifies the token. The DSS comparison runs
through the selector with all three profiles enabled.

## Proof of existence through hash references

When the archive or sealing group covers SignedInfo, the proof graph
records each authenticated Reference digest and its exact digest input.
It also records references from directly contained signed Manifests,
certificate references and untransformed policy documents. A transformed
policy digest cannot establish the existence of the original policy bytes.

The [cutoff test](../xades/historical_reference_proof_test.go) uses a
detached policy with a SHA-384 digest. The digest can be proven at the
timestamp even when the policy bytes cannot. Establishing earlier existence
of those bytes requires an independent observation while the hash is still
acceptable. The JDK control computes all six digest identities and the
policy identity independently. Every corresponding proof must identify the
exact issuing token and its upper time bound.

### Historical validation context

[HistoricalPolicies](../xades/historical_policy.go) maps the complete creation
policy identifier and qualifier to a preconfigured local validator. Absent and
implied policies use the default. Using the default for an unmapped explicit
identifier requires opting in. The lookup hint is untrusted, so each configured
validator must be suitable for untrusted input. The validator checks the
signature and the supplied policy document before reporting its authenticated
identifier. No URI is fetched. The application supplies the policy rules and
documents. [The JDK check](../xades/testdata/AdESPolicy.java) repeats the
selection and checks the signed properties, policy digest and site constraint.

### Base format

[CheckSignatureFormat](../xmldsig/format.go) checks the selected XMLDSig
structure before signer validation. A damaged reference, method or signature
field is a format failure. A structurally valid but modified invoice passes
this step and fails later during digest verification. No URI is resolved
during format checking. [The independent JDK check](../xades/testdata/AdESFormat.java)
unmarshals the valid signature and rejects the eight altered structures.

### Production place in current and with-time verification

Set `SignOptions.ProductionPlace` and `BasicClaimConstraints.ProductionPlace`
to the same nonempty value to require an exact signed place. Omitting both
retains the original closed profile. The claim describes what the signer
declared. It does not independently establish a physical location. The
[JDK control](../xades/testdata/AdESTimed.java) compares the city and
country, checks the absent case and modifies the country after signing.

[ValidationPolicies](../xades/process_policy.go) applies the same local
selection rules to a configured set of processes. Each mapping must offer
the same process hierarchy. In the closed current-time and with-time
profiles, `AllowSignaturePolicy` enables an implied policy or an explicit
SHA-256 digest over untransformed offline bytes. The local validator
snapshots the supplied document. A missing document and a mismatched
digest yield separate indications. [The test](../xades/process_policy_test.go)
checks each mode, including rejection of an attempted weaker mapping.

### Signing certificate identification

[ValidateIdentified](../xades/process_certificate.go) pins a supplied
certificate or, only for a nil argument, looks for a candidate in the
selected signature. A match in a later reference is a candidate for
validation. It cannot replace the first signer binding required by the
XAdES profile. Without an identifier the standalone identification block
requires authenticated coverage of the KeyInfo copy. The closed XAdES
profile continues to require SigningCertificateV2 at acceptance.
[Tests](../xades/process_certificate_test.go) cover missing candidates,
unrelated trust stores, a changed issuer serial and covered vs uncovered
KeyInfo. The [JDK comparison](../xades/testdata/AdESIdentification.java)
independently checks the digest positions and modifies the certificate
copy. The DSS pair runs identification before historical validation.

### Validation presentation

[ProcessReport.Presentation](../xades/process_presentation.go) distinguishes
the application-supplied validation policy label from a signer's creation
policy. The view retains component failures and recovery guidance. Accepted
content is available through the exact verified reference streams. Discard
output if replay returns an error. The [JDK control](../xades/testdata/AdESSelection.java)
independently removes the enveloped signature and compares canonical invoice
bytes and attribute groups. The DSS suite checks presentation for all three
outcomes and compares the underlying component reports.

### Creation with consent

[BasicCreation.Create](../xades/creation.go) is a separate, opt-in workflow
for unsigned XML documents. The driving application supplies the signing
device, a review callback and the authentication mechanism. Review receives
the two canonical inputs, signer certificate, method and implications of
signing. The application must present those inputs faithfully. The workflow
checks certificate validity and status before review and after authentication.
It uses the application clock for the signing-time claim and verifies the
result against the approved reference digests before returning OK.
[Negative tests](../xades/creation_test.go) cover consent, expiry during
review, missing status, authentication denial, cancellation and device
failure. The JDK independently checks the status and both approved byte
streams. The library cannot attest to a third-party device's user interface.

### Long-term validation material and preservation

[WithTimeValidator.EmbedValidationMaterial](../xades/with_time_material.go)
validates before augmentation and returns the input validation report.
It revalidates the augmented document with embedded evidence only. A
non-nil error means the augmentation failed, including when input validation
succeeded. The [expired signer case](../xades/testdata/AdESLongTerm.java)
uses two CRLs. The signer's CRL is current at the proof instant only, and the
TSA's CRL is current at verification only. OpenSSL checks the timestamp and
generation time. [Archive renewal](../xades/archive_parallel_test.go) and
[sealing](../xades/archived_seal_test.go) independently check protection of
earlier evidence and reject omitted or cross-generation inputs.

### Policy-constrained commitments

[CommitmentPolicy.SignBaseline](../xades/creation_commitment.go) checks the
application's list of allowed commitment types against the selected values.
It requires the exact policy identifier and SHA-256 pin of the original
document before any signing operation. The application interprets the policy
syntax. [An independent JDK reader](../xades/testdata/AdESCommitments.java)
parses the test URI list in the unsigned policy store and verifies its
signed digest. It rejects a cryptographically valid signature containing an
unlisted type, and detects an altered signed commitment.

### Explicit Baseline validation scope

[ValidateProcess](../xades/historical_scope.go) permits Baseline attributes
under a current-time or with-time scope. The former fixes signer validation
at the supplied instant. The latter uses an authenticated signature timestamp
when available. Both require current TSA trust, prohibit archive recovery
and time sliding, and propagate the selected scope to every nested
countersignature. The original validator remains unchanged. This API is
separate from the closed enveloped profile. [Boundary tests](../xades/historical_scope_test.go)
exercise an expired signer and an archive requiring historical recovery.
The JDK counter, content-time and authority comparisons run in all scopes.

## Certificate status and validation reports

`HistoricalPolicies.ValidateProcess` requires a local policy identifier and
an explicit mode. The supplied identifier names the application's frozen
constraints. The identifier in the signature can only choose among the
configured mappings. A nil certificate enables candidate discovery, and a
supplied certificate pins the candidate. A matching digest grants no trust.

`ProcessReport.Presentation` returns the accepted signer path and selected
status evidence together with the transformed input handles. A failed
verification has no accepted signer or input. In the Baseline process the
detailed `Historical` field includes `SignerCertificateAssessment` and
`TimestampCertificateAssessment`. These record separate role-specific
checks before past recovery. Their paths and evidence on failure are
diagnostic only. The retry time comes from the relevant nextUpdate.

The [JDK status control](../xades/testdata/AdESStatus.java) verifies the
issuing key, update interval, hold or compromise reason and revocation date
on the same issuer lists. Signed retention covering expiry is required
to distinguish a known non-revoked expired signer from missing proof.
A later ordinary CRL without the retention extension cannot do that.
The scoped proof-time validator requires direct signer CRLs when moving
the control time back. It refuses to infer authorization from a stale list
when the issuer has since reported a revocation. Full historical recovery
remains separate.


## Historical decision trace

[The recovery test](../xades/process_recovery_trace_test.go) checks the
order and identity of the objects in `HistoricalReport.Steps()`. After
verifying the archive, the validator extracts proofs, checks the older
timestamp token and only then uses that token to evaluate the signer.
An attempt records the current failure and the available proof bound.
The subsequent decision records success or rejection for the same object.
Absent object and source identifiers are empty. The proof bound and the
certificate validation time can differ.

Removing the covering archive leaves no timely proof for the expired TSA.
With all timestamps required, validation stops at that token and returns
no trusted result. The current and with-time modes never enable this
recovery implicitly.

## Named policy checks for Basic and with-time signatures

For local signatures select `VerifyLocalDigestsFirst` on each mapped
validator. The order of XML authentication keeps untrusted embedded
material out of the evidence engine. A bad signature or reference still
takes precedence over missing signer status. A verified timestamp in
signed content supplies a lower bound. If that bound is strictly after
revocation or expiry, the result is `TOTAL-FAILED`. Equality cannot prove
that the signer was already invalid. [JCA and OpenSSL](../xades/historical_counter_interop_test.go)
check the issuer list, token generation and signed input independently.

Use `HistoricalPolicies.ValidateProcess` with `ProcessWithTime` for the
current-status comparison. The input policy name labels the entire set
of mappings. When the best signature time is earlier than the observation
time, `InitialCertificateAssessment` retains the current path, status
and retry information. The verifier requires evidence for the same path
at proof time and applies the current issuer and algorithm constraints.
Expired signer recovery requires checked signed retention. A hold or
revocation can be resolved only if the verified upper bound is strictly
earlier than the effective event. [The direct CRL control](../xades/testdata/AdESWithTime.java)
checks both sides and equality, with an independent OpenSSL timestamp
check. An earlier invalidity date or unsupported entry extension prevents
this recovery. The direct `WithTimeValidator` continues to reject recovery
of a chain named in a supplied authenticated CRL.
