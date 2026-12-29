# Integration review for seven XML security profiles

The original seven-profile review starts at `1052c72`. Follow-ups
started at `4263b19`, `f782be3` and `c8c5e2c`. This review records the operations
exercised together and the limits of the evidence. The
[conformance register](conformance.md) tracks individual contracts.

## 1. XAdES and historical validation

Direct, mixed and ordered external qualifying properties support serial
and parallel sealing, selected-record renewal and historical replay.
[The historical review](ades-review.md#sealing-records) describes the
opt-in embedded material and time checks. JDK and OpenSSL independently
check selected group and timestamp renewal inputs. The opt-in SignedData
path adds certificates, CRLs and OCSP responses to a new or preceding
RFC 3161 token. DER and XMLERS renewal check the original token binding
and revalidate before requesting the next timestamp. OpenSSL verifies
the CMS signature before and after the edit.

With `CollectPreviousSignedData`, serial sealing collects authenticated
path and status material from local validation for each record in the
last parallel group. It replays the edited records without detached TSA
evidence. Renewal can collect for one selected predecessor. On issuance
or renewal, `CollectSignedData` embeds authenticated material for the
new token without a second TSA call. Collection cannot recover absent
historical evidence.

The [first seal tests](../xades/historical_sealing_data_test.go) insert
signer validation data before requesting the seal. XMLERS can collect
authenticated TSA material in each timestamp's CryptographicInformationList
without changing the RFC 3161 token. The [JDK comparison](../xades/testdata/AdESSealing.java)
includes the signer's RevocationValues in the first XML seal, checks the
shared CRL in both timestamps after renewal and compares the original
token bytes. OpenSSL checks the renewal against the canonicalized predecessor.

[Scheduled maintenance](xades-review.md#scheduled-renewal-of-the-final-sealing-property)
checks the age and digest of each parallel record. A virtual clock drives
two renewals in a distributed layout. JDK and OpenSSL check parallel
timestamp renewals and the frozen prior property. Storage must atomically
replace the complete revision, including external property bindings.

[Local journal tests](xades-review.md#coordinated-local-renewal-and-restart)
exercise process exit, recovery of returned tokens after a failed commit
and rejection of invalid recovery data. Writers coordinate through one
local directory. A remote scheduler can
trigger the owner via mutual TLS. A trusted lookup recovers a missing TSA
reply by request ID. Inconclusive lookups leave issuance blocked.

Full XAdES-E-ERS lifecycle
coverage and cross-vendor end-to-end preservation remain open. Authority,
signer role, countersignature, policy, algorithm and historical indication
checks retain their documented scope.

[The DSS comparison](ades-review.md#historical-pki-controls) checks
eight CRL and eight OCSP cases for an expired TSA. All sixteen final
decisions agree. The subindications agree in six cases per mechanism.
An update at expiry or one second earlier triggers the differences.
Go requires a good status issued strictly after the inclusive validity
period for this retention check.

Native XAdES tests exercise two successive changes of certificate control
time across the intermediate CA and signer. They cover both CRL and OCSP
and check how late proofs affect the complete signature decision.

The [multi-step comparison](ades-review.md#historical-pki-controls)
uses six signed documents and six freshness thresholds. Initial decisions
match DSS 6.5.1 in all 36 cases. Final decisions match in 28. At 599 and
600 seconds DSS accepts eight late-proof cases at the long-term stage
where Go still returns TRY_LATER. These are separate from the sixteen
expired TSA cases above.

All eight signer freshness limits give the same final decisions. In the
six initially stale cases Go moves the certificate control time to the
CRL's thisUpdate. DSS retains its original control time. Go rechecks
the target status at the earliest authenticated signature proof, 119
seconds after thisUpdate. Both engines return TRY_LATER at 118 and 119
seconds and accept a 120-second limit.

## 2. SAML

The SP optionally accepts up to eight correlated plaintext assertions,
selects one session and consumes the IDs atomically. The OpenSAML HTTPS
test IdP accepts separate enveloped and CS01-compatible proof formats.
A JDK producer exercises both CS01-compatible proofs over HTTPS.
The server also rejects a replayed request.
[Configured peer testing](saml.md#ecp-2013-holder-of-key) takes explicit
certificate pins and an HTTPS endpoint. These tests used loopback.
Production HoK and the CS01 proof interpretation remain open.

The [Authority review](saml-authority.md) covers the selected roles.
Go and OpenSAML 5.2.3 exchange signed SOAP files with target-only
encryption for both NameID and a restricted assertion. A separate
loopback HTTPS service selects the encryption key from locally provisioned
signed target metadata. It checks the publisher, entity, expiry and key
use. This Authority service still uses local provisioning.

In the [Web SSO rotation test](../saml/sp/metadata_rotation_test.go),
one IdP and one SP use the same signed publication over loopback HTTPS.
An unpublished replacement fails. During overlap the SP accepts an
in-flight response and a response from the new key. After removal it
rejects an unused response from the old key and a replay from the new
one. The [polling tests](../saml/metadata/refresh_test.go) use a virtual
clock for deadlines and failed refreshes. Production rollover with an
independently operated IdP remains untested.

[Multi-peer refresh](saml.md#several-peers-and-coordinated-publication-changes)
limits simultaneous fetches and checks an optional externally trusted
publisher generation and digest. Java checks each exact publication.
Separate local SP and IdP snapshots must both reach the overlap version
before the simulated switch. SP and Authority signers can rotate without
a restart. Authority checks signing keys and SOAP locations for every
enabled role. Two loopback replicas use mutual TLS and separate persistent
stores to exercise partial failure, rejection of a stale controller and
successful retry. SP, IdP and Authority tests cover decryption key changes.
The Authority can rotate its assertion signer separately from SOAP signing.
Independent production hosts and key custody are outside these tests.

[Automated rollover](saml.md#automating-one-approved-rollover) retries
an unavailable route before switching an IdP signer. A separate process
reloads the resulting policy and checks the signed publication. Failed
local activation stops the job for reconciliation.

Stock OpenAM requires an explicit signed mapping order exception and encrypts for
the requester. GSA returns HTTP 400 with Destination and an unsigned
response without it. The SP still requires the configured signatures.

## 3. XPath and XSLT

The `preceding` axis filters during reverse traversal. Its visit budget
includes discarded nodes. The suite resolver opens resources relative
to the checkout root and retains the size and path checks.
Compatibility-mode number and string construction use the first value
after atomization. Forward streaming supports mixed attribute and position
filters on every step, including modulus and integer ranges. Filters
on the copied sequence count across parent groups. Chained last()-N
filters share a combined eight-copy window. Each stage counts only
copies that passed the preceding stages. Each step position
counts siblings that passed the earlier filters for that parent. Saxon-HE
12.10 checked selected results. See [streaming limits](streaming.md).

Basic XSLT resolves annotation names before checking schema capabilities.
Mode declarations merge explicit typing by precedence and reject
conflicts at the winning precedence. An earlier review used Saxon-HE
12.10 for selected controls. No Saxon-EE checks ran in this round.

Nested execution contexts now check the parent cancellation channel
directly. XPath scans sequence arguments and results by index. The
[offline catalogs](language-suites.md) ran with original assertions.

- XPath 2.0 passed all 15,229 applicable cases in the earlier QT3 run.
  XPath 3.0 now passes 19,286 of 19,299 after prioritizing duplicate
  serialization parameter names. XPath 3.1 passes 22,059 of 22,065 with
  deterministic `fn:transform` map construction. Secondary documents
  are visited in URI order before the implicit principal result in all
  three delivery formats. In `fn-transform-43` the quantified expression
  now finds the matching section before attempting to parse the empty
  principal result. All four original assertions pass. The separate 3.1
  profile with six reviewed expectations passed all 22,065.
- Basic XSLT passed 8,055 of 8,091 applicable cases. Of the 36 differences,
  34 also occur with schema awareness. The two additional cases are
  `mode-1439` and `json-to-xml-typed-010`.
- Schema-aware XSLT passed 8,766 of 8,808 applicable cases. Both Basic
  and schema-aware XSLT now pass `accumulator-038` with its original
  assertion. Static analysis detects an incompatible string in an
  integer accumulator before invocation of a private template.
- Streaming passed 2,827 of 2,857 selected cases. The schema-aware and
  streaming profiles have 42 and 30 [tracked cases](xslt-open-cases.md)
  respectively.

## 4. XML and XSD

Standard canonicalization still requires XML 1.0 representability.
The separate `c14n.XML11Fragment` writer handles XML 1.1 character
references and namespace resets. It has no XMLDSig algorithm URI.
The JDK comparison covers 18 canonicalization combinations and three
XML 1.1 DOM round trips.

The [XSD review](xml-profile-review.md) records 80,983 matches out of
81,226 observations, 46 disagreements, 20 input problems and 177 other
observations outside binary comparison. Xerces agreed with Go on 26 of
the 46, with the publisher on 18 and rejected two earlier. An independent
Xerces replay classified all 20 input failures. Six failed while parsing
instances, eight while parsing schema XML and six while compiling schemas.
The original publisher outcomes remain visible.

XSD 1.0 now preserves the selected gMonth member during instance
annotation of lists and unions. Fixed-value comparisons and identity constraints now use the same
member selection for restricted lists and unions. The cast and default-value
rules are unchanged. Isolated controls for all 18 cases where Xerces agreed with
the publisher include 14 category patterns. Xerces accepted all 31
BMP characters and rejected 22 supplementary characters. JDK Pattern
matched all 53 in the shared syntax. The remaining four controls isolate
gMonth, late location hints and NOTATION validation.

The [catalog review command](testing.md#review-the-offline-xml-schema-catalog)
checks all matched rows and 243 exceptions. The optional
`CompileOptions.RequireConsistentLocations` policy rejects different
location strings for one namespace. Both runs covered 81,226 observations.
The policy changed seven XSD 1.1 verdicts. Five queried cases matched and
two stable cases diverged, giving 80,986 matches and 43 differences.
The default policy remains unchanged. Nested union and list comparisons
now preserve the restrictions on the selected member during fixed-value
checks. For XSD 1.1 instances, enabling only `CompileOptions.AllowLegacyGMonth`
matches two more queried cases, leaving 44 differences. Both options
together give 80,988 matches and 41 differences, including the two stable
regressions above. Schema literals and casts retain their original rules.

Default namespace handling for QName values now follows the context
of the original literal, including inserted defaults in identity constraints.
Xerces agreed on 36 separate controls across XSD 1.0 and 1.1. All four
catalog configurations retained their prior verdicts.

For XSD 1.1, the optional legacy pattern classes reduce differences from
46 to 24. With legacy gMonth as well, 22 remain. Adding consistent
locations leaves 19, including two new stable disagreements. The
[compatibility profile](xml-profile-review.md#optional-legacy-pattern-classes)
changes Unicode membership only when requested.

In XSD 1.0, allowing identical repeated location hints alongside legacy
classes and gMonth leaves 21 disagreements without new regressions.
Adding consistent locations leaves 18, including the same two stable
regressions. Strict checks reject incomplete pairs in either edition.

## 5. OCSP and PKI

[TLS stapling and responder admission](../pki/ocsphttp/README.md)
support opt-in polling and a shared request budget. A private broker
can enforce the same limits across workers. Process tests cover worker
exit, timeout, lost connections and missing confirmation. An in-memory
broker can use a cold-start delay. On Linux and macOS a persistent broker
instead locks one local directory and commits each grant before replying.
It restores the remaining window, counters and peer limits after restart.
Unfinished reservations keep their slots for the configured maximum lifetime.
An OpenSSL client received HTTP 429 after the owner reopened the budget.
Process tests cover competing owners and a crash during an active request.
Multiple owners can now enforce independent budgets together. Tests use
two mutually authenticated TLS connections and require every owner to
confirm before publication. Workers still need bounded work and I/O.

A separate pool can spread preallocated shares across owners with
independent windows. Route replacement drains existing admissions.
OpenSSL verifies a response through a backup route and receives 429 on
the next request after switching routes to the same budget.

An optional independent anchor records each OCSP admission before the
working copy. OpenSSL still receives 429 after replacing the working
volume. A failed mirror update stops admissions. Restart retains the
reservation recorded in the anchor.

The refresher checks both MaxAge and NextUpdate at publication and use.
The [TSA journal checks](profile-review-211.md) cover standalone offline
reconciliation and a managed local store on Linux and macOS. The store
imports existing reservations, repairs both working journals on restart
and supports periodic repair during issuance. OpenSSL verified the tokens,
serials and clock evidence after migration and loss of both working journals.
Ordinary recovery needs a surviving ledger. With a separately protected
anchor bound in advance, OpenSSL also verified issuance after replacing
the entire local store. With a separate generation registry, six remote
clients acquired distinct ranges over mutual TLS. OpenSSL also checked
issuance across replacement of the working store and its anchor.
Four allocators contacted one generation registry over mutual TLS.
The registry resumed from its anchor after local disk loss. OpenSSL
verified a token issued through a remote registry and allocator.
The three-volume OCSP profile restores two lost copies from a protected
witness. A simulated registry partition prevents a TSA allocator from
starting. A backup route to the same history skips a lost reservation.

Common storage loss, clock calibration, rollback protection and key
custody remain deployment concerns.

## 6. ERS

[The optional extensions](ers-extensions.md) cover encrypted-object
recovery, caller-pinned alternative timestamps and selected DER CMS
layouts. DER supports a pinned, nonempty SEQUENCE as an alternative to
the default OCTET STRING for encryption parameters. XMLERS rejects it.
XMLERS also supports a single pinned, namespace-qualified parameter
element. Applications validate their metadata schema.

Bouncy Castle 1.84 verifies a Go RFC 3161 record over ciphertext.
Go and Java exchange DER records and renewals with a test Ed25519
provider. OpenSSL checks the original imprint and both signatures after
multi-signer DER reordering and renewal. The first signer ID must be
unique and pinned from signing history. OpenSSL also checks ciphertext
imprints and a .NET CMS signature across insertion.

For EnvelopedData v2, Bouncy Castle inserts an external record over
detached ciphertext and restores the original DER after Go performs
timestamp and hash-tree renewal. OpenSSL verifies the three imprints and
decrypts the embedded-content controls. Version 0 uses a separate record
to preserve the original bytes. Separate records also cover unmodified
multi-signer SignedData and EncryptedData, optionally with a second
object. OpenSSL checks all four imprints for EncryptedData.

Single records move between standalone storage and eligible CMS
containers without a new timestamp. Bouncy Castle, OpenSSL and .NET
checked 20 SignedData cases with parallel signatures or countersignatures.
An exhausted combined timestamp budget stops issuance before a TSA call.

Batch issuance uses one timestamp for multiple archive groups and returns
a separate reduced proof per group. Bouncy Castle verifies Go DER proofs
and produces proofs for Go to verify and renew. OpenSSL checks the common
imprint for DER and XMLERS. Native tests cover an odd group count and
reject using a sibling group's objects.

The encrypted batch exchange covers 13 objects in five groups. Java
decrypts the test data and verifies 30 timestamp occurrences across ten
DER and XMLERS records after time and hash-tree renewal. Go recovers
each group independently and rejects a different group.

DER and XMLERS can archive and renew ciphertext with pinned metadata
without access to decryption keys. A JDK Ed25519 peer exchanges six
XMLERS stamps with Go for each parameter form across both renewal types.
The DER exchange with Bouncy Castle covers six stamps, a key change and
successive transitions from SHA-256 to SHA-384 to SHA-512. OpenSSL checks
five RFC 3161 stamps over one ciphertext and its renewal history.
These local profiles
do not establish interoperability with a deployed alternative TSA.

## 7. XML Encryption

[Native controls](profile-review-211.md) retain the original RSA-OAEP
KeySize and empty-content cases. Apache Santuario Java 3.0.6 and Go
exchanged explicit AES-GCM 256 and RSA-OAEP 2048 sizes, twelve empty
Content combinations and four CBC variants in both directions. Both
rejected all twelve modified authentication tags.

Go rejected all 15 invalid KeySize declarations. Santuario decrypted 12
and rejected the three nonnumeric values. Both xmlsec1 1.3.10 and 1.3.13
decrypted all ten invalid GCM and AES wrap declarations. They reject
RSA KeySize during parameter parsing even for 2048 and fail to replace
empty XML content after successful buffer decryption.

Go accepted nine valid KeySize spellings. Santuario rejected the three
with surrounding XML whitespace. It accepted both misplaced RSA KeySize
elements that Go rejected. The xmlsec1 parser rejected all RSA cases
at KeySize, so they cannot demonstrate an ordering check.

A test adapter restored all twelve empty Content inputs with both
versions of xmlsec1. It removes the encrypted node only when decryption
of AES-GCM Content returns an authenticated zero-length buffer. It
emitted no XML for modified tags or nonempty plaintext. Version 1.3.13
also restored its own twelve inputs through the adapter.

All tested implementations accepted a full block of CBC padding and
rejected a length one byte beyond it. Only xmlsec1 1.3.10 accepted zero.
The Go policy remains unchanged. The expanded set covers every valid
padding length across three AES sizes and TripleDES, plus eight invalid cases.

With `EmptyContentCDATA`, both xmlsec1 releases and Santuario restore
all twelve empty Content inputs directly. The Go writer can emit data
and transport key sizes independently, so RSA recipients using xmlsec1
can receive the data size alone. Scheduled RSA decryption now shares a
single concurrency limit and release schedule for bytes, XML elements
and XML content. Tests use a simulated clock.

The [OpenJDK peer](profile-review-211.md#finite-field-dh-exchange)
completed all twelve finite-field DH combinations in both directions.

## Verification

The ERS and XML Encryption follow-up from `8b72c04` ran the complete Go
test suite, race tests for both packages, a build without cgo, vet with
interop tests enabled and the targeted peer exchanges above. No Saxon-EE
checks ran.

The XSD and persistence follow-up from `b676ae4` ran the complete Go test
suite, targeted race tests, lint, vet, the documentation checker, both XSD
catalog profiles, Xerces comparisons and the targeted OpenSSL OCSP and
TSA tests on macOS. No Saxon-EE checks ran.

### Earlier seven-profile baseline

Go tests, targeted race tests, vet with the interop build tag, lint,
module verification, a build with CGO disabled, 15 examples and the
documentation checker passed. The native interoperability suite ran
directly on macOS with local inputs, JDK 27, xmlsec1 1.3.10 built with
libxslt and loopback services including DSS 6.5.1. The Linux container
image was unavailable locally. All 2,459 tests passed with zero skips
in a single run, including 380 package checks and 2,079 tests in the
main interop package. A separate run of selected encryption and KeySize
tests against xmlsec1 1.3.13 passed all 129 checks with zero skips.

The W3C catalog runs above retain their publisher differences. Remote
CI and release packaging are separate from these local checks.
