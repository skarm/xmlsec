# Review of 211 profile requirements

Reviewed on 2026-12-19 against the [normative register](conformance.json).
The 211 entries are the previously open subset of these five profiles.
The initial review covered 205 entries. The six deployment-dependent
entries now have a separate local profile described below. All 195 distinct mapped test functions passed, including 40
interop tests. Test functions shared across requirements ran once per
profile. The FIPS-only DH test ran separately with GODEBUG=fips140=on.

Each entry gives the original review’s local test count and the names of
its interoperability checks or fixed vector tests. Later additions appear
in the [integration review](integration-review.md). See the register for file paths, local test
names, policy and the scope of each comparison. A peer can supply an input
or a positive control while rejection of unsupported inputs is checked
locally. The original review replayed fixed DH vectors. The follow-up
also exchanges fresh keys with OpenJDK. Deployment timing remains outside
this review.

## Finite-field DH exchange

`TestFFDHOpenJDK` in the portable suite exercises both directions with
2048- and 3072-bit groups. For each group it uses the legacy KDF, ConcatKDF
and PBKDF2, each with direct AES-256-GCM and with AES-256 key wrap. The
Java test peer uses JCE key agreement and AES. Its PBKDF2 loop uses
HMAC-SHA-256 over the binary secret, with 2000 iterations for the fixture.

## Independent checks and differences

- Java and libxml2 checked XML preprocessing and canonical bytes. The legacy
  Windows-1258 regression includes a 64-mark combining sequence.
- OpenSSL, Java JCE and xmlsec1 1.3.10 checked encryption profiles. The four
  published XML schemas and RFC 9879 input matched the repository hashes.
- Four suites initially failed with xmlsec1 1.3.13. On 2026-12-26,
  `TestXMLSecEncryption`, `TestXMLSecSelectedEncryption`,
  `TestXMLSecLegacyEncryption` and `TestXMLSecEncryptedSAML` passed locally
  with both 1.3.10 and 1.3.13 (OpenSSL backend). The peer templates name
  the transport or wrapping key explicitly. The harness removes only this
  test locator before Go processes the ciphertext.
- Nine more XML Encryption suites passed on both versions, including ECDH
  agreement and key graphs. For these graph comparisons the 1.3.13 CLI
  allows up to three key-processing levels to accommodate two nested
  EncryptedKey elements and an AgreementMethod. The Go limits are unchanged.
- In `TestXMLSecEncryptionMethodKeySize`, Go decrypts the document with
  AES-GCM KeySize 256 and RSA-OAEP KeySize 2048. Both xmlsec1 versions
  reject the explicit RSA size in the Go document and in an encryption
  template with a named recipient. Verbose diagnostics identify
  `xmlSecTransformRsaOaepParamsRead` rejecting the KeySize node before
  decryption reports `KEY-NOT-FOUND`. A separate control with only the AES
  size succeeds in both directions. The RSA-size cases record a difference.
- For all twelve empty-content cases in `TestXMLSecSelectedEncryption`,
  both versions authenticate zero bytes through the buffer API. The CLI
  fails at `xmlSecReplaceNodeBuffer` and emits no document. Go restores
  the original XML. Version 1.3.10 cannot encrypt the empty content.
  Version 1.3.13 can, but fails at replacement even for its own output,
  which Go decrypts successfully.
- A separate local adapter in [buffer_probe.c](../tests/interop/testdata/buffer_probe.c)
  uses `xmlSecEncCtxDecryptToBuffer` on the encrypted document. Only a
  non-null result for AES-GCM Content with size zero permits removal of
  that EncryptedData node from the same DOM. The adapter receives the
  ciphertext and key only. Go compares its stdout with the original by
  canonicalization with comments. Each case runs in a fresh process.
  Both versions restored all twelve Go inputs. Version 1.3.13 also restored
  its twelve native inputs before any recipient hint removal. A one-bit
  tag change in each case yielded a null result and no XML. The twelve
  valid nonempty text controls on each version decrypted to nonzero buffers
  and produced no XML through this empty-only adapter. These results do
  not count as successful CLI replacements.
- `TestXMLSecLegacyEncryption` checks AES-128/192/256-CBC and TripleDES-CBC
  with independently prepared final blocks. Go and 1.3.13 reject a zero
  padding length. Version 1.3.10 returns the full block including its final
  zero byte. Both versions and Go strip every valid padding length. All reject a length one greater than the block size, even
  with two blocks of decrypted data.
- OpenSSL OCSP, timestamp and CMS messages exercised policy, freshness,
  signed attributes, path validation and container boundaries. Mail and
  socket tests used encoded messages and framing controls. No production
  service, clock, hardware key, or persistent serial allocator was assessed.

## XML Encryption with Apache Santuario

`TestSantuarioEncryption` runs in the optional `opensaml` suite using
Apache Santuario Java 3.0.6 from `OPENSAML_CLASSPATH`. It keeps the xmlsec1
diagnostics above separate from the following exchanges.

- Santuario decrypts Go envelopes declaring AES-256-GCM with either RSA-OAEP
  2048 or AES-128 key wrap. The Java sender generates a fresh AES key and
  declares both sizes from the actual keys in its new DOM before serialization.
  The 3.0.6 `setKeySize` serializer writes bare text, so this test constructs
  those elements explicitly. Go checks both declarations
  and decrypts each unchanged Java document.
- Both suites vary one declaration at a time in Go-generated envelopes.
  For RSA-OAEP, GCM and AES key wrap the incorrect sizes are 3072, 128 and
  256 respectively. Each method also gets an identical duplicate, zero,
  minus one and the text `bad`. Go reports `ErrFormat` without plaintext
  in all 15 cases. Santuario recovers the original bytes in 12 cases.
  The three nonnumeric values trigger `NumberFormatException`.
  Both xmlsec1 versions recover the original bytes for all ten GCM and
  key wrap variants. They reject all five RSA variants at the same
  unexpected KeySize node as the valid RSA declaration. The GCM variants
  use AES key wrap to isolate them from this parser limitation.
- `TestXMLSecEncryptionMethodKeySize` and `TestSantuarioEncryption` also
  check three equivalent representations for each of the RSA, GCM and
  AES key wrap sizes. Go accepted all nine. Santuario accepted a leading
  plus and leading zeros, but raised `NumberFormatException` for each
  size surrounded by XML whitespace (space, tab and newline). The exception
  must identify the exact input value. Both xmlsec1 versions decrypted
  all six AES cases and rejected all three RSA cases at the KeySize node.
- With a nonempty RSA-OAEP label, Go accepted KeySize before OAEPparams
  with DigestMethod and MGF following in either order. Moving KeySize
  after OAEPparams or after DigestMethod produced `ErrFormat`. Santuario
  decrypted all four variants. Both xmlsec1 versions rejected all four
  at KeySize, so these failures do not establish an ordering check.
- All twelve empty Content combinations (three AES-GCM sizes with RSA-OAEP
  or three AES key wrap sizes) use DOM replacement in both directions. The
  restored documents are compared with the source by canonicalization with
  comments, including the surrounding elements and processing instruction.
  After a one-bit tag change in separate copies, Java reports
  `AEADBadTagException` on Go input and Go rejects Java input. Neither
  returns a restored document.
- The four direct CBC algorithms use the same OpenSSL final-block generator
  as the xmlsec1 controls. Santuario uses Bouncy Castle for CBC. Both readers
  reject lengths zero and block size plus one. Both strip all 56 valid padding cases. Java must report a padding exception
  for each invalid block. Go also decrypts fresh Java CBC ciphertext for
  each valid case.

## XML Encryption failure handling follow-up

The original counts above describe the initial review. The follow-up
covers the local application release contract. Provider execution time,
operating system latency and remote services remain outside this evidence.

- [XML Encryption 1.1 §6.8](https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-TimingAttacks)
  concerns processing time. The RSA, AES key wrap and legacy CBC tests check
  the public failure result. The RFC 3217 vector and xmlsec1 interoperability
  tests provide functional controls only.
- [RFC 8017 §7.1.2](https://www.rfc-editor.org/rfc/rfc8017.html#section-7.1.2)
  also covers the error reported to the caller. The [25 published OAEP
  cases](../xmlenc/decrypt_bytes_test.go) check the envelope result and
  whether the RSA provider was called. For inputs passed to the provider,
  the tests also check its result separately. Rejections must return nil and exactly
  `xmlenc.ErrDecrypt`. A wrapped or joined error fails this check even if
  `errors.Is` succeeds. The provider tests include a correct content key
  returned with an error and check that the temporary key is cleared.
  Caller cancellation, policy errors and malformed envelopes retain their
  separate API behavior.

## Local deployment controls

These six entries apply to the following local configuration. The ordinary
codec, decryption and callback APIs do not impose these choices automatically.

### Scheduled decryption

[ScheduledRecipient](../xmlenc/scheduled.go) takes a fixed delay and a
concurrency limit. Use a single shared instance with a concurrency-safe
provider. The schedule starts when the call receives a parsed document.
The profile accepts inline OAEP with SHA-256 and AES-256-GCM. It exposes
no plaintext before the release tick. Failure, saturation and overrun
return the same sentinel. Caller cancellation can return earlier. A late
provider holds its slot until completion. Choose a delay that accommodates
the local service workload or successful messages may be discarded.

[TestScheduledRecipient](../xmlenc/scheduled_test.go) checks the contract
using virtual time, including provider errors at different synthetic times.
[TestScheduledXMLSec](../tests/interop/local_custody_test.go) checks a
real xmlsec1 envelope and modified ciphertext. These tests establish
application scheduling only. They do not measure or certify constant-time
execution inside RSA, GCM or a provider, and they do not cover legacy CBC,
transport latency, contention or other direct entry points.

### Timestamp issuance

- [AuthorityClock](../timestamp/clock.go) obtains a fresh, nonce-bound
  RFC 3161 response from an independent pinned test authority. The challenge
  includes the local serial and original request digest. The verifier
  requires certificate trust and status checks. Configure an upstream
  clock skew allowance appropriate to the round trip. The signed uncertainty
  and elapsed time must fit the advertised accuracy. The audit callback
  must succeed before issuance. The test clock is a trusted fixture, with
  no claim about physical UTC calibration.
- [LocalSerialStore](../timestamp/local_serial.go) coordinates processes on
  one Linux or Darwin host. Give every process the same stable, private
  directory as `Root` (mode `0700`, owned by the service user). It must
  support advisory directory locks, exclusive
  creation, atomic rename and durable file and directory synchronization.
  For a new issuer run `store.Initialize(ctx, nil, nil)` once. For migration,
  first stop all writes to the original pair and retain one complete journal.
  Run `store.Initialize(ctx, primary, witness)` to import the union, including
  interrupted reservations. Existing issuers can keep serving their ranges.
  Two empty sources are rejected. Retry interrupted staging with the same
  sources. After publication, use `store.Reconcile(ctx)` to retry a final
  sync, since initialization refuses to replace an existing ledger.
- Each process calls `store.Reserve(ctx)` for its own `TSAConfig.NextSerial`.
  It repairs both journals automatically before reserving 2^32 numbers.
  `store.Maintain(ctx, interval)` also repairs idle journals immediately and
  periodically until cancellation or a storage error. Monitor the return
  value and restart maintenance once the fault clears. A single repair can
  be requested with `store.Reconcile(ctx)`. Reservations and repairs take
  the same exclusive directory lock. Issuing from a reserved range needs
  neither that lock nor access to the journals.
- Each claim reaches the append-only `ledger` before `primary` and `witness`.
  No range is returned until all three copies are synchronized. A failed
  operation may consume numbers. Missing copies are rebuilt, including
  simultaneous loss of both working journals while the ledger survives.
  Missing ledger, malformed markers and an empty history with an `issued`
  flag fail closed. Never replace the root, remove the flag, roll back the
  ledger, clone a live issuer or use other writers. Common disk loss and
  rollback of the same claim in every copy cannot be repaired locally.
  These directories do not provide independent hardware fault domains.
  `TestLocalSerialProcesses` exercises process exit with a locked ledger-only
  claim, concurrent repairs and reservations. `TestLocalSerialRecovery`
  covers migration, repeated journal loss and background repair.
- The standalone [ReserveSerialRange](../timestamp/serial.go) API retains
  its original two-directory protocol. Keep both directories private and
  in the same order. For standalone recovery, stop all issuers, retain one
  trusted journal in its original role and run
  `timestamp.ReconcileSerialJournals(ctx, primary, witness)` successfully
  before restarting. Never mix standalone and managed reservations.
- [NewEphemeralTSA](../timestamp/dedicated.go) generates a fresh P-256 key
  internally. Enrollment sees the public key only. Each restart requires a
  new certificate and range. The test assumes a trusted process boundary
  and does not attest HSM custody.
- [OpenSSL](../tests/interop/tsa_managed_test.go) checks the upstream samples
  and the tokens before and after restart. A replay yields a protocol
  rejection. The [local tests](../timestamp/operations_test.go) also cover
  loss of synchronization, revocation, unavailable time and failed logging.

#### Recovering from complete local journal loss

On Linux and macOS, `timestamp.AnchoredSerialStore` can protect an issuer
against loss or rollback of its local volume. Use two disjoint private
directories (0700) supporting local locking and durable synchronization.
Protect the anchor independently against deletion and rollback. Pin a
unique nonzero 32-byte issuer ID outside both volumes and retain it across
key changes.

1. Initialize or migrate the local store as above. Stop standalone writers
   and maintenance. Call `Bind` with the existing Root, an empty Anchor
   and the pinned ID. Retry an interrupted bind with the same inputs.
2. Use only the anchored API from then on. `Reserve` locks the anchor
   before Root, merges all reservations and records a new range in the
   anchor before the local journals. A crash can consume an unused range.
   The local binding marker blocks ordinary unanchored reservations.
3. After local loss, open a fresh empty Root and call `Reconcile` with
   the original Anchor and ID before reserving again. `Maintain` also
   reconciles on startup. Independent local roots can share one anchor
   under the same local locking guarantees.

Never recreate a lost anchor during recovery or clone a running issuer.
Common rollback and network filesystem coordination are outside this
profile. `TestAnchoredSerialRecovery` covers an interrupted reservation
and local rollback. `TestManagedTSAOpenSSL` checks tokens across local
volume replacement.

#### Allocating serial ranges to remote issuers

`timestamp.NewSerialRangeAuthority(ctx, registry, store)` runs on a
Linux or macOS allocator. Bind two independent `AnchoredSerialStore`
instances in advance, each with its own local root and anchor. Keep
the generation registry on storage independent of the working store.
All allocators for the same TSA must share that registry. They can use
local locking or the remote registry below. TSA workers need no filesystem
access.

Each start permanently consumes one registry epoch as the high 64 bits
of the serial. The working store supplies the next 64 bits and a worker
uses the last 32 bits offline. Existing local ranges occupy generation
zero. Check that earlier custom serial schemes do not overlap this space.
Never clone a running issuer. After a worker restart request a new range.

On a dedicated, bounded mutual TLS 1.3 listener, call `Serve` with the
authorized client's leaf certificate SHA-256 pin. Configure the client
with the working store's issuer ID, the new `Generation()`, the server
leaf pin, a positive timeout and a fresh TLS dialer. Both sides require
verified peer chains. Distribute this configuration over a trusted
management channel. `SerialRangeClient.Reserve` returns the function
for `TSAConfig.NextSerial`. Each reply echoes the issuer, generation and
fresh request challenge. A lost reply can consume a range.

After losing both working volumes, stop the old allocator, bind replacement
storage and start a new allocator with the original registry. Provision
the new generation on clients. Previous issued ranges remain disjoint.
If the registry and its anchor are both lost or rolled back, stop issuance.
The generation history cannot be reconstructed from current worker state.

[Concurrent TLS tests](../timestamp/serial_range_tls_test.go) exercise
six clients, replacement storage and mismatched pins. OpenSSL checks
the RFC 3161 replies and clock evidence across allocator replacement.

#### Allocators on separate hosts

On the registry host, dedicate a bound `AnchoredSerialStore` to generation
allocation. Its nonzero registry ID must differ from the working issuer ID.
Call `ServeGeneration` on a dedicated mutual TLS 1.3 listener with client
certificate verification, the expected issuer ID and a pinned allocator
certificate. Protect the registry and its independent anchor against rollback.
After loss of its local working directory, call `Reconcile` with the original
anchor and a new private directory before resuming service.

Each allocator host uses its own working store and anchor. Configure
`GenerationClient` with the trusted registry ID, registry certificate
SHA-256 pin, a fresh TLS dialer and timeout. Call `Start(ctx, store)` once
per allocator start. A separate message tag, both identities and a fresh
challenge distinguish these requests from worker range requests. The registry
commits the generation before replying. Lost replies leave gaps. Retry by
starting again, never by restoring an earlier generation.

An allocator can serve ranges during a registry outage as long as it keeps
its working history. A new allocator must wait for the registry. Never
clone a live allocator, replace its storage in place or run separate
registries for the same issuer. [Loopback tests](../timestamp/serial_registry_test.go)
cover four simultaneous allocators and recovery from a surviving registry
anchor. OpenSSL also verifies a token issued through both TLS hops.

For route redundancy call `GenerationClient.StartWithFallback` with up
to 31 alternate clients. Set a parent deadline and per-route timeouts.
All endpoints must reach the same durable registry and serve the same
issuer. Sharing an ID alone cannot make independent histories safe.
A complete partition prevents startup. After a lost reply another route
reserves a fresh generation. The [route test](../timestamp/serial_registry_test.go)
simulates a partition and lost allocation, then rejoins the first route.

### Private key storage

[keystore.Store](../keys/keystore/store.go) uses the default encrypted PKCS#8
profile with a fresh random password per version, an owner-only file and a
private POSIX directory. Keep the password and digest together in a separate
trusted credential store. The callback receives borrowed password bytes
and must persist its own copy. Supply that digest to Load, which checks
permissions and ciphertext identity before decoding. The tests retain the
credentials in separate process memory and check failed rotation, altered
bytes, symlinks, permissions and OpenSSL import. The local profile assumes
exclusive ownership, no additional ACL grants, and trusted directory
ancestors. It does not evaluate external vault or backup policies.

## Canonicalization

1. Covered — `N-C14N-INHERIT` — 7 local, `TestCanonicalVectorsAgainstJDK`, `TestCanonicalVectorsAgainstLibXML`, `TestCanonicalLegacyInputs`.
2. Covered — `N-C14N10-DOCUMENT` — 4 local, `TestCanonicalVectorsAgainstJDK`, `TestCanonicalVectorsAgainstLibXML`, `TestCanonicalOctetsLibXML`.
3. Covered — `N-C14N10-OCTET-INPUT` — 4 local, `TestCanonicalOctetsLibXML`.
4. Covered — `N-C14N10-INPUT-ATTRIBUTE-DECLARATIONS` — 3 local, `TestCanonicalOctetsLibXML`.
5. Covered — `N-C14N10-INPUT-DEFAULTS` — 3 local, `TestCanonicalOctetsLibXML`.
6. Covered — `N-C14N10-INPUT-ENTITIES` — 3 local, `TestCanonicalOctetsLibXML`.
7. Covered — `N-C14N10-INPUT-ENCODING` — 4 local, `TestCanonicalOctetsLibXML`.
8. Covered — `N-C14N10-INPUT-LATIN1` — 4 local, `TestCanonicalOctetsLibXML`.
9. Covered — `N-C14N10-INPUT-NON-UCS-NFC` — 1 local, `TestCanonicalLegacyInputs`.
10. Covered — `N-C14N10-INPUT-RELATIVE-NS` — 5 local, `TestCanonicalOctetsLibXML`.
11. Covered — `N-C14N10-IDEMPOTENCE` — 4 local, `TestCanonicalOctetsLibXML`.
12. Covered — `N-C14N11-OCTET-INPUT` — 4 local, `TestCanonicalOctetsLibXML`.
13. Covered — `N-C14N11-INPUT-ATTRIBUTE-DECLARATIONS` — 3 local, `TestCanonicalOctetsLibXML`.
14. Covered — `N-C14N11-INPUT-DEFAULTS` — 3 local, `TestCanonicalOctetsLibXML`.
15. Covered — `N-C14N11-INPUT-ENTITIES` — 3 local, `TestCanonicalOctetsLibXML`.
16. Covered — `N-C14N11-INPUT-ENCODING` — 4 local, `TestCanonicalOctetsLibXML`.
17. Covered — `N-C14N11-INPUT-LATIN1` — 4 local, `TestCanonicalOctetsLibXML`.
18. Covered — `N-C14N11-INPUT-NON-UCS-NFC` — 1 local, `TestCanonicalLegacyInputs`.
19. Covered — `N-C14N11-INPUT-RELATIVE-NS` — 5 local, `TestCanonicalOctetsLibXML`.
20. Covered — `N-C14N11-IDEMPOTENCE` — 4 local, `TestCanonicalOctetsLibXML`.
21. Covered — `N-C14N11-BASE-EXTENDED-URI` — 4 local, `TestCanonicalLegacyInputs`.
22. Covered — `N-EXC-INPUT-BASELINE` — 4 local, `TestCanonicalOctetsLibXML`.

## XML Encryption

23. Covered — `N-ENC-RSA15` — 1 local, `TestXMLSecEncryptedSAML`.
24. Covered — `N-ENC-SCHEMA-Encryptionmethodtype` — 4 local, `TestXMLSecEncryptionMethodKeySize`, `TestXMLSecEncryption`, `TestXMLSecEncryptionGrammar`.
25. Covered — `N-ENC-SCHEMA-TransformsType` — 5 local, `TestXMLSecEncryption`, `TestXMLSecImplicitCipherCanonicalization`, `TestCipherReferenceProgramsNative`, `TestCanonicalCipherReferenceNative`.
26. Covered — `N-ENC-SCHEMA-KeySizeType` — 2 local, `TestXMLSecEncryptionMethodKeySize`, `TestXMLSecEncryptionGrammar`.
27. Covered — `N-ENC-SCHEMA-PBKDF2ParameterType` — 10 local, `TestXMLENCPBKDF2OpenSSL`, `TestECDHPBKDF2OpenSSL`.
28. Covered — `N-ENC-SCHEMA-AlgorithmIdentifierType` — 3 local, `TestXMLENCPBKDF2OpenSSL`.
29. Covered — `N-ENC-SCHEMA-PRFAlgorithmIdentifierType` — 3 local, `TestXMLENCPBKDF2OpenSSL`.
30. Covered — `N-ENC-SCHEMA-DHKeyValueType` — 8 local, `TestEncryptionMetadataSchema`.
31. Covered — `N-ENC-METHOD-KEYSIZE` — 2 local, `TestXMLSecEncryptionMethodKeySize`, `TestXMLSecEncryptionGrammar`.
32. Covered — `N-ENC-REFERENCE-TRANSFORMS` — 5 local, `TestXMLSecEncryption`, `TestXMLSecImplicitCipherCanonicalization`, `TestCipherReferenceProgramsNative`, `TestCanonicalCipherReferenceNative`.
33. Covered — `N-ENC-CONTENT-REPLACEMENT` — 4 local, `TestXMLSecSelectedEncryption`, `TestEncryptionBoundaries`.
34. Covered — `N-ENC-UTF8` — 4 local, `TestXMLSecSelectedEncryption`, `TestEncryptionBoundaries`.
35. Covered — `N-ENC-CONTENT-TYPE` — 4 local, `TestXMLSecSelectedEncryption`, `TestEncryptionBoundaries`.
36. Covered — `N-ENC-EXI` — 3 local, `TestEncryptionBoundaries`.
37. Covered — `N-ENC-XML-NFC` — 4 local, `TestXMLSecSelectedEncryption`, `TestEncryptionBoundaries`.
38. Covered — `N-ENC-TEXT-WRAPPING` — 3 local, `TestXMLSecSelectedEncryption`, `TestEncryptionEntityContext`.
39. Covered — `N-ENC-CBC-PADDING` — 3 local, `TestXMLSecLegacyEncryption`.
40. Covered — `N-ENC-STREAM-KEYSIZE` — 1 local, `TestEncryptionMetadataSchema`.
41. Covered — `N-ENC-PBKDF2` — 10 local, `TestXMLENCPBKDF2OpenSSL`, `TestECDHPBKDF2OpenSSL`.
42. Covered — `N-ENC-DH-KEYVALUE` — 8 local, `TestEncryptionMetadataSchema`.
43. Covered — `N-ENC-DH-SECRET` — 7 local, `TestDHIndependentDecryption`, `TestDHKnownAnswer`.
44. Covered — `N-ENC-DH-EXPLICIT-KDF` — 7 local, `TestDHIndependentDecryption`, `TestDHKnownAnswer`.
45. Covered — `N-ENC-DH-LEGACY-KDF` — 7 local, `TestDHIndependentDecryption`, `TestDHKnownAnswer`.
46. Covered locally — `N-ENC-TIMING` — 7 local, `TestXMLSecLegacyEncryption`, `TestTripleDESKeyWrapPublishedVector`, `TestScheduledXMLSec`.
47. Covered — `N-ENC-AES-PADDED-WRAP` — 2 local, `TestReservedKeyWrapXML`.
48. Covered — `N-ENC-RFC5649-WRAP` — 4 local, `TestAESKeyWrapWithPaddingOpenSSL`.
49. Covered — `N-ENC-RFC5649-UNWRAP` — 4 local, `TestAESKeyWrapWithPaddingOpenSSL`.
50. Covered — `N-ENC-ALGORITHM-DH-LEGACY` — 7 local, `TestDHIndependentDecryption`, `TestDHKnownAnswer`.
51. Covered — `N-ENC-ALGORITHM-DH-EXPLICIT` — 7 local, `TestDHIndependentDecryption`, `TestDHKnownAnswer`.
52. Covered — `N-ENC-ALGORITHM-RIPEMD160` — 1 local, `TestLegacyDigestOpenSSL`.
53. Covered — `N-ENC-RFC3394-GENERIC` — 3 local, `TestRFC3394Vectors`, `TestAESKeyWrapOpenSSL`.
54. Covered — `N-ENC-RFC3394-ALTERNATIVE-IV` — 1 local, `TestAESKeyWrapOpenSSL`.
55. Covered — `N-ENC-RFC8017-PKCS1-V1_5` — 1 local, `TestXMLSecEncryptedSAML`.
56. Covered — `N-ENC-RFC8017-RSA-OTHER-HASHES` — 3 local, `TestXMLSecEncryption`, `TestLegacyDigestOpenSSL`.
57. Covered — `N-ENC-CIPHER-C14N-C14N10` — 2 local, `TestXMLSecImplicitCipherCanonicalization`, `TestCanonicalCipherReferenceNative`.
58. Covered — `N-ENC-CIPHER-C14N-C14N10-COMMENTS` — 1 local, `TestCanonicalCipherReferenceNative`.
59. Covered — `N-ENC-CIPHER-C14N-C14N11` — 1 local, `TestCanonicalCipherReferenceNative`.
60. Covered — `N-ENC-CIPHER-C14N-C14N11-COMMENTS` — 1 local, `TestCanonicalCipherReferenceNative`.
61. Covered — `N-ENC-CIPHER-C14N-EXCLUSIVE` — 1 local, `TestCanonicalCipherReferenceNative`.
62. Covered — `N-ENC-CIPHER-C14N-EXCLUSIVE-COMMENTS` — 1 local, `TestCanonicalCipherReferenceNative`.
63. Covered — `N-ENC-CCA-POLICY` — 6 local, `TestXMLSecLegacyEncryption`, `TestXMLSecEncryptedSAML`.
64. Covered locally — `N-ENC-RFC8017-OAEP-SAME-FAILURE` — 6 local, `TestPublishedOAEPDecryptionVectors`, `TestXMLSecEncryption`, `TestScheduledXMLSec`.

## Lightweight OCSP

65. Covered — `N-OCSP-9919-REQUEST` — 2 local, `TestOCSPPublishedLightweightResponse`, `TestOCSPHTTPOpenSSL`.
66. Covered — `N-OCSP-9919-RESPONSE` — 4 local, `TestOCSPPublishedLightweightResponse`, `TestOCSPHTTPOpenSSL`.
67. Covered — `N-OCSP-9919-AIA-PREFLIGHT` — 3 local, `TestOCSPHTTPOpenSSL`.
68. Covered — `N-OCSP-9919-TIMES` — 3 local, `TestOCSPPublishedLightweightResponse`, `TestOCSPHTTPOpenSSL`.
69. Covered — `N-OCSP-9919-NONCE` — 2 local, `TestOCSPHTTPOpenSSL`.
70. Covered — `N-OCSP-9919-HTTP` — 3 local, `TestOCSPHTTPOpenSSL`.
71. Covered — `N-OCSP-9919-CLIENT-CACHE` — 5 local, `TestOCSPHTTPOpenSSL`.
72. Covered — `N-OCSP-9919-RESPONDER-CACHE` — 4 local, `TestOCSPHTTPOpenSSL`.

## Timestamp

73. Covered — `N-TSA-RESPONSE` — 4 local, `TestEvidenceFixtures`, `TestEvidenceExchange`.
74. Covered — `N-TSA-ISSUE` — 5 local, `TestTimestampHTTPOpenSSL`.
75. Covered — `N-TSA-CERTIFICATE-V2` — 2 local, `TestEvidenceExchange`.
76. Covered — `N-TSA-ESS` — 4 local, `TestEvidenceFixtures`, `TestEvidenceExchange`.
77. Covered — `N-TSA-5035-V2-OID` — 4 local, `TestEvidenceExchange`.
78. Covered — `N-TSA-5035-SIGNED-ONLY` — 4 local, `TestEvidenceExchange`.
79. Covered — `N-TSA-5035-ONE-ATTRIBUTE` — 4 local, `TestEvidenceExchange`.
80. Covered — `N-TSA-5035-ONE-VALUE` — 4 local, `TestEvidenceExchange`.
81. Covered — `N-TSA-5035-FIRST-SIGNER` — 4 local, `TestEvidenceExchange`.
82. Covered — `N-TSA-5035-CERTIFICATE-HASH` — 4 local, `TestEvidenceExchange`.
83. Covered — `N-TSA-5035-DEFAULT-SHA256` — 4 local, `TestEvidenceExchange`.
84. Covered — `N-TSA-5035-ISSUER-SERIAL` — 5 local, `TestEvidenceFixtures`, `TestEvidenceExchange`.
85. Covered — `N-TSA-5035-BOTH-VERSIONS` — 4 local, `TestEvidenceExchange`.
86. Covered — `N-TSA-5035-V1-LEGACY` — 3 local, `TestEvidenceExchange`.
87. Covered — `N-TSA-5035-CHAIN-CERTIFICATES` — 2 local, `TestEvidenceExchange`.
88. Covered — `N-TSA-5035-POLICIES` — 1 local, `TestEvidenceExchange`.
89. Covered — `N-TSA-3161-TRANSACTION-STATUS` — 4 local, `TestTimestampFailureOpenSSL`, `TestTimestampHTTPOpenSSL`.
90. Covered — `N-TSA-3161-IMPRINT-BINDING` — 3 local, `TestEvidenceExchange`.
91. Covered — `N-TSA-3161-NONCE-BINDING` — 3 local, `TestEvidenceExchange`.
92. Covered — `N-TSA-3161-TIMELINESS` — 3 local, `TestEvidenceExchange`.
93. Covered — `N-TSA-3161-REVOCATION` — 4 local, `TestEvidenceFixtures`, `TestEvidenceExchange`.
94. Covered — `N-TSA-3161-TSA-EKU` — 3 local, `TestEvidenceExchange`.
95. Covered — `N-TSA-3161-REQUEST-VERSION` — 3 local, `TestTimestampHTTPOpenSSL`.
96. Covered — `N-TSA-3161-IMPRINT-LENGTH` — 3 local, `TestTimestampHTTPOpenSSL`.
97. Covered — `N-TSA-3161-REQUEST-POLICY` — 3 local, `TestEvidenceExchange`.
98. Covered — `N-TSA-3161-REQUEST-NONCE` — 3 local, `TestTimestampHTTPOpenSSL`.
99. Covered — `N-TSA-3161-CERT-REQUESTED` — 3 local, `TestTimestampHTTPOpenSSL`.
100. Covered — `N-TSA-3161-CERT-OMITTED` — 3 local, `TestTimestampHTTPOpenSSL`.
101. Covered — `N-TSA-3161-RESPONSE-TOKEN` — 4 local, `TestTimestampFailureOpenSSL`, `TestTimestampHTTPOpenSSL`.
102. Covered — `N-TSA-3161-FAILURE-BITS` — 4 local, `TestTimestampFailureOpenSSL`, `TestTimestampHTTPOpenSSL`.
103. Covered — `N-TSA-3161-CMS-TSTINFO` — 3 local, `TestEvidenceExchange`.
104. Covered — `N-TSA-3161-ONE-TSA-SIGNER` — 3 local, `TestEvidenceExchange`.
105. Covered — `N-TSA-3161-TOKEN-VERSION` — 3 local, `TestEvidenceExchange`.
106. Covered — `N-TSA-3161-TOKEN-POLICY` — 3 local, `TestEvidenceExchange`.
107. Covered — `N-TSA-3161-SERIAL-WIDTH` — 3 local, `TestTimestampHTTPOpenSSL`.
108. Covered — `N-TSA-3161-GENERALIZED-TIME` — 3 local, `TestEvidenceExchange`.
109. Covered — `N-TSA-3161-ACCURACY` — 3 local, `TestEvidenceExchange`.
110. Covered — `N-TSA-3161-ORDERING` — 3 local, `TestEvidenceExchange`.
111. Covered — `N-TSA-3161-TSA-NAME` — 2 local, `TestEvidenceExchange`.
112. Covered — `N-TSA-3161-OPTIONAL-FIELDS` — 3 local, `TestEvidenceExchange`.
113. Covered — `N-TSA-3161-TRUST-SEPARATION` — 4 local, `TestEvidenceFixtures`, `TestEvidenceExchange`.
114. Covered locally — `N-TSA-3161-TRUSTED-CLOCK` — 5 local, `TestTimestampHTTPOpenSSL`, `TestTSAOperationalRejectionsOpenSSL`, `TestManagedTSAOpenSSL`.
115. Covered locally — `N-TSA-3161-SERIAL-UNIQUENESS` — 7 local, `TestTimestampHTTPOpenSSL`, `TestTSAOperationalRejectionsOpenSSL`, `TestManagedTSAOpenSSL`.
116. Covered locally — `N-TSA-3161-EXCLUSIVE-KEY` — 4 local, `TestTimestampHTTPOpenSSL`, `TestTSASigningPurposeOpenSSL`, `TestManagedTSAOpenSSL`.
117. Covered — `N-TSA-3161-FAILURE-ISSUANCE` — 6 local, `TestTimestampHTTPOpenSSL`, `TestTimestampFailureOpenSSL`.
118. Covered — `N-TSA-3161-EXTENSION-ISSUANCE` — 3 local, `TestTimestampHTTPOpenSSL`.
119. Covered — `N-TSA-3161-ISSUE-IMPRINT` — 4 local, `TestTimestampHTTPOpenSSL`.
120. Covered — `N-TSA-3161-ISSUE-POLICY` — 4 local, `TestTimestampHTTPOpenSSL`.
121. Covered — `N-TSA-3161-ISSUE-NONCE` — 4 local, `TestTimestampHTTPOpenSSL`.
122. Covered — `N-TSA-3161-ISSUE-CERTIFICATE` — 4 local, `TestTimestampHTTPOpenSSL`.
123. Covered — `N-TSA-3161-TRANSPORT-EMAIL` — 1 local, `TestTimestampHTTPOpenSSL`.
124. Covered — `N-TSA-3161-TRANSPORT-FILE` — 1 local, `TestTimestampHTTPOpenSSL`.
125. Covered — `N-TSA-3161-TRANSPORT-SOCKET` — 1 local, `TestTimestampHTTPOpenSSL`.
126. Covered — `N-TSA-3161-TRANSPORT-HTTP` — 3 local, `TestTimestampHTTPOpenSSL`.
127. Covered — `N-TSA-5816-CERT-REQUEST` — 3 local, `TestTimestampHTTPOpenSSL`.
128. Covered — `N-TSA-5816-CERT-BINDING` — 3 local, `TestTimestampHTTPOpenSSL`, `TestEvidenceExchange`.
129. Covered — `N-TSA-5816-V2-NON-SHA1` — 3 local, `TestTimestampHTTPOpenSSL`, `TestEvidenceExchange`.
130. Covered — `N-TSA-5816-VERIFY-BINDING` — 3 local, `TestTimestampHTTPOpenSSL`, `TestEvidenceExchange`.
131. Covered — `N-TIMESTAMP-RFC3161-EID1879` — 3 local, `TestTimestampHTTPOpenSSL`.
132. Covered — `N-TIMESTAMP-RFC3161-EID2931` — 1 local, `TestTimestampFailureOpenSSL`, `TestTimestampHTTPOpenSSL`.
133. Covered — `N-TIMESTAMP-RFC3161-EID2932` — 1 local, `TestTimestampFailureOpenSSL`, `TestTimestampHTTPOpenSSL`.
134. Covered — `N-TIMESTAMP-RFC5035-EID2364` — 1 local, `TestEvidenceExchange`.

## Keys

135. Covered — `N-KEY-CONTAINERS` — 2 local, `TestOpenSSLProtectedKeys`.
136. Covered — `N-KEYS-RFC5208` — 6 local, `TestXMLSecPKCS8Compatibility`, `TestXMLSecPKCS12PublishedVectors`, `TestOpenSSLProtectedKeys`.
137. Covered — `N-KEYS-RFC5915` — 3 local, `TestKeyTransferOpenSSL`.
138. Covered — `N-KEYS-RFC7468` — 4 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
139. Covered — `N-KEYS-RFC8017` — 3 local, `TestTraditionalKeyFraming`.
140. Covered — `N-KEYS-RFC8018` — 6 local, `TestXMLSecPKCS8Compatibility`, `TestXMLSecPKCS12PublishedVectors`, `TestOpenSSLProtectedKeys`.
141. Covered — `N-KEYS-RFC9879` — 6 local, `TestXMLSecPKCS8Compatibility`, `TestXMLSecPKCS12PublishedVectors`, `TestOpenSSLProtectedKeys`.
142. Covered — `N-KEYS-EXPORT` — 4 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
143. Covered — `N-KEYS-5208-STRUCTURE` — 3 local, `TestXMLSecKeyFormats`, `TestOpenSSLProtectedKeys`.
144. Covered — `N-KEYS-5208-VERSION` — 3 local, `TestXMLSecKeyFormats`, `TestOpenSSLProtectedKeys`.
145. Covered — `N-KEYS-5208-ALGORITHM` — 3 local, `TestXMLSecKeyFormats`, `TestOpenSSLProtectedKeys`.
146. Covered — `N-KEYS-5208-PRIVATE-OCTETS` — 3 local, `TestXMLSecKeyFormats`, `TestOpenSSLProtectedKeys`.
147. Covered — `N-KEYS-5208-ATTRIBUTES` — 3 local, `TestXMLSecKeyFormats`, `TestOpenSSLProtectedKeys`.
148. Covered locally — `N-KEYS-5208-KEY-PROTECTION` — 6 local, `TestOpenSSLProtectedKeys`, `TestXMLSecPKCS8Compatibility`, `TestStoredKeyOpenSSL`.
149. Covered — `N-KEYS-5208-BER` — 2 local, `TestXMLSecPKCS8Compatibility`, `TestPFXPrivateBEROpenSSL`.
150. Covered — `N-KEYS-5915-VERSION` — 2 local, `TestKeyTransferOpenSSL`.
151. Covered — `N-KEYS-5915-SCALAR` — 2 local, `TestKeyTransferOpenSSL`.
152. Covered — `N-KEYS-5915-PARAMETERS` — 2 local, `TestKeyTransferOpenSSL`.
153. Covered — `N-KEYS-5915-PUBLIC` — 2 local, `TestKeyTransferOpenSSL`.
154. Covered — `N-KEYS-5915-DER` — 2 local, `TestKeyTransferOpenSSL`.
155. Covered — `N-KEYS-5915-BER` — 1 local, `TestKeyTransferOpenSSL`.
156. Covered — `N-KEYS-5915-EXPORT` — 1 local, `TestKeyTransferOpenSSL`.
157. Covered — `N-KEYS-7468-BOUNDARIES` — 4 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
158. Covered — `N-KEYS-7468-PREAMBLE` — 4 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
159. Covered — `N-KEYS-7468-NEWLINES` — 3 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
160. Covered — `N-KEYS-7468-BASE64` — 4 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
161. Covered — `N-KEYS-7468-MULTIPLE` — 4 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
162. Covered — `N-KEYS-7468-CERTIFICATE` — 4 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
163. Covered — `N-KEYS-7468-CRL` — 4 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
164. Covered — `N-KEYS-7468-PRIVATE` — 4 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
165. Covered — `N-KEYS-7468-ENCRYPTED` — 4 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
166. Covered — `N-KEYS-7468-PUBLIC` — 4 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
167. Covered — `N-KEYS-7468-GENERATE` — 3 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
168. Covered — `N-KEYS-7468-CERTIFICATE-LABEL` — 2 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
169. Covered — `N-KEYS-7468-CRL-LABEL` — 2 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
170. Covered — `N-KEYS-7468-PRIVATE-LABEL` — 3 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
171. Covered — `N-KEYS-8018-PBKDF1` — 1 local, `TestPFXLegacyOpenSSL`.
172. Covered — `N-KEYS-8018-PBES1` — 1 local, `TestPFXLegacyOpenSSL`.
173. Covered — `N-KEYS-8018-OTHER-SALT` — 1 local, `TestPFXLegacyOpenSSL`.
174. Covered — `N-KEYS-8018-OTHER-CIPHERS` — 1 local, `TestPFXLegacyOpenSSL`.
175. Covered — `N-KEYS-8018-OTHER-MACS` — 1 local, `TestPBMAC1SHA3OpenSSL`.
176. Covered — `N-KEYS-7292-PFX` — 6 local, `TestXMLSecPKCS12Forms`, `TestXMLSecProtectedKeys`.
177. Covered — `N-KEYS-7292-AUTHENTICATED-SAFE` — 6 local, `TestXMLSecPKCS12Forms`, `TestXMLSecProtectedKeys`.
178. Covered — `N-KEYS-7292-SAFE-BAG` — 6 local, `TestXMLSecPKCS12Forms`, `TestXMLSecProtectedKeys`.
179. Covered — `N-KEYS-7292-KEY-BAG` — 4 local, `TestXMLSecPKCS12Forms`, `TestXMLSecProtectedKeys`.
180. Covered — `N-KEYS-7292-SHROUDED-KEY` — 4 local, `TestXMLSecPKCS12Forms`, `TestXMLSecProtectedKeys`.
181. Covered — `N-KEYS-7292-CERT-BAG` — 6 local, `TestXMLSecPKCS12Forms`, `TestXMLSecProtectedKeys`.
182. Covered — `N-KEYS-7292-ATTRIBUTES` — 4 local, `TestXMLSecPKCS12Forms`, `TestXMLSecProtectedKeys`.
183. Covered — `N-KEYS-7292-CLASSIC-KDF` — 4 local, `TestXMLSecPKCS8Compatibility`, `TestOpenSSLProtectedKeys`, `TestPFXLegacyOpenSSL`.
184. Covered — `N-KEYS-7292-EXPORT-STRUCTURE` — 3 local, `TestOpenSSLProtectedKeys`.
185. Covered — `N-KEYS-7292-CRL-BAG` — 1 local, `TestPFXArchiveOpenSSL`.
186. Covered — `N-KEYS-7292-SECRET-BAG` — 1 local, `TestPFXArchiveOpenSSL`.
187. Covered — `N-KEYS-7292-OTHER-ATTRIBUTES` — 1 local, `TestPFXArchiveOpenSSL`.
188. Covered — `N-KEYS-7292-PUBLIC-INTEGRITY` — 1 local, `TestPFXArchiveOpenSSL`.
189. Covered — `N-KEYS-7292-PUBLIC-PRIVACY` — 1 local, `TestPFXArchiveOpenSSL`.
190. Covered — `N-KEYS-7292-MULTIPLE-IDENTITIES` — 4 local, `TestXMLSecPKCS12Forms`, `TestXMLSecProtectedKeys`.
191. Covered — `N-KEYS-7292-BER` — 6 local, `TestXMLSecPKCS12Forms`, `TestXMLSecProtectedKeys`.
192. Covered — `N-KEYS-7292-NO-MAC` — 1 local, `TestPFXArchiveOpenSSL`.
193. Covered — `N-KEYS-9879-NO-SHA1` — 5 local, `TestXMLSecPKCS12PublishedVectors`, `TestXMLSecPKCS8Compatibility`, `TestOpenSSLProtectedKeys`.
194. Covered — `N-KEYS-9879-NO-SHORT-DIGEST` — 3 local, `TestXMLSecPKCS12PublishedVectors`, `TestXMLSecPKCS8Compatibility`, `TestOpenSSLProtectedKeys`.
195. Covered — `N-KEYS-9879-SHA3` — 3 local, `TestPBMAC1SHA3OpenSSL`.
196. Covered — `N-KEYS-9879-SCRYPT` — 4 local, `TestPBMAC1ScryptOpenSSLPrimitives`.
197. Covered — `N-KEYS-8017-PUBLIC` — 3 local, `TestTraditionalKeyFraming`.
198. Covered — `N-KEYS-8017-PRIVATE` — 3 local, `TestTraditionalKeyFraming`.
199. Covered — `N-KEYS-8017-MULTI-PRIME` — 3 local, `TestTraditionalKeyFraming`.
200. Covered — `N-KEYS-8017-MATHEMATICAL-VALUES` — 3 local, `TestTraditionalKeyFraming`.
201. Covered — `N-KEYS-RFC5208-EID1890` — 3 local, `TestXMLSecKeyFormats`, `TestOpenSSLProtectedKeys`.
202. Covered — `N-KEYS-RFC5915-EID2698` — 1 local, `TestTraditionalKeyFraming`.
203. Covered — `N-KEYS-RFC5915-EID3962` — 1 local, `TestKeyTransferOpenSSL`.
204. Covered — `N-KEYS-RFC7292-EID4356` — 4 local, `TestXMLSecPKCS8Compatibility`, `TestOpenSSLProtectedKeys`, `TestPFXLegacyOpenSSL`.
205. Covered — `N-KEYS-RFC7292-EID5795` — 1 local, `TestPFXLegacyOpenSSL`.
206. Covered — `N-KEYS-RFC7292-EID7257` — 1 local, `TestPFXArchiveOpenSSL`.
207. Covered — `N-KEYS-RFC7468-EID4508` — 2 local, `TestKeyTransferOpenSSL`, `TestXMLSecKeyFormats`.
208. Covered — `N-KEYS-RFC8018-EID5808` — 3 local, `TestXMLSecPKCS8Compatibility`.
209. Covered — `N-KEYS-RFC8018-EID5809` — 3 local, `TestXMLSecPKCS8Compatibility`.
210. Covered — `N-KEYS-RFC8018-EID6156` — 3 local, `TestXMLSecPKCS8Compatibility`.
211. Covered — `N-KEYS-RFC8018-EID8318` — 3 local, `TestXMLSecPKCS8Compatibility`, `TestXMLSecPKCS12PublishedVectors`.
