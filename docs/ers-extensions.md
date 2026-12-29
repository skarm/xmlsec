# Evidence record extensions

The `evidence/ers` defaults remain RFC 3161 and exact archived objects.
Applications opt into each extension. The record never selects a key, trust
anchor, network address or executable provider. Keep all input slices and
options stable for the duration of a call.

## Reproducing and recovering ciphertext

[RFC 4998 §6](https://www.rfc-editor.org/rfc/rfc4998.html#section-6)
and [RFC 6283 §5](https://www.rfc-editor.org/rfc/rfc6283.html#section-5)
leave the encryption method to an application profile.
`VerifyOptions.Encryption` pins the method OID, nonempty public parameters
(up to 1 MiB) and an `ArchiveCipher` bound to that exact archive.
[encryption.go](../evidence/ers/encryption.go) uses an IMPLICIT [1] containing
an OID and, by default, an OCTET STRING for `Encryption.Parameters` in DER.
For a structured RFC 4998 application profile, leave `Parameters` nil and
set `ParameterSequenceDER` to a complete nonempty DER SEQUENCE including
its tag and length (up to 1 MiB). Validate the application schema before
pinning. The library checks DER structure and compares the entire field
byte for byte. It rejects mixed encodings and forbids this option in XMLERS.
`TestArchiveParameterSequenceDER` exercises renewal, malformed encodings
and substitution of a wrapped OCTET STRING.

XMLERS stores the dotted OID as the text
of `EncryptionInformationType`. RFC 6283 §8 restricts the second OID arc to
0 through 39. Choose a registered application OID defining the encoding of
`EncryptionInformationValue`. The default is base64 text for `Parameters`.

For a structured XMLERS profile, set only `Encryption.ParameterXML` among
the three parameter fields. Supply one self-contained, namespaced element,
without a DTD or surrounding content. The input and its canonical form must
each fit in 1 MiB. Validate the application schema before pinning. Equality
uses exclusive XML canonicalization with comments, so attribute order may
vary. The schema must not depend on inherited context, unused namespace
declarations or prefixes in text or attribute values. `TestArchiveParameterXML`
checks six stamps, changes to metadata and rejection before renewal.

The metadata sits outside the timestamp sequence. Retain the expected values
in trusted storage and compare them on each use. Never construct this policy
from untrusted record fields. The application must retain the key and bind
the parameters to its identity, algorithm, authenticated context, object
order and original randomness. Keep secrets out of the public record.
A provider must guarantee a unique plaintext interpretation over the
retention period. In particular, do not encrypt arbitrary new inputs using
a reused nonce. Reject mismatched inputs before reusing a nonce with a
nonce-sensitive scheme.

- In provider mode pass plaintext to `IssueDER`, `VerifyDER`, `RenewTimestampDERWithObjects`,
  `RenewHashTreeDER`, `IssueXML`, `VerifyXML`, `VerifyXMLElement` and
  `RenewXML`. The library reproduces and hashes the ciphertext. Supply
  the complete ordered group. For XMLERS use binary `XMLObject.Data`,
  preserving the exact pre-encryption encoding.
- Use `RecoverDER` or `RecoverXML` with the ciphertext group. These verify
  the full record first, authenticate each object through `Open`, then
  check that re-encryption reproduces every archived octet. Failure returns
  no plaintext. The ordinary object limits apply in both directions.
- An archive without keys can set `Encryption.CiphertextOnly`, leave
  `Provider` nil and pin the same encryption type and parameters. Supply
  the complete ordered group of nonempty ciphertexts for issuance,
  verification and renewal. Use binary data for XMLERS. This proves
  existence of the ciphertext only. Recovery requires provider mode.
- Without encryption metadata, pass archived ciphertext directly if only
  its existence matters. No plaintext claim follows from that operation.

`TestEncryptedArchiveLifecycle` checks the AES-GCM known-answer ciphertext,
the independently decoded ASN.1 field, both renewal operations, metadata
replacement, failure before decryption and all-or-nothing recovery.

## Other timestamp formats

[RFC 4998 §4.1](https://www.rfc-editor.org/rfc/rfc4998.html#section-4.1)
and [RFC 6283 §3.1.2](https://www.rfc-editor.org/rfc/rfc6283.html#section-3.1.2)
allow alternative TSA confirmations. [alternative.go](../evidence/ers/alternative.go)
uses one explicit `AlternativeTimestamp` per record. DER requires a pinned
ContentInfo OID distinct from CMS SignedData. XMLERS requires an exact Type
and a single namespaced XML token. Use a registered type for interchange.
For XMLENTRUST the token root must be an XMLDSig Signature.

The issuer returns complete DER or one self-contained XML element. The
application verifier receives DER or exclusive canonical XML with comments.
It must authenticate the complete assertion, including its TSA, timestamp
and imprint, and enforce current algorithm, key and revocation policy.
It supplies a trusted accuracy bound. The library independently checks the
SHA-2 imprint against the archive tree, timestamp identities, chronology,
uncertainty bounds and all renewal links. The token identity is SHA-256
over the bytes passed to the verifier. Mixed formats, RFC 3161 policy
settings and historical PKI evidence for alternative tokens are rejected.
The application must still trust each alternative assertion at verification
time. No alternative TSA implementation or registration is implied.

`TestAlternativeTimestampLifecycle` uses an independent Ed25519 test TSA
and a private test protocol. `TestAlternativeTimestampTrustBoundary` covers
ambiguous policy, a reserved type, missing accuracy and reversed chronology.

## CMS placement

[RFC 4998 Appendix A](https://www.rfc-editor.org/rfc/rfc4998.html#appendix-A)
is implemented in [cms.go](../evidence/ers/cms.go). Use `IssueCMS`,
`VerifyCMS` and `RenewCMS` for embedded records. Nil content selects
id-aa-er-internal (1.2.840.113549.1.9.16.2.49). Non-nil content selects
id-aa-er-external (1.2.840.113549.1.9.16.2.50) and supplies the signed
content or ciphertext as a separate group member. The first hash list
always contains the CMS ContentInfo digest.

By default this profile accepts DER SignedData with one SignerInfo and
DER EnvelopedData whose version permits unprotected attributes. Adding an
attribute to version 0 EnvelopedData would change its version octets.
Use a separate record in that case. The embedded methods archive the CMS
octets directly and reject an additional ERS encryption transform. Verify
CMS signatures, signer trust and recipient policy separately.

For multiple SignerInfos, use trusted signing history to identify the first
signature. Pin its complete DER SignerIdentifier in
`VerifyOptions.CMSFirstSignerID` on every call. Supply the issuer and
serial number SEQUENCE or the IMPLICIT [0] subject key identifier including
tag and length. The pin must match exactly one top-level SignerInfo, even
in a single-signer container. EnvelopedData rejects a pin. Never derive
signing order from the DER SET, an asserted signing time or the location
of an existing record. Use separate records if signing order is unknown.

Only the selected SignerInfo may carry the ER attributes, in unsigned
attributes. The projection preserves other SignerInfos byte for byte,
unrelated attributes and all earlier records. A changed SignerInfo may
move in DER SET order. In that case this profile restores the original
DER order when projecting the CMS for verification. Before returning
an updated CMS, the library resolves the pin again and checks that
removing the newest record restores the exact archived bytes. Up to
eight records of one selection method must fit the 16 MiB container,
aggregate timestamp budget and chronological DER ordering. Renewal
extends the newest record. Plain CMS readers may reject repeated attribute
OIDs, so prefer a single record with renewals for interchange.

`TestCMSArchiveSelectionAndRenewal` covers both OIDs and both containers.
`TestCMSArchiveDotNetProjection` compares the original and preceding record
digests using the [independent .NET CMS fixture](../cms/testdata/countersignature-dotnet/Program.cs).
`TestCMSArchiveRejectsAmbiguousFirstSigner` checks the default restriction.
`TestCMSArchivePinnedFirstSigner` covers both identifier forms, duplicate
identifiers, misplaced records, external content and both renewal operations.
These [tests](../evidence/ers/extensions_test.go) exercise independent
primitives and encodings. [OpenSSL checks](../tests/interop/ers_extensions_test.go) verify the token
imprints and the original .NET CMS signature independently.
`TestERSCMSMultiSignerOpenSSL` checks the timestamp against an original
OpenSSL CMS and verifies both signatures after DER reordering and renewal.

### Separate CMS records

Use [`IssueCMSRecord`, `VerifyCMSRecord` and `RenewCMSRecord`](../evidence/ers/cms_record.go)
to keep a DER EvidenceRecord alongside an unchanged DER ContentInfo. This
works for SignedData with one or more signers and EnvelopedData including
version 0. The separate API also supports EncryptedData as an application
extension. Appendix A defines embedded placement only for SignedData and
EnvelopedData. Neither a first signer pin nor an ERS encryption transform
applies here. Leave both options nil. The container must omit ER attributes
in top-level SignerInfos and unprotected attributes.

Supply the original ContentInfo on every call. Nil content covers only
that encoding, even for detached CMS. Non-nil content selects a group of
two objects. Supply the signed bytes or ciphertext, including for attached
content where the library checks for equality. Detached AES-CBC ciphertext
must contain one or more complete blocks. Detached content requires
an independent check of its relationship to the CMS. The same 16 MiB limit
applies separately to the CMS, content and record.

Every chain must include a first hash list matching the complete selection.
Generic `IssueDER` may omit that list for a single object. Keep using
`VerifyDER` for such records. `RenewCMSRecord` takes the record before the
CMS and content, as does `VerifyCMSRecord`. Hash zero renews the timestamp
and a nonzero hash starts a fresh chain. Only the record changes.

The [separate record tests](../evidence/ers/cms_record_test.go) cover
five successive renewals of a version 0 envelope, both selections, multiple
signers, changed unprotected metadata and missing hash lists.

### Transferring a single CMS record

[`EmbedCMSRecord` and `ExtractCMSRecord`](../evidence/ers/cms_transfer.go)
move one verified record between separate storage and a CMS attribute
without issuing a timestamp. Embedding requires the original SignedData
or eligible EnvelopedData without an ER attribute. Pass the record first,
then ContentInfo, then the original content selection. Extraction returns
the exact DER record and the original ContentInfo in that order. Both
operations require the same first-signer pin as embedded renewal. Clear
the pin for the separate APIs. Keep using separate records for version 0
envelopes and EncryptedData. Extraction refuses multiple records because
later attributes protect earlier ones. Insertion and renewal check the
combined timestamp budget before contacting an issuer.

The [exchange test](../tests/interop/ers_transfer_test.go) uses an OpenSSL
CMS with two top-level signers and a .NET CMS with two countersignatures.
Each container uses both internal and external selections. It alternates
embedded timestamp renewal and separate hash-tree renewal, producing five
versions through SHA-256, SHA-384 and SHA-512. [Bouncy Castle](../tests/interop/testdata/ERSSigned.java)
inserts and removes the attribute independently for all 20 versions. Go
recovers the exact original bytes from the Java encoding. OpenSSL checks
the timestamps against independently reconstructed inputs and checks the
CMS signatures. To also verify the signatures and countersignatures with
[.NET SignedCms](../tests/interop/testdata/ERSSigned.cs), set
`XMLSEC_ERS_DOTNET=1` with the .NET 10 SDK installed and run
`TestERSCMSTransferBouncyCastle` in the opensaml suite. These fixture
checks do not establish trust in the CMS signer certificates.

### EnvelopedData exchange

The [envelope tests](../tests/interop/ers_enveloped_test.go) cover DER
EnvelopedData v2 with AES-256-CBC and a pre-shared key-encryption key.
`TestERSEnvelopedOpenSSL` starts with an OpenSSL envelope. Go inserts
either the internal record or the external record with an exact copy of
the embedded ciphertext. OpenSSL decrypts the result after insertion and
after renewal. Go rejects plaintext supplied in place of that ciphertext.
`TestERSEnvelopedVersionZeroOpenSSL` checks rejection of an issuer-and-serial
v0 envelope for embedded placement. It exercises a separate record over
that exact DER. `TestERSSeparateEncryptedDataOpenSSL` covers an OpenSSL
EncryptedData object and a copy of its ciphertext. Both tests check
the first timestamp and three renewals with OpenSSL.

`TestERSEnvelopedBouncyCastle` uses the `opensaml` classpath and OpenSSL.
Go provides a detached envelope and a standalone record over its original
DER and separate ciphertext. The [Java peer](../tests/interop/testdata/ERSEnvelope.java)
inserts the external attribute with Bouncy Castle. Go verifies and renews it.
Java then removes only that attribute and compares the complete result
with the original DER, including pre-existing unprotected metadata.
Go rejects changed metadata and refuses renewal with changed ciphertext.

For both v2 tests OpenSSL verifies the initial RFC 3161 token, the
timestamp renewal over the preceding token and the SHA-512 hash-tree
renewal. The tests reconstruct the expected inputs independently of
the ERS implementation. OpenSSL checks the tokens, while the Java peer
checks CMS placement and DER projection.

## DER exchange with Bouncy Castle

[TestERSBouncyCastle](../tests/interop/ers_bouncycastle_test.go) uses the
`opensaml` suite's Bouncy Castle jars. The [Java peer](../tests/interop/testdata/ERSOracle.java)
reproduces a fixed AES-GCM ciphertext with the JDK, checks the exact
EvidenceRecord encoding with a pinned SEQUENCE of key reference and nonce,
and verifies Go's RFC 3161 record with Bouncy Castle against the separately
supplied TSA certificate and ciphertext.

For the private alternative timestamp format, Bouncy Castle supplies ASN.1
EvidenceRecord encoding and decoding. Go and JDK Ed25519 providers issue
and verify each other's initial stamp and renewal with independent keys.
Each side pins the peer key outside the record. The renewal covers the
prior DER ContentInfo. Go rejects a signed renewal over the whole prior
ArchiveTimeStamp, a different key, modified parameters and a damaged signature.

The same test hands one archive from Go to Java and back. Each provider
appends a pair of stamps, resulting in SHA-256, SHA-384 and SHA-512 chains.
Java recomputes all six imprints and verifies each signature. Go rejects
a signed hash-tree renewal that omits the prior sequence. The last two
stamps use ciphertext alone, followed by recovery with the archive provider.
`TestERSEncryptedOpenSSL` independently checks five RFC 3161 stamps across
the same hash transitions, including rejection of altered inputs.

For XMLERS, `TestERSXMLAlternativeJDK` exchanges six stamps for each of the
base64 and structured parameter encodings across timestamp and hash-tree
renewals over AES-GCM ciphertext. It checks the
pinned key, algorithm, parameters, signature and renewal links across
SHA-256, SHA-384 and SHA-512. Go rejects both a signed timestamp over the
wrong predecessor and a signed hash renewal omitting the oldest chain. The JDK
peer is a test provider. These exchanges do not exercise a deployed TSA.

## One timestamp for several independent groups

[`IssueDERBatch` and `IssueXMLBatch`](../evidence/ers/batch.go) take two or
more nonempty groups. Each call obtains one timestamp and returns one
standalone record per group in input order. Each record includes the
group's sorted leaf digests and the sibling digests needed to reconstruct
the root. This can reveal hashes of other objects, including individual
objects from singleton groups. Choose the batch membership accordingly.
The builder sorts branch digests at each level, pairs adjacent branches
and promotes an unpaired branch unchanged. It rejects duplicate leaves
within a group and repeated branch digests at the same level.

Use the same trust and encryption configuration for the whole batch.
In provider mode, member indices start at zero in each group. Groups
of sizes 1, 2 and 1 therefore call `Reencrypt` with indices 0, 0, 1, 0.
The provider must reproduce the archived ciphertext for each member
independently of batch order. Never use a group-local index alone as a
nonce under a shared key. Reject unsupported bindings before encryption.
If the provider needs a distinct profile for each group, issue the groups
separately. For existing records issued with batch-wide indices, retain
the original ciphertexts and the mapping to their encryption parameters.
The corrected indexing does not change existing records.

[TestArchiveBatchEncryption](../evidence/ers/batch_test.go) checks the
groups in reverse order, renews each proof with SHA-384 and recovers
the original objects. A provider rejecting a local index stops the batch
before timestamp issuance.

The DER limit is 64 objects and 64 MiB total. XMLERS allows 32 objects
and 256 MiB of hashed input, with at most 32 MiB per object. Combined
output is limited to 16 MiB. Each record is verified before publication,
so a positive `MaxTimestamps` must cover the number of groups. On failure
the caller receives no records, even if a timestamp was already issued.
Keep the ordered inputs stable throughout issuance and preserve the
mapping from each group to its record. Renew each record with that group's
objects alone.

[Native tests](../evidence/ers/batch_test.go) cover five groups, including
an XML element, separate hash renewals and rejection of sibling groups.
[TestERSBatchBouncyCastle](../tests/interop/ers_batch_test.go) exchanges
two groups of two objects. The [Java peer](../tests/interop/testdata/ERSBatch.java)
uses Bouncy Castle to calculate the root, verify both DER records and
generate its own pair from the RFC 3161 response. Go independently
renews those records using SHA-384. Java also reconstructs both XMLERS
paths and validates their tokens. OpenSSL checks the DER and XMLERS
imprints and rejects altered root inputs. This test uses the opensaml suite.

[TestERSEncryptedBatchBouncyCastle](../tests/interop/ers_encrypted_batch_test.go)
uses a fresh test key to seal 13 objects in five groups of 2, 3, 2, 4 and
2 members. Each object carries a distinct nonce containing the group and
member positions. The provider only reproduces ciphertext for the original
plaintext at its group-local position. Go issues one batch per format.
A ciphertext-only service extends each record with a timestamp renewal
and a SHA-384 tree renewal. The owner recovers each group and checks
that a different group fails verification.

The [Java reader](../tests/interop/testdata/ERSEncryptedBatch.java)
decrypts the fixture files, rebuilds the complete tree including unpaired
branches, and checks the metadata in all ten records. Bouncy Castle
checks membership in each original DER proof. The reader reconstructs
the XMLERS paths and both kinds of renewal input, using Santuario for
XML canonicalization. It checks all 30 timestamp occurrences against
the pinned fixture TSA certificate and independently calculated imprints.
This opensaml-suite test checks the fixed profile locally and does not
exercise a remote preservation service.
