# API guide

Import packages under `github.com/skarm/xmlsec`; the module root has no Go package.
Use `go doc ./<package>` for full signatures/options and the runnable
[examples](../examples) for complete applications. The [CLI](cli.md) uses the same APIs.

## Common contracts

- Pass a non-nil context. Configure policy and resource limits explicitly;
  zero option fields select the documented defaults.
- Published XML snapshots and compiled programs support concurrent reuse.
  Handles belong to one snapshot; mutable accessors return owned copies where
  documented. Application adapters must satisfy their concurrency contracts.
- Caller-owned streams stay open. Resolver/transport streams are closed by the
  library. A context cannot interrupt an arbitrary blocked `Read`, `Write` or
  provider call; the adapter must support cancellation.
- Writers may leave a prefix on failure; discard or stage it. Byte-returning
  operations return no partial result. `result.WriterTo(ctx)` supplies `io.WriterTo`.
- Use `errors.Is` for package/cancellation errors and `errors.As` for structured
  diagnostics. A diagnostic report is not a verified result.

`document.Name{Space, Local}` uses namespace URIs, not prefixes. `transform.Name`
aliases it. Filesystem/HTTP access requires configured `resource` adapters and
allowlists; resolution grants no trust. `resource.TypedReader` can provide MIME
and charset metadata. Context-aware signers use `AdaptContextSigner`. XML
Encryption provides `AdaptContextDecrypter` and `AdaptContextECDHRecipient`.

## XML and canonicalization

`document.Parse` / `ParseReader` create immutable XML snapshots. `XML` and
`WriteXML` serialize ordinary XML. `c14n.WriteDocument`, `WriteElement` and
`WriteNodeSet` produce canonical bytes. Exclusive C14N is the default.
`InclusivePrefixes` applies only to Exclusive C14N, with or without comments.
A nonempty list with Canonical XML 1.0 or 1.1 returns an error matching
`document.ErrUnsupported` via `errors.Is`. Use `Subtree` / `AllNodes`
for full selections. Sparse node sets may produce fragments. The [c14n package
documentation](../c14n/doc.go) lists the error categories for all three writers.

All document parsing entry points use `document.DefaultLimits()` when given
`document.Limits{}`. Start with `DefaultLimits()` to customize individual budgets.
The default `document.SecurityProfile` rejects DTDs and external entities.
`document.ParseOptions{Profile: document.DTDProfile}` enables bounded DTD processing,
including entity expansion and default attributes; external entities require an
explicit `EntityResolver`. `Document.DTD` returns owned declaration information.
Serialization writes expanded XML and omits the DTD. This mode also accepts
relative namespace names, which C14N rejects. Language input uses a separate
[DTD profile](transforms.md#xml-input-profiles). See [streaming](streaming.md)
for retained trees, independent records and partial output.

For XML 1.1, select `document.XML11Profile` or `document.XML11DTDProfile`.
`Document.Version()` reports the edition used to parse the snapshot. Ordinary
serialization preserves that edition. Canonicalization uses XML 1.0 input.

Compile an application-selected schema with `xsd.Compile` and call
`Schema.Validate` for validation metadata. `Result.Document()` retains the
original XML, and `Result.AugmentedDocument()` provides the snapshot with
materialized defaults. To use validated XPath or XSLT, configure
`transform.Config.Schema`, then build the typed input with
`Engine.ValidateXML`. A stylesheet can import the configured namespace with
`xsl:import-schema`. Schema composition uses explicitly authorized resources.

## Signatures and coverage

`xmldsig.SignEnveloped` / `Verify` implement the restricted root-enveloped profile.
Verification needs an externally trusted key and expected expanded root name.
For general signatures, select the signature and state what the application
needs it to cover. The example checks both the reference URI and the payload
element.

```go
result, report, err := xmldsig.VerifySignatureDetailed(ctx, doc, signature, trustedKey,
    xmldsig.SignatureOptions{
        RequiredElements: []document.Element{payload},
        ExpectedURIs: []string{"#payload"},
    })
if err != nil { return err } // report alone is not authenticated content.
_ = result
_ = report
```

`ExpectedURIs` checks the exact multiset of direct reference URIs. Use
`RequiredElements` to check that specific XML elements remain covered after
reference transforms. Set `AllowUnspecifiedCoverage: true` to verify the
signature and its references without either requirement. The same rules apply
to `VerifySignatureWithKeyInfo` and `VerifyHMACSignature`. Nil signature, digest
and canonicalization allowlists select the profile defaults. Explicit empty
allowlists are policy errors.

`BuildTemplate` / `SignTemplate` support references and objects. `Preserve`
requires trusted keys for existing signatures. Manifest recursion is opt-in:
authenticating the Manifest does not alone verify its children.
`AllowTransformed` follows approved, authenticated output as derived XML; its
coverage never establishes coverage of original nodes.

Set `SignatureOptions.AllowXPointerSchemes` to enable `element()` positions and
namespace-qualified `xpointer()` child paths. For example,
`#xmlns(p=urn:records)xpointer(/p:records/p:record[2])` selects the second
`p:record` child. Reference and Manifest child paths must select exactly one
element.

For signatures over data that will be encrypted, allow `reference.DecryptXML`
or `reference.DecryptBinary` in `SignatureOptions.Processing.AllowedTransforms`
and supply `Processing.Decryption`. The callback authorizes the selected
`EncryptedData`, chooses its key and observes the supplied plaintext limit.
`xmlenc.DecryptForSignatureWithKey` provides authenticated inline AES-GCM for an
explicit data key. Set `reference.Transform.ExceptURIs` for items that must stay
encrypted. XML mode requires `c14n.Canonical10` and records derived coverage.
When using the enveloped-signature transform, put it before XML decryption.

External resources use complete allowlisted URIs, including fragments. A resolver
must return the identified octets or selected standalone XML, not silently ignore
a fragment. `ExternalReferences.BaseURI` enables relative URI/XML Base resolution;
allowlists then contain resolved absolute URIs. `URI()` retains signed spelling;
`ResourceURI()` identifies retrieval. Same-document references retain local scope.

Detached verification requires the exact expected URI set and authenticates
SignatureValue before reading signed resources. KeyInfo retrieval has separate
permissions and may occur earlier. `WriteDigestInput` replays approved transforms
and rejects changed external data; keep its resolver available.

Default signatures use RSA/ECDSA with SHA-2. `ModernPolicy` adds fixed PSS,
Ed25519 and Ed25519ph. Add `Ed25519ctx`, `Ed448` or `Ed448ph` to
`Policy.AllowedSignatureMethods` to select an additional EdDSA variant.
For Ed25519ctx, provide the same `Policy.Ed25519Context` of 1–255 bytes to
both operations. The context is configured by the application and never
selected by XML. Ed448 and Ed448ph use an empty context.
`ParameterizedPolicy` enables generic PSS. HMAC uses separate secret APIs/policy;
truncation needs explicit permission. See [compatibility](compatibility.md) for legacy modes.

## Keys, trust and evidence

`keys` parses supported PEM/DER keys, certificates and CRLs under size, count and
key/KDF-work limits. Parsing does not establish trust. Protected PKCS#8 uses
PBES2/PBKDF2/AES-CBC without an integrity tag. PKCS#12 requires a MAC and matching
key/certificate; additional certificates remain untrusted. Export needs a nonempty
password. Optional BER, nested containers and multiple-identity selection require
explicit import options; output remains one DER identity.
For PBMAC1, the default is PBKDF2 with HMAC-SHA-2. Set `PKCS12Options.PBMAC1`
to select a SHA-3 MAC or PRF, or to choose scrypt for MAC key derivation.
`Limits.MaxScryptMemoryBytes` bounds scrypt's bulk memory and
`Limits.MaxKDFWork` applies to the complete container operation.

`keyinfo.Parse` returns untrusted candidates. `AllowedKeyData: nil` allows supported
forms; an empty list denies them. Retrieval requires its own URI allowlist and
resolver. `RetrievalProcessing` enables separately approved transform chains;
`ExternalResources.BaseURI` enables relative resolution. These permissions do not
grant access to signed-data resources. Embedded keys, X509Data selectors and
signed KeyInfo metadata still require an application trust decision.

`pki.NewVerifier` snapshots explicit roots and policy, never system roots.
Verification uses an explicit time, EKUs and offline revocation evidence.
`KeyPin` checks SPKI identity, not lifetime/revocation. Missing required CRL/OCSP
material fails without a network fallback. Evidence results retain authenticated
object, signer/issuer, status, scope and time bindings.

`evidence.NewObservation` owns untrusted bytes and acquisition metadata.
`evidence/collect.NewHTTP` requires an explicit client and exact URI policy;
redirects require separately authorized targets and a positive limit. Collection
failure returns no partial collection. The application owns DNS/IP/proxy/TLS
policy. Retrieval time and HTTPS do not establish historical existence.

CMS `Parse` is unauthenticated. `Verify` checks supplied signer certificates;
`VerifyWithTrust` also applies explicit PKIX/revocation policy to every signer.
Use `pki.Config.PathPolicy` for the initial policy OIDs, explicit-policy
requirement, mapping inhibition and anyPolicy inhibition. An empty set accepts
any policy. Set `RequireExplicitPolicy` to require a surviving policy.
`cms.TrustOptions.RequireESSPolicies` additionally requires a matching path
policy from each signed ESS list when present. Qualifiers remain advisory.
`Result.CertificatePolicies()` returns the user-constrained policy OIDs.
The verifier shares policy graph nodes across mappings. Signed ESS identifiers
after the first must all match issuer certificates on the same path, including
the anchor. An unrelated certificate in the container cannot satisfy this check.
`cms.SignOptions.CertificateChoicesDER` and `RevocationChoicesDER` carry the
complete DER choices including implicit tags. Inspect copies with
`ExtraCertificates()` and `RevocationChoices()`. These unsigned bags supply
neither authenticated attributes nor automatic revocation evidence.
Set `TrustOptions.UseEmbeddedRevocation` to offer embedded CRLs and OCSP
responses to the configured verifier. Configure `RequireCRL` or `RequireOCSP`
to require authenticated evidence. Private formats need a `DecodeRevocation`
callback that returns CRL or OCSP bytes for the same verification process.
`PathPolicy.CheckQualifier` can reject a candidate path using the policy OID,
qualifier OID and value from each certificate below the trust anchor.

BER signer sets, signer sequences, bag wrappers and constructed OCTET STRINGs require `ParseBER` / `ParseBERReader`; signed attributes
remain strict DER. Normalized output does not replay the original BER.
Authenticate the parent or otherwise establish that its signature value is
authorized before calling `SignedData.Countersign`. To verify a countersignature,
pass the authenticated immediate parent and the explicitly selected countersigner
certificate to `SignedData.VerifyCountersignature`. Paths index signers and
countersignatures in the parsed encoding's order.

`Digest` and `ParseDigestedData` provide a content digest check with no sender
authentication. `Authenticate` and `ParseAuthenticatedData` provide an HMAC
whose key is wrapped separately for each recipient. The verifier selects
authenticated attributes by default and can explicitly configure direct MAC for
id-data. Authenticate recipient certificates before creating AuthenticatedData or
EnvelopedData. For ECDH set `KeyAgreement` on the recipient and provide
the matching `AgreementKey` and certificate for recovery. The sender generates
a fresh ephemeral key and derives an AES-256 wrapping key with SHA-256.
For pre-shared keys set `KEK` on both sides with an application-assigned ID
and a 16, 24 or 32 byte AES key. Keep these keys separate from content keys.
Use `Envelop` for recipient key transport or `Encrypt` with an externally managed
AES key. Authenticate the full CMS encoding and any detached ciphertext before
calling `DecryptUnauthenticated`. The corresponding `Parse*BER` functions enable
selected BER input for these four content types. CMS RSA key transport calls
the supplied `crypto.Decrypter` synchronously and checks the context around the call.
EnvelopedData and AuthenticatedData accept implicitly tagged `OriginatorInfoDER`.
EncryptedData and EnvelopedData expose `UnprotectedAttributes()`. These values
do not select keys or establish trust.

Timestamp verification binds a response to its request or a token to its expected
imprint, with configured TSA trust, policies and revocation. `UnverifiedInfo`
authenticates nothing. Verified assertions retain the signed time/accuracy and
exact token binding; they do not alone establish validity after TSA expiry.
Use `timestamp.NewTSA` for direct DER request and response processing or mount
the result as an HTTP POST handler. Configure a dedicated signer and its
timeStamping certificate, an authoritative clock, and a serial allocator that
reserves unique values across replicas, restarts and key rotation. Valid
protocol requests receive timestamp replies. Protocol rejections use the same
reply media type and carry a failure bit. The application configures its HTTP
server, TLS, access controls and resource limits.

OCSP verification selects an exact CertID and authorized responder. Only fresh,
authenticated GOOD is acceptance in `pki.VerifyOCSP`.

For a signed or multi-certificate transaction, use `pki.CreateOCSPRequestMessage`
and `pki.ParseOCSPRequestMessage`. The latter returns inspection data until a
trusted requester certificate is selected and its signature verified. Provide
targets in request order to `pki.VerifyOCSPBatch`. Its results can carry GOOD,
REVOKED or UNKNOWN status, so check each `Report().Status` explicitly. The
application verifies its signed data and establishes certificate-chain trust
before requesting OCSP status.

Set `pki.OCSPRequestOptions.NonceSize` to 32 through 128 for a fresh random
nonce on each request. A supplied nonce and a generated nonce are mutually
exclusive. Authenticated reports distinguish `InvalidityDate` from the
revocation time and expose the responder retention boundary as `ArchiveCutoff`.

In `pki.OCSPRequestOptions`, an explicit `AcceptableResponses` list must
include BasicOCSPResponse. `PreferredSignatures` takes ordered DER sequences
containing a signature AlgorithmIdentifier and optional public-key identifier.
Explicit responder signing settings take precedence. `IncludeServiceLocator`
copies issuer and optional AIA data. Service locators and signed CRL references
never trigger network access. `NeverIssued` identifies the extended-revoked
marker and preserves the revoked decision.

Only for archival verification, `pki.OCSPOptions.AllowLegacySHA1Signatures`
permits RSA/SHA-1 and pinned DSA/SHA-1 (1024/160) outside FIPS mode.
DSA requires an exact responder and issuer pair in `Authorities`.
In historical sessions set `HistoricalOptions.AllowLegacyOCSPSHA1Signatures`
and configure pins in `Config.OCSPAuthorities`. This setting has no effect
on `VerifyCurrent`. Response generation uses SHA-2 with RSA or ECDSA,
or Ed25519 with no external digest.

Use `ocsphttp.NewClient` from `github.com/skarm/xmlsec/pki/ocsphttp` for explicit
HTTP retrieval. Configure the responder endpoint out of band or select it from
certificate AIA against an exact endpoint allowlist. The application owns the
network and TLS policy of its HTTP client. Pin an expected signing certificate
when the endpoint has a designated responder identity. `ocsphttp.NewResponder` takes an
application-owned status source, clock and signer. A service accepting signed
requests also supplies its requester-authorization policy. Select
`pki.OCSPRFC9919` on both wire endpoints for that lightweight profile.

Use `history.NewValidator` from `github.com/skarm/xmlsec/pki/history` to verify a
certificate at an explicit past time using archival evidence outside XAdES.
Configure the certificate and TSA trust
policies separately, with offline revocation checks enabled for both. Supply the
target certificate, certificate and TSA evidence, and RFC 3161 tokens over the
original DER bytes. Each `history.ObjectTimestamp` pairs the token DER with the
SHA-256 of its input object so the validator can locate the bytes and recompute
the token imprint. For an RFC 3161 response, use `Response.TokenDER()`.

```go
result, report, err := validator.Validate(ctx, certificateDER, past, now, history.Evidence{
    Certificate: pki.Evidence{CRLs: [][]byte{archivedCRL}},
    TSA:         pki.Evidence{CRLs: tsaCRLs},
    Timestamps: []history.ObjectTimestamp{
        {TokenDER: certificateToken, ObjectSHA256: sha256.Sum256(certificateDER)},
        {TokenDER: crlToken, ObjectSHA256: sha256.Sum256(archivedCRL)},
    },
})
```

Both timestamps must establish existence by `past`, accounting for TSA accuracy,
and the CRL must cover the certificate at `past`. Include the exact intermediate
and other revocation evidence encodings and their timestamps when policy requires
them. A token over an earlier token can establish its existence for TSA recovery.
Use `result` only on success. The report retains timestamp and PKI diagnostics.

XAdES has separate current/with-time, baseline-format and bounded historical APIs.
`SignBaseline` / `VerifyBaseline` authenticate selected signatures and properties;
application coverage and trust remain explicit. `NewHistoricalValidator` additionally
requires signer/TSA revocation policies, present time, offline evidence and
historical constraints. Missing timestamp accuracy needs a trusted policy bound
for old-time proof. Consume results only when the error is nil. Supported levels
and remaining ETSI gaps are in [compatibility](compatibility.md).

Select `HistoricalConfig.CounterSignatures` to verify every enclosed
countersignature. Supply `HistoricalCounterSignatureEvidence` with the exact
signature handle, certificate and offline signer/TSA material for each child.
A separate historical validator sets the child trust rules. Failed children
produce diagnostic reports and prevent acceptance of the enclosing result.

Select `HistoricalConfig.SignerAttributes` to authenticate certified roles and
signed assertions. Configure an explicit attribute authority, accepted RFC 5755
attribute types, holder binding and offline revocation policy. Use the separate
application verifier for signed assertions and other attribute certificate types.
An authenticated claimed role remains a claim; local authorization stays explicit.

Use `evidence/ers` to issue, verify and renew archive records over exact data.
Pass the same archived objects to verification and hash-tree renewal, along with
an explicit timestamp verifier, present time and offline revocation evidence.
Select a TSA verifier that requires checked offline CRL or OCSP evidence.
`Result.ProofTime` includes the permitted uncertainty in the initial timestamp.
XMLERS can also bind selected elements from the caller's immutable XML snapshot.
RFC 4998 hash-tree renewal defaults to its §5.2 step 4 ordering. The Figure 4
ordering is a separate explicit selection. Use `RenewTimestampDERWithObjects`
when the record already has multiple hash-tree chains.

Set `HistoricalConfig.EvidenceRecords` to validate direct XAdES
`SealingEvidenceRecords`. `HistoricalValidator.AddSealingEvidenceRecord`
issues a new DER or XML seal and `AttachSealingEvidenceRecord` verifies an
externally issued record before returning a new snapshot. The archive group is
derived from the authenticated signature, including local Manifest references
and covered unsigned properties. A later serial seal preserves the exact
earlier property and its trusted chronology. Parallel records in the same
property are independently validated.

## XML Encryption

AES-GCM accepts a configured RSA-OAEP, AES Key Wrap, ECDH-ES or direct-key path.
Set the data cipher, plaintext budget and key transport in `xmlenc.RSAOptions`
for the RSA APIs. For example, `xmlenc.RSAOptions{DataAlgorithm: xmlenc.AES128GCM}`
uses AES-128-GCM with the default RSA-OAEP parameters. The other key modes use
`xmlenc.CipherOptions` in their `Data` field. Pass a separate
`xmlenc.DecryptOptions` for decrypted XML limits and external ciphertext.
Zero decrypt options accept inline ciphertext and use default XML limits.
GCM decryption authenticates the ciphertext before parsing XML. With legacy CBC,
the application must verify ciphertext integrity before decryption. Decryption
releases no plaintext on failure. Element and Content replacement return a new
snapshot. Sender authentication and signature coverage require separate checks.

OAEP digest, MGF1 hash, label and key hints must match application policy.
Omitted XMLENC digest/MGF parameters mean SHA-1, not SHA-256; accepting them
requires explicit legacy permission. Limit a GCM data key to at most 2^32
uses with generated 96-bit nonces.

CBC/TripleDES require exact algorithms and `AllowLegacy`; they are disabled by
default and in FIPS mode. CBC plaintext is unauthenticated: establish ciphertext
integrity before decryption and keep legacy keys separate from GCM keys.
RSA PKCS#1 v1.5 transport likewise requires explicit `KeyTransportAlgorithm:
xmlenc.RSA15`, `AllowLegacy` and prior ciphertext authentication. It is available
in the RSA APIs and disabled in FIPS mode.

ConcatKDF and ECDH-ES use explicit parameters and bounded work; ECDH supports
P-256/P-384/P-521 and fresh ephemeral keys. Explicit key-graph APIs resolve
bounded nested/retrieved/derived keys. Key-document access and external ciphertext
have separate policies. Labels and received key descriptions confer no trust.
`ExternalizeCiphertext` returns XML and ciphertext without I/O.

Select `xmlenc.CipherOptions{OctetStreamType: xmlenc.EXIType}` for an existing
EXI stream. The RSA APIs expose the same selection in `xmlenc.RSAOptions`.
The CLI uses `-scope exi`. Its input and output are the original EXI octets.
An EXI codec belongs to the calling application.

Set `DecryptOptions.CipherProcessing` to the exact required transform algorithms
and an extension such as a `transform.Engine` with the exact XPath, XPath Filter 2
or XSLT programs approved in its configuration. Authorize the external ciphertext
URI separately with `DecryptOptions.External`. Same-document references are
available through the key-graph APIs. Include `c14n.Canonical10` in the allowlist
when a node set feeds XSLT or is the final result of the chain.
`CipherReferenceProcessing.XMLLimits` bounds the reference processor's XML-to-node-set
conversions. Configure the extension's own parser and execution budgets separately.

For password-derived keys, configure `KeyGraphOptions.PBKDF2` with the expected
parameters and bind the password as a `KeyGraphKey` with algorithm `xmlenc.PBKDF2`
and the expected `MasterKeyName`. The derived key size must match the algorithm
that consumes it. Use a unique salt for each independently derived key.
Set `ECDHOptions.PBKDF2` to use the fixed-width ECDH shared secret as KDF input
and require an exact PBKDF2 match during agreement processing. `ECDHOptions.KDF`
remains the option for ConcatKDF.

For finite-field agreement, create or import a recipient key with
`xmlenc.DH2048` or `xmlenc.DH3072`. Use `EncryptBytesWithDH` and
`DecryptBytesWithDH` for octets. Document, Element and Content entry points apply
the corresponding XML serialization and restoration. `DHOptions.Direct` derives
the GCM data key. The default derives a KEK for AES-256 Key Wrap. Select the KDF
with `DHOptions.KDF`, `DHOptions.PBKDF2` or `DHOptions.LegacyKDF`. Both sides
use the same parameters and recipient. SHA-1 in the legacy KDF requires
`DHLegacyKDFParameters.AllowSHA1`. Agreement with a recipient's public key
provides no sender authentication.

## SAML and transformations

Compose `saml/sp` / `saml/idp` with authenticated or explicitly trusted metadata.
POST decoding is unverified. Redirect verification authenticates the query before
inflation; protocol checks still validate issuer, audience, destination,
correlation, time and authentication conditions.

Bind SP requests to unpredictable browser/session secrets. Acceptance atomically
consumes request/assertion IDs after validation. Multiple instances need shared
atomic state/replay stores. Authentication, cookies, sessions and HTTP endpoints
belong to the application. See the [SSO example](../examples/sso).

Set `idp.Config.Encryption` to `&protocol.EncryptionOptions{Targets:
protocol.EncryptAssertion | protocol.EncryptNameID | protocol.EncryptAttributes}`
to encrypt the selected claims. With no explicit recipient, the IdP selects an
RSA encryption key from trusted SP metadata. An explicit recipient must also
occur there. Signing-only metadata keys do not authorize encryption.

The SP supplies `Config.Decryption` with its local `crypto.Decrypter` providers;
only providers matching its trusted encryption metadata are used. Set
`Config.RequireEncryption` to reject plaintext at the selected positions. The
zero cipher options select AES-256-GCM/RSA-OAEP-SHA256. CBC, RSA15 and SHA-1
need explicit algorithm policy; CBC/RSA15 ciphertext is authenticated before
private-key operations. `MaxDecryptions` bounds attempts across all encrypted
fields and keys. Replay and browser-correlation checks still apply.

Use `sp.BeginOptions.NameIDFormat = protocol.NameIDEncrypted` to request
`EncryptedID` specifically. This policy value describes encryption, not the
inner NameID format. An IdP with encryption configured adds `EncryptNameID` to
its targets for this request; without encryption policy it returns `ErrPolicy`.
The SP requires an authorized decryption key before sending such a request and
rejects a response that encrypts only the Assertion while leaving its NameID
plaintext inside it.

Artifact/SOAP, logout, NameID management and bearer/holder-of-key ECP have
separate [integration contracts](saml.md). The [authority APIs](saml-authority.md)
compose queries, assertion retrieval and NameID Mapping with application
authorization and replay storage. Query results do not establish a WebSSO login.

The [XPath/XSLT guide](transforms.md) covers language contexts and
[approved XMLDSig programs](transforms.md#xmldsig-v1-compatibility).
