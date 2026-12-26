# Supported profiles and compatibility

Full standards conformance and an independent security audit have not been
established. See [standards](standards.md) for primary sources and
[conformance](conformance.md) for the requirements and evidence register.

See the [integration review](integration-review.md) for recent results and open checks across seven profiles.

## Public API

Starting with v1.0.0, the module preserves source compatibility across 1.x
releases for the exported Go API of every importable public package. This
includes all public subpackages, such as `pki/history`, `evidence/collect` and
`saml/*`. Use keyed literals for exported structs so compatible releases can
add fields. Packages under `internal`, examples and test code are implementation
details. The CLI is documented separately in [CLI](cli.md).

Bug and security fixes may tighten validation of inputs that should have been
rejected. The supported profiles below define the scope of interoperability.

## Supported scope

- XML 1.0 Fifth Edition, UTF-8/UTF-16, immutable namespace-aware snapshots and
  explicit ID typing. The default security parser rejects DTDs and external
  entities; character references and the five predefined entities are accepted.
  XML 1.1 is opt-in through `document.XML11Profile` or `XML11DTDProfile`.
  The selected profile supports restricted character references, XML 1.1
  newline normalization and Namespaces 1.1 undeclarations. UTF-32 is unsupported.
  `c14n.Options.AllowXML11` accepts parsed XML 1.1 only when the complete
  tree is representable in XML 1.0. See the [JDK comparison](xml-profile-review.md#canonicalizing-xml-11-input).
- Exclusive C14N and Canonical XML 1.0/1.1, with/without comments, over documents,
  subtrees and node sets. Sparse selections can produce fragments.
  `c14n.WriteOctets` adds bounded nonvalidating DTD processing and selected
  single-byte encodings. External resources need an explicit resolver.
- XMLDSig enveloped/enveloping/detached signatures, Objects, multiple signatures
  and bounded Manifest graphs. External/transformed Manifests require explicit
  policy; derived-node coverage does not establish original-node coverage.
  Complete fragment URIs are allowlisted and resolvers supply identified octets.
  Optional anyURI mapping applies XML Base and LEIRI processing before exact
  authorization. Fragment selection is bounded. See the [XMLDSig review](xmldsig-review.md).
- RSA/ECDSA SHA-2, RSA-PSS, Ed25519/Ed25519ph and separate HMAC profiles.
  Ed25519ctx, Ed448 and Ed448ph use explicit method allowlists. Ed25519ctx
  requires the same caller-configured context for signing and verification.
  Ed448 keys use RFC 8410 SPKI and PKCS#8, including DEREncodedKeyValue for
  KeyInfo. Ed448 certificate validation is outside the profile.
  Legacy verification/HMAC policies explicitly permit SHA-1; RSA-SHA1 generation
  additionally requires `Policy.AllowLegacySigning`. DSA-SHA1 document generation remains
  disabled. DSA-SHA256 accepts an explicit external signer with 2048/256 or
  3072/256 parameters. ECDSA-SHA1 in XML is verification-only with explicit permission.
  SHA-224, SHA-3 and HMAC-RIPEMD160 require explicit algorithm selection.
  Poly1305 requires a fresh one-time key for each signature.
  Separate octet APIs cover archived RSA signatures, external DSA and ECDSA
  signers, optional digests and MACs, ESIGN and fixed PSS parameters.
  These diagnostics do not validate references or establish document trust.
  See [provider requirements and test scope](xmldsig-review.md).
  Compatibility algorithms and the three explicit EdDSA methods are disabled
  in Go FIPS mode.
- KeyInfo candidates, X509Data groups/selectors and explicitly authorized
  retrieval/processing. KeyInfo has its own resources/base URI. Omitted DSA
  parameters need an explicit bounded application context. Descriptions and
  selectors never grant trust or automatic certificate lookup.
- Selected XPath 1.0/2.0/3.0/3.1 and XSLT 1.0/2.0/3.0 features. The `xsd`
  package validates against explicit XML Schemas and returns type annotations and
  defaulted snapshots. A resolver may explicitly return a nil stream and the
  exact `xsd.ErrLocationAbsent` sentinel for a location omitted from its catalog.
  This permits an absent include, import or annotation-only redefine. Required
  references, policy denials and other retrieval errors still apply. The library
  never fetches instance hints. A configured schema enables typed XPath processing and
  selected schema-aware XSLT operations. `CompileStreamableXSLT` supports a
  forward child selection with one grounded subtree at a time. Full streaming
  and Basic XSLT status are recorded in [validation profiles](language-baseline.md).
- `document.ParseOptions{Profile: document.DTDProfile}` and language XML support bounded
  nonvalidating DTD processing. `document.DTDProfile` also enables supported
  single-byte encodings; language input requires `AllowSingleByteEncodings`
  for those encodings. External entities require configured resources. Engine
  input, including DTD-free `Engine.Parse` and stylesheet records, preserves
  relative namespace names, as does `document.DTDProfile`. The default document parser
  and C14N reject them. See [input profiles](transforms.md#xml-input-profiles).
- In the explicit DTD profiles, `Report` receives untrusted diagnostics.
  `SkipExternal` requires a reporter and no resolver. `AllowUndeclared`
  requires a reporter and only applies where declaration is a validity
  constraint. These options can yield incomplete documents. Keep them off
  when completeness is required. `TransportEncoding` checks the encoding
  of the document entity against the BOM and declaration. See the
  [XML profile review](xml-profile-review.md).
- Language text decoding and output serialization distinguish ISO-8859-11,
  TIS-620 and Windows-874. ISO-8859-11 preserves C1 controls and no-break space;
  TIS-620 does not assign those octets. Use an explicit Windows-874 label for
  its Windows-specific characters.
- PKIX with explicit roots/time and offline complete/scoped/indirect/base-delta
  CRLs. OCSP selects an exact CertID and authorized responder. Required missing
  evidence fails without fetching. Acquisition metadata grants no trust or PoE.
- Opt-in OCSP transactions support signed and batched RFC 6960 requests and
  authenticated responses. `pki/ocsphttp` provides explicit HTTP GET/POST
  retrieval and an application-backed responder. RFC 9919 uses SHA-256 CertIDs,
  signed freshness, and HTTP caching. Its responder requires a SHA-1 `byKey`
  identifier, which Go FIPS mode disallows. Status lookup, requester trust and
  clock accuracy are application responsibilities.
  [TLS stapling and responder admission](../pki/ocsphttp/README.md)
  support optional refresh, process-local limits and a shared private
  broker. Applications may use a cold-start delay after stopping the
  previous owner. The optional persistent broker on Linux and macOS
  restores counters and outstanding reservations under a directory lock.
  Workers can connect remotely to that single owner. Applications choose
  request, address and concurrency budgets.
- [Managed TSA serials](profile-review-211.md#timestamp-issuance) support
  importing two journals and repairing them during issuance on Linux and
  macOS. Keep the local ledger and its private parent directory intact.
- Standalone historical certificate validation through `pki/history`, using exact
  DER certificates and CRLs or OCSP responses covered by validated RFC 3161 tokens.
  The caller supplies the past validation time, observation time and offline TSA
  trust evidence. The operation reports certificate acceptance at the requested time.
- CMS SignedData includes bounded, explicitly verified nested countersignatures.
  Trusted operations check additional ESS certificate identifiers on the
  same selected path. DigestedData supports SHA-2. AuthenticatedData uses
  SHA-2 HMAC. Both AuthenticatedData and EnvelopedData support RSA-OAEP,
  ephemeral-static ECDH and pre-shared AES wrapping keys.
  EnvelopedData uses AES-CBC, and EncryptedData
  uses AES-CBC with caller-managed keys. The CBC formats provide confidentiality.
  The application authenticates the full CMS encoding and any detached ciphertext
  before decrypting.
  BER input is opt-in for selected containers, bag and signer wrappers and
  payload octet strings. Signed and authenticated attributes require DER.
  Attribute certificates are available for inspection without validating
  their signatures. Embedded CRL and OCSP data require explicit opt-in and
  verification under the configured revocation policy.
- The RFC 3161/5816 TSA issues responses over HTTP POST or through a DER API.
  The application supplies trusted time, durable unique serial allocation,
  signing key custody and HTTP server policy. TSA certificates must permit
  digitalSignature and carry a critical, timeStamping-only EKU. The service
  rejects request extensions and supports SHA-2 message imprints.
  MIME parts, DER files and TCP polling frames are available to caller-owned
  transports. Trusted verification enforces ESS path identifiers and can
  require the signed ESS policy lists.
- Closed XAdES current-time basic/T/LT/LTA and separate with-time B-T profiles;
  the latter uses direct complete signer CRLs without historical recovery.
  Baseline-format APIs cover additional topologies/properties without granting
  trust or a validation level. `NewHistoricalValidator` implements a bounded
  EN 319 102-1 V1.4.1 workflow. Optional historical policies verify bounded
  countersignature trees and signer attributes under separate authority trust,
  and DER/XML `SealingEvidenceRecords` over the authenticated archive
  group in direct, mixed or ordered external property documents.
  A serial seal can preserve an older record across TSA expiration.
  [Embedded validation](ades-review.md#sealing-records) requires a verified
  signature timestamp and rejects detached signer and TSA material.
  Other preservation properties and indication branches remain outside that subset.
- `evidence/ers` issues, verifies and renews selected RFC 4998 DER and RFC 6283
  XML evidence records over exact bounded objects. Both formats default to
  RFC 3161 timestamps under explicit offline trust. [Optional extensions](ers-extensions.md)
  support pinned timestamp providers, authenticated reconstruction and
  recovery of encrypted objects, and DER records in selected CMS containers.
- Signed SAML metadata and solicited WebSSO over POST/Redirect/Artifact or PAOS,
  with encrypted assertions, NameIDs and attributes. SLO and NameID management
  use application-owned atomic session state; type 0x0004 artifacts are
  recipient-bound and single-use. Bearer ECP follows the 2005 profile with
  Approved Errata 05; selected CS01 channel-binding and X.509 HoK flows support
  TLS client or whole-SOAP XML proof. XML proof has distinct W3C-transform and
  CS01-compatibility APIs; full CS01 conformance remains unresolved. See
  [SAML integration](saml.md) for metadata, key, transport and state contracts.
  Authentication/attribute/authorization queries, assertion-ID/URI retrieval and
  NameID Mapping use separate [authority APIs](saml-authority.md). IdP-initiated
  bearer SSO over POST or Artifact uses explicit partner allowlists. Web SSO
  proxying binds both exchanges and enforces signed proxy and audience limits.
  Web SSO can select concrete BaseID schemas through application policy.
  The SP requires one assertion by default. With `AllowMultipleAssertions`,
  a signed envelope may carry up to eight complete plaintext login assertions
  for one subject and session. The SP selects one and reserves all replay IDs
  in one operation. See [login sets](saml-core-review.md#multiple-bearer-assertions-e26).
  Independent test coverage
  and peer limitations are in [testing](testing.md#saml-interoperability).
  Protocol-level HMAC requires separately provisioned `SharedSecret` credentials;
  SP/IdP metadata helpers use public keys.
- SAML/closed XAdES use positive four-digit UTC years and up to nine fractional
  digits. The separate XAdES baseline API retains extended dateTime lexical
  values; use `CompareSigningTime` when `time.Time` cannot represent them.
- PEM/DER PKCS#8, PKCS#1, SEC1, SPKI, certificates and CRLs. Protected PKCS#8
  uses PBES2/PBKDF2/SHA-2/AES-CBC. Ordinary PKCS#12 import requires a MAC and matching key/certificate.
  Selected BER, nested and multiple-identity imports require explicit options.
  The separate DER archive API verifies a password MAC or an explicitly
  trusted CMS signer before processing envelopes, CRLs, secrets and attributes.
  Unauthenticated inspection exposes content types only.
  All identities are validated before selection; output is one DER identity.
  RFC 9879 PBMAC1 supports optional SHA-3 HMAC and bounded scrypt key derivation.
  SHA-3 identifiers accept absent parameters or the NULL seen in OpenSSL output.
  Scrypt applies to the integrity MAC and is disabled in Go FIPS mode.
  Offline SHA-1/DES and SHA-1/3DES import requires AllowLegacyPBE. RC2 remains unsupported. SHA-1 import needs explicit
  permission and is disabled in FIPS mode. PBMAC1 accepts the RFC 9879 vectors'
  explicit outer iteration DEFAULT1 as a narrow placeholder tolerance.
- XML Encryption AES-GCM with direct AES, RSA-OAEP, AES Key Wrap or explicit
  P-256/P-384/P-521 ECDH-ES/ConcatKDF paths. Bytes, documents, Element and Content
  replacement are supported. OAEP hashes/label/key hints must match caller policy;
  SHA-1, RIPEMD-160 and RSAOAEP10 require separate permission.
  Internal general entities for fragment restoration must be explicitly
  provided by the caller. External resolution is disabled.
- Finite-field XML Encryption DH uses pinned 2048- and 3072-bit safe primes from
  RFC 7919 with a 160-bit XML Encryption generator. It supports the legacy KDF
  and explicit ConcatKDF or PBKDF2 for direct GCM keys and AES Key Wrap.
  The provider receives only validated public keys. Go FIPS mode disables these
  DH operations. The RFC 7919 TLS group generator differs from this profile's.
- CBC/TripleDES data encryption and TripleDES Key Wrap are explicit legacy modes,
  disabled by default and in FIPS mode. CBC plaintext is unauthenticated.
  Bounded key graphs can resolve nested/retrieved/derived keys; key-document and
  ciphertext resources have separate policies. RSA PKCS#1 v1.5 requires explicit
  `KeyTransportAlgorithm: xmlenc.RSA15`, `AllowLegacy` and prior ciphertext
  authentication; this transport is available in the RSA APIs, not key graphs.
- XMLENC PBKDF2 is an explicit key-graph option with caller-pinned parameters
  and a password bound by `MasterKeyName`. Salt, iteration count and total HMAC
  work are bounded. PBKDF2 is also available as an explicitly selected KDF for
  ECDH-ES. SHA-1 requires explicit legacy permission outside FIPS mode.
- XMLENC `#EXI` protects an existing Efficient XML Interchange octet stream.
  The byte APIs and CLI preserve those octets and validate the distinguishing
  header bits. The application supplies the EXI codec.
- The standalone RFC 5649 AES Key Wrap with Padding APIs handle key material
  from 1 byte to 64 KiB. XML Encryption 1.1 reserves the padded identifiers
  in a non-normative appendix, and the XML entry points reject them.

- XMLDSig references and Manifest entries can opt into bounded XPointer schemes
  including `element()`, `xmlns()` and single-element `xpointer()` child paths.
  The default URI profile accepts `#xpointer(/)` and `#xpointer(id(...))`.
- XMLDSig decryption transforms accept an explicit application decryptor and
  report XML replacement as derived coverage. The symmetric XML Encryption
  adapter accepts authenticated GCM ciphertext with caller-selected keys.
- `CipherReference` on authorized external resources and local key-graph
  resources can run bounded XPath, XPath Filter 2 and XSLT under exact program
  approval. The default retains the built-in transforms.

General key-manager and hardware-device management remain outside the selected
profile. See the [API guide](usage.md) for trust, coverage and resource configuration.

## Unicode normalization

NFC/NFD/NFKC/NFKD use Unicode 17.0 `x/text` tables, preserving existing CGJ without
inserting one. XML Encryption checks NFC without rewriting plaintext; ordinary
XML output and C14N do not normalize Unicode. Unfinished combining sequences may
retain proportional storage within [operation budgets](streaming.md).

The official [NormalizationTest](https://www.unicode.org/Public/17.0.0/ucd/NormalizationTest.txt)
is tested locally; its fixture retains the [Unicode notice](../licenses/Unicode-3.0.txt).

## Known oracle differences

Archive timestamp input canonicalizes SignedInfo, SignatureValue and KeyInfo
with the archive's selected algorithm (EN319132-1 §5.5.2.3). An imprint computed
with a different SignedInfo method is rejected.

[Native comparisons](testing.md#xmlsec1-comparisons) cover overlapping profiles
and assert these differences separately:

- Sparse C14N: an omitted own `xml:lang` blocks inheritance. The result differs
  from libxml2/JDK for the diagnostic case; see
  [C14N 1.0 §2.4](https://www.w3.org/TR/2001/REC-xml-c14n-20010315#DocSubsets).
- Document-level comments/PI follow original order when the root is omitted.
  libxml2 adds a terminal LF in the diagnostic case; see
  [C14N 1.1 §2.3](https://www.w3.org/TR/xml-c14n11/#ProcessingModel).
- C14N 1.1 base-URI joining preserves `../../` and omits an empty result from
  `abc/` plus `../`. libxml2 differs in diagnostic cases; see
  [§2.4](https://www.w3.org/TR/xml-c14n11/#DocSubsets) and
  [errata](https://www.w3.org/2008/05/xml-c14n11-errata).
- The fixed corpus also distinguishes JDK subtree inheritance from the nearest
  omitted ancestor, selected attribute/namespace identity from DOM declaration
  ownership, and empty node sets. libxml2 can reintroduce an omitted attribute's
  namespace and retain a fragment during C14N 1.1 base joining. Per-case
  diagnostic reasons cite the processing rule; such cases are excluded from
  independent-engine agreement, while their normative bytes remain required.
- xmlsec1's CLI validates the incoming external Manifest reference in the tested
  fragment exchange, but does not recursively check its children. It also opens
  the literal relative URI in the tested inherited `xml:base` case. Native/Go
  signature exchanges use explicit native URI mappings; they do not establish
  native recursive traversal or matching XML Base semantics.
- xmlsec1 1.3.10 and 1.3.13 reject explicit RSA-OAEP `KeySize` during
  parameter parsing. Only 1.3.10 accepts a CBC padding length of zero.
  Go rejects that padding. See the [native controls](profile-review-211.md).
- xmlsec1 XML replacement rejects empty plaintext, while its `DecryptToBuffer`
  API authenticates empty GCM input and returns size zero. Empty Go byte/Content
  plaintext is supported. For CLI recipients, set
  `SerializationOptions.EmptyContentCDATA` on the encryption options.
  The empty CDATA section counts as 12 plaintext bytes. Set `DataKeySize`
  for explicit data sizes and `TransportKeySize` for AES wrap. Leave
  `TransportKeySize` off for RSA with these xmlsec1 versions. All three
  options default to false. Readers still check declared sizes.
- Saxon HE 12.10 accepts a malformed encoding name in `fn:parse-xml` after
  removing the encoding pseudo-attribute. The native character-input parser
  retains XML 1.0 production [81] validation and reports `FODC0006`. This case is
  a separate diagnostic, excluded from successful query agreement counts.
- `fn:resolve-uri` preserves percent-encoded registered names, internationalized
  user information and IPvFuture literals in syntactic IRI resolution
  ([F&O 3.1 §6.1](https://www.w3.org/TR/xpath-functions-31/#func-resolve-uri),
  [RFC 3987 §2.2](https://www.rfc-editor.org/rfc/rfc3987.html#section-2.2)).
  Saxon HE 12.10 rejects the tested IPvFuture literal. Accepting its syntax in
  XPath does not enable dereferencing that address or change resource policy.
- Saxon HE 12.10 and two QT3 case-conversion expectations retain older Greek
  U+037F/U+03F3 mappings. The native Unicode 17.0 mappings agree with the
  Unicode 7.0 data selected by those catalog cases. Catalog Unicode dependencies
  require an exact edition:
  those 7.0-only cases are inapplicable to the selected 17.0 data. The Saxon
  diagnostic records the processor difference.
  No publisher fixture is rewritten.

The libxml2 adapter translates empty default-namespace markers without changing
Go selections or expected output. JDK arbitrary DOM namespace-axis selections
are not a general oracle.

## Trust and operations

Cryptographic validity does not establish certificate trust, SAML acceptance,
trusted time or historical validity. Consume verified handles under configured
coverage/trust/resource policy. Transform limits are cooperative, not OS isolation.
Memory state/replay stores coordinate one process. Native libraries are test-only.

## Assertion and compatibility controls

`EnableXSLTAssertions` controls direct `xsl:assert`; nested `fn:transform` uses
its own `enable-assertions`. Both default off. `DisableXSLTDynamicEvaluation`
disables `xsl:evaluate`, default false. `XPath10Compatibility` changes conversions
without changing the modern grammar. See [contexts](transforms.md#contexts-and-values).

`Execute` defaults to raw XDM values; document/default delivery is explicit.
`fn:transform` retains the published F&O 3.1 empty principal-result entry.
Greek numbering defaults to 24 letters. With an explicit alphabetic selector
(`letter-value="alphabetic"` in XSLT or `α;a` in `format-integer`), lowercase
numbering uses 25 symbols, including final sigma before sigma. Uppercase
numbering always skips the unassigned code point U+03A2.
