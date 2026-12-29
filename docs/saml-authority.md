# SAML authorities, queries and identifier mapping

The `saml/authority` package composes SOAP/HTTP transport, authenticated metadata,
protocol validation, application authorization and replay protection. It is
separate from WebSSO: a query result never establishes a login. All three query
types, assertion-ID retrieval, the HTTP URI binding and SOAP NameID Mapping have
producer, consumer and application integration APIs.

Authority queries and mapping use NameID. The separate Web SSO APIs support
registered BaseID types and explicit proxying. [SAML integration](saml.md)

## Switching the local authority signer

Set `authority.Config.AllowSigningKeyRotation` and supply a trusted local
`Metadata` resolver. For assertion-ID queries set `AssertionRequestRole` to
the role that publishes the SOAP retrieval endpoint. Use asymmetric signing.
The local metadata must advertise the same signing key and exact SOAP URL for
every enabled query and mapping service. NameID Mapping uses the IdP role.
A metadata failure blocks the request before replay consumption or backend
execution. Requester trust still comes from `Trust`.

Publish both keys on every enabled role. After distribution, call
`service.RotateSigningKey(ctx, signer, certificateDER, at)` on each instance
with the same key family. A competing update based on an older snapshot
fails. Each accepted operation retains one response signer through response
creation and final SOAP signing. Keep the old signer usable until
pending work finishes, then remove its publication. The replay store survives
the change. With `Query`, the application manages assertion issuers separately. Supply
`AssertionTrust` for assertions signed by another key during overlap.
The [handover test](../saml/authority/rotation_test.go) checks a query in
progress, a mapping response after rotation, endpoint changes and replay.

## Separate assertion and decryption keys

For locally issued assertions, configure `QueryAssertions` instead of `Query`
and supply `AssertionSigning` and trusted local `Metadata`. The backend still
authorizes disclosure. Return unsigned `protocol.AuthorityAssertion` values
with the facts to disclose. The service supplies its issuer, operation time
and configured limits. It rejects conflicting issuers or times and per-draft
encryption. Use `EncryptAssertions` after verification and query matching.
Existing `AssertionTrust` and `Signing.PreserveKeys` callbacks must authorize
the new signer if supplied. For previously issued or third-party assertions
continue using `Query`.

Publish the assertion signing key for each enabled query role at its exact
SOAP endpoint. Call `service.RotateAssertionSigningKey(ctx, signer, certificateDER, at)`
to switch within the same key family. Mapping requests do not need this
key. The operation retains its assertion signer even if rotation occurs
during the application callback.

For encrypted requests, set `AllowDecryptionKeyRotation`, `Options.Decryption`
and trusted local `Metadata`. Publish both RSA keys for encryption on all
enabled roles at this endpoint. Call
`service.RotateDecryptionKeys(ctx, []crypto.Decrypter{next, old}, at)`
on each instance. Once messages for the old key have drained, pass only
`next` and withdraw the old descriptor. This replaces the whole list and
retains the configured algorithms, limits and attempt budget. Each request
uses only keys still published for every enabled role. An empty intersection
denies the request before replay consumption. Provider lifetimes and the
length of overlap remain under application control.

## Common requirements by role

This inventory covers the operations selected by `saml/authority`. It
distinguishes checks made by the library from decisions that require a
deployment's own policy. A passing exchange covers the named operation.

### Core data types and extensions

- For every producer and verifier, the [shared parsers](../saml/internal/profile/values.go)
  restrict IDs to XML NCNames of at most 256 bytes. Entity URIs must be absolute
  and free of XML whitespace. The local limits are 2048 bytes for URIs and
  4096 for endpoint URLs. Endpoint URLs require a host and exclude userinfo
  and fragments. XML booleans accept both literal and numeric spellings.
  UTC instants have positive four-digit years and up to nine fractional digits.
  Metadata durations support positive day/time values up to 365 days.
  See `TestIdentifiersAndURIs`, `TestSAMLTimeLexicalForm` and
  `TestSAMLDurationLexicalFormAndPrecision`.
- The [exchange verifier](../saml/protocol/exchange.go) checks the SAML 2.0
  header, expected issuer, freshness, endpoint and signature before accepting
  extensions. The requester verifies InResponseTo against its original ID.
  A protocol Extensions container has 1–128 qualified children outside
  the protocol namespace. The application interprets extensions and consent.
  Status subcodes remain subordinate to their top-level code. An unknown
  condition blocks reliance on the assertion. Advice and Evidence have
  separate content rules. See `TestQuerySubjectConfirmationAndExtensions`,
  `TestAuthorityAdviceAndEvidence` and `TestVerifyQueryResponseRetainsAuthenticatedFailure`.
- The relying party compares complete subject identifiers and preserves
  namespace bindings for typed attribute values. A qualified XML type alone
  grants no permission. Application code supplies profile-specific matching,
  trust in additional issuers and any required proof of presentation.
  See `TestAttributeValueTypeConsistency`, `TestAuthorityNamespaceAndValueIntegrity`,
  `TestIndependentAssertionIssuerTrust` and `TestAuthorityConfirmation`.

### Metadata and profile responsibilities

- The metadata publisher supplies the entity ID, role, supported protocol,
  validity, key use and binding-specific endpoint. The requester selects
  an unexpired authenticated role before transmission and checks role expiry
  again on receipt. It authenticates every returned assertion independently.
  See [role endpoint rules](../saml/metadata/authority.go),
  `TestAuthorityMetadataRoles` and `TestNameIDMappingMetadataResponseLocation`.
- An authentication authority advertises AuthnQueryService and reports
  previous authentication events under the session and context constraints.
  An attribute authority advertises AttributeService and applies release policy
  and requested value filters. A policy decision point advertises AuthzService
  and evaluates the specified resource, actions and evidence. The requester
  must interpret each decision, including Deny and Indeterminate, separately
  from protocol Success. See `TestAuthorityQueries`, `TestQueryFiltersRejectDisclosure`
  and `TestAuthorizationQueryRequiresResourceAttribute`.
- The IdP publishes NameIDMappingService for mapping. It authorizes the
  source and target federation, checks creation policy and selects the
  target key. The target checks decrypted identity and policy. A requester
  cannot establish the concealed identity by inspecting ciphertext.
  Assertion publishers may additionally provide AssertionIDRequestService
  on an IdP or authority role. They authorize disclosure and preserve the
  assertion bound to each ID. See `TestNameIDMapping`, `TestLimitedUseMappedIdentifier`
  and `TestAuthoritySOAPAndURI`.

### Bindings, algorithms and deployment

- SOAP peers use a bounded POST exchange with one body payload. HTTP errors,
  mandatory unhandled headers and SOAP faults are distinct from a signed SAML
  status. Assertion URI uses GET with one ID. Both peers enforce transport
  authentication and confidentiality as required by their deployment.
  The service authenticates before invoking backends and consumes each
  accepted request before side effects. The requester consumes correlated
  results before release. See `TestAuthorityBackendFailures`,
  `TestClientRejectsInvalidSOAPConfigurationBeforeSigningOrSending`
  and `TestSAMLAssertionURIJava`.
- The peer key and algorithm allowlists come from trusted configuration.
  The [signature verifier](../saml/internal/xmlsig/sign.go) binds the
  reference to the selected ID. It permits Exclusive C14N and Canonical XML
  1.0 within policy. Issuers sign in the final namespace context. Recipients
  authenticate legacy ciphertext before decryption. See `TestEncryptedAuthorityQueries`,
  `TestMappingLegacyEncryptionNeedsVerifiedEnvelope` and
  `TestQueryResponseSignatureBudget`. The [algorithm and transport review](saml-core-review.md#transport-and-legacy-algorithms)
  identifies historical options and limits of `TestTransportMatrix`.
  Interoperability with modern TLS does not establish historical cipher
  support for every deployed role.

## Requests and assertions

`protocol.Query` selects `AuthenticationQuery`, `AttributeQuery`,
`AuthorizationQuery` or `AssertionRequest`. `NewSubject` builds a NameID subject;
an application-built Subject document can also include confirmation alternatives.
`SignQuery` and `VerifyQuery` authenticate the complete request before decrypting
its identifiers. Consent and foreign-namespace Extensions are retained.

Attribute filters contain complete immutable `saml:Attribute` documents. Values
may be structured XML, typed simple values, empty values or explicit nils.
Name and NameFormat identify an attribute; FriendlyName does not replace them.
Duplicate requested attributes are rejected. Attribute-value comparison retains
QName namespace bindings and uses identical canonical XML unless the application
supplies the attribute profile's equality operation.

`SignAuthorityAssertion` creates an assertion without imposing WebSSO bearer,
recipient or fresh-login requirements. It retains AuthnStatement,
AttributeStatement and AuthzDecisionStatement documents, conditions and advice.
Past AuthnInstant values remain past acts; AuthnQuery must never initiate a new
credential authentication. Assertion, identifier and attribute encryption can be
selected independently. Attribute-count/value/byte limits apply before issuance
and after authenticated decryption. Value byte limits cover canonical XML markup
and type annotations as well as text.

`SignQueryResponse` and `VerifyQueryResponse` support zero or more assertions.
An authenticated empty Success carries zero assertions. When the local authority
handles an AuthnQuery with `RequestedAuthnContext` and has no matching context,
it returns `NoAuthnContext`. Every returned subject must strongly match the query.
Identifier content, attribute values and attribute presence are retained.
Authentication filters are checked across the result set. Attribute
filters prevent returning unrequested attributes or values. Authorization results
must concern the requested resource and actions. Assertion-ID results must contain
only requested IDs. A response issuer cannot implicitly authorize another
assertion issuer: `AssertionTrust` must explicitly resolve that issuer's keys.
Forwarding a completed assertion signed by another key also requires the signing
key's explicit `PreserveKeys` adapter. The service derives that adapter from its
assertion trust resolver and verifies preservation again while signing SOAP.

Exact AuthnContext URI comparison is built in. For minimum, maximum and better,
`QueryMatchOptions.Context` supplies the authority's strength ordering, including
maximum's strongest-available rule. It must not infer strength from URI spelling.
Errata E45 does not assign preference order to AuthnQuery references; better means
stronger than one requested context. If no context can be satisfied, the backend
returns `StatusError` with `NoAuthnContext`, or the service generates that status
when its final result check detects the mismatch.

`QueryMatchOptions.Confirm` must establish strong confirmation compatibility when
a query includes SubjectConfirmation. Missing confirmation or non-exact context
evaluators cause rejection. Evidence in authorization queries is untrusted input;
the backend must separately authenticate any embedded assertion it relies on.
Unknown assertion conditions are rejected as indeterminate. Audience restrictions
are ANDed, with OR within a restriction. OneTimeUse is retained for atomic replay
processing; ProxyRestriction is retained without granting permission to proxy.
Authority assertions use their signed IssueInstant as the lower bound when
NotBefore is absent. If NotOnOrAfter is absent, the local deadline is IssueInstant
plus MaxAssertionLifetime. A complete signed window must also fit MaxAssertionLifetime.
Advice permits foreign namespace extensions; Evidence permits only the four
SAML assertion/reference alternatives. Reference syntax is checked without
fetching references or granting trust to embedded assertions.

## SOAP integration

`authority.NewService` selects supported request kinds and application callbacks.
`Config.Trust` resolves explicitly authenticated peer keys; neither KeyInfo nor an
HTTPS-looking issuer URI grants trust. `Config.Query` authorizes disclosure and
returns signed assertions about existing facts. `Config.Mapping` authorizes the
source principal, target federation and any requested identifier creation. A
signed request is consumed before a backend can create a binding. Backend and
replay adapters must support concurrent calls and honor context.

HTTP handlers compose `binding.ReadSOAPRequest`, `Service.Respond` and
`binding.WriteSOAPResponse`. `authority.Client` resolves the selected role's
current trusted endpoint, signs the request, performs the synchronous exchange,
checks the correlated result and atomically consumes replay entries. The HTTP
client supplies TLS, optional client certificates and preemptive HTTP Basic through
its transport. Applications own credentials, account authentication and authorization;
the package is not a password database or a deployed IdP product.

All SAML messages in this integration use XML signatures. Transport
adapters handle SOAP faults and HTTP errors. Received response endpoints cannot
redirect the client to another server. SOAP may omit Destination; a present
Destination must match an explicitly configured expected destination. Inclusive
C14N is signed in its final SOAP namespace context. Exclusive C14N for rich XML
uses InclusiveNamespaces so QName bindings cannot be changed outside the digest.

Multi-instance deployments need shared atomic replay storage. A result containing
63 OneTimeUse assertions needs a batch of 65 entries. The reference replay store
supports up to 256 entries atomically.
Configure store lifetimes to cover message age, assertion expiry and clock skew.
OneTimeUse assertions without a bounded expiry are rejected by the client.
The response limit is `protocol.MaxQueryAssertions` (63), within the shared
64-signature budget. Embedded Evidence signatures also count toward that budget.

## NameID Mapping

`SignNameIDMappingRequest` and `VerifyNameIDMappingRequest` retain the existing
NameID and the requested Format, SPNameQualifier and AllowCreate. Mapping does
not rename the source binding; ManageNameID remains the separate management
operation. An application can use `NewPersistentNameID` when it is authorized to
establish a new opaque pairwise persistent identifier.

The mapping backend normally returns an EncryptedID for the target provider's
metadata-authorized key. `EncryptMappedIdentifier` constructs this representation.
`Client.Map` verifies the signed, correlated envelope and returns the opaque
identifier without demanding the target's private key. A deployment-specific
plaintext exception requires `AllowPlaintextMapping` on the service. Plaintext
output is checked against the requested format and target namespace; the backend
must enforce those rules before encrypting opaque output.

Core's NameIDMappingResponse schema requires a NameID/EncryptedID even for an
error. `VerifiedNameIDMappingRequest.ErrorIdentifier` provides the original
representation for this purpose, preserving input encryption. Consumers expose
no mapped identifier when the status is not Success.

`EncryptMappedAssertion` implements the optional limited-use representation from
Profiles §7.4.2.1: a signed assertion with a subject and no statements is encrypted
into an EncryptedID. `DecryptMappedAssertion` verifies its issuer, signature and
conditions at the target. It must not be treated as a bare NameID. Raw decryption
helpers require authenticated encryption; legacy CBC/RSA-v1.5 additionally needs
the exact verified enclosing mapping result's `DecryptNameID`/`DecryptAssertion`
method. Private-key attempts share a bounded aggregate budget.

## Assertion URI retrieval

`binding.AssertionURL` creates the single, exact `ID` query. The configured
endpoint cannot already contain a query or fragment. Wildcards, duplicate IDs,
extra query parameters and invalid escapes are rejected. `URIHandler` authenticates
and authorizes before lookup, returns 403 for denied disclosure and 404 for an
unknown ID, and disables caching. `URIClient` never follows redirects and checks
the returned assertion's ID before higher-level signature/condition verification.

An assertion URI must forever designate the same assertion or return an error.
`MemoryAssertions` provides bounded immutable-ID insertion without eviction or
replacement. It is process-local; persistent published URIs need durable storage
with the same contract across restarts. `Get` does not itself authorize disclosure.

## Tests and independent evidence

`TestAuthoritySOAPAndURI` covers HTTPS/SOAP/URI integration, replay rejection,
authorized disclosure and immutable assertion IDs. Protocol tests cover filters,
multiple/empty results, independent issuers, encrypted claims and mapping;
`FuzzAuthorityQueryParsers` exercises untrusted inputs.

`TestOpenSAMLAuthorityContracts` checks query, assertion-ID and Mapping messages
in both directions against OpenSAML, including schema and signature validation.
Its `TargetOnlyMapping` subtest exchanges SOAP files carrying signed SAML payloads
with [OpenSAML 5.2.3](../tests/interop/testdata/OpenSAMLMapping.java). The
requester, IdP and target use distinct RSA keys. Go and Java each produce
and consume an EncryptedID containing either a persistent NameID or a
signed statement-free assertion. Both check that decryption fails with
the requester's key and succeeds with the target's key. The SOAP response
destination identifies the requester. The mapped SPNameQualifier and
limited-use assertion audience identify the target.

The test uses AES-256-GCM and RSA-OAEP with SHA-256 and MGF1-SHA256.
Go also rejects a different signing key, destination, request ID, audience
or expired assertion. The target explicitly consumes the assertion ID
in a replay store and rejects a second use. Decryption alone does not
consume OneTimeUse. The file exchange pins the target key directly.

[`TestOpenSAMLMappingHTTPS`](../tests/interop/saml_mapping_http_test.go)
runs `authority.Client.Map` against a loopback HTTPS service in a separate
OpenSAML 5.2.3 JVM. Go selects the SOAP endpoint and verification key from
locally trusted IdP metadata. For each authorized request the service reads
a local SP descriptor, verifies its signature with a separate publisher pin
and checks its entity ID, validity and SAML 2.0 SP role. The test policy
requires one explicit encryption key. The first descriptor key belongs to
the requester and is marked for signing. Only the target can decrypt either
the NameID or the signed limited-use assertion with the tested keys.

The service rejects a wrong requester key, repeated request ID, untrusted
metadata signer, expired descriptor, wrong entity and signing-only keys.
Go rejects a response signed by a key outside its IdP metadata. A request
to map into the requester's namespace receives a signed Requester status
with subordinate InvalidNameIDPolicy. Go exposes no identifier for that
failure. This exercises custom test policy and local metadata provisioning.
Production IdP policy, remote metadata refresh and rollover remain untested.

Deployed-server tests cover Shibboleth AttributeQuery, OpenAM AuthnQuery,
AssertionIDRequest and Mapping, and Google GSA AuthzDecisionQuery.

The unmodified OpenAM 16.1.4 WAR sends EncryptedID before Status. The default
verifier rejects this order. A client dedicated to that peer can set
`authority.Client.OpenAMMappingOrder` to select `protocol.VerifyOpenAMMappingResponse`.
It verifies the original signed SOAP payload and accepts only that order,
encrypted output and Success. There is no fallback. The standard schema still
rejects this representation. The corrected test WAR exercises the standard
path. The deployments use separate requester and target keys. OpenAM encrypts
to the requester, so deployments requiring target-only disclosure cannot
use that behavior. Both deployments also place InvalidNameIDPolicy at the
top level, which is rejected. `TestNameIDMapping` checks target-only encryption
and a signed Requester status with the subordinate InvalidNameIDPolicy.

GSA returns HTTP 400 with Destination. Without Destination its unsigned
XML fails signature verification. The separate `TestOpenSAMLHoKECPReturn`
PDP endpoint checks a signed request with Destination over HTTPS and returns
two signed Permit assertions in a signed response to `authority.Client.Query`.
This endpoint uses test policy in a separate JVM running OpenSAML 5.2.3.
See [SAML interoperability tests](testing.md#saml-interoperability) for setup.

## Independent HTTP URI retrieval

The portable `TestSAMLAssertionURIJava` test starts the Go URI handler over
loopback TLS. A JDK client reads the AssertionIDRequestService location from
metadata and uses the test server's certificate as its only trust anchor.
It checks malformed queries, forbidden and missing IDs, MIME and cache headers,
and retrieves identical bytes twice before JSR 105 verifies the assertion.
Metadata rejects a pre-existing endpoint query. The handler accepts one ID
field and rejects additional separators. Applications remain responsible for
peer authentication, authorization, proxy configuration and preserving the
ID-to-assertion association across restarts.

## Confirming an assertion presenter

After verifying the authority assertion, call
`VerifiedAuthorityAssertion.ConfirmSubject` when a presentation profile
requires holder-of-key or sender-vouches confirmation. Set the current time
and any expected recipient, request ID, client address and attester from the
trusted exchange. The check applies both the assertion lifetime and the
selected confirmation's narrower restrictions.

For `protocol.HolderOfKey`, provide the actual authenticated presenter key
from an independently verified proof of possession bound to the exchange.
Each KeyInfo identifies a single key. A KeyValue, X509Data or a local
`NamedKeys` mapping can identify the key. Remote retrieval is disabled.
For `protocol.SenderVouches`, the `Vouch` callback must authenticate the
sender and authorize it to vouch for the exact assertion in this exchange.
The portable test uses a separate JDK presenter signature over the assertion
bytes to exercise that boundary. Production deployments also need a fresh
channel or challenge and replay controls. The authority helper grants no
session, and Web SSO and ECP continue to enforce their own confirmation rules.
