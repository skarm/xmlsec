# SAML Core exchanges and schema checks

The [register](conformance.json) records individual SP and IdP contracts.
The selected implementation emits SAML 2.0 messages. A later minor
version, a different major version or a mixed-version assertion fails
closed. The caller must not reply to an unverified destination.
`protocol.VersionMismatch` is available for authenticated error reporting.

## Message semantics

- Set `sp.BeginOptions.Consent` and `idp.Authentication.Consent` independently.
  A verified request or signed response defaults an omitted statement to
  `ConsentUnspecified`. An unsigned envelope yields no authenticated value.
  `Consent.Obtained()` describes what the issuer asserts. The relying party
  makes its own authorization decision.
- `VerifiedAssertion.ResponseStatus` returns the signed envelope's status.
  Failure responses return `StatusError`. Treat message text and XML in
  `Detail` as remote diagnostics. Do not render them as HTML.
- The SP consumes every assertion ID, including those marked `OneTimeUse`.
  Low-level protocol verification performs no replay-store transaction.
  `Advice` can carry assertion references and extension elements. A reference
  never triggers retrieval. Applications supply channel bindings separately.
- `SubjectLocality` carries optional address and DNS observations. It does
  not satisfy a bearer address or TLS channel binding requirement.
  `AllowContextDeclaration` enables inline and referenced authentication
  context declarations. Expected classes still have to match. The application
  interprets the declaration and authorizes any retrieval.
- The [proxy comparison](../saml/proxy/testdata/ProxyExchange.java) reads
  four POST forms, verifies six signatures with fixture certificates and
  checks both request IDs, proxy counts, authority, audience and lifetime.
- Under [Approved Errata 05 E91](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.html),
  SAML signatures containing a direct XMLDSig Object are rejected for
  metadata and protocol messages even if ordinary XMLDSig verification passes.

## Identifier ownership and extension policy

Use `protocol.NewPersistentNameID` once for a pairwise association and
`protocol.NewTransientNameID` for fresh temporary identifiers. A request
for the transient format omits AllowCreate. A received boolean is checked
for valid syntax and ignored for that format. For other formats the IdP
must be told about creation of a stored association through CreatedNameID.
Applications remain responsible for identity verification, including
directory, Kerberos, Windows and mailbox semantics.

The session memory store reserves each persistent value for one principal
under the issuing provider. Neither expiry nor a change of SP alias frees a
reservation. An outbound replacement is reserved before sending, even if the
reply never arrives. Reservations count against a separate category bounded
by Capacity. Exhaustion rejects new values. The store is process-local.
Durable implementations must preserve these assignments across restarts
and replicate them atomically across writers.

`AllowedExtensions` on low-level request and response options accepts
only explicitly listed expanded names. The application-specific Web SSO
form has one text value per name, up to 4096 bytes each. A signed response
is required. ECP keeps its separate channel-binding parser. Do not interpret
extension strings as QNames or markup. An authorization query or statement
requires an explicit Action namespace under Approved Errata 05 E36.

An embedded signed assertion in Advice requires explicit `AdviceKeys` when
reading and `SigningKey.PreserveKeys` when re-signing with another issuer.
The signature check authenticates the nested bytes without making the
nested subject or statements part of the login. Encrypted advice stays
opaque. Exclusive canonicalization alone does not ensure a signature
survives moving a subtree, particularly with an inclusive prefix list.

## Offline schemas

Supply the original bytes by basename to `schema.Compile`. The
[compiler](../saml/schema/schema.go) checks the SHA-256 values returned by
`schema.Digests()` and resolves only the pinned imports. Use the three
OASIS files [assertion](https://docs.oasis-open.org/security/saml/v2.0/saml-schema-assertion-2.0.xsd),
[protocol](https://docs.oasis-open.org/security/saml/v2.0/saml-schema-protocol-2.0.xsd)
and [metadata](https://docs.oasis-open.org/security/saml/v2.0/saml-schema-metadata-2.0.xsd)
and the three W3C files [XMLDSig](https://www.w3.org/TR/2002/REC-xmldsig-core-20020212/xmldsig-core-schema.xsd),
[XML Encryption](https://www.w3.org/TR/2002/REC-xmlenc-core-20021210/xenc-schema.xsd)
and [xml.xsd](https://www.w3.org/2001/xml.xsd). Preserve their line endings.

Set `Schemas` on `metadata.Options`, `sp.Config` and `idp.Config` to opt in.
The low-level authentication request and response options also accept the
compiled set. Schema validation checks the wire XML before interpretation.
It cannot see plaintext inside ciphertext. The protocol enforces narrower
time, identifier and message policy independently. `Set.Validate` exposes
annotations for the original snapshot. Do not substitute an augmented
document during signature verification.

Run with a JDK and OpenSSL on PATH. The schema comparisons require the six
files and skip when SAML_SCHEMA_DIR is unset.

```sh
export SAML_SCHEMA_DIR=/path/to/pinned/files
go test -count=1 ./saml/... ./tests/integration/saml
go test -count=1 -tags interop ./saml/schema ./saml/proxy
go test -count=1 -tags interop ./tests/interop -run '^Test(WebCoreEnvelopes|SAMLSignatureProfileJDK|UnsolicitedSAMLNativeSignatures)$' -args -suite portable
```

## Role and profile boundaries

The SP and IdP implement the [OASIS profiles](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf)
with [Approved Errata 05](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.html).
The profile URIs, authors and contact details are those in the OASIS publication.
No replacement profile or private confirmation method is registered here.

For `urn:oasis:names:tc:SAML:2.0:profiles:SSO:browser`, one SP requests
authentication from an IdP through a browser. The browser sees the form and
redirect. The SP binds the relay to a browser and a one-time request, checks
the metadata ACS and rejects untrusted, expired or replayed assertions.
The IdP authenticates the user. The default bearer method binds recipient
and request, without proving possession of a client key. An explicitly
configured proxy adds another issuer and checks forwarding restrictions.
See [role configuration](saml.md) for metadata, error processing, channel
bindings and holder-of-key. Use verified HTTPS on each hop. Encrypt private
claims for the recipient before exposing them to a browser or intermediary.

The [attribute choices](saml.md#basic-attributes-in-web-sso) identify
name formats, comparison, value syntax and qualified attributes for the
published Basic, UUID, DCE, directory and XACML profiles. The application
selects a profile and checks its business semantics. A matching FriendlyName
or a valid schema type does not establish entitlement.

Under E28 the Assertion Query/Request family includes authentication,
attribute and authorization decision queries and retrieval by assertion ID.
Metadata describes roles. HTTP URI is a binding. Under E29 a full IdP may
optionally offer both retrieval by ID and URI delivery through the
[authority service](saml-authority.md). Configuring a login endpoint
never publishes an assertion store. No Lite role is implied.

## Requested identity and failures

Use `NewEmailNameID`, `NewWindowsNameID`, `NewKerberosNameID` or
`NewX509NameID` in the protocol package for the supported account forms.
An SP can set `AuthnRequest.Subject` and `SubjectEncryption` with
`EncryptNameID` and the trusted IdP recipient key. The IdP must opt into
`AllowSubject` and configure `SubjectDecryption` for ciphertext. It checks
the signature before using the private key. The subject constrains the
authenticated account. It cannot authenticate that account by itself.

An unavailable requested class now yields a signed Responder refusal
with NoAuthnContext. An unmatched subject yields a signed refusal without
an assertion. Both consume the request. An application receiving an
`Issued` value must deliver the response even when it conveys a refusal.
With a separate presenter, require an exact `ExpectedAttester` in the
response options and validate the chosen confirmation method independently.

`schema.CompileWithExtension` permits one trusted application schema outside
the reserved namespaces. Only the pinned imports are available. Validating
a derived BaseID or subject query type does not enable its use for login.

## Transport and legacy algorithms

The standard HTTP transport must check the endpoint host and server
certificate. SOAP, URI and ECP clients reject an explicit mismatch or
disabled certificate verification before sending. A custom transport,
including a custom TLS dialer, must enforce equivalent checks itself.
Use a certificate and trust roots appropriate to the deployment.
The provider of a published service also controls its listener and TLS policy.

[Conformance section 4](https://docs.oasis-open.org/security/saml/v2.0/saml-conformance-2.0-os.pdf#page=12)
distinguishes mandatory algorithms from recommended DSA-SHA1. The low-level
protocol accepts a directly trusted DSA key under explicit legacy verification
policy. The library does not issue DSA signatures. The native comparison
uses seven encryption target combinations for each of seven algorithm
configurations, including six legacy choices. CBC and RSA-v1.5 require
authentication of the ciphertext before any recipient key operation.
E50 permits additional algorithms. It does not remove the historical
transport requirements. Modern TLS tests do not establish SSL 3.0, TLS 1.0,
legacy FIPS suites or RSA key exchange with 3DES.

## Multiple bearer assertions (E26)

`protocol.VerifyResponseSet` accepts up to eight complete plaintext
login assertions in one signed solicited response. Each is evaluated in
the original XML context with its own signature, identity, audience, session,
recipient, timing and conditions. An unsigned child requires explicit
permission and an authenticated envelope. Aggregate attribute limits still
apply. Every assertion must carry the same NameID value, effective format,
qualifiers and SPProvidedID. A mismatch fails the entire operation. The API
does not infer equivalence across aliases, infer a session or consume replay IDs. A caller
must authorize its selection and atomically reserve all IDs before login.
The SP accepts one assertion by default. With `sp.Config.AllowMultipleAssertions`,
both solicited and unsolicited login require an explicit common SessionIndex,
session end, authentication time, context class, declaration reference, ordered
authenticating authorities, confirmation method, attester and HoK certificate
to agree across the set. Inline declarations are rejected in sets. Only the
SessionIndex must be present among optional fields. The SP returns the first
assertion in signed order unless `SelectAssertion` chooses another index from
copies of the verified set. No attributes are merged. The unsolicited
`Authorize` callback sees only the selection. Rejection or an invalid index
consumes nothing. The replay transaction reserves every assertion ID and
the response and applicable request IDs through the longest acceptance window.
A single encrypted assertion follows the usual decryption policy in either mode.

## Binding transport comparison

The [in-memory comparison](../saml/binding/transport_matrix_test.go) checks
both SOAP and URI against the non-FIPS TLS branch of SAML Conformance
§§3.5 and 5. It uses no sockets or real account data. The test covers
no transport authentication, preemptive Basic on a plain pipe and over TLS,
server certificates, mutual certificates and a modern TLS control.
Only this test selects TLS 1.0 and RSA with 3DES. The
[JDK observer](../saml/binding/testdata/TransportMatrix.java) reads
the initial HTTP request and ServerHello from each recorded exchange.
It verifies the method, request target, presence or absence of the initial
authorization field, protocol version and negotiated cipher. Both
endpoints use Go TLS.
SSL 3.0 and legacy FIPS implementations are outside the selected transport.
This test does not enable these choices for applications. Keep production
credentials on authenticated modern HTTPS.
