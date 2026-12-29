# SAML protocol integration

The library implements the SAML 2.0 (15 March 2005) Web SSO, Single Logout,
Name Identifier Management and Artifact Resolution profiles, with the applicable
[Approved Errata 05](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.html).
These APIs provide protocol processing; applications provide user authentication,
account linking, HTTP routing, trusted metadata and authoritative session storage.

## Web SSO and ECP

`sp.BeginOptions.Binding` selects Redirect, POST, Artifact or PAOS. The response
binding defaults to POST; `ResponseBinding` can select Artifact. PAOS initiation
selects a PAOS ACS and a SOAP IdP SSO endpoint. Solicited responses require
browser/session binding on every transport. RelayState is opaque binding data.

### Common-domain discovery

The optional [Profiles 4.3](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf#page=31)
helpers operate on a common-domain HTTPS handler supplied by the deployment.
`binding.DiscoveryProfile` identifies this profile under E32. For E63,
use the same session-cookie policy across providers. A cookie records past
provider choices and says nothing about an active login.
After login, call `binding.WriteDiscoveryCookie` with the configured DNS
domain (without the leading period) and the authenticated provider's entity
ID. Choose a domain controlled by the deployment, never a public suffix or a
value supplied by a browser. The helper adds a Secure, HttpOnly session cookie
with path `/` and a leading period on the Domain field. A cookie exceeding
4096 bytes fails before a header is added.

`binding.ReadDiscoveryCookie` returns the identifiers in presentation order.
The most recently appended provider is last. These are untrusted hints.
Match the choice against your configured trusted partners. Never use a cookie
value as a redirect URL, a metadata location or proof of a user's identity.

### IdP-initiated Web SSO

Configure the exact partners in `idp.Config.UnsolicitedSPs` and
`sp.Config.UnsolicitedIDPs`. After authenticating the subject, the IdP calls
`IssueUnsolicited` and sends the signed response to the metadata-selected default
ACS across POST and Artifact unless an explicit `Binding` or `ACSIndex` narrows
the selection. `Issued.Binding()` gives the binding selected for delivery.
For Artifact, resolve the response in an authenticated single-use
exchange before passing it to `ConsumeUnsolicitedArtifact`. Strict FIPS mode
requires the issuer and resolver to agree on an opaque artifact `SourceID`.

The SP calls `ConsumeUnsolicitedPOST` or `ConsumeUnsolicitedArtifact` with the
issuer and receiving ACS from trusted local routing. A signature must cover the
bearer assertion. By default both the assertion and envelope require signatures.
`AllowUnsignedAssertion` accepts a signed envelope alone where the SP metadata
permits it. `AllowUnsignedResponse` accepts a signed assertion in an unsigned
envelope. Its Destination can be omitted because the signed bearer Recipient
must match the local ACS. The envelope's issuer is optional when the assertion
is in plaintext.
The Response and all bearer confirmations omit
`InResponseTo`. The SP atomically consumes the assertion ID and any authenticated
response ID. A separate `Authorize` callback can enforce browser or account policy
and inspect opaque RelayState before consumption. Establish the application
session and choose a local destination only after consumption succeeds.

### Multiple assertions at login

The SP accepts a single assertion by default. Set
`sp.Config.AllowMultipleAssertions` to accept a signed response containing
up to eight plaintext login assertions for one subject and session.
The SP selects the first assertion unless `SelectAssertion` returns a
different zero-based index. It supplies copies in signed order to this
callback and reserves all IDs in one replay transaction. Only the selected
assertion supplies claims. Wait for the consume operation to succeed before
creating an application session. The [selection rules](saml-core-review.md#multiple-bearer-assertions-e26)
also apply to unsolicited login.

### Basic attributes in Web SSO

Set `protocol.Attribute.NameFormat` to `protocol.AttributeBasic` for the
[Basic Attribute Profile, section 8.1](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf#page=50).
The profile identifier `protocol.BasicAttributeProfile` differs from the wire
name format. Names follow XML Name syntax, including colons, and compare
case-sensitively. Changing FriendlyName does not create a distinct attribute.

This tightens handling of the Basic format. Previously accepted untyped Basic
values now fail verification. Issuance defaults to `xsi:type="xs:string"`.
Set `ValueType` to an XML Schema 1.0 local type name such as `decimal`,
`integer`, `boolean`, `date` or `base64Binary` to choose another standalone
type under [E51](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.html).
Verification checks the expanded type and lexical constraints after the type's
whitespace normalization. `Values` retains the XML character data. QName,
NOTATION, entity and document identity types require additional context
and are rejected.

### UUID and DCE PAC attributes in Web SSO

For the [UUID and DCE profiles, sections 8.3 and 8.4](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf#page=53),
use `protocol.AttributeURI` as NameFormat. UUID names compare without regard
to ASCII case. A value beginning with `urn:uuid:` must use the hyphenated
8-4-4-4-12 hexadecimal form. The UUID profile requires `xs:anyURI` for these
values. [E70](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.html)
selects RFC 4122 URN comparison. For other values a UUID-named attribute
can carry text with an optional standalone `ValueType`, or complete structured
`AttributeValue` elements in `XMLValues`. Consumers must opt into structured
values with `AllowUUIDXML`. The two representations cannot be mixed. Each
structured value must contain child elements and fit the value byte limit.
Validate extension semantics before use, including namespace bindings in
QName text that a peer's exclusive canonicalization may omit.

The five DCE attribute names are `protocol.DCERealm`, `DCEPrincipal`,
`DCEPrimaryGroup`, `DCEGroups` and `DCEForeignGroups`. Supply UUID URNs in
`Values`. If present, `Attribute.DCE` supplies one qualifier per value, with
a separate label and optional realm. The first three attributes take one
value each. Local realm hints must agree with the subject's cell. Each foreign
group must identify its own cell. Issuance declares `dce:DCEValueType`.
Verification accepts an omitted type or its correct expanded name.

### Directory and XACML attributes

[Erratum E53](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.html)
deprecates the original X.500 profile. The Web SSO API follows
[X.500/LDAP CS 01](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-attribute-x500.html).
Use `protocol.AttributeURI` with an OID URN and select `LDAPType` using the
directory schema. `protocol.LDAPString` preserves UTF-8 text. For
`protocol.LDAPBinary` supply base64 of the value octets without the ASN.1
wrapper. The namespace-qualified Encoding belongs on Attribute and is rejected
on AttributeValue. Bind a configured attribute OID to `LDAPRule.Type` and the directory's
`Equal` function. `LDAPRule.Encode` accepts unwrapped LDAP value octets and
`LDAPRule.Match` checks the OID, decodes the wire form and invokes that
matching rule. Missing matching rules fail. The E39 and E48 examples
predate E53. Both the local and JDK schema tests reject the superseded
value-level Encoding on typed values.

For [XACML attributes, section 8.5](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf#page=59),
set `XACMLDataType` to an XML Schema datatype URI. Supported local names
are string, boolean, integer, double, time, date, dateTime, anyURI, hexBinary
and base64Binary. [XACML 2.0 Appendix A.2](https://docs.oasis-open.org/xacml/2.0/access_control-xacml-2.0-core-spec-os.pdf#page=105)
also defines the non-schema types `XACMLX500Name`, `XACMLRFC822Name`,
`XACMLDayTimeDuration`, `XACMLYearMonthDuration`, `XACMLIP` and
`XACMLDNS`. These values carry their DataType on the attribute and omit
`xsi:type`. Address masks use full IP addresses, with brackets around each
IPv6 address. Ports are checked as ordered 16-bit ranges. The SAML layer
checks the lexical form. The application
maps the value to its policy engine. `EffectiveXACMLDataType()` supplies the
string default when the application chooses XACML mapping and DataType was
absent. A combined LDAP and XACML attribute must use a consistent type.

### Proxying through an IdP

The proxy uses the same entity identifier for its IdP and SP roles. Configure
`idp.Config.ProxyIDPs` for authorized upstream IdPs, `idp.Config.AllowScoping`
where a directly authenticating IdP accepts scoped requests, and
`sp.Config.AllowProxyRestriction` where signed assertion restrictions are expected.

Call `proxy.Begin` with an authenticated downstream request and the selected
upstream IdP. Keep the returned flow in application-owned browser state. The
upstream request preserves ForceAuthn, IsPassive and the authentication context
requirements, decrements ProxyCount, preserves the advisory IDPList and adds
the requester to the RequesterID chain. If the original count is absent the
new request allows zero further hops. A zero original count prohibits proxying.
`GetComplete` and endpoint hints never select a transport or trigger retrieval.
When direct authentication is unavailable and `proxy.Begin` reports
`idp.ErrProxyCountExceeded`, use `IdentityProvider.Reject` with status `protocol.Responder`
and optional subcode `idp.ProxyCountExceeded`.

Accept the upstream result through the flow's `AcceptPOST` or `AcceptArtifact`.
Use the authenticated assertion to map the local subject, attributes and session,
then call `Issue` on the verified flow to sign and consume the original request.
The new assertion carries the authentication-authority chain and is limited by
the upstream expiry, proxy count and allowed audiences. The upstream and
downstream exchanges each use their own replay protection.

### Custom BaseID in Web SSO

Register each supported concrete `xsi:type` with `protocol.NewBaseIDPolicy`,
and set `BaseIDs` in the IdP and SP configurations. A registered validator
receives the selected immutable element and checks the contents against the
application's schema or rules. The IdP supplies that element as
`idp.Authentication.BaseID`. The SP reads it with
`VerifiedAssertion.BaseID()` after authentication. Signing must bind the
prefix used by `xsi:type`. Inclusive canonicalization or an explicit inclusive
prefix list where applicable preserves that binding. `EncryptNameID` can
protect the custom subject in the existing EncryptedID profile. A request
for an exact NameID format still requires that format. Authority requests,
NameID Mapping, and Single Logout continue to use NameID.

### Bearer ECP

For ECP, advertise HTTP support with `ecp.Advertise`, check negotiation with
`ecp.Negotiated`, and return `Outbound.PAOS` with `ecp.WriteChallenge`.
`ecp.ParseChallenge` retains the original SP-controlled consumer URL and relay
header. `Exchange.ToIDP` removes ECP/PAOS headers before forwarding the SAML body
to a separately trusted IdP endpoint. The IdP uses `AcceptSOAP`, authenticates the
user, calls `Issue` or `Reject`, and returns `Issued.ECP`.

`Exchange.Finish` compares the IdP consumer URL with the retained SP URL and
restores relay/correlation headers. On mismatch it returns only a SOAP fault.
`Exchange.Deliver` posts that result, including a routing fault, to the original
SP endpoint; it never follows redirects. The SP consumes the returned envelope
with `ConsumePAOS`. Direct HTTP request decoding is available through
`ecp.ReadResponse`; parsing alone does not verify the assertion or browser state.

ECP support is the original bearer profile in
[SAML Profiles 4.2](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf),
including errata E20/E21/E22/E35/E54. The later
[ECP 2.0 CS01 (2013)](https://docs.oasis-open.org/security/saml/Post2.0/saml-ecp/v2.0/cs01/saml-ecp-v2.0-cs01.html)
supersedes that profile and has additional implementation requirements for
holder-of-key, channel bindings and authentication mechanisms. Those requirements
are distinguished from the original profile. Channel binding and X.509 HoK with
TLS client authentication or whole-SOAP XML proof are implemented as described
below. The scope of §2.3.11's no-Transforms wording remains unresolved; see
[holder-of-key processing](#ecp-2013-holder-of-key). Unknown mandatory extension
headers fail rather than silently downgrading the exchange.
Identity provider discovery and interactive login remain application concerns.

For the CS01 channel-binding option, a client uses `AdvertiseChannelBindings`;
the SP checks `NegotiatedChannelBindings` before supplying `BeginOptions.ChannelBindings`.
Obtain `tls-server-end-point` with `ServerCertificateBinding` using the actual
server certificate of the authenticated client/SP connection (RFC 5929 4.1).
Do not fetch a certificate on a different connection or trust one supplied in XML.
Algorithms without a single defined certificate-signature hash are rejected.
`TLSExporterBinding` additionally implements RFC 9266 for a completed TLS 1.3
connection; that connection must be closed after the authentication instance.

The client calls `ParseChallengeWithBindings` with independently obtained
transport data. The SP data is inside the signed request; the client data is in
the forwarded SOAP header. `AcceptSOAP` compares them. A channel mismatch returns
both an authenticated `Request` and an error: use `Reject` to send a signed SAML
failure, never `Issue`. A successful issue includes matching signed assertion
Advice and a SOAP signal. `Finish` produces a fault if the IdP omits its signal;
`ConsumePAOS` also requires the signed Advice against the original pending state.
The ECP removes processed channel headers before the return hop.

### ECP 2013 holder of key

Metadata endpoints advertise HoK with `Binding: metadata.HoKSSO` and the actual
SOAP/PAOS transport in `ProtocolBinding`. `Endpoint.SupportedChannelBindings`
publishes the `cb:supportsChannelBindings` list. Nil omits the attribute; an empty
non-nil slice publishes an empty list. `Role.HoKACS` selects only explicitly
advertised HoK endpoints. SP/IdP orchestration uses their actual transport and
prefers HoK advertisements for an explicit HoK request; bearer requests cannot
select HoK-only endpoints. Ordinary PAOS/SOAP endpoints remain usable with explicit
HoK negotiation for peers that omit the SHOULD-level advertisement. Advertisement
does not prove key possession or establish a secure channel.

The client advertises `AdvertiseHoK`; the SP checks `HoKNegotiated` and supplies
`BeginOptions.HolderOfKey`. Pending state retains that requirement, preventing a
bearer downgrade. `ParseHoKChallenge` selects the client's exact certificate and
the actual SP channel data, if requested. If both bearer and HoK are offered,
`ParseChallenge` may select the explicit bearer alternative. A HoK-only challenge
cannot be processed by a bearer-only client.

For TLS proof, the client submits `Exchange.ToIDP` over a mutually authenticated
TLS connection. The IdP calls `ecp.VerifyTLSRequest` on the original server request
and passes the resulting opaque proof to `idp.AcceptECP`. For XML proof, the client
chooses one of two separate XML APIs:

- Declared W3C transform: `Exchange.ToIDPEnvelopedXML` and
  `ecp.VerifyEnvelopedXML`; for the return hop use `FinishEnvelopedXML`.
- Explicit CS01 compatibility: `Exchange.ToIDPCS01CompatXML` and
  `ecp.VerifyCS01CompatXML`; for the return hop use `FinishCS01CompatXML`.

The low-level methods are `proof.SignEnvelopedXML` / `VerifyEnvelopedXML` and
`proof.SignCS01CompatXML` / `VerifyCS01CompatXML`. Each verifier accepts only its
named format; neither auto-detects or retries the other. TLS proof needs neither
XML API.

[ECP CS01 §2.3.11](https://docs.oasis-open.org/security/saml/Post2.0/saml-ecp/v2.0/cs01/saml-ecp-v2.0-cs01.html)
requires an empty-URI Reference and excludes the proof Signature from coverage,
but its no-Transforms wording does not clearly distinguish direct SignedInfo
children from nested Reference/Transforms. Ordinary W3C XMLDSig requires a
declared transform for self-exclusion. The compatibility API applies that
exclusion outside W3C reference processing; generic xmlsec1 and JDK verification
reject its Reference digest. The declared-transform API follows W3C XMLDSig;
its full CS01 status remains unresolved. See the [selected standards](standards.md)
and [independent tests](testing.md#saml-interoperability).

For a generic XMLDSig peer, agree on the declared
[enveloped-signature transform](https://www.w3.org/TR/xmldsig-core1/#sec-EnvelopedSignature)
before the exchange. A Reference without transforms covers the proof itself
under ordinary empty-URI processing. `TestECPProofJava` checks that the
compatibility signature value validates while its intact Reference fails.
A separate JSR 105 check then removes exactly the proof Signature from the
DOM and verifies the same Reference with the nested SAML signature still
present. This identifies the processing difference without changing the
library's verification policy or inferring a standards ruling.

The [OASIS ECP 2.0 profile](https://docs.oasis-open.org/security/saml/Post2.0/saml-ecp/v2.0/saml-ecp-v2.0.pdf)
repeats the restriction in §2.3.11. The tests below establish how the two
processing rules behave. The standards interpretation remains open.

`TestOpenSAMLHoKECPReturn` runs an HTTPS test IdP built with OpenSAML 5.2.3.
Two endpoints require different proof formats. Both check the SP signature,
issuer, destination, ACS and registered presenter. The compatibility endpoint
uses custom JSR 105 processing that removes only the outer proof after
checking its SignatureValue. The nested AuthnRequest signature remains in
the digest input. This is a test policy, with no claim of stock OpenSAML
support for the projection. Each endpoint rejects the other format. Go
checks both return formats, session binding and replay.

The [JDK proof producer](../tests/interop/testdata/ECPProofOracle.java)
also generates both return formats over OpenSAML responses. In
`jdk-cs01-compat` the JDK signs both the request to the HTTPS test IdP and
the return to the Go SP. Go checks the request against both proof formats.
The IdP accepts the compatibility proof once and rejects the repeated
request with HTTP 403. On each hop the JDK obtains the digest from an enveloped signature,
removes that outer signature and supplies the same digest to JSR 105
when signing a new SignedInfo without Reference transforms. Go accepts
the resulting proof only through the compatibility verifier. The test
also checks the presenter key, browser binding and replay. This custom
producer demonstrates the chosen projection without resolving the
standards interpretation.

**Testing a configured HTTPS IdP**

Use an authorized test account with a stable NameID. Register the SP entity
ID, ACS and signing certificate with the IdP and associate the presenter
certificate with that account. The IdP must accept signed SOAP AuthnRequests
with XML proof and issue a signed Response with a signed HoK assertion.
This test uses no HTTP login, client TLS certificate or channel bindings.

Save a private JSON file outside the repository. Use absolute paths to PEM
files. Each signing certificate is a single explicit pin, checked for time
and signing usage. The three roles require distinct keys. The two private
keys must match their respective certificates. Only `Roots` supplies HTTPS
trust anchors. Keep private keys readable only by the test operator.

```json
{
  "Issuer": "https://idp.example.org/entity",
  "Audience": "https://sp.example.org/entity",
  "ACS": "https://sp.example.org/acs",
  "Endpoint": "https://idp.example.org/ecp",
  "Proof": "enveloped",
  "NameID": "alice",
  "Roots": "/private/test/https-ca.pem",
  "IDPCert": "/private/test/idp.pem",
  "SPCert": "/private/test/sp.pem",
  "SPKey": "/private/test/sp-key.pem",
  "PresenterCert": "/private/test/client.pem",
  "PresenterKey": "/private/test/client-key.pem"
}
```

```sh
go test -count=1 -tags interop ./tests/interop -run '^TestOpenSAMLHoKECPReturn$' -v \
  -args -hok-peer=/private/test/peer.json
```

The explicit flag replaces the local Java fixture for this test. Only
`Endpoint` receives an HTTPS POST. Redirects are disabled. The SP challenge
and ACS processing run in memory. A successful `configured-peer` subtest
requires a matching NameID and presenter certificate, a valid signed
response bound to this request and recipient, and rejection of a different
session and replay. Use `cs01-compat` only by prior agreement. The test
never retries with a different format. Without the flag, the OpenSAML
suite uses loopback only and additionally tests a changed ACS and a
modified assertion under a fresh presenter signature. The loopback run
does not establish interoperability with a deployed IdP.

The IdP's `AcceptECP` receives independently derived channel bindings and checks every
supplied client/IdP binding. These headers omit the SOAP actor; client/SP channel
headers use the next actor. `ServerCertificateBinding` supports the required
`tls-server-end-point` form on both channels. With XML proof, supplying and
verifying this binding is recommended by CS01 2.3.5.1.

`Request.HolderOfKeyCertificate` identifies the proven certificate. Before issuing
an assertion, the application must independently associate that key with the
authenticated principal and set `Authentication.HolderOfKeyCertificate` to the
associated certificate. Possession, a certificate DN, and successful XML parsing
do not establish that association. HTTP Basic can be implemented with standard
`Request.BasicAuth` and `Request.SetBasicAuth`; TLS, cookie storage and account
authentication remain in the application's HTTP configuration. The real mTLS
integration test demonstrates Basic authentication plus explicit key association.
PKIX validation is optional in this profile and is not silently required or
granted by these proof APIs.

`Issued.ECP` includes HoK confirmation data identical to the assertion producer's
data, including when the assertion is encrypted. Use `ecp.WriteIDPResponse` for
the SOAP HTTP response. The client checks that header in `Finish`, then presents
the same key to the SP using either TLS client authentication or the selected
`FinishEnvelopedXML` / `FinishCS01CompatXML` method.
The SP verifies the corresponding transport/XML proof and calls `ConsumeECP`.
SAML signatures, conditions, audience, recipient, request/session correlation and
replay remain mandatory. Certificates are matched byte for byte; a reissued
certificate with the same public key is insufficient for this matching form.
Proofs are bound to immutable SOAP snapshots and cannot be applied to another
document with the same XML ID. Never construct synthetic TLS state from a proxy
header. Optional non-X.509 keys and SKI/DN/issuer-serial confirmation forms are
not selected by these APIs.

## Metadata publication and retrieval

[OASIS Metadata §4.1](https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf#page=29)
uses the HTTPS entity ID as a publication URL. Serve a signed, matching
EntityDescriptor with `Verifier.WriteWellKnown`. Configure a
`metadata.WellKnownResolver` with that exact URL, pinned publisher keys in
`Verifier` and any permitted HTTPS redirect targets in `Redirects`. A lookup
performs a fresh GET and accepts up to five approved 301, 302 or 307 hops.
It checks server authentication, the metadata media type, the single root
signature and the entity ID. It does not discover URLs through DNS records.
Supply the retrieval time to `Lookup`. The earliest applicable validUntil,
cacheDuration or local lifetime bounds how long a result can be used.

For DNS-based provider discovery, `metadata.NAPTRResolver` takes a fixed
entity ID, an optional role, an allowlist of HTTPS locations and the same
publisher trust policy. Its `NAPTRSource` must query a trusted resolver,
validate DNSSEC per [RFC 4035](https://www.rfc-editor.org/rfc/rfc4035)
and enforce DNS TTLs. The library rejects unauthenticated answers. It does
not validate DNS signatures itself. Each lookup starts with a fresh RRset
and follows up to eight DNS names. PID2U supports signed entity and aggregate
metadata over HTTPS. Set `NAPTRResolver.NameID` to an email-form principal
for NID2U. DNS sees the domain only. The authorized publication URL can
include the local part, so review that disclosure before enabling NID2U.
The fetched signed metadata must still match the configured provider ID.
`ServiceLocation` can select an explicit service such as `si:foo:endpoint`,
or locate a UDDI WSDL document. Only approved HTTPS URLs are returned.
Applications handle WSDL and SOAP separately. Applications enabling both
discovery mechanisms should try DNS first and keep authentication failures
distinct from absence.

For the optional `TestNAPTRDNSSEC` interop test, set
`SAML_DNSJAVA_CLASSPATH` to a Java classpath containing dnsjava 3.6.3 and
slf4j-api 2.0.13. The test serves signed DNSKEY and NAPTR answers over local
UDP, pins an ephemeral test-zone trust anchor and requires the independent
validator to reject tampered and expired RRsets. No public DNS is queried.

For indexed endpoints, the first explicit true default wins in document
order, including when several endpoints are marked true. If none are true,
the first unspecified endpoint wins, followed by the first endpoint.
`Role.TLSKeys()` returns candidate keys marked for signing or unrestricted
use. `Role.MatchesTLSKey` compares a TLS peer leaf with these pins after a
handshake. Applications configure transport trust separately.

For the [Metadata Interoperability Profile](https://docs.oasis-open.org/security/saml/Post2.0/sstc-metadata-iop-os.html),
provide one `metadata.KeyDescriptor` for each current role key. Supply
`KeyValue`, one DER certificate in `CertificateDER`, or both. The two
representations must identify the same public key. KeyName is a hint.
Certificates in trusted metadata carry public keys. Certificate lifetimes
and revocation status do not change these role pins.

For planned rotation, publish both keys before switching and remove the old
one after the overlap. For compromise, remove the affected key immediately
from every role, rebuild and sign the replacement under the trusted publisher
key and replace the published document. `WellKnownResolver.Lookup` retrieves
the current document each time. Replacing a publication does not invalidate
previously returned snapshots. Operators must discard stale copies and handle
any emergency distributor or publisher trust changes.

### Automatic refresh and peer certificate rollover

Use `metadata.NewRefreshingResolver` for one periodically refreshed peer.
For example, configure an SP with a trusted local snapshot and a remote
IdP whose entity ID differs from its publication URL.

```go
peers, err := metadata.NewRefreshingResolver(metadata.RefreshConfig{
    Source: metadata.WellKnownResolver{EntityID: idpID, Verifier: publisher},
    URL: "https://federation.example.org/idp.xml",
    Fallback: localSnapshot,
    Interval: 5 * time.Minute,
    Timeout: 15 * time.Second,
})
if err != nil {
    return err
}
if err := peers.Refresh(ctx); err != nil {
    return err
}
spConfig.Metadata = peers
```

Run `peers.Run(ctx)` in a supervised goroutine with the service lifetime.
It fetches immediately and retries until cancellation. The interval is
shortened to half the remaining lifetime of the earliest entity, role or
affiliation, with a one-second minimum. Set the interval and timeout to
leave room for retries. Use `LastError` to monitor retrieval failures.
The optional initial `Refresh` above makes startup wait for a valid result.
Later calls serialize with the loop and can trigger an immediate rollover.
Stopping the loop leaves the last result available until its normal expiry.

The resolver requires a signed EntityDescriptor with explicit `validUntil`.
Omit `URL` to retrieve the configured HTTPS entity ID. Retrieval uses the
same TLS, redirect, publisher key and size checks as `WellKnownResolver`.
Only other entity IDs reach `Fallback`. Failed attempts retain the previous
result without extending its expiry. Before first success and after expiry,
lookups for the configured peer return `metadata.ErrExpired`. Check role
validity with `Entity.Role` at the operation time.

Every successful refresh replaces the entire descriptor for new lookups.
Publish the old and new role certificates together, confirm distribution,
switch the signing key, then remove the retired certificate after in-flight
messages have drained. Applications manage local private keys and publisher
pins separately. An already returned role remains an immutable snapshot.
A signature cannot distinguish two still-valid versions by recency. The
trusted publication endpoint must serve the current version. For emergency
removal, confirm the replacement on each instance or stop using that peer.

### Several peers and coordinated publication changes

`metadata.NewRefreshSet(configs, fallback, parallel)` combines one to 4,096
distinct peer configurations. Leave each individual fallback empty.
Install the set as the resolver and supervise its `Run(ctx)`. Each peer
keeps an independent polling schedule and expiry. The parallel limit also
applies to manual `Refresh(ctx, id)` calls. Time spent waiting for a slot
counts against that peer's timeout. Monitor `LastError(id)` per peer. A
failed peer never falls through to the shared fallback.

For versioned publications, leave `Source.Verifier` nil and configure
`RefreshConfig.Publication` to return a trusted verifier and a
`PublicationVersion` for the expected entity ID. Use a separate authenticated
configuration source that persists the latest version across restarts.
Start generations at one and increase the generation for every change
of bytes or verifier policy. Pin SHA-256 of the entire decoded HTTP body,
including whitespace. All instances must share the same immutable mapping
of generation to digest and publisher trust. Never obtain these pins from
the descriptor being checked.

The resolver reads this policy before download and again after signature
verification. A generation change during retrieval requires another attempt.
A lower generation or conflicting digest is rejected even after a failed
download of the newer publication. The last successful snapshot stays
usable until expiry. An emergency withdrawal requires stopping use of
the old snapshot if refresh fails.

During overlap, keep the target publication stable. Call
`metadata.RefreshReplicas(ctx, entityID, version, spView, idpView)` with
the distinct local sets. Switch signers only after all have refreshed and
reported the exact expected live version. A partial failure leaves successful
updates installed. Retry after correcting the failing instance.

### Persistent publisher policy and remote refresh

On Linux and macOS, set `RefreshConfig.Store` instead of `Publication`
or `Source.Verifier`. Give each replica and the controller a separate
`metadata.PublicationStore` per entity. Use a stable 0700 local directory,
opened with `os.OpenRoot`, on a filesystem supporting advisory locks,
atomic rename and directory sync. Provision each empty store once with
`Initialize(ctx, entityID, version, publicKeys)` from trusted inputs.
Only PKIX public keys are persisted. Configure the same immutable verifier
options locally. Protect storage from deletion, tampering and rollback.
Checksums detect accidental damage. On restart use `Read` and refresh
again before serving. A missing or corrupt policy blocks refresh.

Use `Advance(ctx, entityID, expected, next, publicKeys)` on the controller
to replace the expected version with a higher generation. For each
replica, call `RefreshSet.ServePublication` on a dedicated TLS 1.3
listener requiring verified client certificates. Pin the controller leaf
certificate by SHA-256. It is authorized to replace all publisher keys
for this entity. Give each replica its own certificate and pin its leaf
in `PublicationReplica`. Keep clocks synchronized and the target stable.
Use `store.Publish(ctx, entityID, next, timeout, replicas...)` to contact
each replica in order within one deadline. Each stores the policy before
fetching and verifying signed metadata. Acknowledgments bind the request
and expire with the earliest role or descriptor. Retry the same policy
after any failure. A successful call confirms readiness at that point.
It cannot guarantee continuing availability or an atomic fleet switch.
Keep private keys local and switch them separately.

### Automating one approved rollover

Configure `metadata.Rollover` with the controller store, entity ID,
exact version, distinct pinned replicas, an attempt timeout and a retry
interval of at least one second. Call `Run` with a deadline. Delivery
failures trigger retries of the same version. A superseding publication
stops the job. The controller checks the publication again and holds
its store lock while calling `Activate` once per successful delivery run.
Use independent local metadata stores for the providers. Do not access
the controller store from `Activate`. The callback must honor the earlier
of the attempt deadline and replica expiration.

In the callback, use the approved local key for that exact version with
`RotateSigningKey` or `RotateDecryptionKeys`. Reconcile any activation
error before starting a new run. Serialize transitions per entity and
persist the activated key identity externally for restart. The
[rollover test](../saml/metadata/rollover_test.go) exercises a lost
route, a real IdP signer change, an activation failure and refresh from
the saved publication in another process.

### Switching the local IdP signer

Set `idp.Config.AllowSigningKeyRotation` when constructing the IdP.
After the overlap publication has reached the local resolver and the SPs,
call `provider.RotateSigningKey(ctx, newSigner, newCertificateDER, at)`.
It checks the key against the certificate and the current IdP signing
pins. The new key must use the same public key family. The configured
signature policy, accepted requests and replay store stay in place.
A failed switch leaves the current signer unchanged. Simultaneous changes
based on the same initial signer cannot both commit.

The application owns both signers. Keep the previous one available until
pending operations finish. An assertion and its response use the same
signer even if rotation occurs between signatures. Each issuance checks
the active key against trusted role metadata. The IdP never reads private
keys from metadata. Rotate separately on each instance and manage any
keys used by separate session, artifact or authority services independently.

### SP and Authority signing keys

Enable `sp.Config.AllowSigningKeyRotation` and call
`ServiceProvider.RotateSigningKey(ctx, signer, certificateDER, at)` after
publishing the new SP signing key. Keep the old key available for pending
requests. A prepared POST retains its original signature. A later Begin
uses the current snapshot for the whole request. For SOAP responses,
see [Authority rotation](saml-authority.md). Local switching preserves the
configured key family.

### Decryption key rollover

For SP, IdP or Authority, set `AllowDecryptionKeyRotation` with a nonempty
decryption policy. Publish both RSA keys for encryption and wait for
refresh. Call `RotateDecryptionKeys(ctx, providers, at)` with the complete
ordered list, first new and old, then new alone after outstanding messages
expire. Keep providers usable for in-flight operations. Set the attempt
limit to accommodate overlap when configuring the service. Replacement
preserves the original algorithms and attempt limit. Keys withdrawn from
the active metadata are filtered at use time. See [Authority rotation](saml-authority.md)
for independent assertion signing.

## Descriptive metadata and requested attributes

[OASIS Metadata sections 2.3.2 and 2.4.4](https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf#page=12)
are exposed through `Entity.Details()`, `Role.Details()`, and
`Entity.AdditionalLocations()`. The returned slices are independent copies.
Use `metadata.LocalizedText` with a language tag for names and URLs. Supply
contact email addresses as mailto URIs and at least one child field for each
published contact. The parser tolerates an empty contact under E82.
`AdditionalMetadataLocation.Matches` only checks the namespace of an
independently obtained document. The library never follows these locations.

Set `RoleDescriptor.AttributeServices` on an SP to publish localized service
names and requested attributes. `Role.AttributeService(nil)` selects the first
explicit true default, then the first unspecified service, then the first
service. Pass an index for exact selection. An omitted NameFormat means
unspecified. Use `RequestedAttribute.Values` for plain strings or `XMLValues`
for an ordered sequence of immutable SAML AttributeValue elements. The
parser returns the entire sequence in XMLValues if any value is structured.
`Extensions` carries foreign attributes by expanded name. The IdP must
separately authorize each release, including attributes marked required.

An IdP or attribute authority can publish `RoleDescriptor.AttributeProfiles`
and `AdvertisedAttributes`. These declarations describe possible attributes.
Treat XML values and extensions as opaque until their profile, schema and
namespace context have been validated. Exclusive canonicalization alone does
not bind prefixes used only in QName values.

Use `EntityDescriptor.Affiliation` in place of provider roles for an
affiliation. Read current membership with `Entity.Affiliation(at)` and
`Affiliation.Contains`. The owner is a member only if explicitly listed.
Shared keys belong to the affiliation and grant no authority to member roles.

## Browser HTTP delivery

After `IdentityProvider.Issue` or `IdentityProvider.Reject`, send the
signed form with `Issued.WritePOSTResponse`. An authenticated refusal
ends the pending browser exchange. On first receipt the SP returns
`*protocol.StatusError` and atomically records the request and response IDs.
A second delivery returns `replay.ErrReplay`. A malformed signature or a
different browser secret cannot consume that request.

Use `binding.WriteRedirect` to sign a message and return a 303 redirect.
For HTTP POST, sign the XML as required by the profile before passing it to
`binding.WritePOSTResponse`. Both check the message kind and Destination
against a trusted HTTPS endpoint and reject conflicting SAML parameters.
A protocol refusal travels as a SAML status using the same HTTP response
as a successful exchange. Both helpers prevent caching. Treat RelayState
as opaque correlation data and check it against stored request state.

## Artifact and SOAP

For browser delivery use `binding.WriteArtifactRedirect` (HTTP 303) or
`binding.WriteArtifactPOST` (HTTP 200). Both set Cache-Control and Pragma,
validate the target and reject pre-existing SAML binding fields. The lower-level
URL and HTML helpers leave HTTP headers to the application. Resolve the handle
with a trusted indexed endpoint, and check the nested message under its own
protocol and browser-correlation policy. RelayState is not signed by the
artifact resolution exchange.

The portable `TestArtifactResolutionJava` test uses a JDK HTTPS client and HTML
parser for both delivery methods. It generates signed SOAP requests and checks
the response and nested XML signatures, correlation, source mismatch and
single-use behavior with both issuer roles.

`artifact.Issuer` binds a random type 0x0004 artifact to the intended recipient,
endpoint index and an immutable message. `artifact.MemoryStore` implements atomic
single use, expiry and capacity bounds. A durable shared `artifact.Store` is
required across service instances. Its `Resolve` transaction commits consumption
only after the signed reply is ready; a signing failure preserves the message.
The default SourceID is the recommended SHA-1 entity-ID routing hash, not a
security signature. An explicitly agreed opaque SourceID can be configured on
both issuer and resolver. `Issuer.Limits` must match its request verifier's
freshness policy, including when a verified request is held before resolution.

Use `Outbound.IssueArtifact` or `Issued.IssueArtifact` for Web SSO. Deliver the
token with `binding.ArtifactURL` or `ArtifactForm`; decode GET/POST fields with
`DecodeArtifact`. `artifact.Resolver` uses a current trusted peer entity ID,
signing keys and indexed SOAP endpoints. Received XML or token bytes never supply
an endpoint to fetch. An unknown, expired, unauthorized or consumed artifact gets
a successful empty response. Resolution does not validate the nested protocol:
use `idp.AcceptArtifact`, `sp.ConsumeArtifact` or the relevant control verifier.

`binding.SOAPClient`, `ReadSOAPRequest` and `WriteSOAPResponse` implement SOAP 1.1
HTTP transport. SAML error statuses use HTTP 200; SOAP faults use HTTP 500.
Additional mandatory headers need explicit processing. SOAP parsing grants no
trust. Production endpoints require HTTPS unless an application explicitly opts
into HTTP for a trusted link; TLS configuration remains in its HTTP client/server.

Inclusive C14N signatures include ancestor namespaces. Sign control messages in
the final envelope using `protocol.SignSOAP`. For nested assertions or artifact
requests, set `protocol.Response.SOAPContext` or `AuthnRequest.SOAPContext` before
signing. High-level SP/IdP flows do this automatically. Arbitrarily wrapping an
already signed Inclusive C14N message can invalidate its signature.
Extracted payloads retain an immutable view of their original ancestors and the
full source ID domain. When inherited xml:* attributes cannot be flattened onto
a schema-constrained SAML root, isolated `XML` serialization returns an error;
serialize the original envelope or use `WrapSOAP` to preserve that context.

## Logout and managed identifiers

`session.Service` processes authenticated control requests, while `session.Store`
atomically manages sessions, current NameID bindings, pending exchanges and replay
markers. Each store belongs to one local entity. Register bindings only after
application-authenticated account linking. Add sessions after successful SSO,
retaining the complete `VerifiedAssertion.Identifier` and `SessionIndex`.
Authorization must consult the same authoritative session state. The in-memory
store is suitable for a single process; shared deployments need a durable adapter.
`session.Config` fixes the local entity and role, and `Store.Provider` prevents
accidental reuse for another provider. Persistent identifier qualifiers omitted
on the wire are resolved using that context. Pass the assertion's identifier to
`Session.NameID`; stale bindings are rejected, and management changes preserve
existing logout marks for the renamed identifier. `Service.Limits` must match
the incoming verifier's freshness policy.

For incoming messages, verify issuer, keys, endpoint, freshness and signature
through the typed protocol verifier. Redirect verifiers authenticate the original
query and return RelayState separately; echo it and correlate it with the
initiator's application state. Call `Service.Logout` or `Manage` with the current
trusted peer response endpoint. `Service.Endpoint` is the receiving local
endpoint; `ResponseEndpoint` handles a different metadata ResponseLocation.
SOAP requests may omit Destination; a present Destination is always checked.

Logout selects the complete NameID and supplied session indices; an authority
may omit indices to select all applicable sessions. Participant-initiated logout
requires at least one index. An IdP advertising SingleLogoutService must supply
SessionIndex during `Issue`; the SP rejects its omission. Incoming logout marks
also reject valid late-arriving assertions through NotOnOrAfter plus the configured
ClockSkew. `Service.Limits.ClockSkew` must cover the assertion verifier's clock
skew as well as the incoming control verifier's policy; custom Store adapters
must retain the logout block for this full interval. An authority
fans out under the matching AuthoritySession and reports PartialLogout if any
participant cannot be contacted or does not confirm success. `InitiateLogout`
starts the same process directly at the authority. Configure `Service.Notify`
using `BackChannel.Logout` or an application-managed front-channel exchange.

`BeginLogout` invalidates matching initiating local sessions and records pending
correlation and a logout block atomically. The block covers NotOnOrAfter plus
ClockSkew (or the two-hour replay lifetime if NotOnOrAfter is absent), independently
of receiving a response or expiring pending state. `Complete` accepts only the
exact verified response kind, peer and request ID, once. A name-management request from an SP changes
SPProvidedID; one from an IdP changes the primary NameID value. The format and
local account ID remain unchanged. `BeginManage` commits the initiating side's
rename only after a successful correlated response. Existing and replacement
identifiers can be encrypted and are decrypted only after authentication.
`NewPersistentNameID` generates an opaque pairwise identifier; persist it rather
than exposing a username in the persistent format. Persistent/transient values
are limited to 256 Unicode characters; transient values also follow NCName rules.

Terminate retires the identifier binding and preserves active sessions (errata
E8); it affects that identifier relationship, not other accounts or peers. Logout
must precede sending Terminate. Pending termination prevents a later logout for
the same binding. Sending Terminate immediately retires the initiating local
binding; a lost/error response or pending-state timeout does not restore it.
The reference store retains that retirement until the original relationship's
expiry and rejects new sessions or re-registration of the same identifier during
that period. Explicit account linking may register a different identifier.
Management of transient identifiers is rejected (E12). Unknown
or stale identifiers get Requester/UnknownPrincipal. Reply signatures are prepared
before incoming control state is committed, so signing failures leave it intact.
Custom Store adapters return Success, Success/PartialLogout,
Requester/UnknownPrincipal or Requester from Logout/Manage. Backend failures
return an error before committing; these four outcomes have prepared replies.

Stores bound capacity and lifetimes without evicting active entries. Defaults
include five-minute pending control exchanges, at most five-minute artifacts,
two-hour replay markers in Service and at most seven-day logout marks plus clock
skew. The configured acceptance window and durable-store retention must stay consistent.
The reference store retains one current identifier binding per local account/peer.
Queries, assertion retrieval and SOAP NameID Mapping use the separate
[authority APIs](saml-authority.md). Full role conformance remains outside the
selected SAML profiles.

### Requests missing a promised signature

When a configured SP advertises `AuthnRequestsSigned`, apply
[erratum E7](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.html)
by passing an unsigned POST form or original Redirect query to
`IdentityProvider.RejectUnsigned` after authentication fails. Deliver the
returned signed `RequestDenied` through the selected POST or Artifact binding.
The handler requires the expected SP, actual IdP endpoint and transport.
A present but invalid signature, an unregistered ACS or an inconsistent issuer
does not qualify for this path. Rate-limit the refusal endpoint. RelayState and
the copied request ID remain untrusted. No authentication or issuance replay
entry is created.

For metadata that also describes non-SAML protocols, list the additional
URIs in `RoleDescriptor.AdditionalProtocols`. `Role.Protocols()` returns the
published list in order. Only roles that explicitly include the SAML 2.0
protocol are selected for SAML processing.
