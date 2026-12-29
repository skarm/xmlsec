// Package metadata builds, authenticates and reads bounded SAML 2.0 provider and authority
// metadata. Its snapshots supply authorized keys, endpoints and role requirements
// to the protocol and orchestration packages.
//
// # Establish metadata trust
//
// [NewVerifier] snapshots explicitly trusted public keys; [Verifier.Verify]
// authenticates signed metadata at an explicit time. [Verifier.VerifyReader]
// and [ParseTrustedReader] construct their XML snapshots from readers without
// complete source-byte buffers; the parsed snapshots remain in memory.
// Certificate text is decoded directly into bounded DER without complete joined
// or whitespace-filtered Base64 copies. Mutable getters return independent DER.
// [ParseTrusted] is the separate
// entry point for bytes authenticated out of band, such as an operator-provisioned
// file. It does not verify embedded XML signatures and must not receive an
// unauthenticated network response.
//
// A [Snapshot] contains immutable [Entity] and [Role] values with effective
// expiration. Snapshot lookup checks the requested entity and time. [SelectACS]
// selects from already authorized assertion-consumer endpoints; selection alone
// does not establish trust. [Build] and [Sign] create metadata for publication
// without configuring a remote party to trust it.
//
// # Keys, freshness and resource access
//
// Metadata certificates carry authorization keys, not automatically trusted PKIX
// anchors. Certificate validity dates do not replace authenticated metadata trust
// and expiration rules. [Options] bounds parsing and supported metadata collections.
//
// [Resolver] supplies already-authenticated or explicitly trusted entities to SP/IdP
// flows. [WellKnownResolver] explicitly retrieves a single configured HTTPS
// entity URL with pinned XML signing keys and an allowlist for redirects.
// [RefreshingResolver] can poll a pinned signed publication and replace the
// peer's complete role and key set without rebuilding the local SP or IdP.
// [RefreshSet] schedules multiple publishers with a shared concurrency limit.
// [Publication] optionally binds the publisher verifier and exact document
// digest to a trusted generation. [RefreshReplicas] checks local readiness.
// Parsing a document alone never triggers remote resource retrieval.
// Artifact/SOAP, SLO, NameID and PAOS declarations are used by the
// corresponding protocol, artifact, session and ECP packages. Authentication,
// attribute and authorization authorities also publish query and assertion-ID/URI
// services used by saml/authority; parsing metadata
// alone does not start a protocol exchange.
// HoK endpoints retain the profile discriminator in [Endpoint.Binding] and the
// actual transport in [Endpoint.ProtocolBinding]. [Role.HoKACS] selects only
// explicit HoK advertisements. SupportedChannelBindings is the authenticated
// endpoint extension list, not evidence of a verified transport channel.
package metadata
