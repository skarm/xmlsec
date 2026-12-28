// Package idp orchestrates SAML Web Browser SSO response issuance for
// an identity provider. It validates requests using trusted SP metadata and issues
// signed responses from application-supplied authentication decisions.
//
// # Accept and issue
//
// [NewIdentityProvider] snapshots [Config] with metadata, signing and replay adapters.
// [IdentityProvider.AcceptPOST] and [IdentityProvider.AcceptRedirect] authenticate
// and validate a request for the endpoint at which the application received it.
// The resulting [Request] is bound to that IdentityProvider instance and cannot be
// substituted from an instance with another policy.
//
// After authenticating the user, supply [Authentication] to [IdentityProvider.Issue].
// The application must truthfully report the authentication instant, context and
// interaction conditions, including ForceAuthn and IsPassive requirements.
// Issue signs and self-verifies the response, then atomically consumes the request
// before returning [Issued] data for POST, Artifact or ECP delivery.
// AcceptSOAP handles bearer ECP requests; AcceptECP additionally requires HoK
// proof and checks supplied client/IdP channel bindings. HoK issuance requires
// an application-established association between the principal and proven
// certificate. AcceptArtifact validates resolved requests.
// Reject returns an authenticated error response. Publishing SingleLogoutService
// requires an application-assigned SessionIndex in Authentication.
// [IdentityProvider.IssueUnsolicited] selects an explicitly enabled SP for
// IdP-initiated bearer login over POST or Artifact. [IdentityProvider.PlanProxy]
// retains a downstream authenticated request for composition with saml/proxy.
//
// With AllowSigningKeyRotation, [IdentityProvider.RotateSigningKey] checks a
// new signer against local IdP metadata before switching future responses.
// The accepted requests and replay store stay with the same provider.
//
// # Application integration
//
// The package provides no passwords, MFA, user database, HTTP handlers, cookies or
// sessions. It relies on authenticated metadata and application-owned adapters.
// A multi-instance deployment needs shared atomic replay storage; callbacks must
// honor context. SLO and managed identifiers are composed with
// github.com/skarm/xmlsec/saml/session and application-owned sessions/bindings.
package idp
