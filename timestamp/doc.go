// Package timestamp creates and verifies RFC 3161 timestamp requests, responses
// and CMS tokens with RFC 5816 certificate binding. It also provides an
// application-backed TSA and a timestamp HTTP POST handler.
//
// # Request, issue and inspect
//
// [CreateRequest] binds data to a message imprint and generates a nonce unless
// the caller explicitly supplies or omits it. Keep the [Request] for response
// checking. [IssueResponse] signs caller-supplied policy, serial number and
// time assertions.
//
// [NewTSA] configures a dedicated signing credential, trusted clock, durable
// serial allocator and allowed policies. [TSA.Respond] issues DER replies and
// protocol rejections, and [TSA.ServeHTTP] implements the HTTP query/reply
// media types. The application supplies time assurance, key custody,
// uniqueness across service deployments and the HTTP server configuration.
//
// [ReadFileMessage] checks one DER query or reply. [EncodeMailMessage] and
// [DecodeMailMessage] handle individual MIME parts. [ReadSocketFrame] and
// [SocketFrame.NextPoll] handle framed exchanges on caller-owned connections.
// The application schedules polling and enforces deadlines.
//
// [ParseRequest], [ParseResponse] and [InspectToken] expose unverified
// structure. Parsing or reading a token's claimed GenTime does not establish
// trusted time.
//
// # Verify evidence
//
// [NewVerifier] requires explicit roots, permitted TSA policies and a
// revocation policy or an explicit unchecked-revocation opt-in.
// [Verifier.VerifyResponse] checks the response against its original request.
// [Verifier.VerifyToken] requires an expected imprint and any required
// nonce/policy binding. Successful [Result] values contain authenticated token
// information and the TSA trust result. [Result.Assertion] separately retains an
// opaque [VerifiedAssertion] binding the token digest, imprint and asserted time;
// [Result.Evidence] exposes the authenticated PKI records used by its trust check.
// Neither accessor upgrades unchecked revocation or proves historical validity.
// Trusted verification enforces additional ESS certificate identifiers on the
// selected path. Config.RequireESSPolicies also checks signed ESS policy lists.
// Signature-only authentication rejects unevaluated path restrictions.
//
// Timestamp-kind observations in pki.Evidence.Sources must match exact token
// bytes, or exact original response bytes for response verification.
// [VerifiedAssertion.Sources] retains their acquisition metadata separately from
// authenticated time and trust. Unmatched observations fail; source URIs and
// retrieval times never supply TSA authority, freshness or historical proof.
//
// PKIX and freshness checks use the explicit verification time, never silently
// the token's claimed GenTime. The TSA certificate must meet this profile's
// critical, timeStamping-only EKU requirement. This is current-time evidence
// validation, not general historical AdES or archive recovery.
//
// # Transport boundary
//
// [Verifier.Fetch] invokes an application-owned client [Transport], bounds and
// closes its response stream, then verifies it against the request. The
// transport and its reader must honor context cancellation during blocked I/O.
//
// # Input and storage
//
// [ImprintReader] and [CreateRequestReader] hash arbitrary-length messages with
// bounded working storage and explicit cancellation. [WriteResponse] issues
// directly to a writer; [IssueResponse] collects that output.
// [ParseTokenReader] creates an immutable [Token]. Its [Token.UnverifiedInfo]
// supports choosing an imprint hash; [Verifier.Verify] must authenticate the
// token before those claims are accepted. [Result.Token] returns the same
// immutable model and [Token.WriterTo] emits its DER without copying it.
// DER/certificate getters still return owned copies. [ParseResponseReader] and
// [Verifier.VerifyResponseReader] read definite-length DER into a bounded
// response buffer; response verification parses the CMS token once into
// separate owned storage. The temporary response buffer and parsed token can
// coexist; this is not constant-memory token parsing. [Verifier.Fetch] uses
// this path and closes its transport response.
package timestamp
