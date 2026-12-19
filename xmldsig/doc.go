// Package xmldsig signs and verifies bounded XML Signature profiles over
// immutable XML snapshots. It separates cryptographic verification, application
// coverage and key trust; certificate and protocol validation belong to higher
// layers.
//
// Keep verification errors and detailed reports within the trusted application.
// An untrusted caller should receive the same generic failure for malformed XML,
// an invalid signature, failed references and rejected policy. A uniform response
// does not make the processing time of different failures identical.
//
// # Choose a signature profile
//
// [SignEnveloped] and [Verify] handle a single root-enveloped signature. The
// root needs an explicit application ID, and verification can constrain its
// expanded name with [VerifyOptions.ExpectedRoot].
//
// [SignDetached] and [VerifyDetached] authenticate external resources supplied
// by an application resolver. Verification requires the exact expected URI set
// and authenticates SignatureValue before reading those resources. Reference
// bytes flow directly into digest hashes; raw external resources are not
// retained. ReferenceResult.Digest and Size inspect authenticated processing
// metadata. ReferenceResult.WriteDigestInput explicitly replays transforms into
// a writer; external replay reopens the application resolver and rejects
// changed resources.
//
// [BuildTemplate], [SignTemplate] and [VerifySignature] support explicit
// signature selection, Object content, mixed references and multiple
// signatures. Manifest recursion is opt-in. Typed external ds:Manifest roots
// additionally require [ManifestPolicy.AllowExternal] and an explicit resource
// allowlist. Their original bytes share the aggregate resource limit; node scopes,
// cycles, depth and total references are bounded. Incoming digests authenticate
// a Manifest before its children are discovered. [ManifestPolicy.AllowTransformed]
// separately permits typed references whose approved transforms produce standalone
// Manifest XML. The final digest input is captured during the authenticated
// processing pass, then parsed into a separate bounded ID scope. It does not prove
// coverage of the original nodes. [ManifestResult.Transformed] distinguishes this
// scope, and scopes are keyed by retrieval URI plus exact output digest.
// [ManifestResult.ResourceURI]
// and diagnostic reports identify each external scope; a valid Manifest byte
// reference does not by itself validate that Manifest's contents.
// [ExternalReferences.BaseURI] explicitly enables relative URI and inherited
// xml:base resolution through permitted containers. The complete resolved URI
// must be allowlisted. A fragment is passed to the resolver unchanged; the
// adapter supplies its identified subresource as standalone octets. The library
// does not select an ID from a fetched external document. [ReferenceResult.URI]
// preserves signed spelling; [ReferenceResult.ResourceURI] identifies the
// resolver input used by verification and later digest-input replay.
// Preserving existing nonempty
// signatures while signing a template requires separate trusted keys in
// [TemplateSignOptions.Preserve].
//
// # Verify the data the application uses
//
// [Signatures] lists untrusted handles; selecting one does not authenticate it.
// Set [SignatureOptions.RequiredElements] or [SignatureOptions.ExpectedURIs] to
// express the application's requirements. To check the signature and references
// without such requirements, explicitly set [SignatureOptions.AllowUnspecifiedCoverage].
// Use coverage checks within their documented node, namespace and comment rules
// before consuming data from the verified snapshot.
//
// Successful result objects exist only after all required checks pass.
// [VerificationReport] is diagnostic, including when some checks succeeded
// before an error. A valid signature does not establish PKIX trust, SAML
// acceptance or trusted signing time. Embedded KeyInfo is ignored for key
// selection unless the caller explicitly uses [VerifySignatureWithKeyInfo] with
// a trust selector.
//
// # Algorithms and transforms
//
// [DefaultPolicy] permits RSA/ECDSA with SHA-2. [ModernPolicy] adds fixed
// RSA-PSS and [Ed25519]/[Ed25519ph]; [ParameterizedPolicy] enables generic PSS.
// Add [Ed25519ctx], [Ed448] or [Ed448ph] explicitly to the signature allowlist.
// Ed25519ctx requires matching application context bytes in [Policy.Ed25519Context]
// at both ends. These bytes are not taken from XML. Ed448 and Ed448ph use an empty
// context and accept CIRCL Ed448 keys. All three are disabled in Go FIPS mode.
// HMAC uses separate secret-based APIs and [HMACPolicy]; every secret holder
// can produce the same MAC. [LegacyVerificationPolicy] explicitly enables SHA-1
// reference digests and RSA-SHA1/DSA-SHA1 verification, with complete 1024/160
// DSA public parameters and fixed-width r || s signature values. SHA-1 reference
// generation is available under that policy. RSA-SHA1 signature generation also
// requires Policy.AllowLegacySigning; DSA-SHA1 generation remains unsupported.
// [LegacyHMACPolicy] separately opts into HMAC-SHA1 with the existing key/tag
// bounds. Both legacy policies are disabled in FIPS mode; defaults remain SHA-2.
// SHA-224, SHA-3 and [HMACRIPEMD160] require explicit algorithm lists.
// [DSASHA256] uses application-supplied 2048/256 or 3072/256 keys and a
// DER-returning signer. [ECDSASHA1] permits explicitly selected verification
// only. [Poly1305Key] consumes a fresh key for a single attempt. Its receiver
// must independently provision the corresponding one-time key.
// [CheckNFC] and [ParseSignatureProperties] inspect original XML without
// changing it. Offline grammar validation is in the xmldsig/schema package.
// Approved XPath/Filter2/XSLT transforms use
// github.com/skarm/xmlsec/transform. There is no implicit HTTP/file lookup or
// full XMLDSig conformance claim.
//
// # Message input and memory
//
// [SignMessageReader], [VerifyMessageReader], [ComputeHMACReader] and
// [VerifyHMACReader] consume input incrementally under the configured byte
// budget. Parameterized public-key variants end in WithParametersReader. Their
// byte-slice counterparts use the same core. RSA, ECDSA, Ed25519ph and HMAC
// retain digests. Ed25519ph uses SHA-512 and an empty context; it must be
// selected explicitly. Pure Ed25519, Ed25519ctx, Ed448 and Ed448ph need the
// complete bounded message for the signing/provider API. Ed448ph prehashes
// that message with SHAKE256 inside the provider. Byte-slice calls borrow the
// message; other readers collect it in memory.
// External signers receive a protected copy, while standard Ed25519 keys read
// the message directly. Ed25519 and Ed448 keys select their pure methods by default.
// XML operations retain complete source and result trees. Result accessors
// return independent copies of mutable data.
package xmldsig
