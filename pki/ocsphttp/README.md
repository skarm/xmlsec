# Deploying lightweight OCSP

## TLS status requests

[RFC 9919 §7.3](https://www.rfc-editor.org/rfc/rfc9919.html#section-7.3)
recommends TLS status requests on both sides. These opt-in callbacks use Go's
TLS status request extension. They enforce a local policy requiring a fresh
GOOD assertion for the leaf. An ordinary TLS client without this policy can
still connect without requesting or checking a staple.

```go
// keyPair and issuerDER identify one server and its trusted direct issuer.
// The application populates this cache before accepting connections.
var cached atomic.Pointer[pki.OCSPResult]
policy := ocsphttp.StaplePolicy{}
server := &tls.Config{
    GetCertificate: policy.GetCertificate(keyPair, issuerDER, func() []byte {
        return cached.Load().DER() // a nil result yields nil DER
    }),
}
client := &tls.Config{
    ServerName:       "server.example",
    RootCAs:          roots,
    VerifyConnection: policy.VerifyConnection,
}
```

Use a dedicated server configuration with an empty Certificates list.
Publish the authenticated result of a nonce-free, single-target RFC 9919
Client.Fetch through cached.Store. Refresh outside the handshake. Publish
revoked and unknown results immediately so an old GOOD assertion cannot
continue to be served. Clear the cache to stop serving on a refresh failure.
The callback reads the cache on each full handshake and verifies the signed
status against the leaf and its issuer before returning a certificate copy.

Keep normal TLS verification enabled. The client uses the first verified
chain and rejects missing status, unverified chains, incorrect CertID,
unauthorized signers, bad signatures, invalid times, revoked and unknown
assertions. It never contacts AIA. VerifyConnection checks the cached response
again on resumption. Disable session tickets on the server if each connection
must obtain the current server cache entry. The callbacks cover the leaf only.
Supply delegated responder CRLs or a stricter maximum age through Options
when needed. Keep both clocks synchronized and leave ClockSkew at zero
for strict expiry. Go FIPS mode prevents issuance with the required SHA-1
byKey identifier.

## Responder admission and monitoring

[RFC 9919 §8.4](https://www.rfc-editor.org/rfc/rfc9919.html#section-8.4)
recommends flood mitigation and gives per-IP throttling as an example.
Install the returned handler on the OCSP route. These sample budgets are
deployment choices. Size them for expected traffic and signer capacity.

```go
handler, err := ocsphttp.LimitResponder(responder, ocsphttp.RequestLimits{
    Window: time.Second, MaxRequests: 500, MaxPerIP: 20, MaxConcurrent: 32,
})
if err != nil {
    return err
}
```

Each wrapper shares one fixed window across GET and POST. Boundary bursts
can reach twice a window's budget. Each admitted request consumes one slot
even on parsing or signing failure. At most MaxRequests peer addresses are
tracked per window. In-flight work carries across window boundaries. Export
handler.Stats() as cumulative admission, rate rejection (429), saturation
(503) and invalid peer (400) counters plus the InFlight gauge. A restart
resets counters. No address or certificate identifiers appear in the snapshot.

The peer is the socket RemoteAddr. Behind a reverse proxy, enforce client
limits at the trusted edge as requests can share a proxy address. Forwarding
headers have no effect. Coordinate fleet-wide budgets separately and set
listener header, read, write and idle timeouts and connection limits.
Metering grants no authorization. Protect private routes separately (§8.6).

## Operational review

Under [§§7.1–7.2](https://www.rfc-editor.org/rfc/rfc9919.html#section-7.1)
refresh authoritative responder records before max-age and schedule client
refresh at max-age with enough time left before nextUpdate for retries.
HTTP metadata only guides caching (§8.5). The responder follows §6 and
the §7.2 example for Last-Modified (producedAt). Table 1 also mentions
thisUpdate, which can differ. The signed times control status acceptance.
The [RFC Editor errata registry](https://www.rfc-editor.org/errata.json)
contained no RFC 9919 records when checked on 2026-12-26.
