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

## Managed server refresh

For one server identity, the application can delegate cache management to
`StapleRefresher`. Provide a trusted endpoint and an HTTP client whose
transport honors request cancellation. The refresher ignores certificate
AIA and uses the same bounded HTTP exchange, signer restrictions and batch
verification as `Client.Fetch`.

```go
source, err := ocsphttp.NewClient(ocsphttp.ClientConfig{
    Endpoint: "https://ocsp.example/status", HTTPClient: httpClient,
    Profile: pki.OCSPRFC9919, Timeout: 10 * time.Second,
})
if err != nil {
    return err
}
refresh, err := ocsphttp.NewStapleRefresher(
    source, keyPair, issuerDER, ocsphttp.StaplePolicy{}, 5*time.Minute,
)
if err != nil {
    return err
}
server := &tls.Config{
    GetCertificate: refresh.GetCertificate, SessionTicketsDisabled: true,
}
ctx, stop := context.WithCancel(parent)
done := make(chan error, 1)
go func() { done <- refresh.Run(ctx) }()
defer func() {
    stop()
    <-done
}()
// Use server while this scope is active.
```

Call Run once. It starts immediately and waits the full interval (at least
one second) after each attempt, including failures. Each attempt makes one
HTTP exchange with `Cache-Control: no-cache`, bypassing the client's local
cache. No handshake starts a fetch. Choose the interval according to the
responder's publication schedule and max-age, leaving time for request
latency and retries before nextUpdate and any stricter MaxAge deadline.
The timer does not adapt to response headers or signed times. If the
interval is too long, handshakes can fail between updates.

Monitor `LastError()` for refresh failures. It initially returns
`pki.ErrUnavailable`. During a fetch the previous assertion remains subject
to verification at every handshake. The refresher requires zero ClockSkew
and stops serving at nextUpdate, including equality. An explicit MaxAge
is measured from thisUpdate, with equality allowed. The refresher checks
both limits at publication and again after handshake verification. A failed refresh,
a detected wall clock rollback, revoked or unknown status, or shutdown
clears the staple. A new successful refresh is required to resume service.
The signed thisUpdate and producedAt times cannot move backwards. After a
negative assertion both must advance before GOOD can be served again.
These bounds are local to the refresher and do not survive restart.
Cancellation stops the loop and Run returns the context error.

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

`LimitResponder` creates a private budget. To share the same peer counts,
total requests and in-flight limit across routes or signing keys in one
process, create one `budget, err := ocsphttp.NewRequestBudget(limits)`.
Call `budget.Limit(responder)` for each responder and check each error
before registering the handlers. Every handler reports the same aggregate
`budget.Stats()`. Export that snapshot once.

Each budget shares one fixed window across GET and POST. Boundary bursts
can reach twice a window's budget. Each admitted request consumes one slot
even on parsing or signing failure. At most MaxRequests peer addresses are
tracked per window. In-flight work carries across window boundaries. Export
handler.Stats() as cumulative admission, rate rejection (429), saturation
(503) and invalid peer (400) counters plus the InFlight gauge. A restart
resets in-memory counters. No address or certificate identifiers appear in the snapshot.

The peer is the socket RemoteAddr. Behind a reverse proxy, enforce client
limits at the trusted edge as requests can share a proxy address. Forwarding
headers have no effect. Set
listener header, read, write and idle timeouts and connection limits.
Metering grants no authorization. Protect private routes separately (§8.6).

### Sharing a budget across processes

Use a single process to own the budget and a separate, private listener.
For example, bind a Unix socket in a directory accessible only to the
trusted service account. All workers must reach the same owner.

```go
// In the coordinator, after constructing budget with NewRequestBudget.
// ln accepts trusted workers only. Bound concurrent connections at ln.
for {
    conn, err := ln.Accept()
    if err != nil {
        return err
    }
    go budget.ServeAdmission(conn, 15*time.Second)
}
```

```go
// In each worker, register only handler on the public OCSP route.
dial := func(ctx context.Context) (net.Conn, error) {
    return new(net.Dialer).DialContext(ctx, "unix", "/run/ocsp/admission.sock")
}
handler, err := ocsphttp.LimitWithBroker(responder, dial, 10*time.Second)
if err != nil {
    return err
}
```

The application authenticates both ends. Across hosts, use a dedicated
mutually authenticated, encrypted stream with authorized worker identities.
The protocol trusts workers to report their peers honestly. Keep the
destination fixed in trusted configuration. Each call opens a fresh stream
and sends the normalized socket IP. No forwarding header, URL, certificate,
request body or HTTP context value is passed to the dialer or coordinator.
Invalid addresses return 400 locally, outside the owner's Stats.

The owner charges the shared window once upon admission. It holds a
concurrency slot through the response write. Workers confirm the reservation
before committing headers. Rate exhaustion returns 429. Saturation, dial
failure, lost confirmation and timeout return 503 with no local fallback.
An interruption after HTTP headers are sent cannot retract the response.
The owner frees the slot on completion, disconnect or deadline, retaining
the window charge even if a worker crashes. A disconnect cancels outstanding
lookups. Set HTTP read and write deadlines and bound signing and status
lookup time within the worker timeout. Allow extra time at the owner.
Cancellation cannot forcibly interrupt blocking I/O or a signer.

Monitor the owner's Stats and limit connections separately on both
listeners, including pending admissions.
With `NewRequestBudget`, restarting the owner immediately resets counters
and reservations. Drain workers and allow the previous window to expire
before admitting traffic on a replacement. Independent owners each grant
a full budget.

### Requiring several budget owners

Use `LimitWithBrokers` with the same ordered list of `BrokerDial` functions
on every worker. Give each owner an independent budget and a stable identity.
For example, enforce both a site budget and a service-wide budget. Each
dial must authenticate its designated peer and open a fresh private stream.
`TestBrokerSetTLS` runs two owners over mutual TLS and replaces one while
the other retains the previous peer's charges.

The worker acquires all grants in order before lookup and checks every
confirmation before committing HTTP headers. One worker deadline covers
the whole sequence. Allow extra time at each broker. A later refusal
releases earlier slots on a clean exchange but consumes their rate charges.
A rate refusal returns 429. An unreachable owner or failed confirmation
returns 503. Requests cannot proceed on a quorum. To change membership,
drain workers and preserve all outstanding windows and reservations.
A surviving owner only enforces the limits and history it actually holds.

### Failover and live route changes

Use `NewBrokerPool` for alternative routes to a logical owner or for
independently budgeted shares. Keep `LimitWithBrokers` when every owner
must approve each request. The two policies have different semantics.

1. For a common fixed window, configure one row with several routes to
   the same budget. An active/standby pair must resume the same durable
   state under exclusive ownership. A fresh empty budget cannot stand
   in for an unavailable owner.
2. To survive loss of a whole owner with reduced capacity, use
   `PartitionRequestLimits(total, n)`. Provision owner i with only share i
   and put its authenticated routes in row i on every worker. Choose n
   no greater than the smallest positive limit. All shares together have
   the original concurrency capacity. Each owner starts and resets its
   own fixed window, so the pool does not enforce a single synchronized
   time boundary or a sliding window.
3. Set a per-route attempt timeout shorter than the overall worker
   timeout. Bound each worker by a longer owner reservation. The pool
   rotates the starting share. Connection failure before admission tries
   an alternate route. An explicit refusal ends that row. Another share
   may still have capacity. A lost reply can leave an unused charge.
   Once admitted, the worker never repeats the status lookup or signing
   on another owner. Loss of confirmation suppresses publication.
4. Call `pool.ReplaceRoutes(pool.Generation(), routes)` with a complete
   snapshot and check the returned error. The initial generation is one.
   A stale update fails. Empty rows temporarily disable their shares.
   Existing requests finish on the previous snapshot. Drain them before
   retiring endpoints. A disabled share keeps its history. Changes to
   the partition count or quotas require a coordinated drain and
   preservation of outstanding windows and reservations.

All owners throttling returns 429. If no owner grants and at least one
share is unavailable, parked or busy, the response is 503. The
[pool tests](broker_pool_test.go) cover mTLS, concurrent replacements,
per-route deadlines and draining in-flight work. The OpenSSL HTTP test
checks the same rate charge before and after a route replacement.

### Cold starts after a broker crash

For a single owner with bounded worker lifetimes, use this constructor
on **every** start, including the first. Stop the previous owner and ensure
it cannot resume before calling it. Start accepting connections only after
success. Keep workers on the broker path throughout the outage.

```go
const reservation = 15 * time.Second
budget, err := ocsphttp.NewColdStartBudget(ctx, limits, reservation)
if err != nil {
    return err
}
// Use budget.ServeAdmission(conn, reservation) in the accept loop.
```

The constructor waits for the longer of `limits.Window` and `reservation`.
Both intervals start after the last possible grant. Even if the old owner
failed just after filling a window, that window and any outstanding permits
have expired by the time the new budget becomes available. The cost is
the full delay on each attempt, even after long downtime. Cancellation
during the wait returns a context error and no budget. Retry from scratch.
There is no persisted state to restore or validate. Stats start at zero.
Leave `limits.Now` nil. The wait and subsequent windows use Go's monotonic
clock so wall clock adjustments cannot shorten them.

Keep the window at least as long as the previous window and the reservation
at least as long as all prior broker and worker timeouts. Do not shorten
these bounds during handover. The new owner closes streams with a longer
ServeAdmission timeout before admission. It cannot verify earlier settings,
worker deadlines or exclusive ownership. Keep worker timeouts shorter than
the broker timeout and bound all work, including response writes, within
the reservation. If a worker can outlive that bound, drain or stop it before
replacement to preserve MaxConcurrent. The wait cannot prevent overlapping
owners or terminate blocked workers.

### Persistent broker on one host

On Linux or macOS, designate one stable, private local directory for the
budget. Every candidate owner must use that directory. The broker can
coordinate remote workers through the same authenticated streams and
`LimitWithBroker` calls shown above. Workers need no filesystem access.

Provision the empty directory with mode 0700 under a trusted parent and
run initialization **once**, before accepting traffic.

```go
const reservation = 15 * time.Second
budget, err := ocsphttp.CreatePersistentBudget(dir, limits, reservation)
if err != nil {
    return err
}
return budget.Close()
```

On every service start use the following pattern. Leave `limits.Now` nil.
Pass exactly the original limits and maximum reservation.

```go
budget, err := ocsphttp.OpenPersistentBudget(dir, limits, reservation)
if err != nil {
    return err
}
for {
    conn, err := ln.Accept()
    if err != nil {
        return errors.Join(err, budget.Close())
    }
    go budget.ServeAdmission(conn, reservation)
}
```

The owner holds an exclusive, nonblocking directory lock until Close or
process exit. Close waits for active streams and persists a final snapshot.
ServeAdmission rejects timeouts above the configured maximum. Keep each
worker timeout shorter than its stream timeout. Require deadline-aware
connections and bound all work and HTTP writes as described above.
When a worker disconnects without completing the protocol, the broker
retains its slot through the stream deadline. After an owner crash, all
unresolved slots remain occupied for one maximum reservation from reopen.
Unaffected capacity remains available immediately.

The snapshot records cumulative counters, normalized peer IPs and counts,
remaining window time and outstanding slots. The owner measures elapsed
time with the monotonic clock. Downtime and time since the last durable
checkpoint are conservatively excluded after a crash. Repeated restarts
can extend a window or quarantine. Stop the listener before Close and
monitor both `Stats()` and `Err()`. A storage failure stops new grants until
reopen. An interrupted decision can consume budget without reaching a worker.

Each decision (including rate rejection) and release serializes the whole
snapshot, syncs a private file, atomically replaces the previous snapshot
and syncs the directory before responding. Benchmark with real storage and
peak peer counts. Bound connections and traffic at the edge to limit disk
load. Use a filesystem that supports these operations and advisory flock.
Keep directory and snapshot (0600) owned by the service user. Protect them
from other writers, replacement, backup rollback and unauthorized access.
The checksum detects accidental corruption. It cannot authenticate a writer
or detect restoration of an older valid snapshot. Separate directories,
network filesystems and independent replicas cannot ensure exclusive ownership.

Missing, damaged or incompatible state prevents startup. Never initialize on
open failure or fall back to a private budget. For a planned policy change
or irrecoverable state loss, stop all owners, drain all workers and wait out
the entire previous window before provisioning a fresh directory.

### Recovering a budget after working volume loss

For a new persistent broker, `AnchoredBudgetStore` keeps an authoritative
checkpoint on a separately protected local volume. Use a unique nonzero
32-byte ID per logical budget and two stable private directories under
the same permission and filesystem rules as above. Every candidate owner
must lock the same anchor. Workers can connect from other hosts. The two
directories cannot be used as independent brokers.

Call `store.Create(limits, reservation)` once with both directories empty.
On every subsequent start call `store.Open(limits, reservation)`. Both
return a `*PersistentBudget` with the usual admission and close methods.
This is a distinct format. Drain an existing standalone budget and wait
out its window and reservations before changing formats.

The broker syncs the anchor before the working copy and confirms admission
only after both writes. A failed second write stops grants and may consume
a request and a slot. Reopening retains unfinished slots for a full
reservation. An older working copy is updated from the anchor. If the
working volume is lost or damaged, supply a fresh empty Working directory
and keep the same Anchor and ID. Check configuration and storage errors
before replacing a directory.

A missing, damaged or mismatched anchor blocks startup. A surviving mirror
can detect a decrease in cumulative counters. This check cannot detect all
rollbacks. Protect the anchor externally and never promote a mirror on its
own. Common loss requires the same drain and waiting procedure as above.

### Recovery after losing both budget volumes

For a new installation, provision three private directories on separate
local volumes. Call `AnchoredBudgetStore.CreateWitnessed` once with the
third directory as the witness. All candidate owners must use the same
protected witness, budget ID and policy. Each grant, release and refusal
is synced to the witness, anchor and working copy in that order. Failure
stops grants. The two-directory API cannot open this anchor.

On restart use `OpenWitnessed` with the original witness. Replace lost
anchor and working volumes with empty private directories. The owner
locks the witness first and restores counters, remaining window and
unfinished slots. Never promote a surviving secondary copy. Loss or
rollback of the authoritative witness still requires external recovery.
The [volume recovery test](anchored_test.go) checks that replacement
and later reconnection of stale copies preserve a peer's rate charge.

## Operational review

Under [§§7.1–7.2](https://www.rfc-editor.org/rfc/rfc9919.html#section-7.1)
refresh authoritative responder records before max-age and schedule client
refresh at max-age with enough time left before nextUpdate for retries.
HTTP metadata only guides caching (§8.5). The responder follows §6 and
the §7.2 example for Last-Modified (producedAt). Table 1 also mentions
thisUpdate, which can differ. The signed times control status acceptance.
The [RFC Editor errata registry](https://www.rfc-editor.org/errata.json)
contained no RFC 9919 records when checked on 2026-12-26.
