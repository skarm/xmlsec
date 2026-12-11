package ocsphttp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/pki"
)

const (
	defaultResponseLimit = 1 << 20
	defaultCacheEntries  = 32
	defaultCacheBytes    = 8 << 20
	defaultTimeout       = 10 * time.Second
	maximumCacheEntries  = 128
	maximumCacheBytes    = 64 << 20
	minimumTimeout       = time.Millisecond
	maximumTimeout       = 2 * time.Minute
)

// ClientConfig defines the application's exact endpoint and HTTP transport.
// The transport owns proxy, DNS/IP, TLS, credentials and response header
// limits. The client never follows redirects.
type ClientConfig struct {
	Endpoint   string
	HTTPClient *http.Client
	AllowHTTP  bool
	Profile    pki.OCSPProfile
	// ExpectedResponderCertificateDER optionally requires an exact signer
	// identity in addition to the normal responder authorization checks.
	ExpectedResponderCertificateDER []byte
	// MaxResponseBytes defaults to 1 MiB and cannot exceed 8 MiB.
	MaxResponseBytes int
	// MaxCacheEntries defaults to 32 and cannot exceed 128.
	MaxCacheEntries int
	// MaxCacheBytes defaults to 8 MiB and cannot exceed 64 MiB.
	MaxCacheBytes int
	// Timeout bounds a complete Fetch, including a stale retry. It defaults
	// to ten seconds and cannot exceed two minutes.
	Timeout time.Duration
	// Now supplies the local HTTP cache clock. Nil uses time.Now.
	Now func() time.Time
}

// Response contains authenticated per-target results and advisory HTTP metadata.
// Check each result's report for the asserted certificate status.
type Response struct {
	Results  []*pki.OCSPResult
	Metadata Metadata
	// Cached indicates that the client reused and reverified a local response.
	Cached bool
}

// Client makes bounded requests to one application-authorized endpoint. The
// zero value is invalid. Concurrent Fetch calls have independent HTTP and
// verification state. The supplied transport, jar and clock must support
// concurrent use.
type Client struct {
	httpClient http.Client
	endpoint   *url.URL
	profile    pki.OCSPProfile
	maxBytes   int
	timeout    time.Duration
	now        func() time.Time
	responder  []byte
	cache      responseCache
}

// NewClient copies the supplied HTTP client and configures a bounded cache.
func NewClient(c ClientConfig) (*Client, error) {
	endpoint, err := endpointURL(c.Endpoint)
	if err != nil {
		return nil, err
	}

	if endpoint.Scheme == "http" && !c.AllowHTTP {
		return nil, ErrEndpoint
	}

	if c.HTTPClient == nil || c.Profile != pki.OCSPRFC6960 && c.Profile != pki.OCSPRFC9919 {
		return nil, pki.ErrPolicy
	}

	responder := c.ExpectedResponderCertificateDER
	if len(responder) > maximumResponderCertificateBytes {
		return nil, pki.ErrLimit
	}

	if len(responder) != 0 {
		var err error

		responder = bytes.Clone(responder)

		_, err = x509.ParseCertificate(responder)
		if err != nil {
			return nil, errors.Join(pki.ErrCertificate, err)
		}
	}

	if c.MaxResponseBytes == 0 {
		c.MaxResponseBytes = defaultResponseLimit
	}

	if c.MaxCacheEntries == 0 {
		c.MaxCacheEntries = defaultCacheEntries
	}

	if c.MaxCacheBytes == 0 {
		c.MaxCacheBytes = defaultCacheBytes
	}

	if c.Timeout == 0 {
		c.Timeout = defaultTimeout
	}

	if c.MaxResponseBytes < 1 || c.MaxResponseBytes > maximumResponse || c.MaxCacheEntries < 1 ||
		c.MaxCacheEntries > maximumCacheEntries || c.MaxCacheBytes < 1 || c.MaxCacheBytes > maximumCacheBytes ||
		c.Timeout < minimumTimeout || c.Timeout > maximumTimeout {
		return nil, pki.ErrPolicy
	}

	client := *c.HTTPClient

	transport := client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}

	if nilcheck.IsNil(transport) || client.Jar != nil && nilcheck.IsNil(client.Jar) {
		return nil, pki.ErrPolicy
	}

	client.Transport = responseTransport{transport}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	if c.Now == nil {
		c.Now = time.Now
	}

	return &Client{
		httpClient: client, endpoint: endpoint, profile: c.Profile, maxBytes: c.MaxResponseBytes,
		timeout: c.Timeout, now: c.Now, responder: responder, cache: responseCache{
			entries: make(map[[sha256.Size]byte]*cacheRecord), maxEntries: c.MaxCacheEntries, maxBytes: c.MaxCacheBytes,
		},
	}, nil
}

// Fetch retrieves and authenticates a response against the precise request and
// caller-trusted issuer(s) at the supplied time. ClientConfig.Profile governs
// transport and verification. Fetch may reuse a still-fresh local response or
// retry one signed expired response with a proxy cache bypass.
func (c *Client) Fetch(ctx context.Context, msg *pki.OCSPRequestMessage, targets []pki.OCSPTarget, at time.Time, options pki.OCSPBatchVerifyOptions) (*Response, error) {
	if c == nil || c.endpoint == nil || ctx == nil || msg == nil || at.IsZero() || len(targets) == 0 {
		return nil, pki.ErrPolicy
	}

	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	plan, err := c.planFetch(ctx, msg, targets, at, options)
	if err != nil {
		return nil, err
	}

	cached, prior, bypass := c.verifyCached(ctx, plan)
	if cached != nil {
		return cached, nil
	}

	return c.fetch(ctx, plan, prior, bypass)
}

type fetchPlan struct {
	msg      *pki.OCSPRequestMessage
	der      []byte
	key      [sha256.Size]byte
	targets  []pki.OCSPTarget
	at       time.Time
	options  pki.OCSPBatchVerifyOptions
	maxBytes int
}

func (c *Client) planFetch(ctx context.Context, msg *pki.OCSPRequestMessage, targets []pki.OCSPTarget, at time.Time, options pki.OCSPBatchVerifyOptions) (fetchPlan, error) {
	if err := pki.ValidateOCSPClientRequestProfile(c.profile, msg); err != nil {
		return fetchPlan{}, err
	}

	nonce := msg.Nonce()
	if options.Profile != c.profile && options.Profile != pki.OCSPRFC6960 ||
		options.RequireNonce && len(nonce) == 0 || len(options.ExpectedNonce) != 0 && !bytes.Equal(options.ExpectedNonce, nonce) {
		return fetchPlan{}, pki.ErrPolicy
	}

	options.Profile = c.profile
	if options.MaxBytes == 0 {
		options.MaxBytes = c.maxBytes
	}

	if options.MaxBytes < 1 || options.MaxBytes > maximumResponse {
		return fetchPlan{}, pki.ErrPolicy
	}

	if len(c.responder) != 0 {
		if got := options.ExpectedResponderCertificateDER; len(got) != 0 && !bytes.Equal(got, c.responder) {
			return fetchPlan{}, pki.ErrPolicy
		}

		options.ExpectedResponderCertificateDER = c.responder
	}

	if err := pki.ValidateOCSPBatchVerifyOptions(options); err != nil {
		return fetchPlan{}, err
	}

	if err := pki.ValidateOCSPClientTargets(ctx, msg, targets); err != nil {
		return fetchPlan{}, err
	}

	raw := msg.DER()

	return fetchPlan{
		msg: msg, der: raw, key: sha256.Sum256(raw), targets: targets, at: at,
		options: options, maxBytes: min(c.maxBytes, options.MaxBytes),
	}, nil
}

func (p fetchPlan) verify(ctx context.Context, der []byte) ([]*pki.OCSPResult, error) {
	return pki.VerifyOCSPBatch(ctx, p.msg, der, p.targets, p.at, p.options)
}

func (c *Client) verifyCached(ctx context.Context, plan fetchPlan) (*Response, *cacheRecord, bool) {
	cached := c.cache.get(plan.key, c.now())
	if cached == nil || len(cached.der) > plan.maxBytes {
		return nil, cached, false
	}

	results, err := plan.verify(ctx, cached.der)
	if err == nil {
		return &Response{Results: results, Metadata: cached.metadata, Cached: true}, cached, false
	}

	// A narrower per-call verification policy does not evict cached data.
	if c.profile == pki.OCSPRFC9919 && errors.Is(err, pki.ErrOCSPExpired) {
		c.cache.remove(plan.key, cached)
		return nil, nil, true
	}

	return nil, cached, false
}

func (c *Client) fetch(ctx context.Context, plan fetchPlan, prior *cacheRecord, bypass bool) (*Response, error) {
	for {
		record, err := c.exchange(ctx, plan.der, plan.maxBytes, bypass)
		if err != nil {
			return nil, err
		}

		results, err := plan.verify(ctx, record.der)
		if !bypass && errors.Is(err, pki.ErrOCSPExpired) && c.profile == pki.OCSPRFC9919 {
			bypass = true
			continue
		}

		if err != nil {
			return nil, err
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}

		c.updateCache(plan, prior, record, results)

		return &Response{Results: results, Metadata: record.metadata}, nil
	}
}

func (c *Client) updateCache(plan fetchPlan, prior, record *cacheRecord, results []*pki.OCSPResult) {
	record.boundFreshness(results)

	if record.metadata.noReuse || !record.expires.After(record.received) || len(record.der) > c.cache.maxBytes {
		c.cache.remove(plan.key, prior)
		return
	}

	c.cache.put(plan.key, record)
}

func (c *Client) exchange(ctx context.Context, der []byte, maxBytes int, bypass bool) (*cacheRecord, error) {
	req, err := newRequest(ctx, c.endpoint, der, c.profile)
	if err != nil {
		return nil, err
	}

	if bypass {
		req.Header.Set(lexicon.HeaderCacheControl, lexicon.CacheDirectiveNoCache)
	}

	started := c.now()

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, errors.Join(ErrHTTP, err, ctx.Err())
	}

	if nilcheck.IsNil(resp.Body) {
		return nil, ErrHTTP
	}

	received := c.now()

	var raw []byte

	switch {
	case resp.StatusCode != http.StatusOK:
		err = fmt.Errorf("%w: status %d", ErrHTTP, resp.StatusCode)
	case !hasMediaType(resp.Header, ocspResponseMediaType) || resp.Uncompressed || !identityEncoding(resp.Header):
		err = fmt.Errorf("%w: invalid OCSP response media type or encoding", ErrHTTP)
	case resp.ContentLength > int64(maxBytes):
		err = pki.ErrLimit
	default:
		raw, err = io.ReadAll(&streamio.Reader{Context: ctx, Source: resp.Body, Limit: int64(maxBytes), LimitError: pki.ErrLimit})
		if err == nil && (len(raw) == 0 || resp.ContentLength >= 0 && int64(len(raw)) != resp.ContentLength) {
			err = fmt.Errorf("%w: invalid OCSP response length", ErrHTTP)
		}
	}

	if failure := errors.Join(err, resp.Body.Close(), ctx.Err()); failure != nil {
		return nil, errors.Join(ErrHTTP, failure)
	}

	return &cacheRecord{der: raw, metadata: responseMetadata(resp.Header), started: started, received: received}, nil
}

func identityEncoding(header http.Header) bool {
	values := header.Values(lexicon.HeaderContentEncoding)
	return len(values) == 0 || len(values) == 1 && strings.EqualFold(strings.TrimSpace(values[0]), lexicon.ContentCodingIdentity)
}

type responseTransport struct{ base http.RoundTripper }

func (t responseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if resp != nil && resp.Body != nil {
		if nilcheck.IsNil(resp.Body) {
			return nil, errors.Join(ErrHTTP, err)
		}

		if err != nil {
			return nil, errors.Join(err, resp.Body.Close())
		}
	}

	return resp, err
}

func (t responseTransport) CancelRequest(req *http.Request) {
	if legacy, ok := t.base.(interface{ CancelRequest(*http.Request) }); ok {
		legacy.CancelRequest(req)
	}
}

type responseCache struct {
	mu         sync.Mutex
	entries    map[[sha256.Size]byte]*cacheRecord
	bytes      int
	maxEntries int
	maxBytes   int
}

func (c *responseCache) get(key [sha256.Size]byte, now time.Time) *cacheRecord {
	c.mu.Lock()
	defer c.mu.Unlock()

	record := c.entries[key]
	if record != nil && (now.Before(record.received) || !now.Before(record.expires)) {
		delete(c.entries, key)
		c.bytes -= len(record.der)

		return nil
	}

	return record
}

func (c *responseCache) remove(key [sha256.Size]byte, record *cacheRecord) {
	if record == nil {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.entries[key] == record {
		delete(c.entries, key)
		c.bytes -= len(record.der)
	}
}

func (c *responseCache) put(key [sha256.Size]byte, record *cacheRecord) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if prior := c.entries[key]; prior != nil {
		// An older concurrent fetch cannot replace a newer cache entry.
		if prior.received.After(record.received) {
			return
		}

		delete(c.entries, key)
		c.bytes -= len(prior.der)
	}

	for len(c.entries) >= c.maxEntries || len(record.der) > c.maxBytes-c.bytes {
		var (
			oldest  [sha256.Size]byte
			expires time.Time
		)
		for candidate, stored := range c.entries {
			if expires.IsZero() || stored.expires.Before(expires) {
				oldest, expires = candidate, stored.expires
			}
		}

		c.bytes -= len(c.entries[oldest].der)
		delete(c.entries, oldest)
	}

	c.entries[key] = record
	c.bytes += len(record.der)
}
