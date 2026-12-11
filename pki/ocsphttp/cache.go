package ocsphttp

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/pki"
)

const headerExpires = "Expires"

// Metadata describes HTTP cache hints from the server. These fields are
// advisory and never extend the signed response's freshness.
type Metadata struct {
	Date         time.Time
	LastModified time.Time
	Expires      time.Time
	ETag         string
	Age          time.Duration
	MaxAge       time.Duration
	HasMaxAge    bool
	hasExpires   bool
	noReuse      bool
}

func responseMetadata(header http.Header) Metadata {
	m := Metadata{noReuse: len(header.Values("Vary")) != 0}
	m.Date, _ = http.ParseTime(header.Get("Date"))

	m.LastModified, _ = http.ParseTime(header.Get(lexicon.HeaderLastModified))
	if expires := header.Values(headerExpires); len(expires) != 0 {
		m.hasExpires = true
		if len(expires) == 1 {
			m.Expires, _ = http.ParseTime(expires[0])
		}
	}

	m.ETag = header.Get(lexicon.HeaderETag)

	if ages := header.Values("Age"); len(ages) != 0 {
		var ok bool

		m.Age, ok = parseDeltaSeconds(ages[0])
		m.noReuse = m.noReuse || !ok || len(ages) != 1
	}

	for _, line := range header.Values(lexicon.HeaderCacheControl) {
		for directive := range strings.SplitSeq(line, ",") {
			name, value, _ := strings.Cut(strings.TrimSpace(directive), "=")

			switch strings.ToLower(strings.TrimSpace(name)) {
			case lexicon.CacheDirectiveNoStore, lexicon.CacheDirectiveNoCache:
				m.noReuse = true
			case "max-age":
				seconds, ok := parseDeltaSeconds(strings.Trim(value, "\""))
				m.noReuse = m.noReuse || !ok || m.HasMaxAge
				m.MaxAge, m.HasMaxAge = seconds, true
			}
		}
	}

	for _, line := range header.Values(lexicon.HeaderPragma) {
		for directive := range strings.SplitSeq(line, ",") {
			m.noReuse = m.noReuse || strings.EqualFold(strings.TrimSpace(directive), lexicon.CacheDirectiveNoCache)
		}
	}

	return m
}

func parseDeltaSeconds(value string) (time.Duration, bool) {
	seconds, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
	return time.Duration(seconds) * time.Second, err == nil
}

type cacheRecord struct {
	der      []byte
	metadata Metadata
	started  time.Time
	received time.Time
	expires  time.Time
}

func (r *cacheRecord) boundFreshness(results []*pki.OCSPResult) {
	for _, result := range results {
		next := result.Report().NextUpdate
		if next.IsZero() {
			r.expires = time.Time{}
			return
		}

		r.limitExpiry(next)
	}

	m := r.metadata
	if m.HasMaxAge {
		r.limitHTTPFreshness(m.MaxAge)
	} else if m.hasExpires {
		if m.Expires.IsZero() {
			r.limitExpiry(r.received)
			return
		}

		date := m.Date
		if date.IsZero() {
			date = r.received
		}

		r.limitHTTPFreshness(m.Expires.Sub(date))
	}
}

func (r *cacheRecord) limitHTTPFreshness(lifetime time.Duration) {
	m := r.metadata

	delay := max(r.received.Sub(r.started), 0)
	if delay >= lifetime || m.Age >= lifetime-delay {
		r.limitExpiry(r.received)
		return
	}

	age := m.Age + delay
	if !m.Date.IsZero() {
		age = max(age, r.received.Sub(m.Date))
	}

	r.limitExpiry(r.received.Add(lifetime - age))
}

func (r *cacheRecord) limitExpiry(t time.Time) {
	if r.expires.IsZero() || t.Before(r.expires) {
		r.expires = t
	}
}
