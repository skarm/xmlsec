// Derived from lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab.
// Copyright (c) 2015 lestrrat. MIT License; see licenses/MIT-helium.txt at the repository root.

package pattern

import (
	"container/list"
	"sync"
)

// CacheKey identifies a program by its source and compilation profile.
type CacheKey struct {
	Source          string
	Flags           string
	LanguageVersion int
	SchemaVersion   int
}

type cacheEntry struct {
	key   CacheKey
	value *Program
	bytes int
}

// Cache shares immutable compiled patterns under count and weight limits.
// Programs exceeding the weight budget remain usable without being cached.
type Cache struct {
	mu       sync.Mutex
	cap      int
	maxBytes int
	bytes    int
	ll       *list.List // front = most recently used
	items    map[CacheKey]*list.Element
}

// NewCache creates a cache with bounded entry count and retained weight.
// A zero byte budget enables count-only eviction.
func NewCache(capacity, maxBytes int) *Cache {
	if capacity < 1 {
		capacity = 1
	}

	return &Cache{
		cap:      capacity,
		maxBytes: maxBytes,
		ll:       list.New(),
		items:    make(map[CacheKey]*list.Element, capacity),
	}
}

// Load returns the cached compiled regex for key, marking it most-recently-used.
func (c *Cache) Load(key CacheKey) (*Program, bool) {
	c.mu.Lock()

	el, ok := c.items[key]
	if !ok {
		c.mu.Unlock()
		return nil, false
	}

	c.ll.MoveToFront(el)
	value := el.Value.(*cacheEntry).value //nolint:forcetypeassert // Only cacheEntry values are inserted into this list.
	c.mu.Unlock()

	return value, true
}

// LoadOrStore returns the existing value for key, marking it most-recently-used,
// or admits value under both limits. Oversized programs are returned uncached.
// The bool reports whether an existing value was loaded. Admission evicts the
// least-recently-used entries as needed.
func (c *Cache) LoadOrStore(key CacheKey, value *Program) (*Program, bool) {
	// Conservative accounting charges retained key storage and entry metadata;
	// the pattern program reports its own cost. These are not exact heap sizes.
	const (
		regexCacheKeyWeightFactor    = 2
		regexCacheEntryOverheadBytes = 256
	)

	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.items[key]; ok {
		c.ll.MoveToFront(el)
		return el.Value.(*cacheEntry).value, true //nolint:forcetypeassert // Only cacheEntry values are inserted into this list.
	}

	weight := 0
	if c.maxBytes != 0 {
		weight = regexCacheKeyWeightFactor*(len(key.Source)+len(key.Flags)) + regexCacheEntryOverheadBytes + value.CacheCost(c.maxBytes+1)
		if weight > c.maxBytes {
			return value, false
		}
	}

	for oldest := c.ll.Back(); oldest != nil && (c.ll.Len() >= c.cap || weight > c.maxBytes-c.bytes); oldest = c.ll.Back() {
		entry := oldest.Value.(*cacheEntry) //nolint:forcetypeassert // Only cacheEntry values are inserted.
		c.ll.Remove(oldest)
		delete(c.items, entry.key)
		c.bytes -= entry.bytes
	}

	el := c.ll.PushFront(&cacheEntry{key: key, value: value, bytes: weight})

	c.items[key] = el
	c.bytes += weight

	return value, false
}
