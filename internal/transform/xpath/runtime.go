package xpath

import (
	"context"
	"strings"
	"sync"

	"github.com/skarm/xmlsec/internal/transform/pattern"
)

// A bounded FIFO keeps dynamic collation URIs from accumulating for the lifetime
// of a reusable evaluator. Oversized keys remain valid but are not retained.
const (
	collationCacheCapacity = 128
	collationCacheKeyBytes = 4096
	// XPath bounds both the number and storage weight of cached programs.
	xpathRegexCacheCapacity = 1024
	xpathRegexCacheBytes    = 8 << 20
	// maxIdlePathProbes bounds retained scratch probes, not active evaluations.
	maxIdlePathProbes = 4
)

// evaluationRuntime owns reusable execution resources for an evaluator family.
// Configuration copies share this owner; no cache outlives its evaluator family.
type evaluationRuntime struct {
	// probes bounds retained idle path probes shared by an evaluator family.
	probes chan *pathProbe
	// probesOnce initializes the probe pool on first use.
	probesOnce sync.Once
	// regexOnce initializes the bounded regex cache on first use.
	regexOnce sync.Once
	// regexes retains reusable compiled regex programs behind its own synchronization.
	regexes *pattern.Cache
	// collations supplies concurrent reads of cached collation implementations.
	collations sync.Map
	// collationMu serializes collation insertion and eviction.
	collationMu sync.Mutex
	// collationKeys retains the bounded FIFO of URI and base-URI cache keys.
	collationKeys [][2]string
	// collationNext identifies the next FIFO slot to evict once the cache is full.
	collationNext int
}

func (r *evaluationRuntime) borrowProbe() *pathProbe {
	r.probesOnce.Do(func() { r.probes = make(chan *pathProbe, maxIdlePathProbes) })

	select {
	case p := <-r.probes:
		return p
	default:
		return &pathProbe{}
	}
}

func (r *evaluationRuntime) regexCache() *pattern.Cache {
	r.regexOnce.Do(func() { r.regexes = pattern.NewCache(xpathRegexCacheCapacity, xpathRegexCacheBytes) })
	return r.regexes
}

func (r *evaluationRuntime) resolveCollation(uri, baseURI string) (*collationImpl, error) {
	key := [2]string{uri, baseURI}
	if cached, ok := r.collations.Load(key); ok {
		if coll, valid := cached.(*collationImpl); valid {
			return coll, nil
		}
	}

	cacheable := len(uri) <= collationCacheKeyBytes && len(baseURI) <= collationCacheKeyBytes-len(uri)
	if cacheable {
		// Both keys and parsed collation options can retain slices of these strings.
		// Own the small inputs so they cannot pin a caller's much larger buffer.
		uri, baseURI = strings.Clone(uri), strings.Clone(baseURI)
		key = [2]string{uri, baseURI}
	}

	coll, err := resolveCollation(uri, baseURI)
	if err != nil {
		return nil, err
	}

	if !cacheable {
		return coll, nil
	}

	// Resolve outside the lock; readers keep the sync.Map fast path. Serialize
	// insertion and eviction so concurrent misses cannot exceed the capacity.
	r.collationMu.Lock()

	if stored, ok := r.collations.Load(key); ok {
		coll = stored.(*collationImpl) //nolint:forcetypeassert // Only collationImpl pointers are stored in this cache.
		r.collationMu.Unlock()

		return coll, nil
	}

	if len(r.collationKeys) == collationCacheCapacity {
		r.collations.Delete(r.collationKeys[r.collationNext])
		r.collationKeys[r.collationNext] = key
		r.collationNext = (r.collationNext + 1) % collationCacheCapacity
	} else {
		r.collationKeys = append(r.collationKeys, key)
	}

	r.collations.Store(key, coll)
	r.collationMu.Unlock()

	return coll, nil
}

func resolveContextCollation(ctx context.Context, uri, baseURI string) (*collationImpl, error) {
	if ec := getFnContext(ctx); ec != nil && ec.runtime != nil {
		return ec.runtime.resolveCollation(uri, baseURI)
	}

	return resolveCollation(uri, baseURI)
}
