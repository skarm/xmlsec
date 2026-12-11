package pattern //nolint:testpackage // Tests retained cache entries and accounting.

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
)

const (
	testCacheCapacity = 1024
	testCacheBytes    = 8 << 20
)

func TestRegexCacheBoundsRetainedBytes(t *testing.T) {
	cache := NewCache(testCacheCapacity, testCacheBytes)

	runtime.GC()
	runtime.GC()

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	for batch := range 2 {
		for i := range 128 {
			source := fmt.Sprintf("%d/%d/", batch, i) + strings.Repeat("x", (64<<10)-32)

			compiled, err := CompileXPath(source, Options{Literal: true})
			if err != nil {
				t.Fatal(err)
			}

			cache.LoadOrStore(CacheKey{Source: source, Flags: "q"}, compiled)
		}

		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&after)
		retained := int64(after.HeapAlloc) - int64(before.HeapAlloc)
		t.Logf("batch %d: %d retained heap bytes", batch, retained)

		if retained > 12<<20 {
			t.Fatalf("regex cache retained oversized working set: %d", retained)
		}

		if cache.bytes > testCacheBytes || cache.ll.Len() > testCacheCapacity {
			t.Fatal("regex cache admission limit exceeded")
		}
	}

	runtime.KeepAlive(cache)
}

func TestRegexCacheEviction(t *testing.T) {
	cache := NewCache(2, testCacheBytes)

	compiled, err := CompileXPath("a", Options{})
	if err != nil {
		t.Fatal(err)
	}

	first, second, third := CacheKey{Source: "a"}, CacheKey{Source: "b"}, CacheKey{Source: "c"}
	cache.LoadOrStore(first, compiled)
	cache.LoadOrStore(second, compiled)
	cache.Load(first)
	cache.LoadOrStore(third, compiled)

	if _, ok := cache.Load(second); ok {
		t.Fatal("least recently used pattern not evicted")
	}

	if _, ok := cache.Load(first); !ok {
		t.Fatal("hot pattern evicted")
	}
}

func TestRegexCacheConcurrentWeightAndOversizedAdmission(t *testing.T) {
	cache := NewCache(128, testCacheBytes)

	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for i := range 32 {
				source := fmt.Sprintf("%d/%d/", worker, i) + strings.Repeat("x", 32<<10)

				compiled, err := CompileXPath(source, Options{Literal: true})
				if err != nil {
					t.Error(err)
					return
				}

				cache.LoadOrStore(CacheKey{Source: source, Flags: "q"}, compiled)
			}
		})
	}

	wg.Wait()

	weight := 0

	for entry := cache.ll.Front(); entry != nil; entry = entry.Next() {
		stored, ok := entry.Value.(*cacheEntry)
		if !ok {
			t.Fatal("invalid cache entry")
		}

		weight += stored.bytes
	}

	if weight != cache.bytes || weight > testCacheBytes || len(cache.items) > cache.cap {
		t.Fatal("concurrent cache budget mismatch", weight, cache.bytes, len(cache.items))
	}

	large, err := CompileXPath(strings.Repeat(`\p{L}`, 4096), Options{})
	if err != nil {
		t.Fatal(err)
	}

	if cost := large.CacheCost(testCacheBytes + 1); cost <= testCacheBytes {
		t.Fatal("fixture did not exceed storage weight", cost)
	}

	before := cache.ll.Len()
	key := CacheKey{Source: "oversized"}

	actual, loaded := cache.LoadOrStore(key, large)
	if actual != large || loaded || cache.ll.Len() != before || cache.bytes != weight {
		t.Fatal("oversized program disturbed hot cache entries")
	}

	if _, ok := cache.Load(key); ok {
		t.Fatal("oversized program admitted")
	}
}
