package xpath //nolint:testpackage // Tests private evaluator budgets, caches, and runtime semantics.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"math"
	"math/big"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/text/collate"
	"golang.org/x/text/language"

	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/transform/internal/xdm"
)

const runtimeASTMode = "AST"

type castContractSchema struct {
	SchemaDeclarations
	failure error
}

func (s castContractSchema) LookupSchemaType(local, _ string) (string, bool) {
	switch local {
	case "decimal":
		return xdm.TypeDecimal, true
	case "qname":
		return xdm.TypeQName, true
	}

	return "", false
}

func (s castContractSchema) ListItemType(name string) (string, bool) {
	return xdm.TypeInteger, name == "Q{urn:cast}list"
}

func (s castContractSchema) UnionMemberTypes(name string) []string {
	if name == "Q{urn:cast}union" {
		return []string{"Q{urn:cast}decimal", xdm.TypeString}
	}

	return nil
}

func (s castContractSchema) ValidateCastWithNS(context.Context, string, string, map[string]string) error {
	return s.failure
}

type indexedSequenceProbe struct {
	xdm.Sequence
	visited []int
	cancel  context.CancelFunc
}

func (s *indexedSequenceProbe) Get(i int) xdm.Item {
	s.visited = append(s.visited, i)
	if s.cancel != nil && len(s.visited) == 3 {
		s.cancel()
	}
	return s.Sequence.Get(i)
}

func (*indexedSequenceProbe) Items() iter.Seq[xdm.Item] {
	panic("sequence operation must use bounded indexed access")
}

func (*indexedSequenceProbe) Materialize() []xdm.Item {
	panic("sequence operation must not materialize the complete input")
}

type budgetCancelContext struct {
	context.Context
	remaining int
}

func (c *budgetCancelContext) Err() error {
	c.remaining--
	if c.remaining <= 0 {
		return context.Canceled
	}

	return nil
}

type jsonShortWriter struct{}

func (jsonShortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestCompilerSyntaxErrorCodes(t *testing.T) {
	for _, source := range []string{
		"concat#1.5", "concat#1e2", "concat#99999999999999999999999999999999999999.0", "concat#99999999999999999999999999999999999999e0",
		"1 +", "sum(1", "'unterminated", "1e", "1E+", "1e-", "node(*)", "text(*)", "comment(*)",
		"processing-instruction(*)", "p: local", "p(:c:):local", "p:(:c:)local", "*: local", "* :local",
		"*(:c:):local", "*:(:c:)local", "fn: true()", "fn(:c:):true()", "fn:(:c:)true()",
	} {
		for _, version := range []int{0, 20, 30, 31} {
			_, err := NewCompiler().Language(version, nil).Compile(source)

			var detail *xdm.Error
			if !errors.As(err, &detail) || detail.Code != lexicon.ErrXPST0003 {
				t.Errorf("compiler version %d %q: %v", version, source, err)
			}
		}
	}

	_, err := NewCompiler().Language(20, nil).Compile("sum(1")
	if !errors.Is(err, ErrExpectedToken) {
		t.Fatal("syntax sentinel cause was lost", err)
	}
}

func TestCollatorPoolBoundsIdleAndDropsLargeWork(t *testing.T) {
	pool := newCollatorPool(language.Und, nil)
	idleCount := func() int {
		count := 0

		for i := range pool.idle {
			if pool.idle[i].Load() != nil {
				count++
			}
		}

		return count
	}

	borrowed := make([]*collate.Collator, maxIdleCollators*8)
	for i := range borrowed {
		borrowed[i] = pool.get()
		if borrowed[i].CompareString("a", "b") >= 0 {
			t.Fatal("comparison changed")
		}
	}

	for _, c := range borrowed {
		pool.put(c, 1)
	}

	if idleCount() != maxIdleCollators {
		t.Fatal("idle collators not bounded", idleCount())
	}

	for range maxIdleCollators {
		c := pool.get()

		large := strings.Repeat("x", maxPooledCollationInput+1)
		if c.CompareString(large, large) != 0 {
			t.Fatal("large comparison changed")
		}

		pool.put(c, len(large))
	}

	if idleCount() != 0 {
		t.Fatal("large collator buffers returned to pool")
	}
}

func TestProbePoolReleasesAllScratch(t *testing.T) {
	var owner evaluationRuntime

	probe := owner.borrowProbe()
	doc := xdm.NewDefaultDocument()
	probe.ec = &evalContext{node: doc}
	probe.start = doc
	probe.contexts = make([]xdm.Node, 1, maxPooledProbeBuffer)
	backing := probe.contexts[:cap(probe.contexts)]
	backing[len(backing)-1] = doc
	probe.buf = make([]xdm.Node, 1, maxPooledProbeBuffer+1)
	probe.walk = make([]xdm.Node, 1, maxPooledProbeBuffer+1)
	probe.sizes.nested = []xdm.Node{doc}
	probe.sizes.sizes = make([]int, 1, maxPooledProbeBuffer+1)
	probe.sizes.pending = make([]pendingSubtree, 1, maxPooledProbeBuffer+1)
	probe.release(owner.probes)

	cleaned := owner.borrowProbe()
	if cleaned != probe || cleaned.ec != nil || cleaned.start != nil || cleaned.sizes.nested != nil {
		t.Fatal("probe retained invocation references")
	}

	if cleaned.buf != nil || cleaned.walk != nil || cleaned.sizes.sizes != nil || cleaned.sizes.pending != nil {
		t.Fatal("probe retained oversized numeric or node buffers")
	}

	for _, node := range backing {
		if node != nil {
			t.Fatal("unused probe capacity retained nodes")
		}
	}

	borrowed := make([]*pathProbe, maxIdlePathProbes*8)
	for i := range borrowed {
		borrowed[i] = owner.borrowProbe()
	}

	for _, p := range borrowed {
		p.release(owner.probes)
	}

	if len(owner.probes) != maxIdlePathProbes {
		t.Fatal("idle probes not bounded", len(owner.probes))
	}
}

func TestRegexCacheBoundsRetainedBytes(t *testing.T) {
	cache := newRegexLRUCache(xpathRegexCacheCapacity)

	runtime.GC()
	runtime.GC()

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	for batch := range 2 {
		for i := range 128 {
			source := fmt.Sprintf("%d/%d/", batch, i) + strings.Repeat("x", (64<<10)-32)

			compiled, err := compileXPathRegexUncached(source, "q")
			if err != nil {
				t.Fatal(err)
			}

			cache.LoadOrStore(xpathRegexCacheKey{pattern: source, flags: "q"}, compiled)
		}

		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&after)
		retained := int64(after.HeapAlloc) - int64(before.HeapAlloc)
		t.Logf("batch %d: %d retained heap bytes", batch, retained)

		if retained > 12<<20 {
			t.Fatalf("regex cache retained oversized working set: %d", retained)
		}

		if cache.bytes > xpathRegexCacheBytes || cache.ll.Len() > xpathRegexCacheCapacity {
			t.Fatal("regex cache admission limit exceeded")
		}
	}

	runtime.KeepAlive(cache)
}

func TestRegexCacheEvictionAndCancellation(t *testing.T) {
	cache := newRegexLRUCache(2)

	compiled, err := compileXPathRegexUncached("a", "")
	if err != nil {
		t.Fatal(err)
	}

	first, second, third := xpathRegexCacheKey{pattern: "a"}, xpathRegexCacheKey{pattern: "b"}, xpathRegexCacheKey{pattern: "c"}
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

	var owner evaluationRuntime

	ctx, cancel := context.WithCancel(withFnContext(t.Context(), &evalContext{runtime: &owner}))
	cancel()

	if _, err := compileXPathRegex(ctx, "a", ""); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled compilation accepted", err)
	}

	if owner.regexes != nil {
		t.Fatal("canceled compilation populated a cache")
	}

	late := &budgetCancelContext{Context: t.Context(), remaining: 2}
	if _, err := compileXPathRegex(withFnContext(late, &evalContext{runtime: &owner}), "new", ""); !errors.Is(err, context.Canceled) {
		t.Fatal("compilation ignored late cancellation", err)
	}

	if owner.regexCache().ll.Len() != 0 {
		t.Fatal("late cancellation admitted a compiled pattern")
	}
}

func TestRegexCacheUsesValidationProfile(t *testing.T) {
	var owner evaluationRuntime
	ctx := withFnContext(t.Context(), &evalContext{runtime: &owner})

	for _, test := range []struct {
		pattern, flags, code string
		xpath, xsd           int
	}{
		{pattern: "[a-b-c]", xpath: 31, xsd: 11},
		{pattern: "[a-b-c]", xpath: 31, xsd: 10, code: lexicon.ErrFORX0002},
		{pattern: "a", flags: "q", xpath: 31, xsd: 10},
		{pattern: "a", flags: "q", xpath: 20, xsd: 10, code: errCodeFORX0001},
	} {
		_, err := compileXPathRegexForVersion(WithXMLSchemaVersion(ctx, test.xsd), test.pattern, test.flags, test.xpath)
		if test.code == "" {
			if err != nil {
				t.Fatal(err)
			}

			continue
		}

		var detail *xdm.Error
		if !errors.As(err, &detail) || detail.Code != test.code {
			t.Fatalf("%q/%q: got %v, want %s", test.pattern, test.flags, err, test.code)
		}
	}
}

func TestRegexCacheConcurrentWeightAndOversizedAdmission(t *testing.T) {
	cache := newRegexLRUCache(128)

	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for i := range 32 {
				source := fmt.Sprintf("%d/%d/", worker, i) + strings.Repeat("x", 32<<10)

				compiled, err := compileXPathRegexUncached(source, "q")
				if err != nil {
					t.Error(err)
					return
				}

				cache.LoadOrStore(xpathRegexCacheKey{pattern: source, flags: "q"}, compiled)
			}
		})
	}

	wg.Wait()

	weight := 0

	for entry := cache.ll.Front(); entry != nil; entry = entry.Next() {
		stored, ok := entry.Value.(*regexLRUEntry)
		if !ok {
			t.Fatal("invalid cache entry")
		}

		weight += stored.bytes
	}

	if weight != cache.bytes || weight > xpathRegexCacheBytes || len(cache.items) > cache.cap {
		t.Fatal("concurrent cache budget mismatch", weight, cache.bytes, len(cache.items))
	}

	large, err := compileXPathRegexUncached(strings.Repeat(`\p{L}`, 4096), "")
	if err != nil {
		t.Fatal(err)
	}

	if cost := large.program.CacheCost(xpathRegexCacheBytes + 1); cost <= xpathRegexCacheBytes {
		t.Fatal("fixture did not exceed storage weight", cost)
	}

	before := cache.ll.Len()
	key := xpathRegexCacheKey{pattern: "oversized"}

	actual, loaded := cache.LoadOrStore(key, large)
	if actual != large || loaded || cache.ll.Len() != before || cache.bytes != weight {
		t.Fatal("oversized program disturbed hot cache entries")
	}

	if _, ok := cache.Load(key); ok {
		t.Fatal("oversized program admitted")
	}
}

func TestUCACollationUsesLastValueOfEachKeyword(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ query, a, b string }{
		{"numeric=yes;numeric=no", "2", "10"},
		{"strength=primary;strength=tertiary", "e", "é"},
		{"caseLevel=yes;caseLevel=no;fallback=no", "a", "b"},
		{"fallback=no;unused=value;fallback=yes", "a", "b"},
	} {
		t.Run(tc.query, func(t *testing.T) {
			t.Parallel()
			compare, err := ResolveCollationCompareFunc(lexicon.CollationUCA + "?" + tc.query)
			if err != nil {
				t.Fatal(err)
			}

			want, err := ResolveCollationCompareFunc(lexicon.CollationUCA)
			if err != nil {
				t.Fatal(err)
			}

			if got, expected := compare(tc.a, tc.b), want(tc.a, tc.b); got != expected {
				t.Errorf("compare(%q, %q) = %d; want default comparison %d", tc.a, tc.b, got, expected)
			}
		})
	}

	const query = "?numeric=no;strength=primary;numeric=yes"
	compare, err := ResolveCollationCompareFunc(lexicon.CollationUCA + query)
	if err != nil {
		t.Fatal(err)
	}
	if a, b := compare("2", "10"), compare("e", "é"); a >= 0 || b != 0 {
		t.Errorf("numeric and primary comparisons = (%d, %d); want a negative value and zero", a, b)
	}
}

func TestUCACollationStrengthAliases(t *testing.T) {
	t.Parallel()

	for i, name := range []string{"primary", "secondary", "tertiary", "quaternary", "identical"} {
		alias := strconv.Itoa(i + 1)
		t.Run(alias, func(t *testing.T) {
			t.Parallel()

			params, err := parseUCAParams("strength=" + alias)
			if err != nil || params.strength != name {
				t.Errorf("strength %s = %q, %v; want %q", alias, params.strength, err, name)
			}

			const prefix = lexicon.CollationUCA + "?strength="
			for _, fallback := range []string{";fallback=yes", ";fallback=no"} {
				compare, err := ResolveCollationCompareFunc(prefix + alias + fallback)
				want, namedErr := ResolveCollationCompareFunc(prefix + name + fallback)
				if errors.Is(namedErr, &xdm.Error{Code: errCodeFOCH0002}) {
					if !errors.Is(err, &xdm.Error{Code: errCodeFOCH0002}) {
						t.Errorf("strength %s%s error = %v; want FOCH0002", alias, fallback, err)
					}

					continue
				}
				if err != nil || namedErr != nil {
					t.Fatalf("strength %s and %s%s errors = %v, %v; want both supported", alias, name, fallback, err, namedErr)
				}
				if got, expected := compare("e", "é"), want("e", "é"); got != expected {
					t.Errorf("strength %s%s compare = %d; want %d", alias, fallback, got, expected)
				}
			}
		})
	}
}

func TestCollationResolutionPreservesEmptyPathSegment(t *testing.T) {
	t.Parallel()

	const base = "http://www.w3.org/a/b/main.xml"
	const collation = "2005/xpath-functions/collation/codepoint"
	supported, err := resolveCollation("../../"+collation, base)
	if err != nil || !supported.isCodepoint() {
		t.Fatalf("ordinary relative codepoint collation = %v, %v", supported, err)
	}
	unsupported, err := resolveCollation("../..//"+collation, base)
	if unsupported != nil || !errors.Is(err, &xdm.Error{Code: errCodeFOCH0002}) {
		t.Fatalf("collation with distinct empty path segment = %v, %v; want FOCH0002", unsupported, err)
	}
}

func TestCollationCacheBoundsDynamicURIs(t *testing.T) {
	var r evaluationRuntime

	const prefix = "http://www.w3.org/2013/collation/UCA?lang=en;fallback=yes;unused="
	for i := range collationCacheCapacity * 3 {
		coll, err := r.resolveCollation(fmt.Sprintf("%s%d", prefix, i), "")
		if err != nil || coll.compare("a", "b") >= 0 {
			t.Fatalf("comparison %d: %v", i, err)
		}
	}

	count := 0

	r.collations.Range(func(_, _ any) bool { count++; return true })

	if count != collationCacheCapacity {
		t.Fatalf("retained %d collations", count)
	}

	first := prefix + "0"
	if _, ok := r.collations.Load([2]string{first, ""}); ok {
		t.Fatal("oldest URI was not evicted")
	}

	if coll, err := r.resolveCollation(first, ""); err != nil || coll.compare("b", "a") <= 0 {
		t.Fatalf("evicted URI: %v", err)
	}

	oversized := prefix + strings.Repeat("x", collationCacheKeyBytes)
	if coll, err := r.resolveCollation(oversized, ""); err != nil || coll.compare("a", "b") >= 0 {
		t.Fatalf("uncached URI: %v", err)
	}

	if _, ok := r.collations.Load([2]string{oversized, ""}); ok {
		t.Fatal("oversized URI retained")
	}
}

func TestCollationCacheConcurrentEviction(t *testing.T) {
	var (
		r  evaluationRuntime
		wg sync.WaitGroup
	)
	for worker := range 8 {
		wg.Go(func() {
			for i := range collationCacheCapacity {
				uri := fmt.Sprintf("http://www.w3.org/2013/collation/UCA?fallback=yes;unused=%d-%d", worker, i)

				coll, err := r.resolveCollation(uri, "")
				if err != nil {
					t.Error(err)
					return
				}

				if coll.compare("a", "b") >= 0 {
					t.Error("comparison changed")
				}
			}
		})
	}

	wg.Wait()

	count := 0

	r.collations.Range(func(_, _ any) bool { count++; return true })

	if count != collationCacheCapacity {
		t.Fatalf("retained %d collations after concurrent insertion", count)
	}
}

func TestNumericMagnitudeAccounting(t *testing.T) {
	for _, nbits := range []int{0, 1, 7, 8, 9, 63, 64, 65, 511, 512, 513} {
		t.Run(strconv.Itoa(nbits), func(t *testing.T) {
			n := new(big.Int)
			if nbits > 0 {
				n.Lsh(big.NewInt(1), uint(nbits-1))
			}

			want := max(1, (nbits+7)/8)

			for _, sign := range []int64{-1, 1} {
				value := xdm.AtomicValue{TypeName: xdm.TypeInteger, Value: new(big.Int).Mul(n, big.NewInt(sign))}
				if got, ok := NumericSize(value); !ok || got != want {
					t.Fatalf("size %d, want %d", got, want)
				}
			}

			if n.Sign() != 0 {
				value := xdm.AtomicValue{TypeName: xdm.TypeDecimal, Value: new(big.Rat).SetFrac(big.NewInt(1), n)}
				if got, ok := NumericSize(value); !ok || got != want+1 {
					t.Fatalf("rational size %d, want %d", got, want+1)
				}
			}
		})
	}
}

func TestNumericDigitCountBounds(t *testing.T) {
	for _, digits := range []int64{1, 19, 100, 22000} {
		t.Run(strconv.FormatInt(digits, 10), func(t *testing.T) {
			power := new(big.Int).Exp(big.NewInt(10), big.NewInt(digits), nil)
			if got := intDigitCount(power); got != int(digits)+1 {
				t.Fatalf("digits=%d, want %d", got, digits+1)
			}

			power.Sub(power, big.NewInt(1))

			if got := intDigitCount(power); got != int(digits) {
				t.Fatalf("digits=%d, want %d", got, digits)
			}
		})
	}
}

func TestNumericPreflightBudgets(t *testing.T) {
	ctx := WithBudget(t.Context(), 1000, 100, 64, 64)

	a := new(big.Int).Lsh(big.NewInt(1), 256)
	if err := preflightInteger(ctx, TokenStar, a, a); !errors.Is(err, ErrBudget) {
		t.Fatal(err)
	}

	if err := preflightNumeric(WithBudget(t.Context(), 10, 100, 1024, 64), 4096); !errors.Is(err, ErrBudget) {
		t.Fatal(err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()

	if err := preflightInteger(canceled, TokenStar, big.NewInt(2), big.NewInt(2)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestSchemaCastResourceFailures(t *testing.T) {
	for _, failure := range []error{ErrBudget, ErrOpLimit, ErrNodeSetLimit, ErrRecursionLimit, context.Canceled, context.DeadlineExceeded} {
		ec := &evalContext{version: 31, schemaDeclarations: castContractSchema{failure: failure}}
		for _, target := range []string{"Q{urn:cast}decimal", "Q{urn:cast}qname", "Q{urn:cast}union"} {
			_, err := schemaAwareCast(t.Context(), ec, xdm.AtomicValue{TypeName: xdm.TypeString, Value: "1"}, target)
			if !errors.Is(err, failure) {
				t.Fatal(target, failure, err)
			}
		}

		_, err := castToUserList(t.Context(), ec, xdm.AtomicValue{TypeName: xdm.TypeString, Value: "1 2"}, "Q{urn:cast}list", xdm.TypeInteger)
		if !errors.Is(err, failure) {
			t.Fatal("list validation", failure, err)
		}
	}

	for _, source := range []string{`'1 2' cast as t:list`, `'1 2' castable as t:list`} {
		expression, err := NewCompiler().Language(31, map[string]string{"t": "urn:cast"}).Compile(source)
		if err != nil {
			t.Fatal(err)
		}

		for _, mode := range []string{runtimeASTMode, "VM"} {
			t.Run(mode+source, func(t *testing.T) {
				evaluator := NewEvaluator(DefaultEvaluatorOptions).Namespaces(map[string]string{"t": "urn:cast"}).SchemaDeclarations(castContractSchema{})
				ctx := WithBudget(t.Context(), 1000, 1, 1024, 32)
				if mode == runtimeASTMode {
					ec := evaluator.newEvalCtx(nil)
					ec.version = 31
					ec.namespaces = map[string]string{"t": "urn:cast"}
					applyBudget(ctx, ec)
					_, err = evaluateRuntimeAST(ctx, ec, expression.astExpr())
				} else {
					_, err = evaluator.Evaluate(ctx, expression, nil)
				}

				if !errors.Is(err, ErrNodeSetLimit) {
					t.Fatal("user list allocation ignored node budget", err)
				}
			})
		}
	}

	_, err := castToUserList(t.Context(), &evalContext{schemaDeclarations: castContractSchema{}}, xdm.AtomicValue{TypeName: xdm.TypeBoolean, Value: true}, "Q{urn:cast}list", xdm.TypeInteger)
	var detail *xdm.Error
	if !errors.As(err, &detail) || detail.Code != lexicon.ErrXPTY0004 {
		t.Fatal("non-string user list source must raise a type error", err)
	}

	derived := xdm.AtomicValue{TypeName: "Q{urn:cast}number", BaseType: xdm.TypeInteger, Value: big.NewInt(7)}
	member, err := castToNumeric(t.Context(), derived)
	if err != nil || member.TypeName != derived.TypeName || member.BaseType != derived.BaseType || member.Value != derived.Value {
		t.Fatal("numeric constructor changed an existing derived member", member, err)
	}
}

func TestNumericBudgetASTAndVM(t *testing.T) {
	const source = `fold-left(1 to 12, 2, function($a,$b){$a*$a}) mod 2`

	l, err := newVersionLexer(source, 31)
	if err != nil {
		t.Fatal(err)
	}

	ast, err := parseWithLexer(l)
	if err != nil {
		t.Fatal(err)
	}

	for _, mode := range []string{runtimeASTMode, "VM"} {
		t.Run(mode, func(t *testing.T) {
			ctx := WithBudget(t.Context(), 100000, 1000, 64, 128)

			if mode == runtimeASTMode {
				ec := NewEvaluator(DefaultEvaluatorOptions).newEvalCtx(nil)
				ec.version = 31
				applyBudget(ctx, ec)
				_, err = evaluateRuntimeAST(ctx, ec, ast)
			} else {
				compiled, compileErr := NewCompiler().CompileExpr(ast)
				if compileErr != nil {
					t.Fatal(compileErr)
				}

				_, err = NewEvaluator(DefaultEvaluatorOptions).Evaluate(ctx, compiled, nil)
			}

			if !errors.Is(err, ErrBudget) {
				t.Fatal(err)
			}
		})
	}
}

func TestVersionedContractsASTAndVM(t *testing.T) {
	for _, version := range []int{20, 30, 31} {
		for _, tc := range []struct {
			source     string
			oldCode    string
			modernCode string
		}{
			{`'x' cast as xs:anyType`, "XPST0051", "XQST0052"},
			{`'x' castable as xs:untyped`, "XPST0051", "XQST0052"},
			{`'x' cast as xs:missing`, "XPST0051", "XQST0052"},
			{`'x' castable as xs:anySimpleType`, "XPST0051", "XPST0080"},
			{`'x' cast as xs:anyAtomicType`, "XPST0080", "XPST0080"},
			{`'x' castable as xs:NOTATION`, "XPST0080", "XPST0080"},
			{`'x' cast as missing:integer`, errCodeXPST0081, errCodeXPST0081},
			{`'x' castable as missing:string`, errCodeXPST0081, errCodeXPST0081},
			{`'2' cast as xs:numeric`, errCodeXPST0051, ""},
			{`'2' castable as xs:numeric`, errCodeXPST0051, ""},
			{`xs:numeric(1) instance of xs:integer`, "XPST0017", ""},
			{`string-join((1,2),'')`, lexicon.ErrXPTY0004, ""},
			{`error(())`, lexicon.ErrXPTY0004, "FOER0000"},
			{`error((),'description')`, "FOER0000", "FOER0000"},
			{`xs:QName(xs:untypedAtomic('local'))`, lexicon.ErrXPTY0004, ""},
			{`xs:untypedAtomic('local') cast as xs:QName`, lexicon.ErrXPTY0004, ""},
			{`'local' cast as xs:QName`, "", ""},
		} {
			want := tc.modernCode
			if version < 31 && (strings.HasPrefix(tc.source, "string-join") || tc.source == `error(())`) || version == 20 {
				want = tc.oldCode
			}
			if version < 31 && strings.Contains(tc.source, "xs:numeric") {
				want = tc.oldCode
				if version == 30 && strings.Contains(tc.source, " cast") {
					want = "XQST0052"
				}
			}

			ast, err := Parse(tc.source)
			if err != nil {
				t.Fatal(err)
			}
			for _, mode := range []string{runtimeASTMode, "VM"} {
				t.Run(fmt.Sprint(version, mode, tc.source), func(t *testing.T) {
					var evalErr error
					if mode == runtimeASTMode {
						ec := NewEvaluator(DefaultEvaluatorOptions).newEvalCtx(nil)
						ec.version = version
						_, evalErr = evaluateRuntimeAST(t.Context(), ec, ast)
					} else {
						compiled, compileErr := NewCompiler().Language(version, nil).CompileExpr(ast)
						if compileErr != nil {
							t.Fatal(compileErr)
						}
						_, evalErr = NewEvaluator(DefaultEvaluatorOptions).Evaluate(t.Context(), compiled, nil)
					}

					var detail *xdm.Error
					if want == "" && evalErr != nil || want != "" && (!errors.As(evalErr, &detail) || detail.Code != want) {
						t.Fatalf("%v, want %s", evalErr, want)
					}
				})
			}
		}
	}
}

func TestEvaluationErrorCodesASTAndVM(t *testing.T) {
	for _, test := range []struct {
		source string
		code   string
		cause  error
	}{
		{`$missing`, lexicon.ErrXPST0008, ErrUndefinedVariable},
		{`1 union ()`, lexicon.ErrXPTY0004, ErrUnionNotNodeSet},
		{`() intersect 1`, lexicon.ErrXPTY0004, ErrUnionNotNodeSet},
		{`1 except ()`, lexicon.ErrXPTY0004, ErrUnionNotNodeSet},
		{`(function($x){$x})(1,2)`, lexicon.ErrXPTY0004, ErrArityMismatch},
		{`(function($x){$x})(?,?)`, lexicon.ErrXPTY0004, ErrArityMismatch},
		{`codepoints-to-string('hello')`, lexicon.ErrXPTY0004, nil},
		{`codepoints-to-string(xs:double(65))`, lexicon.ErrXPTY0004, nil},
		{`codepoints-to-string(0)`, "FOCH0001", nil},
		{`doc(':/')`, errCodeFODC0005, nil},
		{`parse-xml-fragment('<?xml version="1.0"encoding="UTF-8"?><a/>')`, errCodeFODC0006, nil},
		{`unparsed-text('urn:unread', ())`, lexicon.ErrXPTY0004, nil},
		{`unparsed-text-available('urn:unread', ())`, lexicon.ErrXPTY0004, nil},
		{`local-name-from-QName(xs:untypedAtomic('x'))`, "XPTY0117", nil},
		{`concat('a', string#1)`, lexicon.ErrFOTY0013, nil},
		{`'a' || string#1`, lexicon.ErrFOTY0013, nil},
		{`'a' || [map{}]`, lexicon.ErrFOTY0013, nil},
		{`'a' || (1,2)`, lexicon.ErrXPTY0004, nil},
		{`(function($fs as (function(xs:string) as xs:string)*) {true()})((upper-case#1,concat#2))`, lexicon.ErrXPTY0004, nil},
		{`(function($fs as (function(xs:string) as xs:string)*) {for $f in $fs return $f('x')})((upper-case#1,function($x){1}))`, lexicon.ErrXPTY0004, nil},
		{`format-date(xs:date('2026-01-01'), '[b]')`, "FOFD1340", nil},
		{`format-time(xs:time('12:00:00'), '[f,1x]')`, "FOFD1340", nil},
		{`load-xquery-module('urn:module')`, "FOQM0006", nil},
		{`() union ()`, "", nil},
	} {
		ast, err := Parse(test.source)
		if err != nil {
			t.Fatal(err)
		}

		for _, mode := range []string{runtimeASTMode, "VM"} {
			t.Run(mode+test.source, func(t *testing.T) {
				var evalErr error

				if mode == runtimeASTMode {
					ec := NewEvaluator(DefaultEvaluatorOptions).newEvalCtx(nil)
					ec.version = 31
					_, evalErr = evaluateRuntimeAST(t.Context(), ec, ast)
				} else {
					compiled, compileErr := NewCompiler().Language(31, nil).CompileExpr(ast)
					if compileErr != nil {
						t.Fatal(compileErr)
					}

					_, evalErr = NewEvaluator(DefaultEvaluatorOptions).Evaluate(t.Context(), compiled, nil)
				}

				if test.code == "" {
					if evalErr != nil {
						t.Fatal(evalErr)
					}

					return
				}

				var detail *xdm.Error
				if (test.cause != nil && !errors.Is(evalErr, test.cause)) || !errors.As(evalErr, &detail) || detail.Code != test.code {
					t.Fatal("error code or category was lost", evalErr)
				}
			})
		}
	}
}

func TestAnyURIDatatypeEditionsASTAndVM(t *testing.T) {
	for _, edition := range []int{10, 11} {
		ctx := WithXMLSchemaVersion(t.Context(), edition)
		for _, source := range []string{`xs:anyURI('####')`, `'####' cast as xs:anyURI`, `xs:anyURI#1('####')`, `xs:anyURI('urn:a\b^c')`} {
			ast, err := Parse(source)
			if err != nil {
				t.Fatal(err)
			}
			for _, mode := range []string{runtimeASTMode, "VM"} {
				var result xdm.Sequence
				var evalErr error
				if mode == runtimeASTMode {
					ec := NewEvaluator(DefaultEvaluatorOptions).newEvalCtx(nil)
					ec.version, ec.xmlSchemaVersion = 31, edition
					result, evalErr = evaluateRuntimeAST(ctx, ec, ast)
				} else {
					compiled, compileErr := NewCompiler().Language(31, nil).CompileExpr(ast)
					if compileErr != nil {
						t.Fatal(compileErr)
					}
					var value *Result
					value, evalErr = NewEvaluator(DefaultEvaluatorOptions).Evaluate(ctx, compiled, nil)
					if evalErr == nil {
						result = value.Sequence()
					}
				}
				if edition == 10 && strings.Contains(source, "####") {
					var detail *xdm.Error
					if !errors.As(evalErr, &detail) || detail.Code != errCodeFORG0001 {
						t.Fatal(edition, mode, source, result, evalErr)
					}
					continue
				} else if evalErr != nil || result == nil || result.Len() != 1 {
					t.Fatal(edition, mode, source, result, evalErr)
				}
				value, ok := result.Get(0).(xdm.AtomicValue)
				want := "####"
				if !strings.Contains(source, want) {
					want = `urn:a\b^c`
				}
				if !ok || value.TypeName != xdm.TypeAnyURI || value.StringVal() != want {
					t.Fatal(edition, mode, source, result, evalErr)
				}
			}
		}
	}
}

func TestTreeBudgetMeasuresBorrowedContent(t *testing.T) {
	doc, err := (xdm.ParseOptions{}).Parse(t.Context(), []byte(`<r><x/><x>c</x><!--d--><?p e?></r>`))
	if err != nil {
		t.Fatal(err)
	}

	first := doc.DocumentElement().FirstChild().(*xdm.Element)
	if err := first.AddChild(doc.CreateCDATASection("ab")); err != nil {
		t.Fatal(err)
	}

	// Document and element accounting includes descendant text/CDATA; each
	// text, CDATA, comment and PI node also charges its own content.
	for _, maximum := range []int{13, 14} {
		ctx := WithBudget(t.Context(), 100, 8, maximum, 10)

		err := ChargeTree(ctx, doc)
		if (err == nil) != (maximum == 14) {
			t.Fatal(maximum, err)
		}
	}

	large, err := (xdm.ParseOptions{}).ParseReader(t.Context(), strings.NewReader(`<r>`+strings.Repeat(`<x>abcdefghijklmnop</x>`, 8192)+`</r>`))
	if err != nil {
		t.Fatal(err)
	}

	allocated := ^uint64(0)

	for range 3 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)

		ctx := WithBudget(t.Context(), 100000, 100000, 8<<20, 128)
		if err := ChargeTree(ctx, large); err != nil {
			t.Fatal(err)
		}

		runtime.ReadMemStats(&after)
		allocated = min(allocated, after.TotalAlloc-before.TotalAlloc)
	}

	if allocated > 8<<10 {
		t.Fatalf("measuring a tree constructed %d bytes of string values", allocated)
	}

	ctx := &budgetCancelContext{Context: t.Context(), remaining: 32}
	if err := ChargeTree(WithBudget(ctx, 100000, 100000, 8<<20, 128), large); !errors.Is(err, context.Canceled) {
		t.Fatal("tree measurement did not observe cancellation", err)
	}
}

func TestParsedDocumentBudgetAccounting(t *testing.T) {
	doc, err := tree.Parse(t.Context(), []byte(`<r xmlns:p="urn:p" a="v">x</r>`), tree.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}

	// The snapshot includes the document, element, attribute, namespace and
	// text nodes. The text contributes to three string values.
	ctx := WithBudget(t.Context(), 4, 5, 12, 10)
	if err := chargeParsedDocument(ctx, doc); err != nil {
		t.Fatal(err)
	}

	b := getBudget(ctx)
	if b.usedOperations != 4 || b.usedNodes != 5 || b.usedBytes != 12 {
		t.Fatalf("parsed document charged %d work, %d nodes and %d bytes", b.usedOperations, b.usedNodes, b.usedBytes)
	}
}

func TestSubsequenceBackwardsCompatibility(t *testing.T) {
	ec := NewEvaluator(DefaultEvaluatorOptions).newEvalCtx(nil)
	ec.xpath10Compat = true
	ctx := ec.fnContext(t.Context())

	source := xdm.ItemSlice{xdm.SingleInteger(1).Get(0), xdm.SingleInteger(2).Get(0), xdm.SingleInteger(3).Get(0)}
	for _, tt := range []struct {
		name string
		args []xdm.Sequence
		want int
	}{
		{"omitted", []xdm.Sequence{source, xdm.SingleInteger(2)}, 2},
		{"empty", []xdm.Sequence{source, xdm.SingleInteger(2), nil}, 0},
		{"first item", []xdm.Sequence{source, xdm.SingleInteger(2), xdm.ItemSlice{xdm.SingleInteger(1).Get(0), xdm.SingleInteger(3).Get(0)}}, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			result, err := fnSubsequence(ctx, tt.args)
			if err != nil || xdm.SequenceLen(result) != tt.want {
				t.Fatalf("length=%d error=%v", xdm.SequenceLen(result), err)
			}
		})
	}
}

func TestSubsequenceIndexedBounds(t *testing.T) {
	for _, source := range []xdm.Sequence{nil, xdm.ItemSlice(nil)} {
		result, err := fnSubsequence(t.Context(), []xdm.Sequence{source, xdm.SingleInteger(1)})
		if err != nil || xdm.SequenceLen(result) != 0 {
			t.Fatal("empty source changed", result, err)
		}
	}
	for _, source := range []xdm.Sequence{xdm.NewRangeSequence(1, 3), xdm.ItemSlice{xdm.SingleInteger(1).Get(0), xdm.SingleInteger(2).Get(0), xdm.SingleInteger(3).Get(0)}} {
		for _, tc := range []struct {
			start, length float64
			bounded       bool
			want          []int64
		}{
			{2, 0, false, []int64{2, 3}},
			{1.5, 1.5, true, []int64{2, 3}},
			{-0.5, 2.5, true, []int64{1, 2}},
			{0, 3, true, []int64{1, 2}},
			{2, 0, true, nil},
			{2, -1, true, nil},
			{4, 1, true, nil},
			{math.NaN(), 1, true, nil},
			{1, math.NaN(), true, nil},
			{math.Inf(-1), 0, false, []int64{1, 2, 3}},
			{math.Inf(1), 0, false, nil},
			{1, math.Inf(1), true, []int64{1, 2, 3}},
			{math.Inf(-1), math.Inf(1), true, nil},
			{1, math.Inf(-1), true, nil},
		} {
			args := []xdm.Sequence{source, xdm.SingleDouble(tc.start)}
			if tc.bounded {
				args = append(args, xdm.SingleDouble(tc.length))
			}
			result, err := fnSubsequence(t.Context(), args)
			if err != nil {
				t.Fatal(err)
			}
			var got []int64
			for item := range xdm.SequenceItems(result) {
				n, ok := item.(xdm.AtomicValue).Int64Val()
				if !ok {
					t.Fatal("non-integer subsequence item", item)
				}
				got = append(got, n)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("start=%v length=%v bounded=%v: got %v, want %v", tc.start, tc.length, tc.bounded, got, tc.want)
			}
		}
	}
	if strconv.IntSize == 64 {
		result, err := fnSubsequence(t.Context(), []xdm.Sequence{xdm.NewRangeSequence(1, 3_000_000_000), xdm.SingleInteger(2_147_483_647), xdm.SingleInteger(5)})
		if err != nil || xdm.SequenceLen(result) != 5 {
			t.Fatal("large logical positions changed", result, err)
		}
		for i := range result.Len() {
			n, ok := result.Get(i).(xdm.AtomicValue).Int64Val()
			if !ok || n != int64(2_147_483_647+i) {
				t.Fatal("large position rounded or wrapped", i, n)
			}
		}
	}
}

func TestSubsequenceResourceLimits(t *testing.T) {
	t.Run("indexed prefix and exact work", func(t *testing.T) {
		operations := 0
		ec := &evalContext{maxNodes: 10, opLimit: 5, opCount: &operations}
		ctx := withFnContext(t.Context(), ec)
		source := &indexedSequenceProbe{Sequence: xdm.NewRangeSequence(1, 10_000_000)}
		result, err := fnSubsequence(ctx, []xdm.Sequence{source, xdm.SingleInteger(9_999_996), xdm.SingleInteger(5)})
		if err != nil || xdm.SequenceLen(result) != 5 || operations != 5 {
			t.Fatal("selected items must be the only visited work", result, operations, err)
		}
		if !slices.Equal(source.visited, []int{9_999_995, 9_999_996, 9_999_997, 9_999_998, 9_999_999}) {
			t.Fatal("skipped or out-of-range items were visited", source.visited)
		}
		for i := range result.Len() {
			n, ok := result.Get(i).(xdm.AtomicValue).Int64Val()
			if !ok || n != int64(9_999_996+i) {
				t.Fatal("wrong selected value", i, n)
			}
		}
	})
	for _, tc := range []struct {
		name  string
		nodes int
		ops   int
		want  error
		gets  int
	}{
		{"operation cap", 100, 3, ErrOpLimit, 3},
		{"collection cap", 3, 100, ErrNodeSetLimit, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			operations := 0
			ec := &evalContext{maxNodes: tc.nodes, opLimit: tc.ops, opCount: &operations}
			source := &indexedSequenceProbe{Sequence: xdm.NewRangeSequence(1, 100)}
			result, err := fnSubsequence(withFnContext(t.Context(), ec), []xdm.Sequence{source, xdm.SingleInteger(96), xdm.SingleInteger(5)})
			if !errors.Is(err, tc.want) || result != nil || len(source.visited) != tc.gets {
				t.Fatal("limit must stop work and return no partial sequence", source.visited, result, err)
			}
		})
	}
	t.Run("cancellation during selected traversal", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		source := &indexedSequenceProbe{Sequence: xdm.NewRangeSequence(1, 100), cancel: cancel}
		result, err := fnSubsequence(ctx, []xdm.Sequence{source, xdm.SingleInteger(50)})
		if !errors.Is(err, context.Canceled) || result != nil || !slices.Equal(source.visited, []int{49, 50, 51}) {
			t.Fatal("cancellation must stop before the next item", source.visited, result, err)
		}
	})
	t.Run("owned result container", func(t *testing.T) {
		source := xdm.ItemSlice{xdm.SingleInteger(1).Get(0), xdm.SingleInteger(2).Get(0)}
		result, err := fnSubsequence(t.Context(), []xdm.Sequence{source, xdm.SingleInteger(1)})
		if err != nil {
			t.Fatal(err)
		}
		result.(xdm.ItemSlice)[0] = xdm.SingleInteger(9).Get(0)
		n, ok := source.Get(0).(xdm.AtomicValue).Int64Val()
		if !ok || n != 1 {
			t.Fatal("subsequence changed the caller's input container", source)
		}
	})
}

func TestSequenceMaterializationLimits(t *testing.T) {
	functions := []struct {
		name string
		call func(context.Context, xdm.Sequence) (xdm.Sequence, error)
	}{
		{"tail", func(ctx context.Context, seq xdm.Sequence) (xdm.Sequence, error) {
			return fnTail(ctx, []xdm.Sequence{seq})
		}},
		{"reverse", func(ctx context.Context, seq xdm.Sequence) (xdm.Sequence, error) {
			return fnReverse(ctx, []xdm.Sequence{seq})
		}},
		{"insert-before", func(ctx context.Context, seq xdm.Sequence) (xdm.Sequence, error) {
			return fnInsertBefore(ctx, []xdm.Sequence{seq, xdm.SingleInteger(1), nil})
		}},
		{"remove", func(ctx context.Context, seq xdm.Sequence) (xdm.Sequence, error) {
			return fnRemove(ctx, []xdm.Sequence{seq, xdm.SingleInteger(1)})
		}},
		{"sort", func(ctx context.Context, seq xdm.Sequence) (xdm.Sequence, error) {
			return fnSort(ctx, []xdm.Sequence{seq})
		}},
	}
	for _, fn := range functions {
		t.Run(fn.name, func(t *testing.T) {
			t.Run("work before materialization", func(t *testing.T) {
				operations := 0
				ec := &evalContext{maxNodes: 1000, opLimit: 16, opCount: &operations}
				source := &indexedSequenceProbe{Sequence: xdm.NewRangeSequence(1, 1000)}
				result, err := fn.call(withFnContext(t.Context(), ec), source)
				if !errors.Is(err, ErrOpLimit) || result != nil || len(source.visited) == 0 || len(source.visited) > 16 {
					t.Fatal("work limit must precede whole-source allocation", source.visited, result, err)
				}
			})
			t.Run("collection before access", func(t *testing.T) {
				source := &indexedSequenceProbe{Sequence: xdm.NewRangeSequence(1, 1000)}
				result, err := fn.call(withFnContext(t.Context(), &evalContext{maxNodes: 3}), source)
				if !errors.Is(err, ErrNodeSetLimit) || result != nil || len(source.visited) != 0 {
					t.Fatal("collection bound must precede item access", source.visited, result, err)
				}
			})
			t.Run("cancel during traversal", func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				source := &indexedSequenceProbe{Sequence: xdm.NewRangeSequence(1, 1000), cancel: cancel}
				result, err := fn.call(ctx, source)
				if !errors.Is(err, context.Canceled) || result != nil || len(source.visited) != 3 {
					t.Fatal("cancellation must stop the current traversal", source.visited, result, err)
				}
			})
		})
	}

	// Invalid remove positions are metadata-only and must not visit the input.
	for _, position := range []int64{-1, 0, math.MaxInt64} {
		source := &indexedSequenceProbe{Sequence: xdm.NewRangeSequence(1, 1000)}
		result, err := fnRemove(t.Context(), []xdm.Sequence{source, xdm.SingleInteger(position)})
		if err != nil || result != source || len(source.visited) != 0 {
			t.Fatal("remove outside the sequence must remain a no-op", position, source.visited, err)
		}
	}
}

func TestDeepEqualTraversalLimits(t *testing.T) {
	for _, text := range []string{
		`<r>` + strings.Repeat(`<n/>`, 100) + `</r>`,
		`<r>` + strings.Repeat(`<!-- ignored -->`, 100) + `</r>`,
		`<r ` + func() string {
			var attrs strings.Builder
			for i := range 100 {
				fmt.Fprintf(&attrs, "a%d='v' ", i)
			}
			return attrs.String()
		}() + `/>`,
	} {
		doc, err := (xdm.ParseOptions{}).Parse(t.Context(), []byte(text))
		if err != nil {
			t.Fatal(err)
		}
		operations := 0
		ec := &evalContext{maxNodes: 1000, opLimit: 16, opCount: &operations}
		seq := xdm.SingleNode(doc)
		result, err := fnDeepEqual(withFnContext(t.Context(), ec), []xdm.Sequence{seq, seq})
		if !errors.Is(err, ErrOpLimit) || result != nil {
			t.Fatal("node traversal budget error must not become false", result, err)
		}
		ctx := &budgetCancelContext{Context: t.Context(), remaining: 16}
		result, err = fnDeepEqual(ctx, []xdm.Sequence{seq, seq})
		if !errors.Is(err, context.Canceled) || result != nil {
			t.Fatal("node traversal cancellation must not become false", result, err)
		}
	}

	for _, container := range []string{"sequence", "borrowed map value", "array member"} {
		t.Run(container, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			source := &indexedSequenceProbe{Sequence: xdm.NewRangeSequence(1, 1000), cancel: cancel}
			var seq xdm.Sequence = source
			switch container {
			case "borrowed map value":
				seq = xdm.ItemSlice{xdm.SingleEntryMap(xdm.AtomicValue{TypeName: xdm.TypeString, Value: "key"}, source)}
			case "array member":
				// Construct the array before installing cancellation; map values
				// specifically exercise a borrowed nonmaterializable sequence.
				seq = xdm.ItemSlice{xdm.NewArray([]xdm.Sequence{xdm.NewRangeSequence(1, 1000)})}
				ctx = &budgetCancelContext{Context: t.Context(), remaining: 16}
			}
			result, err := fnDeepEqual(ctx, []xdm.Sequence{seq, seq})
			if !errors.Is(err, context.Canceled) || result != nil {
				t.Fatal("container traversal must propagate cancellation", result, err)
			}
			if container != "array member" && len(source.visited) > 4 {
				t.Fatal("borrowed input continued after cancellation", source.visited)
			}
		})
	}

	seq := xdm.SingleInteger(1)
	for range 4 {
		seq = xdm.ItemSlice{xdm.SingleEntryMap(xdm.AtomicValue{TypeName: xdm.TypeString, Value: "nested"}, seq)}
	}
	result, err := fnDeepEqual(WithBudget(t.Context(), 1000, 1000, 8<<20, 3), []xdm.Sequence{seq, seq})
	if !errors.Is(err, ErrRecursionLimit) || result != nil {
		t.Fatal("nested map traversal must preserve the depth error", result, err)
	}
}

func TestDeepEqualAttributeBudgetBeforeCopy(t *testing.T) {
	var source strings.Builder
	source.WriteString(`<r `)
	for i := range 8192 {
		fmt.Fprintf(&source, "a%d='v' ", i)
	}
	source.WriteString(`/>`)
	limits := tree.DefaultLimits()
	limits.MaxAttributesPerElement = 8192
	doc, err := (xdm.ParseOptions{Limits: limits}).Parse(t.Context(), []byte(source.String()))
	if err != nil {
		t.Fatal(err)
	}
	root := doc.DocumentElement()
	operations := 1
	opts := deepEqualOptions{ctx: t.Context(), ec: &evalContext{opLimit: 1, opCount: &operations}}
	allocations := testing.AllocsPerRun(10, func() {
		operations = 1
		_, err = deepEqualAttributes(root, root, opts)
		if !errors.Is(err, ErrOpLimit) {
			t.Fatal("attribute traversal must retain its work error", err)
		}
	})
	if allocations != 0 {
		t.Fatal("exhausted budget still copied or indexed the wide attribute set", allocations)
	}
}

func TestSequenceSortKeyLimits(t *testing.T) {
	operations := 0
	ec := &evalContext{maxNodes: 1000, opLimit: 16, opCount: &operations}
	ctx := withFnContext(t.Context(), ec)
	source := &indexedSequenceProbe{Sequence: xdm.NewRangeSequence(1, 1000)}
	_, err := atomizedSortKey(ctx, source)
	if !errors.Is(err, ErrOpLimit) || len(source.visited) == 0 || len(source.visited) > 16 {
		t.Fatal("key atomization must be bounded before materialization", source.visited, err)
	}

	operations = 0
	_, err = sequenceSortKeyLess(ctx, xdm.NewRangeSequence(1, 1000), xdm.NewRangeSequence(1, 1000), nil)
	if !errors.Is(err, ErrOpLimit) {
		t.Fatal("long equal key comparison ignored its work budget", err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := sequenceSortKeyLess(canceled, nil, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("empty sort keys must still observe cancellation", err)
	}
}

func TestStableSortStopsOnComparatorFailure(t *testing.T) {
	for _, failure := range []error{ErrOpLimit, context.Canceled} {
		calls := 0
		values := make([]int, 1000)
		err := stableSortWithError(values, func(int, int) (bool, error) {
			calls++
			return false, failure
		})
		if err != failure || calls != 1 { //nolint:errorlint // The callback error must be returned unchanged, preserving its identity.
			t.Fatal("sort must stop at the first comparator error", calls, err)
		}
	}
	for _, marker := range []any{new(int), &sequenceSortFailure{err: ErrOpLimit}} {
		func() {
			defer func() {
				if stopped := recover(); stopped != marker {
					t.Fatal("sort changed or swallowed an unrelated panic", stopped)
				}
			}()
			_ = stableSortWithError([]int{2, 1}, func(int, int) (bool, error) { panic(marker) })
		}()
	}
	type value struct{ key, id int }
	values := []value{{1, 0}, {0, 1}, {1, 2}}
	if err := stableSortWithError(values, func(i, j int) (bool, error) { return values[i].key < values[j].key, nil }); err != nil || !slices.Equal(values, []value{{0, 1}, {1, 0}, {1, 2}}) {
		t.Fatal("successful sorting lost stable order", values, err)
	}
}

func TestArraySortEmptyMemberLimits(t *testing.T) {
	array := xdm.NewArray(make([]xdm.Sequence, 1000))
	for _, tc := range []struct {
		name  string
		nodes int
		want  error
	}{
		{"collection cap", 3, ErrNodeSetLimit},
		{"empty keys still consume work", 1000, ErrOpLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			operations, calls := 0, 0
			ec := &evalContext{maxNodes: tc.nodes, opLimit: 16, opCount: &operations}
			keyFn := xdm.FunctionItem{Arity: 1, Invoke: func(context.Context, []xdm.Sequence) (xdm.Sequence, error) { calls++; return nil, nil }}
			result, err := fnArraySort(withFnContext(t.Context(), ec), []xdm.Sequence{xdm.ItemSlice{array}, nil, xdm.ItemSlice{keyFn}})
			if !errors.Is(err, tc.want) || result != nil || calls > 16 || (tc.nodes == 3 && calls != 0) || (tc.nodes == 1000 && calls == 0) {
				t.Fatal("array members must be bounded before key work", calls, result, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	keyFn := xdm.FunctionItem{Arity: 1, Invoke: func(context.Context, []xdm.Sequence) (xdm.Sequence, error) {
		calls++
		if calls == 3 {
			cancel()
		}
		return nil, nil
	}}
	result, err := fnArraySort(ctx, []xdm.Sequence{xdm.ItemSlice{array}, nil, xdm.ItemSlice{keyFn}})
	if !errors.Is(err, context.Canceled) || result != nil || calls != 3 {
		t.Fatal("empty-key array sorting continued after cancellation", calls, result, err)
	}

	// Sorting one immutable range member by an empty key uses its descriptor;
	// it must neither materialize nor debit ten million nonexistent visits.
	operations := 0
	ec := &evalContext{maxNodes: 10_000_000, opLimit: 16, opCount: &operations}
	lazy := xdm.NewArray([]xdm.Sequence{xdm.NewRangeSequence(1, 10_000_000)})
	keyFn = xdm.FunctionItem{Arity: 1, Invoke: func(context.Context, []xdm.Sequence) (xdm.Sequence, error) { return nil, nil }}
	result, err = fnArraySort(withFnContext(t.Context(), ec), []xdm.Sequence{xdm.ItemSlice{lazy}, nil, xdm.ItemSlice{keyFn}})
	if err != nil || result == nil {
		t.Fatal("immutable range metadata was treated as linear work", operations, err)
	}
	member, err := result.Get(0).(xdm.ArrayItem).GetView(1)
	if err != nil || xdm.SequenceLen(member) != 10_000_000 || operations > 16 {
		t.Fatal("array sorting changed or materialized the range descriptor", operations, err)
	}
}

func TestSubstringRuneSemantics(t *testing.T) {
	positions := []float64{math.Inf(-1), -2, -0.5, 0, 0.5, 1, 1.5, 2, 4, 7, 20, math.Inf(1), math.NaN()}
	for _, source := range []string{"", "abc", "а🙂e\u0301𐀀", "a\xff\xfeb"} {
		for _, start := range positions {
			checkSubstring(t, source, start, 0, false)

			for _, length := range positions {
				checkSubstring(t, source, start, length, true)
			}
		}
	}
}

func TestSubstringScanHonorsCancellation(t *testing.T) {
	ctx := &budgetCancelContext{Context: t.Context(), remaining: 8}

	_, err := fnSubstring(ctx, []xdm.Sequence{xdm.SingleString(strings.Repeat("x", 1<<20)), xdm.SingleDouble(1 << 20), xdm.SingleDouble(1)})
	if !errors.Is(err, context.Canceled) {
		t.Fatal("substring scan ignored cancellation", err)
	}
}

func TestWhitespaceNormalizationPreservesValues(t *testing.T) {
	const word = "small"

	for _, tc := range []struct {
		source     string
		normalized string
		cast       string
	}{
		{"", "", ""},
		{" \t\r\n", "", ""},
		{word, word, word},
		{" \tsmall\n ", word, word},
		{"\ta  b\nc\r", "a b c", "a b c"},
		{" a\u00a0b\u2003c ", "a\u00a0b\u2003c", "a\u00a0b\u2003c"},
		{" a\xff\xfe b ", "a\xff\xfe b", "a�� b"},
	} {
		result, err := fnNormalizeSpace(t.Context(), []xdm.Sequence{xdm.SingleString(tc.source)})
		if err != nil {
			t.Fatal(err)
		}

		value, ok := result.Get(0).(xdm.AtomicValue)
		if !ok || value.StringVal() != tc.normalized {
			t.Fatalf("normalize-space(%q): %q, want %q", tc.source, value.StringVal(), tc.normalized)
		}

		if value := collapseWhitespace(tc.source); value != tc.cast {
			t.Fatalf("collapseWhitespace(%q): %q, want %q", tc.source, value, tc.cast)
		}
	}
}

func TestDeferredTailLetBudget(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name              string
		items, operations int
		want              error
	}{
		{name: "bounded", items: 5, operations: 10},
		{name: "item limit", items: 4, operations: 10, want: ErrNodeSetLimit},
		{name: "accumulation work", items: 5, operations: 9, want: ErrBudget},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			ctx := WithBudget(t.Context(), test.operations, test.items, 1024, 16)
			cost := TailResultCost{Carriers: 4, LetScans: 2, LetLimit: test.items}
			err := ChargeDeferredTailResult(ctx, xdm.NewRangeSequence(1, 5), 0, 0, cost)
			if !errors.Is(err, test.want) {
				t.Fatalf("budget result = %v, want %v", err, test.want)
			}

			if test.want == nil && !errors.Is(Charge(ctx, 1), ErrBudget) {
				t.Fatal("two let returns must consume both scans")
			}
		})
	}
}

func TestFunctionConversionBudgets(t *testing.T) {
	for _, tc := range []struct {
		name       string
		input      xdm.Sequence
		nodes      int
		operations int
		want       error
	}{
		{"type scan", xdm.NewRangeSequence(1, 1000), 2000, 16, ErrOpLimit},
		{"array atomization", xdm.ItemSlice{xdm.NewArray([]xdm.Sequence{xdm.NewRangeSequence(1, 1000)})}, 2000, 16, ErrOpLimit},
		{"atomized item cap", xdm.ItemSlice{xdm.NewArray([]xdm.Sequence{xdm.NewRangeSequence(1, 1000)})}, 10, 2000, ErrNodeSetLimit},
		{"small typed range", xdm.NewRangeSequence(1, 10), 20, 100, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, target := range []string{xdm.TypeInteger, xdm.TypeAnyAtomicType} {
				operations := 0
				ec := &evalContext{version: 31, maxNodes: tc.nodes, opLimit: tc.operations, opCount: &operations}

				_, err := coerceToSequenceTypeE(t.Context(), tc.input, stAtomic(target, xdm.OccurrenceZeroOrMore), ec)
				if !errors.Is(err, tc.want) {
					t.Fatalf("%s: got %v, want %v", target, err, tc.want)
				}
			}
		})
	}

	anyResult := stItem(xdm.OccurrenceZeroOrMore)
	fn := xdm.FunctionItem{Arity: 1, ReturnType: &anyResult, Invoke: func(_ context.Context, args []xdm.Sequence) (xdm.Sequence, error) { return args[0], nil }}
	functionType := stFunc([]xdm.SequenceType{stAtomic(xdm.TypeString, xdm.OccurrenceExactlyOne)}, stAtomic(xdm.TypeString, xdm.OccurrenceExactlyOne))
	functionType.Occurrence = xdm.OccurrenceZeroOrMore

	_, err := coerceToSequenceTypeE(t.Context(), xdm.ItemSlice{fn, fn}, functionType, &evalContext{version: 31, maxNodes: 1})
	if !errors.Is(err, ErrNodeSetLimit) {
		t.Fatal("function sequence conversion ignored the node budget", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = coerceToSequenceTypeE(ctx, xdm.NewRangeSequence(1, 1000), stAtomic(xdm.TypeInteger, xdm.OccurrenceZeroOrMore), &evalContext{version: 31})
	if !errors.Is(err, context.Canceled) {
		t.Fatal("typed sequence scan ignored cancellation", err)
	}
}

func TestNamedFunctionArityCapacity(t *testing.T) {
	maximum := new(big.Int).SetUint64(uint64(^uint(0) >> 1))
	source := "function-arity(concat#" + maximum.String() + ")"

	compiled, err := NewCompiler().Language(31, nil).Compile(source)
	if err != nil {
		t.Fatal(err)
	}

	result, err := NewEvaluator(DefaultEvaluatorOptions).Evaluate(t.Context(), compiled, nil)
	if err != nil || result.StringValue() != maximum.String() {
		t.Fatal("representable arity changed", result, err)
	}

	tooLarge := new(big.Int).Add(maximum, big.NewInt(1))
	_, err = NewCompiler().Language(31, nil).Compile("concat#" + tooLarge.String())

	var detail *xdm.Error
	if !errors.As(err, &detail) || detail.Code != errCodeFOAR0002 {
		t.Fatal("arity overflow was narrowed or misclassified", err)
	}
}

func TestErrorObjectASTAndVM(t *testing.T) {
	source := `error(QName('urn:application','e:FAIL'),'details',(42,map{'n':7},[1,2],upper-case#1))`
	ast, err := Parse(source)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{runtimeASTMode, "VM"} {
		t.Run(mode, func(t *testing.T) {
			var raised error
			if mode == runtimeASTMode {
				ec := NewEvaluator(DefaultEvaluatorOptions).newEvalCtx(nil)
				ec.version = 31
				_, raised = evaluateRuntimeAST(t.Context(), ec, ast)
			} else {
				expression, err := NewCompiler().Language(31, nil).CompileExpr(ast)
				if err != nil {
					t.Fatal(err)
				}
				_, raised = NewEvaluator(DefaultEvaluatorOptions).Evaluate(t.Context(), expression, nil)
			}
			var detail *xdm.Error
			if !errors.As(raised, &detail) || detail.CodeQName().URI != "urn:application" || xdm.SequenceLen(detail.Value) != 4 {
				t.Fatal(raised)
			}
			check, err := Parse(`$err:value[1] eq 42 and $err:value[2]?n eq 7 and $err:value[3]?2 eq 2 and $err:value[4]('mixed') eq 'MIXED'`)
			if err != nil {
				t.Fatal(err)
			}
			ec := NewEvaluator(DefaultEvaluatorOptions).newEvalCtx(nil)
			ec.version = 31
			result, err := evaluateRuntimeAST(t.Context(), buildCatchContext(ec, detail), check)
			if err != nil || xdm.SequenceLen(result) != 1 || result.Get(0).(xdm.AtomicValue).Value != true {
				t.Fatal(result, err)
			}
		})
	}
}

// Identifiers outlive their nodes: a collected temporary must never lend its
// identifier to a later allocation in the same transformation.
func TestGeneratedIDsSurviveCollection(t *testing.T) {
	seen := make(map[string]struct{}, 2048)
	createID := func() string {
		doc := xdm.NewDefaultDocument()
		node, err := doc.CreateElement("temporary")
		if err != nil {
			t.Fatal(err)
		}
		id := StableNodeID(node)
		if StableNodeID(node) != id {
			t.Fatal("same node changed identity")
		}
		return id
	}
	for i := range 2048 {
		if i%64 == 0 {
			runtime.GC()
		}
		id := createID()
		if _, exists := seen[id]; exists {
			t.Fatalf("distinct temporary nodes shared identifier %q at allocation %d", id, i)
		}
		seen[id] = struct{}{}
	}
}

func TestGeneratedIDConcurrentSnapshot(t *testing.T) {
	doc := xdm.NewDefaultDocument()
	node, err := doc.CreateElement("shared")
	if err != nil {
		t.Fatal(err)
	}
	ids := make(chan string, 32)
	var workers sync.WaitGroup
	for range 32 {
		workers.Go(func() { ids <- StableNodeID(node) })
	}
	workers.Wait()
	close(ids)
	want := StableNodeID(node)
	for id := range ids {
		if id != want {
			t.Fatal("concurrent identity changed", id, want)
		}
	}
}

func TestNumericPredicateASTAndVM(t *testing.T) {
	for _, source := range []string{
		`count((1,2)[1.00000000000000000000000000000000000000001]) eq 0`,
		`count(parse-xml('<r><n/><n/></r>')/*/*[1.00000000000000000000000000000000000000001]) eq 0`,
		`count((parse-xml('<r><n/><n/></r>')/*/*)[1.00000000000000000000000000000000000000001]) eq 0`,
		`map{([], [1]): 'value'}?1 eq 'value'`,
		`string-join([10,20]?([1,2]) ! string(), ',') eq '10,20'`,
	} {
		ast, err := Parse(source)
		if err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{runtimeASTMode, "VM"} {
			t.Run(mode+source, func(t *testing.T) {
				var result *Result
				var evalErr error
				if mode == runtimeASTMode {
					ec := NewEvaluator(DefaultEvaluatorOptions).newEvalCtx(nil)
					ec.version = 31
					seq, err := evaluateRuntimeAST(t.Context(), ec, ast)
					evalErr = err
					result = &Result{seq: seq}
				} else {
					compiled, err := NewCompiler().Language(31, nil).CompileExpr(ast)
					if err != nil {
						t.Fatal(err)
					}
					result, evalErr = NewEvaluator(DefaultEvaluatorOptions).Evaluate(t.Context(), compiled, nil)
				}
				if evalErr != nil {
					t.Fatal(evalErr)
				}
				value, err := result.EBV()
				if err != nil || !value {
					t.Fatal(value, err)
				}
			})
		}
	}
}

// The rows below are the literal boolean cells of XPath 3.0/3.1 §2.5.6.1,
// not values derived from this implementation. Integer/integer instantiates
// subtype-itemtype(Ai,Bi)=true; integer/string instantiates it as false.
func TestSequenceSubtypePublishedTable(t *testing.T) {
	for _, pair := range []struct {
		name   string
		target string
		same   bool
	}{
		{"same item type", "xs:integer", true},
		{"disjoint item types", "xs:string", false},
	} {
		columns := []string{"empty-sequence()", pair.target + "?", pair.target + "*", pair.target, pair.target + "+", "xs:error"}
		rows := []struct {
			source string
			cells  [6]bool
		}{
			{"empty-sequence()", [6]bool{true, true, true, false, false, false}},
			{"xs:integer?", [6]bool{false, pair.same, pair.same, false, false, false}},
			{"xs:integer*", [6]bool{false, false, pair.same, false, false, false}},
			{"xs:integer", [6]bool{false, pair.same, pair.same, pair.same, pair.same, false}},
			{"xs:integer+", [6]bool{false, false, pair.same, false, pair.same, false}},
			{"xs:error", [6]bool{true, true, true, true, true, true}},
			// The prose directly below the table specifies these aliases.
			{"xs:error+", [6]bool{true, true, true, true, true, true}},
			{"xs:error?", [6]bool{true, true, true, false, false, false}},
			{"xs:error*", [6]bool{true, true, true, false, false, false}},
		}
		for _, version := range []int{30, 31} {
			for _, row := range rows {
				for column, target := range columns {
					t.Run(fmt.Sprintf("%d/%s/%s to %s", version, pair.name, row.source, target), func(t *testing.T) {
						if os.Getenv("XMLSEC_PROOF_CAPTURE") == "1" {
							t.Logf("P3_VECTOR %q", strconv.FormatBool(row.cells[column]))
						}
						sourceType, err := ParseSequenceType(row.source)
						if err != nil {
							t.Fatal(err)
						}
						targetType, err := ParseSequenceType(target)
						if err != nil {
							t.Fatal(err)
						}
						got := isSequenceSubtype(sourceType, targetType, &evalContext{version: version})
						if got != row.cells[column] {
							t.Fatalf("published subtype(%s,%s) = %t; got %t", row.source, target, row.cells[column], got)
						}
					})
				}
			}
		}
	}
}

func TestProcessingInstructionTargetParsers(t *testing.T) {
	for _, version := range []int{10, 20, 30, 31} {
		for _, target := range []string{`p`, `' p '`, "'\t p\r\n '", `if`, `'é'`, "'\u1680p'", `''`, `'bad name'`, `'p:q'`, "'\u00a0p'", "'\u0085p'", "'\u2003p'"} {
			for _, direct := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d/%t/%s", version, direct, target), func(t *testing.T) {
					lexer, err := newVersionLexer("processing-instruction("+target+")", version)
					if err != nil {
						t.Fatal(err)
					}
					if direct {
						_, _, _, err = tryCompileDirectFromLexer(lexer)
					} else {
						_, err = parseWithLexer(lexer)
					}
					invalid := target == `''` || target == `'bad name'` || target == `'p:q'` || strings.ContainsAny(target, "\u00a0\u0085\u2003")
					var detail *xdm.Error
					if version != 10 && invalid {
						if !errors.As(err, &detail) || detail.Code != lexicon.ErrXPTY0004 {
							t.Fatalf("%v, want XPTY0004", err)
						}
					} else if err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	}
	for _, target := range []string{" p ", "\t p\r\n ", "é", "\u1680p", "", "bad name", "p:q", "\u00a0p", "\u0085p", "\u2003p"} {
		t.Run("bound/"+target, func(t *testing.T) {
			parsed, parseErr := ParseSequenceType("function(processing-instruction('" + target + "')) as processing-instruction('" + target + "')")
			raw := xdm.SequenceType{ItemTest: xdm.PITest{Target: target, HasTarget: true}}
			bound, bindErr := BindSequenceType(t.Context(), raw, nil, "")
			want := collapseXMLWhitespace(target)
			if !ValidNCName(want) {
				for _, err := range []error{parseErr, bindErr} {
					var detail *xdm.Error
					if !errors.As(err, &detail) || detail.Code != lexicon.ErrXPTY0004 {
						t.Fatalf("%v, want XPTY0004", err)
					}
				}
				return
			}
			if parseErr != nil || bindErr != nil {
				t.Fatal(parseErr, bindErr)
			}
			fn := parsed.ItemTest.(xdm.FunctionTest)
			if fn.ParamTypes[0].ItemTest.(xdm.PITest).Target != want || fn.ReturnType.ItemTest.(xdm.PITest).Target != want || bound.ItemTest.(xdm.PITest).Target != want {
				t.Fatal("inconsistent normalized targets", parsed, bound)
			}
			if !isSequenceSubtype(raw, bound, &evalContext{version: 31}) {
				t.Fatal("PI signature subtyping did not normalize its target")
			}
		})
	}
}

func TestProcessingInstructionTargetsASTAndVM(t *testing.T) {
	for source, want := range map[string]string{
		`count(parse-xml('<r><?p a?><?if b?></r>')/r/processing-instruction(' p '))`:                                  "1",
		`count(parse-xml('<r><?p a?><?if b?></r>')/r/processing-instruction(if))`:                                     "1",
		`(function() as processing-instruction(' p ') {error()}) instance of function() as processing-instruction(p)`: "true",
		`(function() as processing-instruction(p) {error()}) instance of function() as processing-instruction(' q ')`: "false",
	} {
		ast, err := Parse(source)
		if err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{runtimeASTMode, "VM"} {
			t.Run(mode+"/"+source, func(t *testing.T) {
				var result xdm.Sequence
				var err error
				if mode == runtimeASTMode {
					ec := NewEvaluator(DefaultEvaluatorOptions).newEvalCtx(nil)
					ec.version = 31
					result, err = evaluateRuntimeAST(t.Context(), ec, ast)
				} else {
					compiled, compileErr := NewCompiler().Language(31, nil).CompileExpr(ast)
					if compileErr != nil {
						t.Fatal(compileErr)
					}
					var value *Result
					value, err = NewEvaluator(DefaultEvaluatorOptions).Evaluate(t.Context(), compiled, nil)
					if err == nil {
						result = value.Sequence()
					}
				}
				if err != nil || xdm.SequenceLen(result) != 1 || fmt.Sprint(result.Get(0).(xdm.AtomicValue).Value) != want {
					t.Fatalf("%v, %v; want %s", result, err, want)
				}
			})
		}
	}
}

func TestDocumentSnapshotControlAndPolicyFailures(t *testing.T) {
	for _, failure := range []error{ErrBudget, ErrNodeSetLimit, context.Canceled, context.DeadlineExceeded, &xdm.ResourceAccessError{Cause: errors.New("read policy")}} {
		t.Run(failure.Error(), func(t *testing.T) {
			ctx := WithInvocationScope(t.Context())
			scope := new(byte)
			loads := 0
			doc := xdm.NewDocument("1.0", "UTF-8", 0)
			load := func() (*xdm.Document, error) {
				loads++
				if loads == 1 {
					return nil, failure
				}
				return doc, nil
			}
			if result, err := DocumentLoadSnapshot(ctx, scope, "urn:snapshot", load); result != nil || !errors.Is(err, failure) {
				t.Fatal(result, err)
			}
			if result, err := DocumentLoadSnapshot(ctx, scope, "urn:snapshot", load); result != doc || err != nil || loads != 2 {
				t.Fatal("control/policy failure was retained", result, err, loads)
			}
		})
	}
}

func TestWalkExprVisitsNestedPredicatesAndArguments(t *testing.T) {
	expr, err := Parse(`for $x in /root/item[position() = 1] return concat(string($x), 'suffix')`)
	if err != nil {
		t.Fatal(err)
	}

	var calls []string

	WalkExpr(expr, func(e Expr) bool {
		if call, ok := e.(FunctionCall); ok {
			calls = append(calls, call.Name)
		}

		return true
	})

	if want := []string{"position", "concat", "string"}; !slices.Equal(calls, want) {
		t.Fatalf("visited calls %v, want %v", calls, want)
	}
}

func TestWalkExprPrunesChildren(t *testing.T) {
	left := &BinaryExpr{Left: LiteralExpr{Value: "hidden"}, Right: LiteralExpr{Value: "hidden"}}
	root := &BinaryExpr{Left: left, Right: LiteralExpr{Value: "visible"}}

	var literals []string

	visited := 0

	WalkExpr(root, func(e Expr) bool {
		visited++
		if visited == 2 {
			return false
		}

		if literal, ok := e.(LiteralExpr); ok {
			value, ok := literal.Value.(string)
			if !ok {
				t.Fatal("unexpected literal")
			}

			literals = append(literals, value)
		}

		return true
	})

	if visited != 3 || !slices.Equal(literals, []string{"visible"}) {
		t.Fatalf("pruning visited %d nodes, literals %q", visited, literals)
	}

	WalkExpr(nil, func(Expr) bool { t.Fatal("nil expression visited"); return true })
}

func TestStreamFnLocalName(t *testing.T) {
	const positionName = "position"

	for _, tc := range []struct {
		name    string
		prefix  string
		want    string
		builtin bool
	}{
		{positionName, "", positionName, true},
		{"last", "fn", "last", true},
		{positionName, "custom", positionName, false},
		{"Q{http://www.w3.org/2005/xpath-functions}position", "", positionName, true},
		{"Q{urn:custom}position", "", positionName, false},
		{"Q{unterminated", "", "Q{unterminated", false},
	} {
		got, builtin := lexicalFnLocalName(tc.name, tc.prefix)
		if got != tc.want || builtin != tc.builtin {
			t.Errorf("%q/%q = %q,%v; want %q,%v", tc.name, tc.prefix, got, builtin, tc.want, tc.builtin)
		}
	}
}

func TestFunctionConversionAtomizationBeforeCasting(t *testing.T) {
	badNumber := xdm.AtomicValue{TypeName: xdm.TypeUntypedAtomic, Value: "bad"}
	input := xdm.ItemSlice{badNumber, xdm.NewMap(nil)}
	_, err := coerceToSequenceTypeE(t.Context(), input, stAtomic(xdm.TypeInteger, xdm.OccurrenceZeroOrMore), &evalContext{version: 31})
	var detail *xdm.Error
	if !errors.As(err, &detail) || detail.Code != lexicon.ErrFOTY0013 {
		t.Fatal("cast hid a later typed-value error", err)
	}

	for _, target := range []string{xdm.TypeInteger, xdm.TypeAnyAtomicType} {
		original := xdm.AtomicValue{TypeName: xdm.TypeUntypedAtomic, Value: "42"}
		input := xdm.ItemSlice{xdm.NewArray([]xdm.Sequence{xdm.ItemSlice{original}})}
		converted, err := coerceToSequenceTypeE(t.Context(), input, stAtomic(target, xdm.OccurrenceZeroOrMore), &evalContext{version: 31})
		if err != nil || converted.Len() != 1 {
			t.Fatal(target, err)
		}
		value, ok := converted.Get(0).(xdm.AtomicValue)
		if !ok || target == xdm.TypeAnyAtomicType && (value.TypeName != xdm.TypeUntypedAtomic || value.StringVal() != "42") || target == xdm.TypeInteger && (value.TypeName != xdm.TypeInteger || value.BigInt().Cmp(big.NewInt(42)) != 0) {
			t.Fatal("conversion changed atomic value/type", target, value)
		}
		array, ok := input[0].(xdm.ArrayItem)
		if !ok {
			t.Fatal("conversion replaced the caller's array")
		}
		if member := array.MembersView()[0].Get(0); member != original {
			t.Fatal("conversion mutated an array member", member)
		}
	}
}

func TestBoundedAtomizationOrderAndStop(t *testing.T) {
	first := xdm.AtomicValue{TypeName: xdm.TypeString, Value: "first"}
	second := xdm.AtomicValue{TypeName: xdm.TypeInteger, Value: int64(2)}
	input := xdm.ItemSlice{xdm.NewArray([]xdm.Sequence{
		nil,
		xdm.ItemSlice{first, xdm.NewArray([]xdm.Sequence{nil, xdm.ItemSlice{second}})},
		xdm.ItemSlice{xdm.NewMap(nil)}, // Must not be visited after a stop.
	})}
	for _, stopError := range []error{nil, errors.New("destination stopped")} {
		var got []xdm.AtomicValue
		err := atomizeBounded(t.Context(), nil, input, func(value xdm.AtomicValue) (bool, error) {
			got = append(got, value)
			return len(got) < 2, stopError
		})
		want := []xdm.AtomicValue{first, second}
		if stopError != nil {
			want = want[:1]
		}
		if !errors.Is(err, stopError) || !slices.Equal(got, want) {
			t.Fatal("atomization changed order, stop or error", got, err)
		}
	}
	var detail *xdm.Error
	if err := atomizeBounded(t.Context(), nil, input, func(xdm.AtomicValue) (bool, error) {
		return true, nil
	}); !errors.As(err, &detail) || detail.Code != lexicon.ErrFOTY0013 {
		t.Fatal("atomization lost the later map error", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	if err := atomizeBounded(ctx, nil, input, func(xdm.AtomicValue) (bool, error) {
		cancel()
		return true, nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatal("atomization lost cancellation", err)
	}
}

func TestJSONNodeWriterBoundaries(t *testing.T) {
	input := strings.Repeat("abc", 1400) + "é雪😀/\"\\\n\t" + strings.Repeat("z", 4100)
	for _, ascii := range []bool{false, true} {
		var repertoire func(rune) bool
		if ascii {
			repertoire = func(r rune) bool { return r < 128 }
		}
		var want bytes.Buffer
		if err := WriteJSONString(t.Context(), &want, input, nil, "", repertoire); err != nil {
			t.Fatal(err)
		}
		expected := want.String()[1 : want.Len()-1]
		for _, chunk := range []int{1, 2, 3, 4, 4095, 4096, 4097} {
			var got bytes.Buffer
			w := jsonNodeWriter{ctx: t.Context(), dst: &got, canEncode: repertoire}
			for at := 0; at < len(input); {
				end := min(len(input), at+chunk)
				if n, err := w.Write([]byte(input[at:end])); err != nil || n != end-at {
					t.Fatal(chunk, n, err)
				}
				at = end
			}
			if w.tailSize != 0 || got.String() != expected {
				t.Fatalf("chunk %d ascii %v: incorrect escaped UTF-8", chunk, ascii)
			}
		}
	}
	for _, input := range []string{"x", "/", "é"} {
		w := jsonNodeWriter{ctx: t.Context(), dst: jsonShortWriter{}}
		if _, err := w.Write([]byte(input)); !errors.Is(err, io.ErrShortWrite) {
			t.Fatal("short write lost", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w := jsonNodeWriter{ctx: ctx, dst: io.Discard}
	if _, err := w.Write([]byte("x")); !errors.Is(err, context.Canceled) {
		t.Fatal("cancel lost", err)
	}
}

func TestJSONNodeWriterBudgets(t *testing.T) {
	for _, limit := range []struct{ operations, bytes int }{{5, 64}, {100, 63}} {
		var out bytes.Buffer
		ctx := WithBudget(t.Context(), limit.operations, 100, limit.bytes, 100)
		w := jsonNodeWriter{ctx: ctx, dst: &out}
		if n, err := w.Write(bytes.Repeat([]byte{'x'}, 64)); n != 0 || !errors.Is(err, ErrBudget) || out.Len() != 0 {
			t.Fatalf("escaped byte/work budget: %d, %v, %d", n, err, out.Len())
		}
	}
}

func FuzzSubstringRuneSemantics(f *testing.F) {
	f.Add("а🙂e\u0301𐀀", 1.5, 3.0, true)
	f.Add("a\xff\xfeb", 2.0, 2.0, true)
	f.Add("abc", math.Inf(-1), math.Inf(1), true)
	f.Fuzz(func(t *testing.T, source string, start, length float64, bounded bool) {
		if len(source) > 4096 {
			t.Skip()
		}

		checkSubstring(t, source, start, length, bounded)
	})
}

func BenchmarkSubsequenceSkippedPrefix(b *testing.B) {
	args := []xdm.Sequence{xdm.NewRangeSequence(1, 10_000_000), xdm.SingleInteger(9_999_996), xdm.SingleInteger(5)}
	b.ReportAllocs()
	for b.Loop() {
		result, err := fnSubsequence(b.Context(), args)
		if err != nil || xdm.SequenceLen(result) != 5 {
			b.Fatal(result, err)
		}
	}
}

func BenchmarkDeepEqualWideAttributes(b *testing.B) {
	var source strings.Builder
	source.WriteString(`<r `)
	for i := range 2000 {
		fmt.Fprintf(&source, "a%d='v' ", i)
	}
	source.WriteString(`/>`)
	limits := tree.DefaultLimits()
	limits.MaxAttributesPerElement = 2000
	doc, err := (xdm.ParseOptions{Limits: limits}).Parse(b.Context(), []byte(source.String()))
	if err != nil {
		b.Fatal(err)
	}
	attributes := doc.DocumentElement().Attributes()
	attributeItems := make(xdm.ItemSlice, len(attributes))
	for i, attribute := range attributes {
		attributeItems[i] = xdm.NodeItem{Node: attribute}
	}
	for _, tc := range []struct {
		name string
		seq  xdm.Sequence
	}{
		{"element", xdm.SingleNode(doc.DocumentElement())},
		{"attribute nodes", attributeItems},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				result, err := fnDeepEqual(b.Context(), []xdm.Sequence{tc.seq, tc.seq})
				if err != nil || !result.Get(0).(xdm.AtomicValue).BooleanVal() {
					b.Fatal(result, err)
				}
			}
		})
	}
}

func BenchmarkDeepEqualMapLookup(b *testing.B) {
	entries := make([]xdm.MapEntry, 2000)
	for i := range entries {
		entries[i] = xdm.MapEntry{Key: xdm.AtomicValue{TypeName: xdm.TypeString, Value: strconv.Itoa(i)}, Value: xdm.SingleInteger(int64(i))}
	}
	seq := xdm.ItemSlice{xdm.NewMap(entries)}
	b.ReportAllocs()
	for b.Loop() {
		result, err := fnDeepEqual(b.Context(), []xdm.Sequence{seq, seq})
		if err != nil || !result.Get(0).(xdm.AtomicValue).BooleanVal() {
			b.Fatal(result, err)
		}
	}
}

func BenchmarkRegexRuntimeCache(b *testing.B) {
	source := `^\i\c*[0-9]+$`
	b.Run("ColdCompile", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := compileXPathRegexUncached(source, ""); err != nil {
				b.Fatal(err)
			}
		}
	})
	owner := &evaluationRuntime{}
	ctx := withFnContext(b.Context(), &evalContext{runtime: owner})
	if _, err := compileXPathRegex(ctx, source, ""); err != nil {
		b.Fatal(err)
	}
	b.Run("Warm", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := compileXPathRegex(ctx, source, ""); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("ParallelWarm", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				if _, err := compileXPathRegex(ctx, source, ""); err != nil {
					b.Error(err)
					return
				}
			}
		})
	})
}

func evaluateRuntimeAST(ctx context.Context, ec *evalContext, expr Expr) (xdm.Sequence, error) {
	return evalWith(func(ctx context.Context, ec *evalContext, expr Expr) (xdm.Sequence, error) {
		return dispatchExpr(evaluateRuntimeAST, ctx, ec, expr)
	}, ctx, ec, expr)
}

func checkSubstring(t *testing.T, source string, start, length float64, bounded bool) {
	t.Helper()

	args := []xdm.Sequence{xdm.SingleString(source), xdm.SingleDouble(start)}
	if bounded {
		args = append(args, xdm.SingleDouble(length))
	}

	actual, err := fnSubstring(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}

	var expected strings.Builder

	roundedStart := roundHalfUpFloat(start, 0)

	for i, r := range []rune(source) {
		p := float64(i + 1)
		if p >= roundedStart && (!bounded || p < roundedStart+roundHalfUpFloat(length, 0)) {
			expected.WriteRune(r)
		}
	}

	value, ok := actual.Get(0).(xdm.AtomicValue)
	if !ok || value.StringVal() != expected.String() {
		t.Fatalf("substring(%.80q, %v, %v), bounded=%v: %.80q, want %.80q", source, start, length, bounded, value.StringVal(), expected.String())
	}
}
