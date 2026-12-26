package pattern //nolint:testpackage // Tests private regex grammar and Unicode translation.

import (
	"strings"
	"testing"
	"unicode"
)

func TestTranslateXPathCharacterClasses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		pattern string
		yes     string
		no      string
		dotAll  bool
	}{
		{`^\s$`, "\t", "\u00a0", false},
		{`^\d$`, "٣", "A", false},
		{`^\i\c*$`, "p:name-1", "1name", false},
		{`^.$`, "x", "\r", false},
		{`^.$`, "\r", "", true},
		{`^\p{IsBasicLatin}+$`, "Ab1", "é", false},
	} {
		t.Run(tc.pattern+tc.yes, func(t *testing.T) {
			t.Parallel()
			translated, err := translateRegex(tc.pattern, tc.dotAll, false, xpathSyntax)
			if err != nil {
				t.Fatal(err)
			}

			compiled, err := Compile(translated, Options{Property: resolveXPathProperty})
			if err != nil {
				t.Fatal(err)
			}

			yes, err := compiled.Match(t.Context(), tc.yes, Work{})
			if err != nil {
				t.Fatal(err)
			}

			no, err := compiled.Match(t.Context(), tc.no, Work{})
			if err != nil {
				t.Fatal(err)
			}

			if !yes || no {
				t.Fatalf("translated %q: expected match %q and rejection %q", translated, tc.yes, tc.no)
			}
		})
	}
}

func TestCompileSchemaPattern(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		source string
		xsd11  bool
		match  string
		reject string
	}{
		{"literal anchors", "^a$", false, "^a$", "a"},
		{"whole value", "a", true, "a", "ab"},
		{"legacy block spelling", `\p{IsBaſicLatin}`, false, "A", "α"},
		{"legacy private use", `\p{IsPrivateUſe}`, false, "\uE000", "\U000F0000"},
		{"unknown block in 1.1", `[\p{IsNoSuchBlock}-[a]]`, true, "b", "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			program, err := CompileSchemaPattern(tc.source, tc.xsd11)
			if err != nil {
				t.Fatal(err)
			}
			for _, value := range []string{tc.match, tc.reject} {
				got, err := program.Match(t.Context(), value, Work{})
				if err != nil || got != (value == tc.match) {
					t.Errorf("Match(%q) = %v, %v", value, got, err)
				}
			}
		})
	}

	for _, source := range []string{`\p{IsNoSuchBlock}`, `\p{IsBasİcLatin}`, `[a-d-b-c]`, "(?:a)"} {
		if _, err := CompileSchemaPattern(source, false); err == nil {
			t.Errorf("XSD 1.0 accepted %q", source)
		}
	}
}

func TestSchemaPatternCacheUsesEdition(t *testing.T) {
	t.Parallel()

	const source = `\p{IsPrivateUse}`
	schema10, err := CompileSchemaPattern(source, false)
	if err != nil {
		t.Fatal(err)
	}
	schema11, err := CompileSchemaPattern(source, true)
	if err != nil {
		t.Fatal(err)
	}
	assertRegexMatch(t, schema10, "\U000F0000", false)
	assertRegexMatch(t, schema11, "\U000F0000", true)

	cached, err := CompileSchemaPattern(source, false)
	if err != nil || cached != schema10 {
		t.Fatalf("cached XSD 1.0 program = %p, %v, want %p", cached, err, schema10)
	}
}

func TestValidateXPathRegex(t *testing.T) {
	t.Parallel()
	for _, p := range []string{`(?=a)`, `(?<=a)b`, `(?i)a`} {
		if err := rejectPerlSpecific(p, xpathSyntax); err == nil {
			t.Errorf("Perl construct %q accepted", p)
		}
	}

	for _, p := range []string{`\p{UnknownProperty}`, `[a-z`} {
		if err := validateRegex(p, false, xpathSyntax); err == nil {
			t.Errorf("invalid pattern %q accepted", p)
		}
	}

	if hasXPathBackrefs(`\\1`) || !hasXPathBackrefs(`(a)\1`) {
		t.Fatal("escaped slash confused with back-reference")
	}

	if err := validateRegex(`(a)\1`, false, xpathSyntax); err == nil {
		t.Fatal("back-reference accepted while disabled")
	}
}

func BenchmarkTranslation(b *testing.B) {
	for _, tc := range []struct {
		name   string
		source string
		valid  bool
	}{
		{"Short", `^\i\c*$`, true},
		{"Unicode", `^[\p{L}-[\p{IsBasicLatin}]]+$`, true},
		{"Large", strings.Repeat(`[a-z-[aeiou]]`, 256), true},
		{"Malformed", strings.Repeat(`[a-z]`, 256) + `\p{UnknownProperty}`, false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_, err := translateRegex(tc.source, false, false, xpathSyntax)
				if (err == nil) != tc.valid {
					b.Fatal(err)
				}
			}
		})
	}
	// resolveXPathProperty is a shared immutable Unicode-table lookup; independent
	// parallel calls exercise its supported concurrent use without a fake cache.
	b.Run("PropertyParallel", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				if resolveXPathProperty("IsBasicLatin") == nil {
					b.Error("missing property")
					return
				}
			}
		})
	})
}

func TestTranslateCharacterClassesAndSubtraction(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		source, yes, no string
	}{
		{`[a-z-[aeiou]]+`, "bcdf", "ae"},
		{`[a-z-[d-f-[e]]]`, "e", "d"},
		{`[\i-[A-Z]]`, "é", "A"},
		{`[\c-[\i]]`, "1", "A"},
		{`[\I]`, "1", "é"},
		{`[\C]`, " ", "-"},
		{`[\d]`, "٣", "a"},
		{`[\\d]`, `\`, "N"},
		{`[\\i]`, "i", "A"},
		{`[-\+-0]`, "/", "1"},
		{`[\D]`, "a", "٣"},
		{`[\w]`, "$", "!"},
		{`[\W]`, "!", "$"},
		{`\I`, "1", "é"},
		{`\C`, " ", "-"},
		{`\D`, "a", "٣"},
		{`\w`, "$", ","},
		{`\W`, ",", "$"},
		{`\S`, "\u00a0", "\n"},
		{`\.`, ".", "x"},
		{`[\[\]]`, "]", "a"},
		{`\P{IsBasicLatin}`, "é", "A"},
		{`[\P{Lu}]`, "a", "A"},
	} {
		t.Run(test.source, func(t *testing.T) {
			t.Parallel()
			compiled := compileXPathPattern(t, "^(?:"+test.source+")$", false, false)
			assertRegexMatch(t, compiled, test.yes, true)
			assertRegexMatch(t, compiled, test.no, false)
		})
	}
}

func TestUnicodePropertiesRemainCaseSensitiveUnderIgnoreCase(t *testing.T) {
	t.Parallel()
	// F&O 3.1 §5.6.2: the i flag leaves property escapes unchanged.
	// https://www.w3.org/TR/2017/REC-xpath-functions-31-20170321/#flags
	for _, test := range []struct{ source, yes, no string }{
		{`\p{Lu}`, "A", "a"},
		{`\p{Ll}`, "a", "A"},
		{`\p{IsBasicLatin}`, "K", "K"},
		{`\P{IsBasicLatin}`, "K", "K"},
	} {
		t.Run(test.source, func(t *testing.T) {
			t.Parallel()
			compiled := compileXPathPattern(t, "^(?:"+test.source+")$", false, true)
			assertRegexMatch(t, compiled, test.yes, true)
			assertRegexMatch(t, compiled, test.no, false)
		})
	}
}

func TestDotAllPreservesEscapedAndClassDots(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		source, yes, no string
		dotAll          bool
	}{
		{`.`, "a", "\r", false},
		{`.`, "\r", "", true},
		{`[.]`, ".", "\n", true},
		{`\.`, ".", "\r", true},
	} {
		t.Run(test.source+test.yes, func(t *testing.T) {
			t.Parallel()
			compiled := compileXPathPattern(t, "^(?:"+test.source+")$", test.dotAll, false)
			assertRegexMatch(t, compiled, test.yes, true)
			assertRegexMatch(t, compiled, test.no, false)
		})
	}
}

func TestTranslationRejectsMalformedClassesAndProperties(t *testing.T) {
	t.Parallel()
	for _, source := range []string{`[]`, `[^]`, `[a[b]]`, `[-[a]]`, `[^-[a]]`, `[a--b]`, `[--z]`, `\p{Lu`, `\p{Unknown}`, `\P{IsNoSuchBlock}`, `[\p{Unknown}]`, `\p{Greek}`} {
		t.Run(source, func(t *testing.T) {
			t.Parallel()
			if translated, err := translateRegex("prefix"+source, false, false, xpathSyntax); err == nil || translated != "" {
				t.Fatalf("Translate accepted %q or returned partial output: %q, %v", source, translated, err)
			}
		})
	}
}

func TestXSD10HyphenPlacementAndRangeEndpoints(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		source string
		valid  bool
	}{
		{`a-b`, true},
		{`[-a]`, true},
		{`[a-]`, true},
		{`[a-z]`, true},
		{`[^-a]`, true},
		{`[^a-z]`, true},
		{`[\-a]`, true},
		{`[a\-z]`, true},
		{`[a-z-[aeiou]]`, true},
		{`[a-z-[\p{IsGreek}]]`, true},
		{`[a-b-c]`, false},
		{`[^a-b-c]`, false},
		{`[a-\d]`, false},
		{`[\d-a]`, false},
		{`[a-\p{Lu}]`, false},
		{`[\p{Lu}-a]`, false},
	} {
		t.Run(test.source, func(t *testing.T) {
			t.Parallel()
			err := ValidateXPathXSD10(test.source)
			if (err == nil) != test.valid {
				t.Fatalf("XSD 1.0 hyphen validation = %v; want valid=%v", err, test.valid)
			}
		})
	}
}

func TestBackreferenceGrammarAndCaptureNumbering(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		source, yes, no string
	}{
		{`(a)\1`, "aa", "ab"},
		{`(?:a)(b)\1`, "abb", "aba"},
		{`(a(b)\2)`, "abb", "aba"},
		{`(a)\11`, "aa1", "aaa"},
		{`(a)\1+`, "aaaa", "aa2"},
		{`(a)\12+`, "aa222", "aa2a2"},
		{`(a)\123+`, "aa2333", "aa23a23"},
		{`(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)(l)\12`, "abcdefghijkll", "abcdefghijkla2"},
		{`(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)(l)\123`, "abcdefghijkll3", "abcdefghijkla23"},
		{`(a)\` + strings.Repeat("1", 30), "aa" + strings.Repeat("1", 29), "aa"},
	} {
		t.Run(test.source, func(t *testing.T) {
			t.Parallel()
			compiled := compileXPathPattern(t, "^(?:"+test.source+")$", false, false)
			assertRegexMatch(t, compiled, test.yes, true)
			assertRegexMatch(t, compiled, test.no, false)
			if err := validateRegex(test.source, false, xpathSyntax); err == nil {
				t.Fatal("back-reference survived disabled back-references")
			}
		})
	}
	for _, source := range []string{
		`\0`, `\1(a)`, `(a\1)`, `((a)\1)`, `(?:a)\1`, `(a)\2`,
		`(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)(l\123)`,
	} {
		t.Run("invalid/"+source, func(t *testing.T) {
			t.Parallel()
			if err := validateRegex(source, true, xpathSyntax); err == nil {
				t.Fatal("invalid or open capture reference accepted")
			}
		})
	}
}

func TestBackreferenceDetectionSkipsEscapesAndClasses(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		source string
		want   bool
	}{
		{`(a)\1`, true},
		{`[a](b)\1`, true},
		{`\[\1`, true},
		{`\\1`, false},
		{`[\1]`, false},
		{`[\\1]`, false},
		{`\١`, false},
		{"a\\", false},
		{`plain`, false},
	} {
		if got := hasXPathBackrefs(test.source); got != test.want {
			t.Errorf("hasXPathBackrefs(%q) = %v; want %v", test.source, got, test.want)
		}
	}
}

func TestQuantifierGrammarAndEscapedBraces(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ source, yes, no string }{
		{`a{2}`, "aa", "a"},
		{`a{2,}`, "aaa", "a"},
		{`a{2,3}`, "aaa", "aaaa"},
		{`(?:ab){2}`, "abab", "ab"},
		{`[{}]`, "{", "a"},
		{`\{2\}`, "{2}", "22"},
		{`\({2}`, "((", "("},
		{`\|{2}`, "||", "|"},
		{`\{{2}`, "{{", "{"},
		{`\\\({2}`, `\((`, `\(`},
	} {
		t.Run(test.source, func(t *testing.T) {
			t.Parallel()
			compiled := compileXPathPattern(t, "^(?:"+test.source+")$", false, false)
			assertRegexMatch(t, compiled, test.yes, true)
			assertRegexMatch(t, compiled, test.no, false)
		})
	}
	for _, source := range []string{`{1}a`, `a{}`, `a{,2}`, `a{2,a}`, `a{1,2,3}`, `a{2`, `a}`, `a|{2}`, `({2})`, `a{{2}}`, `\\({2})`, `\\|{2}`} {
		t.Run("invalid/"+source, func(t *testing.T) {
			t.Parallel()
			if err := validateRegex(source, true, xpathSyntax); err == nil {
				t.Fatal("invalid quantifier grammar accepted")
			}
		})
	}
}

func TestPerlSpecificSyntaxAndEscapedLookalikes(t *testing.T) {
	t.Parallel()
	for _, source := range []string{`\b`, `\B`, `\A`, `\Z`, `\z`, `\x41`, `\u0041`, `\U00000041`, `(?i)a`, `(?=a)`, `(?!a)`, `(?<=a)b`, `(?<name>a)`, `(?>a)`, `[a](?=b)`, `[a-[b]](?=c)`, `\[(?=a)`, `[\\](?=a)`, `[\]](?=a)`} {
		if err := rejectPerlSpecific(source, xpathSyntax); err == nil {
			t.Errorf("Perl syntax accepted: %q", source)
		}
	}
	for _, source := range []string{`(?:a)`, `\\b`, `\(\?`, `\p{Lu}`, `plain`, `[(?]`, `[(?=]`, `[(?-[?]]`, `[\](?]`} {
		if err := rejectPerlSpecific(source, xpathSyntax); err != nil {
			t.Errorf("XPath syntax rejected: %q: %v", source, err)
		}
	}
}

func TestCharacterClassGroupLookalikesRemainLiteral(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ source, yes, no string }{
		{`[(?]`, "(", "a"},
		{`[(?=]`, "=", "a"},
		{`[(?-[?]]`, "(", "?"},
		{`[\](?]`, "]", "a"},
	} {
		compiled := compileXPathPattern(t, "^(?:"+test.source+")$", false, false)
		assertRegexMatch(t, compiled, test.yes, true)
		assertRegexMatch(t, compiled, test.no, false)
	}
}

func TestUnicodeBlockResolverBoundsAndUnknownNames(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name        string
		first, last rune
	}{
		{"IsBasicLatin", 0, 0x7f},
		{"IsEmoticons", 0x1f600, 0x1f64f},
	} {
		table := resolveXPathProperty(test.name)
		if table == nil || !unicode.Is(table, test.first) || !unicode.Is(table, test.last) || unicode.Is(table, test.last+1) {
			t.Fatal("Unicode block boundaries lost", test.name)
		}
		if test.first > 0 && unicode.Is(table, test.first-1) {
			t.Fatal("character before block accepted", test.name)
		}
	}
	for _, name := range []string{"Lu", "Greek", "Is", "IsUnknown", "Isbasiclatin"} {
		if resolveXPathProperty(name) != nil {
			t.Fatal("unknown or non-block property resolved", name)
		}
	}
}

func compileXPathPattern(t *testing.T, source string, dotAll, ignoreCase bool) *Program {
	t.Helper()
	if err := rejectPerlSpecific(source, xpathSyntax); err != nil {
		t.Fatal(err)
	}
	if err := validateRegex(source, true, xpathSyntax); err != nil {
		t.Fatal(err)
	}
	translated, err := translateRegex(source, dotAll, ignoreCase, xpathSyntax)
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := Compile(translated, Options{IgnoreCase: ignoreCase, Property: resolveXPathProperty})
	if err != nil {
		t.Fatal(err)
	}
	return compiled
}

func assertRegexMatch(t *testing.T, compiled *Program, value string, want bool) {
	t.Helper()
	if got, err := compiled.Match(t.Context(), value, Work{}); err != nil || got != want {
		t.Fatalf("Match(%q) = %v, %v; want %v", value, got, err, want)
	}
}

func TestSchemaGroupingWithoutCaptures(t *testing.T) {
	t.Parallel()
	const n = maxBacktrackGroups + 1
	for _, v := range []bool{false, true} {
		p, err := CompileSchemaPattern(strings.Repeat("(a)", n)+`[(]\)`, v)
		if err != nil {
			t.Fatal(err)
		}

		for _, suffix := range []string{"()", "(("} {
			ok, err := p.Match(t.Context(), strings.Repeat("a", n)+suffix, Work{})
			if err != nil || ok != (suffix == "()") {
				t.Fatal(v, ok, err)
			}
		}

		if _, err = CompileSchemaPattern(strings.Repeat("(", maxGroupDepth+1)+"a"+strings.Repeat(")", maxGroupDepth+1), v); err == nil {
			t.Fatal("nesting limit lost")
		}
	}
}

func TestSchema11PropertyGrammar(t *testing.T) {
	t.Parallel()
	for _, pattern := range []string{`\p{Greek}`, `[\P{Yi}]`, `\p{Cs}`, `\p{Is}`, `\P{IsNot_A_Block}`, `[\p{IsBasic Latin}]`, `\p{IsBaſicLatin}`} {
		if _, err := CompileSchemaPattern(pattern, true); err == nil {
			t.Errorf("accepted %q", pattern)
		}
	}
	for _, pattern := range []string{`\p{IsFuture-1}`, `\P{IsFuture-1}`, `\p{Isbasiclatin}`, `[\P{Isbasiclatin}]`} {
		p, err := CompileSchemaPattern(pattern, true)
		if err != nil {
			t.Fatal(err)
		}
		assertRegexMatch(t, p, "A", true)
		assertRegexMatch(t, p, "\U0001D7FF", true)
	}
}

func TestSchema11SupplementaryProperties(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		pattern, yes, no string
	}{
		{`\p{IsBasicLatin}`, "A", "α"},
		{`\p{IsTodhri}`, "\U000105C0", "A"},
		{`[\P{IsTodhri}]`, "A", "\U000105FF"},
		{`\p{IsSupplementaryPrivateUseArea-A}`, "\U000FFFFF", "\U00100000"},
		{`\p{Lu}`, "\U0001D7A8", "\U0001D7C9"},
		{`\p{M}`, "\U0001D172", "\U0001D7A8"},
		{`\d`, "\U0001D7FF", "\U0001D7CD"},
		{`[\D]`, "\U0001D7CD", "\U0001D7CE"},
		{`\p{IsPrivateUse}+`, "\uE000\U000F0000\U000FFFFD\U00100000\U0010FFFD", "\U0010FFFE"},
	} {
		p, err := CompileSchemaPattern(tc.pattern, true)
		if err != nil {
			t.Fatal(err)
		}
		assertRegexMatch(t, p, tc.yes, true)
		assertRegexMatch(t, p, tc.no, false)
	}
}
