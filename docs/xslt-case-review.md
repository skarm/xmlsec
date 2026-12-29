# XSLT 3.0 case review

Each heading links to the original [W3C catalog](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/catalog.xml) entry. The first line summarizes the differing part of the assertion and the observed result. Each entry explains how the linked rule applies to this input. See the [profile commands and controls](xslt-open-cases.md#verification-and-closure) for reproduction.

These comparisons use the original assertions. A passing control with a modified input or a reviewed expectation does not count as a publisher pass. The [XML assertion rules](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/admin/catalog-schema.xsd#L2008-L2024) retain text nodes. The [source validation default](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/admin/catalog-schema.xsd#L2657-L2670) is strip.

The 21 entries marked `wrong-error` have a different error code under the [W3C reporting rules](xslt-open-cases.md#independent-assertion-check). They remain strict failures. An error code mismatch alone does not establish which rule applies.

[Schema-aware cases](#schema-aware-42) · [Streaming cases](#streaming-30)

## Schema-aware (42)

### [accumulator-073](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/accumulator/_accumulator-test-set.xml#L1552)

Expected `Three typed books with totals 16.48, 21.43 and 37.9`. Observed `XTDE3362`.

The initial mode selects no accumulators. Copying preserves that applicability under §18.2.2. Setting use-accumulators="#all" on the mode reproduces the expected books. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTDE3362)

### [as-1303](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/attr/as/_as-test-set.xml#L2355)

Expected `7 whitespace-only text nodes`. Observed `No whitespace-only text nodes`.

The six e1 through e6 elements contain the same boolean results. The stylesheet discards indentation in the sequence constructor. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#stylesheet-stripping)

### [as-1304](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/attr/as/_as-test-set.xml#L2379)

Expected `9 whitespace-only text nodes`. Observed `No whitespace-only text nodes`.

The eight e1 through e8 elements agree on all document tests. The constructor supplies no explicit separator. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#stylesheet-stripping)

### [attribute-0301](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/insn/attribute/_attribute-test-set.xml#L160)

Expected `père in input/@value`. Observed `p%C3%A8re in input/@value`.

Serialization 3.1 Appendix D lists INPUT value as a URI attribute. HTML §7.4.12 requires escaping when enabled. Disabling URI escaping restores the literal character. [Serialization 3.1](https://www.w3.org/TR/2017/REC-xslt-xquery-serialization-31-20170321/#list-of-uri-attributes)

### [attribute-set-1508](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/attribute-set/_attribute-set-test-set.xml#L519)

Expected `2 whitespace-only text nodes`. Observed `No whitespace-only text nodes`.

The imported attribute sets produce matching colors and decorations. Template indentation between test and foocopy disappears during preprocessing. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#stylesheet-stripping)

### [attribute-set-1509](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/attribute-set/_attribute-set-test-set.xml#L539)

Expected `2 whitespace-only text nodes`. Observed `No whitespace-only text nodes`.

The imported template produces matching foocopy attributes. Neither the break before foocopy nor the trailing break is constructed. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#stylesheet-stripping)

### [error-0600a](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/misc/error/_error-test-set.xml#L4243)

Expected `XTTE0600`. Observed `XTTE0590`. W3C classification `wrong-error`.

The template parameter defaults to 3.5. XSLT 3.0 treats the default as the supplied value and cannot convert it to xs:integer. XSLT 2.0 gives XTTE0600. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTTE0590)

### [error-0610d](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/misc/error/_error-test-set.xml#L4343)

Expected `XTDE0700`. Observed `XTDE0050`. W3C classification `wrong-error`.

The stylesheet declares the missing integer parameter `records` globally. Moving the declaration into the initial template produces XTDE0700. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTDE0050)

### [error-0720a](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/misc/error/_error-test-set.xml#L5220)

Expected `XTSE0720`. Observed `XTDE0640`. W3C classification `wrong-error`.

The xsl:copy instruction enters aset1 → aset1. XSLT 3.0 reports the circularity when reached. An unused declaration succeeds. The 2.0 processor diagnoses the cycle statically. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTDE0640)

### [error-0720b](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/misc/error/_error-test-set.xml#L5240)

Expected `XTSE0720`. Observed `XTDE0640`. W3C classification `wrong-error`.

The xsl:copy instruction enters aset1 → aset2 → aset1. XSLT 3.0 reports the circularity when reached. An unused declaration succeeds. The 2.0 processor diagnoses the cycle statically. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTDE0640)

### [error-0720c](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/misc/error/_error-test-set.xml#L5260)

Expected `XTSE0720`. Observed `XTDE0640`. W3C classification `wrong-error`.

The xsl:element instruction enters a → a. XSLT 3.0 reports the circularity when reached. An unused declaration succeeds. The 2.0 processor diagnoses the cycle statically. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTDE0640)

### [error-0720d](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/misc/error/_error-test-set.xml#L5280)

Expected `XTSE0720`. Observed `XTDE0640`. W3C classification `wrong-error`.

The xsl:element instruction enters a → b → c → a. XSLT 3.0 reports the circularity when reached. An unused declaration succeeds. The 2.0 processor diagnoses the cycle statically. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTDE0640)

### [error-1370a](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/misc/error/_error-test-set.xml#L7973)

Expected `XTDE1370`. Observed `XPDY0002`. W3C classification `wrong-error`.

The one-argument unparsed-entity-uri call has no context item inside my:f. The catalog code applies to an existing node whose tree lacks a document root. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#func-unparsed-entity-uri)

### [error-1380a](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/misc/error/_error-test-set.xml#L8020)

Expected `XTDE1380`. Observed `XPDY0002`. W3C classification `wrong-error`.

The one-argument unparsed-entity-public-id call has no context item inside my:f. The catalog code applies to an existing node whose tree lacks a document root. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#func-unparsed-entity-public-id)

### [evaluate-042](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/insn/evaluate/_evaluate-test-set.xml#L751)

Expected `XPST0008`. Observed `XTDE3160 wrapping XPST0008`. W3C classification `wrong-error`.

On the second iteration the map binds p3 and leaves p2 undeclared. The XPath static error belongs to the target expression. The enclosing xsl:evaluate wraps it. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTDE3160)

### [evaluate-048](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/insn/evaluate/_evaluate-test-set.xml#L834)

Expected `An HTML document or XTDE3160`. Observed `XPTY0004`. W3C classification `wrong-error`.

The target XPath library has no document#1. Calling the empty lookup result fails the single-function type check before any request. A lookup of doc#1 succeeds locally. [XPath 3.1](https://www.w3.org/TR/xpath-31/#id-eval-function-call)

### [expose-926](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/expose/_expose-test-set.xml#L541)

Expected `XTSE3020`. Observed `<wrong/>`.

The published rules allow the name test p:f1 to match the declared zero-argument function. An explicit p:f1#99 matches nothing and gives XTSE3020. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#element-expose)

### [extension-functions-0105](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/fn/extension-functions/_extension-functions-test-set.xml#L81)

Expected `XTSE0800`. Observed `XTSE0085`. W3C classification `wrong-error`.

The xs prefix in extension-element-prefixes binds the reserved XML Schema namespace. The declaration fails even though xs:special has a fallback. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTSE0085)

### [for-each-group-085](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/insn/for-each-group/_for-each-group-test-set.xml#L1452)

Expected `No whitespace-only text nodes`. Observed `5 whitespace-only text nodes`.

Unfiltered apply-templates processes the five text children of c surrounding the four t elements. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#strip)

### [format-date-011](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/fn/format-date/_format-date-test-set.xml#L192)

Expected `Week 5 on 2006-01-30`. Observed `Week 1 on 2006-01-30`.

The Thursday of this Monday-to-Sunday week was February 2, the first Thursday of February. All other 47 dates agree. [Functions and Operators 3.1](https://www.w3.org/TR/2017/REC-xpath-functions-31-20170321/#lang-cal-place)

### [function-1701](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/function/_function-test-set.xml#L1431)

Expected `16 whitespace-only text nodes`. Observed `No whitespace-only text nodes`.

The fifteen formatted integer elements agree. Indenting the loops in the stylesheet does not insert result text. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#stylesheet-stripping)

### [import-schema-203](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/import-schema/_import-schema-test-set.xml#L3772)

Expected `XXXX9999`. Observed `XTSE0220`. W3C classification `wrong-error`.

The requested namespace `http://unexpected/` differs from the schema target `http://ns.example.com/sch002`. Correcting it exposes XTDE0040 because the case supplies no entry point. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTSE0220)

### [number-0111](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/insn/number/_number-test-set.xml#L253)

Expected `Three copies of 1881676371789154860897069003`. Observed `1881676371789154819525050370, 1881676371789154819525050369, 1881676371789154819525050368`.

The three inputs round to one binary64 value in number(). The offsets 2, 1 and 0 apply after conversion. A base of 10 produces 1003 in all three positions. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#formatting-supplied-number)

### [on-non-empty-004](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/insn/on-non-empty/_on-non-empty-test-set.xml#L67)

Expected `No whitespace-only text nodes`. Observed `4 whitespace-only text nodes`.

After emitting 23, copy-of retains the indentation surrounding all three item children of doc. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#strip)

### [on-non-empty-005](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/insn/on-non-empty/_on-non-empty-test-set.xml#L82)

Expected `No whitespace-only text nodes`. Observed `4 whitespace-only text nodes`.

Before emitting 23, copy-of retains the indentation surrounding all three item children of doc. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#strip)

### [output-0724](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/output/_output-test-set.xml#L4967)

Expected `✈ in input/@value`. Observed `%E2%9C%88 in input/@value`.

Serialization 3.1 Appendix D lists INPUT value as a URI attribute. HTML §7.4.12 requires escaping when enabled. Disabling URI escaping restores the literal character. [Serialization 3.1](https://www.w3.org/TR/2017/REC-xslt-xquery-serialization-31-20170321/#list-of-uri-attributes)

### [package-021err](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/package/_package-test-set.xml#L647)

Expected `XTSE3050`. Observed `XTSE0020`. W3C classification `wrong-error`.

Both function declaration names in the used package end in #0, outside the EQName grammar. Removing the suffixes exposes the duplicate component conflict. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTSE0020)

### [package-022err](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/package/_package-test-set.xml#L695)

Expected `XTSE3050`. Observed `XTSE0020`. W3C classification `wrong-error`.

The includeC module specifies function#0 as the component kind. Using component="function" exposes the expected conflict. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTSE0020)

### [package-200](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/package/_package-test-set.xml#L1076)

Expected `XTSE3000`. Observed `XTSE0020`. W3C classification `wrong-error`.

The version range contains literal apostrophes. Removing them selects the supplied package at version 1.0.0 and produces `<ok/>`. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTSE0020)

### [static-012](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/attr/static/_static-test-set.xml#L467)

Expected `XTDE0700`. Observed `XTDE0050`. W3C classification `wrong-error`.

The static stylesheet parameter requires an integer and has no default. It must be supplied before analysis. Supplying 111 yields 1110. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTDE0050)

### [static-013](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/attr/static/_static-test-set.xml#L506)

Expected `XTDE0050`. Observed `XTTE0590`. W3C classification `wrong-error`.

The declared default is a date. It supplies a value that fails conversion to xs:integer. Replacing the default with 0 yields 0. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTTE0590)

### [stream-210](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/insn/source-document/_source-document-test-set.xml#L475)

Expected `Compact product-1 and product-3 results`. Observed `Four and two whitespace-only nodes respectively`.

Each copied product retains text before and after foo. product-1-result.xml contains two products and product-3-result.xml contains one. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#strip)

### [type-0114](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/type/type/_type-test-set.xml#L242)

Expected `10 whitespace-only text nodes`. Observed `No whitespace-only text nodes`.

All nine type and arithmetic results agree. The literal result elements have no explicit separators. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#stylesheet-stripping)

### [type-available-0151](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/fn/type-available/_type-available-test-set.xml#L95)

Expected `false`. Observed `true`.

XSLT permits optional built-in types. The processor includes xs:dateTimeStamp even with XSD 1.0 lexical rules. The constructor and the availability check agree. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#func-type-available)

### [type-functions-0101](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/expr/type-functions/_type-functions-test-set.xml#L21)

Expected `Six true date and time tests in e1`. Observed `Six false tests in e1`.

The source in type-functions-01 omits validation. Its elements atomize to xs:untypedAtomic. Strict validation alone satisfies the original assertion. [XDM 3.1](https://www.w3.org/TR/xpath-datamodel-31/#ElementNode)

### [type-functions-0401](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/expr/type-functions/_type-functions-test-set.xml#L256)

Expected `Three true tests, years −12 and 1992, compact XML`. Observed `Three false tests, the same years and two line feeds`.

The source omits validation. Strict validation makes the tests true. Two explicit xsl:text instructions still supply line feeds absent from the expected XML. [XDM 3.1](https://www.w3.org/TR/xpath-datamodel-31/#ElementNode)

### [use-package-170](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/use-package/_use-package-test-set.xml#L430)

Expected `No whitespace-only text nodes`. Observed `3 whitespace-only text nodes`.

Processing the children of dita-doc retains the text around ph and b in the block. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#strip)

### [use-package-171](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/use-package/_use-package-test-set.xml#L444)

Expected `No whitespace-only text nodes`. Observed `3 whitespace-only text nodes`.

Explicit mode acceptance leaves the three text children of dita-doc available to built-in templates. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#strip)

### [use-package-172](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/use-package/_use-package-test-set.xml#L458)

Expected `No whitespace-only text nodes`. Observed `3 whitespace-only text nodes`.

Overriding the inline templates changes the label to right but leaves surrounding text intact. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#strip)

### [use-package-173](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/use-package/_use-package-test-set.xml#L471)

Expected `No whitespace-only text nodes`. Observed `3 whitespace-only text nodes`.

The next-match chain nests inline elements while retaining the surrounding text of dita-doc. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#strip)

### [validation-0006](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/attr/validation/_validation-test-set.xml#L95)

Expected `XTTE1555`. Observed `XTTE1540`. W3C classification `wrong-error`.

The empty color sequence constructs an empty attribute value that fails its explicit xs:integer type. Supplying 42 gives a valid attribute. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTTE1540)

### [validation-1702](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/attr/validation/_validation-test-set.xml#L1251)

Expected `XTTE1510`. Observed `XTTE1515`. W3C classification `wrong-error`.

The static parameter selects lax validation. The unknown xsi:type xs:elastic invalidates the element. Removing that attribute preserves the child with ID ABC. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTTE1515)

## Streaming (30)

### [accumulator-033s](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/accumulator/_accumulator-test-set.xml#L628)

Expected `Figure captions with numbering reset per chapter`. Observed `XTSE3300`.

The mode sets streamable="no" and names a. The declaration of a omits streamable. Explicit names require streamable declarations. Using `#all` alone satisfies the original assertion. [XSLT 3.0 §18.2.2](https://www.w3.org/TR/xslt-30/#err-XTSE3300)

### [accumulator-042](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/accumulator/_accumulator-test-set.xml#L832)

Expected `Section numbers 1, 1.1, 1.2, 1.3, 1.3.1 and 1.3.2`. Observed `XTSE3300`.

The unnamed mode lists section-nr. The section-nr declaration omits streamable. Explicit names require streamable declarations. Using `#all` alone satisfies the original assertion. [XSLT 3.0 §18.2.2](https://www.w3.org/TR/xslt-30/#err-XTSE3300)

### [accumulator-043](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/accumulator/_accumulator-test-set.xml#L848)

Expected `Histogram of books by publisher`. Observed `XTSE3300`.

The unnamed mode lists histogram. The histogram declaration omits streamable. Explicit names require streamable declarations. Using `#all` alone satisfies the original assertion. [XSLT 3.0 §18.2.2](https://www.w3.org/TR/xslt-30/#err-XTSE3300)

### [accumulator-069](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/accumulator/_accumulator-test-set.xml#L1460)

Expected `Grouped transaction counts and amounts`. Observed `XTSE3300`.

The catalog supplies false() for STREAMABLE. The mode still lists item1-count, subitem and groups explicitly. Explicit names require streamable declarations. Using `#all` alone satisfies the original assertion. [XSLT 3.0 §18.2.2](https://www.w3.org/TR/xslt-30/#err-XTSE3300)

### [accumulator-054](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/decl/accumulator/_accumulator-test-set.xml#L1152)

Expected `No whitespace-only text nodes`. Observed `7 whitespace-only text nodes`.

The shallow-copy mode preserves root indentation around all six items. The accumulator only affects group-head attributes. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#strip)

### [merge-073](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/insn/merge/_merge-test-set.xml#L1202)

Expected `Matching Arsta and Vasteras weather records`. Observed `XTSE3195 on cities`.

Both sources specify for-each-item and streamable='no'. The streamable attribute must be absent. Omitting both occurrences satisfies both assertions. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTSE3195)

### [merge-081](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/insn/merge/_merge-test-set.xml#L1336)

Expected `Matching Arsta and Vasteras weather records`. Observed `XTSE3195 on weather`.

Only the weather source uses for-each-item with streamable='no'. Omitting that attribute preserves streaming on cities and satisfies both assertions. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTSE3195)

### [merge-082](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/insn/merge/_merge-test-set.xml#L1354)

Expected `City pairs at positions 1 and 1053`. Observed `XTSE3300 on cities-counter`.

The cities source names an accumulator with no streamable='yes' declaration. Removing this reference exposes XTSE3195 on the weather source, which combines for-each-item with use-accumulators and streamable. Declaring both counters streamable and using for-each-source for the weather URI preserves both original positions while streaming the cities. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTSE3300)

### [merge-084](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/insn/merge/_merge-test-set.xml#L1392)

Expected `Arsta at position 47 and Vasteras at 966`. Observed `XPDY0002 in last()`.

Both sources are streamed, so the merge action has a position but no context size. Removing the last attribute allows both position assertions to pass. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#merge-action)

### [sf-reverse-001](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/sf-reverse/_sf-reverse-test-set.xml#L10)

Expected `1.3 1.2.2 1.2.1 1.2 1.1 1`. Observed `1 1.1 1.2 1.2.1 1.2.2 1.3`.

The final /@id step returns attribute nodes in document order even after reverse(). Replacing it with ! @id preserves the reversed sequence. [XPath 3.1](https://www.w3.org/TR/xpath-31/#id-path-expressions)

### [sf-snapshot-0201](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/sf-snapshot/_sf-snapshot-test-set.xml#L127)

Expected `14 whitespace-only text nodes`. Observed `No whitespace-only text nodes`.

The loop over per-employee snapshots constructs adjacent emp elements. Stylesheet indentation is stripped. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#stylesheet-stripping)

### [sf-snapshot-0202](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/sf-snapshot/_sf-snapshot-test-set.xml#L157)

Expected `14 whitespace-only text nodes`. Observed `No whitespace-only text nodes`.

The loop over a snapshot of the employee sequence constructs adjacent emp elements. Stylesheet indentation is stripped. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#stylesheet-stripping)

### [sf-snapshot-0203](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/sf-snapshot/_sf-snapshot-test-set.xml#L187)

Expected `4 whitespace-only text nodes`. Observed `No whitespace-only text nodes`.

The loop over the first three attribute snapshots constructs adjacent emp elements. Stylesheet indentation is stripped. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#stylesheet-stripping)

### [sf-snapshot-0204](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/sf-snapshot/_sf-snapshot-test-set.xml#L207)

Expected `4 whitespace-only text nodes`. Observed `No whitespace-only text nodes`.

The loop over snapshots of the first employee number text in each department constructs adjacent emp elements. Stylesheet indentation is stripped. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#stylesheet-stripping)

### [sf-snapshot-0205](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/sf-snapshot/_sf-snapshot-test-set.xml#L227)

Expected `4 whitespace-only text nodes`. Observed `No whitespace-only text nodes`.

The loop over three attribute snapshots selected after doc() constructs adjacent emp elements. Stylesheet indentation is stripped. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#stylesheet-stripping)

### [sf-snapshot-0206](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/sf-snapshot/_sf-snapshot-test-set.xml#L247)

Expected `4 whitespace-only text nodes`. Observed `No whitespace-only text nodes`.

The loop over a snapshot of the first three name attributes constructs adjacent emp elements. Stylesheet indentation is stripped. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#stylesheet-stripping)

### [sf-snapshot-0207](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/sf-snapshot/_sf-snapshot-test-set.xml#L267)

Expected `3 whitespace-only text nodes`. Observed `No whitespace-only text nodes`.

The loop after removing the second text snapshot constructs adjacent emp elements. Stylesheet indentation is stripped. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#stylesheet-stripping)

### [sf-snapshot-0208](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/sf-snapshot/_sf-snapshot-test-set.xml#L286)

Expected `3 whitespace-only text nodes`. Observed `No whitespace-only text nodes`.

The loop after removing the second text node before snapshotting constructs adjacent emp elements. Stylesheet indentation is stripped. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#stylesheet-stripping)

### [sf-snapshot-0209](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/sf-snapshot/_sf-snapshot-test-set.xml#L305)

Expected `3 whitespace-only text nodes`. Observed `No whitespace-only text nodes`.

The loop after removing the second empnum element before snapshotting constructs adjacent emp elements. Stylesheet indentation is stripped. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#stylesheet-stripping)

### [si-copy-117](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/si-copy/_si-copy-test-set.xml#L705)

Expected `XTTE1510`. Observed `XTTE1540`. W3C classification `wrong-error`.

xsl:copy explicitly assigns xs:date to the version attribute. Its value 2.1 fails that type check. Substituting xs:decimal preserves the value. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTTE1540)

### [si-copy-of-117](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/si-copy-of/_si-copy-of-test-set.xml#L517)

Expected `XTTE1510`. Observed `XTTE1540`. W3C classification `wrong-error`.

xsl:copy-of explicitly assigns xs:date to the version attribute. The value 2.1 fails that type check. Substituting xs:decimal preserves the value. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTTE1540)

### [si-copy-of-801](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/si-copy-of/_si-copy-of-test-set.xml#L660)

Expected `Space, line feed and three spaces after verb`. Observed `One space after verb`.

The source separates verb and adverb with one space. Highlighting the adverb leaves that space intact. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#built-in-templates-shallow-copy)

### [si-for-each-807](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/si-for-each/_si-for-each-test-set.xml#L239)

Expected `No whitespace-only text nodes`. Observed `20 whitespace-only text nodes`.

The snapshot retains the first student subtree, including its internal indentation. Copying its root into student001.xml preserves those nodes. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#strip)

### [si-fork-953](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/si-fork/_si-fork-test-set.xml#L947)

Expected `XTSE3430`. Observed `Three groups with 1, 4 and 1 authors`.

The grouping instruction is a direct child of xsl:fork. The grouping key @CAT is motionless and sorting by position() is permitted. Removing the sort gives identical author counts. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#streamability-xsl-for-each-group)

### [si-merge-004ns](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/si-merge/_si-merge-test-set.xml#L74)

Expected `11,774 price keys`. Observed `XTSE3195`.

The source selects both price documents with for-each-item and also specifies streamable='no'. Omitting the forbidden attribute yields 11,774 keys. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#err-XTSE3195)

### [si-result-document-024](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/si-result-document/_si-result-document-test-set.xml#L229)

Expected `xs:untyped child in d-024.xml`. Observed `xs:anyType child in d-024.xml`.

The case description assumes a Basic processor. In a schema-aware run, lax validation assigns xs:anyType to the undeclared description element. Switching to strip yields xs:untyped. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#validating-using-validation-attribute)

### [streamable-147](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/attr/streamable/_streamable-test-set.xml#L2866)

Expected `An Amount with decimal='false'`. Observed `All Amount elements have decimal='true'`.

Explicit strict validation on xsl:source-document overrides input-type-annotations='strip'. The imported FmAmount type restricts xs:decimal. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#source-document-validation)

### [su-absorbing-201](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/su-absorbing/_su-absorbing-test-set.xml#L219)

Expected `No whitespace-only text nodes`. Observed `5 whitespace-only text nodes`.

The shallow-copy rule retains indentation in html and head. The grouping function operates on children of body. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#strip)

### [su-absorbing-204](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/su-absorbing/_su-absorbing-test-set.xml#L273)

Expected `No whitespace-only text nodes`. Observed `6 whitespace-only text nodes`.

Each of six calls emits an explicit line feed with xsl:text after constructing an in element. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#xsl-text)

### [su-shallow-descent-903](https://github.com/w3c/xslt30-test/blob/fddf1cf920087e791f13315d68dfbe874d97dc56/tests/strm/su-shallow-descent/_su-shallow-descent-test-set.xml#L116)

Expected `XTSE3430`. Observed `Five equal BOOKLIST trees`.

The node() parameter is a singleton. Under §19.8.8.7 the simple map (1 to 5) ! $n retains the striding posture of $n and is motionless. §19.8.5.5 permits this combination. [XSLT 3.0](https://www.w3.org/TR/xslt-30/#category-shallow-descent)
