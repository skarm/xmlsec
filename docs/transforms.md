# XPath and XSLT

`transform` provides selected XPath 1.0/2.0/3.0/3.1 and XSLT 1.0/2.0/3.0 features.
Compiled programs and published documents support concurrent reuse; each call has
its own context, variables and budgets. Supported scope is in
[compatibility](compatibility.md); complete Basic XSLT conformance remains open.

```go
engine, err := transform.NewEngine(transform.Config{})
if err != nil { return err }
source, err := engine.Parse(ctx, []byte(`<order><price>0.1</price><price>0.2</price></order>`))
if err != nil { return err }
program, err := engine.CompileXPath(ctx, `sum(/order/price ! xs:decimal(.)) + $extra`,
    transform.XPathOptions{Version: transform.XPath31})
if err != nil { return err }
result, err := program.Evaluate(ctx, source, transform.XPathContext{
    Variables: transform.Bindings{{Local: "extra"}: transform.Values(transform.Integer(2))},
})
if err != nil { return err }
total, err := result.Text() // "2.3"
if err != nil { return err }
fmt.Println(total)
```

See [runnable examples](../examples/transforms/main.go) and `go doc ./transform`
for complete option contracts.

## XML input profiles

`Engine.Parse`, `Engine.ParseReader`, stylesheet record input and approved
XMLDSig programs reject DTDs and external entities. UTF-8/UTF-16 are accepted;
`AllowSingleByteEncodings` additionally permits supported ASCII-compatible IANA
encodings. Raw and decoded bytes remain bounded.
`Config.AllowXML11` permits XML 1.1 in the engine's language inputs.
For immutable XML snapshots, `document.XML11Profile` selects XML 1.1
with DTDs disabled, and `document.XML11DTDProfile` additionally permits
bounded nonvalidating DTD processing. The XMLDSig transform parser uses
XML 1.0.

The engine's XML input preserves relative namespace names without resolving them
against a base URI. The default `document.Parse` / `ParseReader` and C14N reject
those names. Importing or exporting a snapshot does not change its namespace names.

Language XML input (`doc`, `parse-xml`, stylesheets and document resources) uses
bounded nonvalidating DTD processing: entities, default attributes and declared
attribute normalization are supported. External DTD/entities require an explicit
resolver and invocation policy; there is no implicit file/network access.
Fragments reject DOCTYPE. Schema validation is a separate explicit operation.

Character-input functions receive already decoded text. Encoding declarations
are checked for syntax without reinterpreting the characters as encoded bytes.
Malformed encodings, entity cycles and exhausted parser budgets fail.

## Contexts and values

`CompileXPath` copies namespace bindings, collation and static base URI. Its
default version is 3.1. An empty prefix sets the default element namespace in
XPath 2.0+; unprefixed variables still have no namespace.
`XPath10Compatibility` changes conversions while retaining the selected modern
grammar. XPath 1.0 accepts only node context items.

`XPathContext` supplies typed variables, focus and `DynamicContext`.
`ContextItem` overrides the document argument; context-free expressions need
neither. Every free variable needs a binding, including unused branches;
an explicitly bound empty sequence is valid.

`Bindings` uses expanded names and immutable `Sequence` values: atomics, nodes,
maps, arrays and functions. Go indexes are zero-based; XPath array lookup is
one-based. Mutable numeric getters return copies. Function values retain their
static language context and use the current caller's resource policy/budgets.

`XSLTOptions.Version` checks the stylesheet declaration. `ProcessorVersion`
independently selects the processor; zero derives it from the principal module.
Selected 1.0/2.0/3.0 processors use XPath 1.0/2.0/3.1. Modern processors preserve
local backwards compatibility in older modules; higher/future declarations use
forwards-compatible processing. `Stylesheet.Version()` reports the processor.

Static parameters bind during compilation. `XSLTContext.Parameters` supplies
globals; `InitialParameters` / `TunnelParameters` supply initial calls.
`ContextItem` controls global context independently of initial selection.
`DynamicContext` sets stable current time, implicit timezone, language and trace
output. The timezone must be whole minutes within ±14 hours.

`XMLSchemaVersion` selects built-in datatype and regex rules, defaulting to
1.1. To validate a document and use XSD types, compile the schema with
`xsd.Compile`, configure `Config.Schema`, and pass the supplied snapshot
to `Engine.ValidateXML`. The resulting XDM view exposes known node annotations,
typed values and defaulted nodes. Under [XDM 3.1 §6.7.4](https://www.w3.org/TR/xpath-datamodel-31/),
the view discards whitespace-only children in element-only content before
evaluating positions. Mixed and simple content retain their text children.
For a token, `string($element)` uses its normalized value and
`string($element/text())` can still expose the original spaces.
An ordinary `Import` keeps an untyped view of the unmodified snapshot.
`ValidateDocument` validates an imported XDM document while retaining its URI.
A resolver implementing `DocumentValidationResolver` can request validation
of individual documents loaded by `doc()` and `document()`.

`EnableXPathSchemaAwareness` enables the typed results of `analyze-string` and
`json-to-xml` without application schema declarations. An application can make
its own declared schema types, kind tests and constructors available by setting
`Schema`. `EnableXSLTSchemaImports` enables embedded and external
`xsl:import-schema` declarations. External schemas use the configured resolver.

`EnableXSLTAssertions` enables direct
`xsl:assert` checking, default off. Nested `fn:transform` independently uses
`enable-assertions`. `DisableXSLTDynamicEvaluation` disables `xsl:evaluate` for
direct/nested compilation and packages; it defaults to false.

`fn:transform` uses the same engine with explicitly supplied stylesheet text,
nodes, locations or packages. It shares invocation limits and has no implicit
resource access. `xslt-version` requests a minimum; the supported 3.0 processor
handles 1.0/2.0 minima, and an omitted option selects 3.0.

## XSLT results and XML identity

`Execute`, `ApplyTemplates`, `CallTemplate` and `CallFunction` return immutable
`Result` values. Named calls can run without a source document.
`XSLTContext.ResultMode` selects delivery:

- `ResultRaw` (zero): retain typed sequence order and node identity.
- `ResultDocument`: construct normalized document nodes.
- `ResultDefault`: follow effective `build-tree`, defaulting to raw JSON/adaptive
  values and trees for other methods.

`Primary`, `Secondary` and `Messages` expose results and diagnostics. Secondary
URIs resolve against `BaseOutputURI`; they never write files. Equivalent output
URIs share reservations, and XSLT 3.0 rejects reading/writing the same resource.
Already completed secondary output is not transactionally rolled back.

`Serialize` returns owned bytes; `Transform` combines execution and serialization.
Neither publishes partial output on failure. `WriterTo`, `WriteSecondary` and
`Stylesheet.Write` allow partial writer output; `Write` rejects secondary results.
`OutputEncoding(uri)` reports each completed output's encoding. See
[streaming](streaming.md) for storage and record execution.

JSON preserves maps/arrays; empty sequences become `null`. Multiple items at the
result, map-value or array-member level raise `SERE0023`; use explicit arrays.
Node serialization defaults to XML; select `json-node-output-method="text"` for
string values. No extension output methods or external schema loading are supplied.

`Import` / `Export` share XML snapshots without serialization; `ImportNode` /
`Node.Reference` preserve individual identity. `Result.Document(ctx)` accepts one
document or element and detaches a selected element with its in-scope namespaces.
The XDM view normalizes `xml:id`; exporting preserves original XML attribute values.

## Extensions and resources

- `Config.Functions` registers application functions by expanded name and arity.
  Callbacks must honor context and support concurrent calls.
- `PackageResolver` supplies package readers/base URIs. The compiler validates
  name/version, components and cycles. No package lookup is implicit.
- `CollectionResolver` supplies `collection` / `uri-collection`; an empty URI is
  the default collection. Results are stable within an invocation.
- `Resolver` supplies imports and URI-function bytes under the shared
  [resource contract](usage.md#common-contracts). `Environment` exposes only the
  configured bindings.

Resource snapshots and document identity are invocation-local; a later call can
reload them. Every access rechecks live policy and budgets. Failed retrievals do
not authorize fallback access; cancellation/resource errors remain failures.
`resource.TypedReader` supplies MIME/charset metadata for bounded text decoding.
External encoding metadata takes precedence. `unparsed-text` returns a complete
string, and `json-doc` retains its parsed value; availability does not guarantee
that materializing a value fits the output budget.

`XPath.Analyze(ctx)` reports function/context/navigation diagnostics. It does not
authorize execution or prove streamability.

## XPath host context choices

`CompileXPath` receives a Go string and preserves its line endings, including
CR, CRLF, NEL and line separator characters inside literals. An XML stylesheet
undergoes XML line-end normalization before its XPath expressions are compiled.
Names use XML 1.0 Fifth Edition and Namespaces 1.0 Third Edition character ranges;
Unicode properties use Unicode 17.0. `XMLSchemaVersion` selects 1.0 or 1.1 datatype
rules; its default is 1.1. Optional `xs:dateTimeStamp` and `xs:error` support is
separate from schema validation.

Static defaults are compatibility mode off, codepoint collation, the `fn`
function namespace, an empty default element/type namespace and the standard
unnamed decimal format. Supplied namespace bindings are copied and their URI
values undergo XML whitespace normalization. The `xml` binding is fixed;
predeclared built-in prefixes and edition-specific functions are available.
The standalone static context has only built-in schema types and no schema
element or attribute declarations. Context items and external
variables have the broad static types `item()` and `item()*`; document and
collection results have static types `document-node()?` and `item()*`.
`BaseURI` is absent by default; callers supplying one must use an absolute IRI.
Static typing is not enabled: mandatory syntax, name and declared-type checks
run during compilation, while general value types are checked during execution.
Non-XML input comes from caller-built document trees and public `Value`/`Sequence`
constructors; it uses the same unvalidated XDM projection. Application functions
have their registered arity and generic `item()*` argument/result types.

Known collation URI families are Unicode codepoint, HTML ASCII case-insensitive,
W3C UCA and the QT3 `caseblind` alias for HTML ASCII case-insensitive comparison.
UCA uses the `x/text` collator; unsupported options may use its approximation
unless `fallback=no` requests `FOCH0002`. Unknown collation URIs raise `FOCH0002`.

The initial focus is absent. Position and size default to 1; explicitly supplied
nonzero values must be positive, and position must not exceed size. The default clock is sampled once in UTC per public call;
explicit implicit timezones use whole minutes within ±14 hours. Formatting
uses English and the supported Gregorian calendar by default, with no selected
geographical region; supplied values and the implicit timezone determine offsets.
The RNG's explicit seed mapping preserves atomic-value identity and does not
promise different sequences for different seeds. Calendar types with an optional
timezone share one seed per dynamic type, preserving determinism across implicit
timezones. `xs:dateTimeStamp` seeds retain their normalized UTC value. The number
sequence is implementation-dependent; returned `next` and `permute` functions
are repeatable and safe to reuse.

The namespace axis is supported; relative attribute/namespace order is stable
within an input view but is not a portable ordering contract.

Available collections require the configured resolver. Environment variables
come only from the copied `Config.Environment` map; the process environment is
not consulted. Warnings are not emitted. Errors are returned as `transform.Error`,
and invalid external-function results retain their type error. Trace output is
discarded unless a writer is configured. Serialization occurs through explicit
serialization functions or the host result APIs described above.

## Policy, limits and errors

`Config{}` selects bounded defaults. Limits cover input/program/output bytes,
nodes, sequences, work, recursion, resources and timeout. Zero fields use defaults;
negative fields fail. Execution and serialization have separate invocation budgets;
serialized primary, secondary and message bytes share their output limit.
Limits do not specify total heap/RSS or OS isolation.

Numeric temporaries share cumulative byte/work budgets. Integer storage is
`max(1, ceil(bitlen(abs(value))/8))`; decimals charge their reduced numerator and
positive denominator, and floats/doubles charge four/eight bytes. Exact-arithmetic
preflight can reject an unreduced intermediate even when its final value would
fit. Charges are not refunded. Individual `math/big` calls may not be interruptible.
Recurring decimal results retain at least twenty fractional places and twenty
significant digits, rounding half away from zero; terminating fractions stay exact.

Cancellation and resource failures propagate through `xsl:try`, callbacks and
nested transformations. Use `errors.Is` for `ErrInput`, `ErrUnsupported`,
`ErrLimit` and context errors. `*transform.Error` provides `Operation`, local
`Code`, expanded `CodeName()` and messages emitted before failure.
For an invalid XPath target in `xsl:evaluate`, `CodeName()` and
`xsl:catch` use XTDE3160. `TargetExpressionErrorCode()` returns the
underlying XPath diagnostic, such as XPST0008 for an unbound variable.
It returns a zero `Name` for unrelated failures, including dynamic errors
raised while running a successfully compiled expression.

Ordinary XSLT uses materialized trees. The separate
`CompileStreamableXSLT` entry point admits the documented forward-selection
profile. Regex work/storage is bounded but
back-references and nested repetitions have no linear-time guarantee.
Unicode tables and their [license](../licenses/Unicode-3.0.txt) use Unicode 17.0.

## XMLDSig v1 compatibility

`Engine` implements `reference.ExtensionProcessor` / `ReaderExtensionProcessor`
for approved XPath 1.0, Filter2 and restricted XSLT 1.0 programs:

```go
approved := reference.Transform{
    Algorithm: reference.XPath,
    XPath: []reference.XPathExpression{{Expression: "not(ancestor-or-self::volatile)"}},
}
engine, err := transform.NewEngine(transform.Config{
    AllowedPrograms: []reference.Transform{approved},
})
if err != nil { return err }
processing := reference.DefaultOptions()
processing.Extension = engine
processing.AllowedTransforms = append(processing.AllowedTransforms, approved.Algorithm)
```

Approval includes the exact program and complete namespace context as serialized
in the signature. No program is approved by default; building XML grants no
approval. Standalone application functions are unavailable in these transforms.
`MaxProgramBytes` bounds each approved XPath/Filter2 expression and the complete
approved stylesheet. `NewEngine` compiles each trusted program with a timeout of
`max(Limits.Timeout, 3s)`, sharing the work and value budgets across that program's
expressions. The configured timeout still bounds each runtime invocation, including
values shorter than three seconds.
Resource preflight and program checks happen before execution. For standalone
XPath and XSLT usage, see the [runnable examples](../examples/transforms/main.go).

## Checking the typed and streaming profiles

Use a JDK with Java source-file support (such as the project's Java 21+
tooling), set `SAXON_CLASSPATH` to the Saxon-HE 12.10 jar and its `lib/*`,
and point `XMLSEC_XDM_PYTHON` at a Python environment containing
`xmlschema==4.3.2` and `elementpath==5.1.4`. Check the verbose output for
skips when the optional runtimes are absent.

```sh
go test -count=1 -tags interop ./transform -v \
  -run '^Test(SchemaCopiesJAXP|SchemaHost|StreamHostsSaxonStAX|BoundedStreamHosts|CompareSaxonStreamableForwardSelection)'
```

The Python peer validates the instance independently and evaluates 18 XPath
expressions. The Go tests evaluate them on the validated source and on XSLT
copies with strict, lax and preserved annotations. One additional diagnostic
stays separate. On the nilled token, elementpath 5.1.4 reports one atom and
[XDM 3.1 §5.14](https://www.w3.org/TR/xpath-datamodel-31/) requires zero.
The JDK runs a copying transform and schema validation in separate steps.
These checks compare typed values and document properties. They do not
establish agreement with a second schema-aware XSLT 3.0 compiler.

For principal input, source documents and merge sources, Saxon-HE supplies
the grounded result and StAX computes group totals in one forward read.
The Go tests require input larger than the tree budget and check malformed
tails and descending merge keys. The [publisher differences](xslt-open-cases.md)
are tracked separately from these comparisons.
