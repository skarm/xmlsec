# Source provenance

XPath/XSLT language and serialization sources derive from
[lestrrat-go/helium at 7362c0a70122a757780f4d0b545a9b370dead6ab](https://github.com/lestrrat-go/helium/tree/7362c0a70122a757780f4d0b545a9b370dead6ab).
Adapted files retain origin, copyright and modification notices; the full notice
is in [MIT-helium.txt](../licenses/MIT-helium.txt). Grammar metadata and the adapted
pattern parser from knroy/go-xml retain [their MIT notice](../licenses/MIT-knroy-go-xml.txt).

The shared `internal/transform` packages and private `transform/internal/xslt`
package adapt those sources to the project's XML storage, immutable public values, language profiles,
context cancellation, resource policy and execution budgets. They are maintained
as part of this module. [transform](transforms.md) describes the public API.
The shared `internal/packageversion` parser and `internal/xmlchar` character
predicates retain the same origin and license. The XSLT compiler and development
suite adapter use the parser for package-version ranges.

The XML Schema compiler and validator in `xsd` are adapted from
Helium v0.12.0 under the [same MIT license](../licenses/MIT-helium.txt).
The port uses the project's XML parser, XDM nodes, datatype rules, bounded
pattern matcher and XPath evaluator. For schema composition, the public
`xsd` package applies resolver policy and supplies the compiler with parsed
documents. Compiled schemas contain declarations and validation rules.

The XSD port is maintained in place alongside the XPath and XSLT ports. Its
source notices identify the upstream release used for comparison when bringing
in fixes. The XSD compiler checks the identity-constraint expression subset
and uses the shared XPath compiler and evaluator. Schema pattern facets and
XPath regex functions compile and match through `internal/transform/pattern`,
which applies the grammar of each dialect.

Unicode normalization tables come from `golang.org/x/text`. The conformance fixture
retains its Unicode notice; see [Unicode-3.0.txt](../licenses/Unicode-3.0.txt).
