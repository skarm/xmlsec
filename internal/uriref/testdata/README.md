# URI comparison vectors

`uriparser.tsv` records a replay using the C library
[uriparser 0.9.9](https://github.com/uriparser/uriparser/tree/1d7403f97886002ad2d0ef3f0377b49a0725a3c2).
The first 124 inputs pair acceptance and rejection for 62 registry entries.
The final 42 reproduce [RFC 3986 §5.4](https://www.rfc-editor.org/rfc/rfc3986#section-5.4).
Use the literal second column including empty values. The third column is
whether uriParseSingleUriA succeeded. For accepted inputs call uriAddBaseUriA
using the base http://a/b/c/d;p?q and render with uriToStringA. A dash in
the last column omits string comparison for rejected references and IPv6
addresses because the library expands IPv6 while this adapter preserves spelling.

For TestXMLBaseJAXP, use a namespace-aware JAXP DocumentBuilder with system
ID https://retrieved.test/root/doc.xml. The root has xml:base="dir/".
Apply the indicated attribute to its child, bind the foreign prefix to urn:p,
and obtain the child's base through DOM getBaseURI. Resolve the name g
against that value. No network resources are required.

## XML Base and anyURI

The additional Saxon-HE 12.10 comparison uses XQuery 3.1. For
TestAnyURISaxon bind each input string to the external variable $value
and evaluate iri-to-uri(xs:anyURI($value)). For TestXMLContextSaxon
declare the query base URI as https://retrieved.test/doc and evaluate
base-uri() on text(), the child PI and the document PI of the following
parse-xml() result.

```xml
<?top ref?><r xml:base="https://host.test/root/"><child xml:base="dir/">ref<?inner ref?></child></r>
```

For TestXMLBaseEntitiesSaxon create doc.xml from the test's input and
ext/row.xml from its external string in a local directory. Replace the
directory prefix in the following query and the expected URI prefix
in the test with the same local directory. This uses only the fixed
local entity supplied in the test.

```xquery
for $node in doc("file:/suite/doc.xml")/descendant::node()
    [self::* or self::processing-instruction()]
return (name($node), base-uri($node))
```

For TestXMLBaseLEIRI, uriparser 0.9.9 resolves
https://x.test/a/../b against the RFC 3986 example base as https://x.test/b.
This compares the component transformation, independently of XPath's
resolve-uri() behavior for an already absolute argument.
