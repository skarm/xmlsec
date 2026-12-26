import java.io.*;
import java.nio.file.*;
import java.util.regex.Pattern;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.Schema;
import javax.xml.validation.SchemaFactory;
import org.xml.sax.SAXParseException;
import org.apache.xerces.dom.DOMInputImpl;

class ResidualCases {
    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]);
        var reader = new BufferedReader(new InputStreamReader(System.in));
        for (String line; (line = reader.readLine()) != null;) {
            String[] fields = line.split(" ");
            String key = fields[0];
            SchemaFactory factory = fields[1].equals("1.0")
                ? new org.apache.xerces.jaxp.validation.XMLSchemaFactory()
                : new org.apache.xerces.jaxp.validation.XMLSchema11Factory();
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/honour-all-schemaLocations", true);
            factory.setResourceResolver((type, ns, pub, sys, base) -> {
                if ("s3_10_6ii02b.xsd".equals(sys) || "s3_10_6ii02c.xsd".equals(sys)) {
                    var local = new DOMInputImpl();
                    local.setSystemId(dir.resolve(key + "-" + sys).toUri().toString());
                    return local;
                }
                // Model unavailable optional locations without connecting to loopback.
                if (!"http://127.0.0.1/must%20not%20resolve.xyzzy".equals(sys))
                    throw new IllegalStateException("unexpected reference " + sys);
                var missing = new DOMInputImpl();
                missing.setSystemId(dir.resolve("missing.xsd").toUri().toString());
                return missing;
            });
            String stage = "compile";
            Schema schema = null;
            try {
                schema = factory.newSchema(new StreamSource(dir.resolve(key + ".xsd").toFile()));
                if (Boolean.parseBoolean(fields[2])) {
                    stage = "validation";
                    var validator = schema.newValidator();
                    validator.setResourceResolver((type, ns, pub, sys, base) -> {
                        throw new IllegalStateException("unexpected hint " + sys);
                    });
                    validator.validate(new StreamSource(dir.resolve(key + ".xml").toFile()));
                }
                System.out.println(key + " valid " + stage);
            } catch (SAXParseException e) {
                System.out.println(key + " invalid " + stage);
                if (fields[3].equals("category")) {
                    if (!stage.equals("validation") || !e.getMessage().contains("cvc-pattern-valid"))
                        throw e;
                    categoryControls(dir, key, schema);
                }
            }
        }
    }

    // Compare the same general category escape on each scalar separately.
    // Java Pattern and Xerces implement separate regex engines.
    static void categoryControls(Path dir, String key, Schema schema) throws Exception {
        var parser = DocumentBuilderFactory.newDefaultInstance();
        parser.setNamespaceAware(true);
        parser.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var builder = parser.newDocumentBuilder();
        var principal = dir.resolve(key + ".xsd").toFile();
        var facet = builder.parse(principal).getElementsByTagNameNS(XMLConstants.W3C_XML_SCHEMA_NS_URI, "pattern");
        String regex = facet.item(0).getAttributes().getNamedItem("value").getNodeValue();
        if (!regex.matches("\\(?\\\\p\\{[A-Z][a-z]?\\}\\)?\\*"))
            throw new AssertionError("unexpected category pattern " + regex);
        var pattern = Pattern.compile(regex);
        var xml = builder.parse(dir.resolve(key + ".xml").toFile());
        String value = xml.getElementsByTagName("elem").item(0).getTextContent();
        if (!pattern.matcher(value).matches() || pattern.matcher("!").matches())
            throw new AssertionError(key + " JDK regex " + regex);
        boolean bmp = false, supplementary = false;
        for (int cp : value.codePoints().toArray()) {
            String scalar = Character.toString(cp);
            if (!pattern.matcher(scalar).matches()) throw new AssertionError(key + " U+" + Integer.toHexString(cp));
            var validator = schema.newValidator();
            validator.setResourceResolver((type, ns, pub, sys, base) -> {
                throw new IllegalStateException("unexpected hint " + sys);
            });
            boolean accepted;
            try {
                String single = "<doc><elem>&#" + cp + ";</elem></doc>";
                validator.validate(new StreamSource(new StringReader(single)));
                accepted = true;
            } catch (SAXParseException e) {
                if (!e.getMessage().contains("cvc-pattern-valid")) throw e;
                accepted = false;
            }
            if (accepted != Character.isBmpCodePoint(cp))
                throw new AssertionError(key + " Xerces U+" + Integer.toHexString(cp));
            bmp |= accepted;
            supplementary |= !accepted;
        }
        if (!bmp || !supplementary) throw new AssertionError(key + " missing paired controls");
    }
}
