import java.io.*;
import java.nio.file.*;
import javax.xml.XMLConstants;
import javax.xml.transform.stream.StreamSource;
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
            try {
                var schema = factory.newSchema(new StreamSource(dir.resolve(key + ".xsd").toFile()));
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
            }
        }
    }
}
