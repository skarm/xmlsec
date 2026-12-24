import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.xml.XMLConstants;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.Schema;
import javax.xml.validation.SchemaFactory;
import org.xml.sax.SAXParseException;

// Files are the exact inputs validated by Go. No hints may supply a schema.
class DeclaredAttributes {
    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]);
        for (String edition : new String[]{"1.0", "1.1"}) {
            SchemaFactory factory = edition.equals("1.0")
                ? new org.apache.xerces.jaxp.validation.XMLSchemaFactory()
                : new org.apache.xerces.jaxp.validation.XMLSchema11Factory();
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            Schema schema = factory.newSchema(new StreamSource(dir.resolve("doc.xsd").toFile()));
            for (String name : Files.readAllLines(dir.resolve("cases"))) {
                String xml = Files.readString(dir.resolve(name));
                var validator = schema.newValidator();
                validator.setResourceResolver((type, ns, pub, sys, base) -> {
                    throw new IllegalStateException("unexpected reference " + sys);
                });
                try {
                    validator.validate(new StreamSource(new StringReader(xml)));
                    System.out.println(edition + " " + name + " valid");
                } catch (SAXParseException e) {
                    if (!e.getMessage().contains("cvc-complex-type.3.2.2")) throw e;
                    System.out.println(edition + " " + name + " invalid");
                }
            }
        }
    }
}
