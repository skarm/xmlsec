import java.io.*;
import java.util.Base64;
import javax.xml.XMLConstants;
import javax.xml.transform.dom.DOMSource;
import javax.xml.validation.SchemaFactory;
import org.apache.xerces.jaxp.DocumentBuilderFactoryImpl;
import org.w3c.dom.Element;
import org.xml.sax.SAXParseException;

// Inspect only the supplied bytes. No filename or system ID is resolved.
class InputStages {
    public static void main(String[] args) throws Exception {
        var parser = new DocumentBuilderFactoryImpl();
        parser.setNamespaceAware(true);
        parser.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var reader = new BufferedReader(new InputStreamReader(System.in));
        for (String line; (line = reader.readLine()) != null;) {
            String[] fields = line.split(" ");
            String stage = "instance-xml";
            try {
                var builder = parser.newDocumentBuilder();
                var doc = builder.parse(new ByteArrayInputStream(Base64.getDecoder().decode(fields[1])));
                Element root = doc.getDocumentElement();
                Element schema;
                if (fields.length == 3) {
                    stage = "hint-xml";
                    schema = builder.parse(new ByteArrayInputStream(Base64.getDecoder().decode(fields[2]))).getDocumentElement();
                } else {
                    schema = (Element) root.getElementsByTagNameNS(XMLConstants.W3C_XML_SCHEMA_NS_URI, "schema").item(0);
                    if (schema == null) throw new AssertionError("Unexpected well-formed instance");
                }
                SchemaFactory factory = fields[0].equals("1.0")
                    ? new org.apache.xerces.jaxp.validation.XMLSchemaFactory()
                    : new org.apache.xerces.jaxp.validation.XMLSchema11Factory();
                factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
                factory.setResourceResolver((type, ns, pub, sys, base) -> {
                    throw new IllegalStateException("unexpected reference " + sys);
                });
                stage = "compile";
                factory.newSchema(new DOMSource(schema));
                throw new AssertionError("Unexpected successful compilation");
            } catch (SAXParseException e) {
                System.out.println(fields[0] + " " + stage);
            }
        }
    }
}
