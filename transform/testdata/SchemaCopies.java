import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.Schema;
import javax.xml.validation.SchemaFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.xml.sax.SAXParseException;
import org.xml.sax.helpers.DefaultHandler;

// The JDK runs the copying transform and XSD validation as separate stages.
// It does not interpret XSLT 3.0 validation attributes.
class SchemaCopies {
    static Document parse(byte[] source, Schema schema) throws Exception {
        var f = DocumentBuilderFactory.newDefaultNSInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        f.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        f.setIgnoringElementContentWhitespace(true);
        f.setSchema(schema);
        var parser = f.newDocumentBuilder();
        parser.setErrorHandler(new DefaultHandler() {
            @Override public void error(SAXParseException e) throws SAXParseException { throw e; }
        });
        return parser.parse(new ByteArrayInputStream(source));
    }

    static byte[] copy(Document doc) throws Exception {
        var f = TransformerFactory.newDefaultInstance();
        f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        f.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
        var sheet = """
            <xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
              <xsl:template match="/"><xsl:copy-of select="."/></xsl:template>
            </xsl:stylesheet>
            """;
        var out = new ByteArrayOutputStream();
        f.newTransformer(new StreamSource(new StringReader(sheet))).transform(new DOMSource(doc),new StreamResult(out));
        return out.toByteArray();
    }

    static void report(Document doc) {
        var root = doc.getDocumentElement();
        var note = (Element)root.getElementsByTagNameNS("urn:typed","note").item(0);
        var balance = (Element)root.getElementsByTagNameNS("urn:typed","balance").item(0);
        var currency = root.getAttributeNode("currency");
        boolean validated = "token".equals(note.getSchemaTypeInfo().getTypeName());
        boolean nil = validated && note.getAttributeNS(XMLConstants.W3C_XML_SCHEMA_INSTANCE_NS_URI,"nil").equals("true");
        boolean money = "Money".equals(balance.getSchemaTypeInfo().getTypeName())
            && "urn:typed".equals(balance.getSchemaTypeInfo().getTypeNamespace());
        boolean token = "token".equals(currency.getSchemaTypeInfo().getTypeName());
        // A nilled simple element has no atoms. An untyped empty element
        // has one empty untypedAtomic value.
        System.out.println(nil+"|"+(nil ? 0 : 1)+"|"+money+"|"+token+"|"+currency.getValue());
    }

    public static void main(String[] args) throws Exception {
        var f = SchemaFactory.newDefaultInstance();
        f.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD,"");
        f.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA,"");
        var ws = parse(Files.readAllBytes(Path.of(args[1])),f.newSchema(Path.of(args[0]).toFile()));
        var xpath = javax.xml.xpath.XPathFactory.newDefaultInstance().newXPath();
        System.out.println(xpath.evaluate("concat(count(/root/text()),'|',count(/root/v/text()),'|',count(/root/m/text()),'|',count(/root/comment()),'|',count(id('s')))",ws));
        var schema = f.newSchema(Path.of(args[2]).toFile());
        var src = Files.readAllBytes(Path.of(args[3]));
        var typed = parse(src,schema);
        if (!typed.getDocumentElement().getAttributeNode("id").isId()
                || typed.getDocumentElement().getAttributeNode("currency").getSpecified())
            throw new AssertionError("missing ID or XSD default");
        report(parse(copy(parse(src,null)),schema));
        report(parse(copy(typed),null));
        for (int i=4;i<args.length;i++) {
            var raw = parse(Files.readAllBytes(Path.of(args[i])),null);
            try {
                parse(copy(raw),schema);
                throw new AssertionError("invalid input accepted");
            } catch (SAXParseException expected) {
                if (!expected.getMessage().contains("cvc-")) throw expected;
            }
        }
    }
}
