import java.nio.file.*;
import javax.xml.XMLConstants;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.SchemaFactory;
import org.xml.sax.SAXException;

class SchemaValues {
    public static void main(String[] args) throws Exception {
        Path input = Path.of(args[0]), work = Path.of(args[1]);
        for (String file : new String[]{"saml-schema-protocol-2.0.xsd","saml-schema-assertion-2.0.xsd",
                "saml-schema-metadata-2.0.xsd","xmldsig-core-schema.xsd","xenc-schema.xsd","xml.xsd"}) {
            String text = Files.readString(input.resolve(file));
            if (text.contains("<!DOCTYPE")) text = text.substring(text.indexOf("]>")+2);
            Files.writeString(work.resolve(file),text
                    .replace("http://www.w3.org/TR/2002/REC-xmldsig-core-20020212/","")
                    .replace("http://www.w3.org/TR/2002/REC-xmlenc-core-20021210/","")
                    .replace("http://www.w3.org/2001/xml.xsd","xml.xsd"));
        }
        Files.copy(Path.of("testdata/application.xsd"),work.resolve("application.xsd"));
        var factory = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
        factory.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD,"");
        factory.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA,"file");
        var schema = factory.newSchema(new StreamSource[]{
            new StreamSource(work.resolve("saml-schema-protocol-2.0.xsd").toFile()),
            new StreamSource(work.resolve("saml-schema-metadata-2.0.xsd").toFile()),
            new StreamSource(work.resolve("application.xsd").toFile())});
        int count=0;
        try (var files=Files.newDirectoryStream(work,"*.xml")) {
            for (var file : files) {
                var validator=schema.newValidator();
                validator.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD,"");
                validator.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA,"");
                boolean expected=file.getFileName().toString().startsWith("true-");
                try {
                    validator.validate(new StreamSource(file.toFile()));
                    if (!expected) throw new AssertionError("accepted "+Files.readString(file));
                } catch (SAXException ex) {
                    if (expected) throw new AssertionError("rejected "+Files.readString(file),ex);
                }
                count++;
            }
        }
        if (count==0) throw new AssertionError("empty corpus");
    }
}
