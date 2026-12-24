import java.nio.file.*;
import java.util.*;
import javax.xml.XMLConstants;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.SchemaFactory;
import org.xml.sax.SAXException;

class BaselineSchema {
    public static void main(String[] args) throws Exception {
        var input = Path.of(args[0]);
        var dir = Path.of(args[1]);
        var ds = dir.resolve("ds.xsd");
        var a = dir.resolve("132.xsd");
        var b = dir.resolve("141.xsd");
        var core = Files.readString(input.resolve("xmldsig-core-schema-2008.xsd"));
        Files.writeString(ds,core.substring(core.indexOf("<schema ")));
        for (var pair: Map.of("132",a,"141",b).entrySet()) {
            var raw = Files.readString(input.resolve("1913201-XAdES01903v"+pair.getKey()+".xsd"));
            Files.writeString(pair.getValue(),raw
                .replace("http://www.w3.org/TR/2008/REC-xmldsig-core-20080610/xmldsig-core-schema.xsd","ds.xsd")
                .replace("https://forge.etsi.org/rep/esi/x19_13201_XAdES/raw/v1.3.1/1913201-XAdES01903v132.xsd","132.xsd"));
        }
        var factory = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
        factory.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD,"");
        factory.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA,"file");
        var schema = factory.newSchema(b.toFile());
        try (var files = Files.newDirectoryStream(dir,"*.xml")) {
            int count=0;
            for (var file : files) {
                var validator = schema.newValidator();
                validator.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA,"");
                validator.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD,"");
                var expected = file.getFileName().toString().startsWith("true-");
                try {
                    validator.validate(new StreamSource(file.toFile()));
                    if (!expected) throw new AssertionError("accepted "+Files.readString(file));
                } catch (SAXException ex) {
                    if (expected) throw new AssertionError("rejected "+Files.readString(file),ex);
                }
                count++;
            }
            if (count==0) throw new AssertionError("no comparisons");
        }
    }
}
