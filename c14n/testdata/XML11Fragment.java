import java.io.*;
import java.util.Base64;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;

class XML11Fragment {
    public static void main(String[] args) throws Exception {
        var factory = DocumentBuilderFactory.newDefaultNSInstance();
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var reader = new BufferedReader(new InputStreamReader(System.in));
        var parser = factory.newDocumentBuilder();
        for (String line; (line = reader.readLine()) != null;) {
            var source = parser.parse(new ByteArrayInputStream(Base64.getDecoder().decode(line)));
            var result = parser.parse(new ByteArrayInputStream(Base64.getDecoder().decode(reader.readLine())));
            if (!"1.1".equals(result.getXmlVersion()) || !source.isEqualNode(result))
                throw new AssertionError("XML 1.1 DOM changed");
        }
    }
}
