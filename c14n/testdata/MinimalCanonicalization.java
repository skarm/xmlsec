import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import javax.xml.parsers.DocumentBuilderFactory;

// Independent lexical reference for RFC 3075 section 6.5.1. The JDK XML
// parser supplies the detected encoding. It never serializes the DOM.
class MinimalCanonicalization {
    public static void main(String[] args) throws Exception {
        var factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var parser = factory.newDocumentBuilder();
        var input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        for (String line; (line = input.readLine()) != null;) {
            byte[] raw = Base64.getDecoder().decode(line);
            var doc = parser.parse(new ByteArrayInputStream(raw));
            String source = new String(raw, doc.getInputEncoding());
            String result = source.replaceFirst("^\\uFEFF", "")
                .replaceFirst("^(<\\?xml\\s+version\\s*=\\s*['\"]1\\.0['\"])\\s+encoding\\s*=\\s*['\"][^'\"]+['\"]", "$1")
                .replaceAll("\\r\\n?", "\n");
            System.out.println(Base64.getEncoder().encodeToString(result.getBytes(StandardCharsets.UTF_8)));
        }
    }
}
