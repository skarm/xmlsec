import java.io.*;
import java.util.Base64;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import com.sun.org.apache.xml.internal.security.Init;
import com.sun.org.apache.xml.internal.security.c14n.Canonicalizer;

// Feed original XML 1.1 bytes to JAXP, independently of Go preprocessing.
class XML11Canonicalization {
    public static void main(String[] args) throws Exception {
        Init.init();
        var factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        var reader = new BufferedReader(new InputStreamReader(System.in));
        for (String line; (line = reader.readLine()) != null;) {
            var bytes = Base64.getDecoder().decode(line);
            var doc = factory.newDocumentBuilder().parse(new ByteArrayInputStream(bytes));
            if (!"1.1".equals(doc.getXmlVersion())) throw new AssertionError("XML version");
            for (String algorithm : args) {
                var out = new ByteArrayOutputStream();
                Canonicalizer.getInstance(algorithm).canonicalizeSubtree(doc, out);
                System.out.println(Base64.getEncoder().encodeToString(out.toByteArray()));
            }
        }
    }
}
