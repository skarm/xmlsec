import java.io.*;
import java.util.*;
import javax.xml.XMLConstants;
import javax.xml.parsers.*;
import org.w3c.dom.*;
import org.xml.sax.*;
import org.xml.sax.helpers.DefaultHandler;

// Offline, namespace-aware comparison. Ignore the DTD and attribute order,
// but preserve namespace bindings, comments, processing instructions and text.
class XMLContracts {
    static void walk(Node n, List<String> out) {
        if (n.getNodeType() == Node.DOCUMENT_TYPE_NODE) return;
        out.add(n.getNodeType() + ":" + n.getNodeName() + ":" + n.getNamespaceURI() + ":" + n.getNodeValue());
        NamedNodeMap attrs = n.getAttributes();
        if (attrs != null) {
            var items = new TreeMap<String,String>();
            for (int i = 0; i < attrs.getLength(); i++) {
                Node a = attrs.item(i);
                items.put(a.getNodeName() + ":" + a.getNamespaceURI(), a.getNodeValue());
            }
            items.forEach((key,value) -> {out.add(key); out.add(value);});
        }
        for (Node c = n.getFirstChild(); c != null; c = c.getNextSibling()) walk(c,out);
        out.add("/");
    }
    static List<String> parse(DocumentBuilderFactory factory, String data, String ext, String enc) throws Exception {
        var parser = factory.newDocumentBuilder();
        parser.setErrorHandler(new DefaultHandler());
        parser.setEntityResolver((pub,sys) -> {
            if (!"https://example.test/a/ext".equals(sys)) throw new SAXException("unexpected identifier");
            return new InputSource(new ByteArrayInputStream(Base64.getDecoder().decode(ext)));
        });
        var input = new InputSource(new ByteArrayInputStream(Base64.getDecoder().decode(data)));
        input.setSystemId("https://example.test/a/doc");
        if (!enc.isEmpty()) input.setEncoding(enc);
        var out = new ArrayList<String>();
        try {
            var doc = parser.parse(input);
            doc.normalize();
            walk(doc,out);
            return out;
        } catch (SAXException | IOException e) {
            return null;
        }
    }
    public static void main(String[] args) throws Exception {
        var f = DocumentBuilderFactory.newInstance();
        f.setNamespaceAware(true);
        f.setCoalescing(true);
        f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING,true);
        f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,"");
        f.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA,"");
        var in = new BufferedReader(new InputStreamReader(System.in));
        for (String line; (line=in.readLine())!=null;) {
            String[] a = line.split("\\t",-1);
            var expected = parse(f,a[0],a[1],a[5]);
            var actual = parse(f,a[2],"","");
            var bad = parse(f,a[3],a[4],a[5]);
            System.out.println((expected==null ? "reject" : expected.equals(actual) ? "same" : "different") + "/" + (bad==null ? "reject":"accept"));
        }
    }
}
