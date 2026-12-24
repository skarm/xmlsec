import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import javax.xml.crypto.*;
import javax.xml.crypto.dom.DOMCryptoContext;
import javax.xml.crypto.dsig.*;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.*;
import org.w3c.dom.*;

class OtherTimestamp {
    static final String DS = XMLSignature.XMLNS;
    static final String X = "http://uri.etsi.org/01903/v1.3.2#";

    static byte[] input(Document doc) throws Exception {
        var methods = doc.getElementsByTagNameNS(DS,"CanonicalizationMethod");
        var method = methods.getLength()==0?CanonicalizationMethod.INCLUSIVE:((Element)methods.item(0)).getAttribute("Algorithm");
        var factory = XMLSignatureFactory.getInstance("DOM");
        var canonical = factory.newCanonicalizationMethod(method,(C14NMethodParameterSpec)null);
        var xpath = XPathFactory.newInstance().newXPath();
        var parts = doc.getElementsByTagNameNS(X,"ReferenceInfo");
        var output = new ByteArrayOutputStream();
        if (parts.getLength()!=2) throw new IllegalArgumentException();
        for (int i=0;i<2;i++) {
            var element = (Element)parts.item(i);
            if (!element.getAttribute("URI").equals(i==0?"urn:first":"")) throw new IllegalArgumentException();
            var digest = (Element)element.getElementsByTagNameNS(DS,"DigestMethod").item(0);
            if (!digest.getAttribute("Algorithm").equals(DigestMethod.SHA256)) throw new IllegalArgumentException();
            var expected = Base64.getDecoder().decode(element.getElementsByTagNameNS(DS,"DigestValue").item(0).getTextContent());
            var raw = (i==0?"first":"second").getBytes(java.nio.charset.StandardCharsets.UTF_8);
            if (!MessageDigest.isEqual(expected,MessageDigest.getInstance("SHA-256").digest(raw)))
                throw new IllegalArgumentException();
            var nodes = (NodeList)xpath.evaluate(". | .//node() | .//@*",element,XPathConstants.NODESET);
            var selected = new ArrayList<Node>();
            for (int j=0;j<nodes.getLength();j++) selected.add(nodes.item(j));
            NodeSetData<Node> data = selected::iterator;
            var octets = (OctetStreamData)canonical.transform(data,new DOMCryptoContext(){});
            octets.getOctetStream().transferTo(output);
        }
        return output.toByteArray();
    }

    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        var f = DocumentBuilderFactory.newNSInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var explicit = f.newDocumentBuilder().parse(dir.resolve("explicit.xml").toFile());
        var item = (Element)explicit.getElementsByTagName("item").item(0);
        var include = (Element)explicit.getElementsByTagNameNS(X,"Include").item(0);
        if (!include.getAttribute("URI").equals("#"+item.getAttribute("Id"))) throw new AssertionError("binding");
        var nodes = (NodeList)XPathFactory.newInstance().newXPath()
            .evaluate(". | .//node()[not(self::comment())] | .//@*",item,XPathConstants.NODESET);
        var selected = new ArrayList<Node>();
        for (int j=0;j<nodes.getLength();j++) selected.add(nodes.item(j));
        NodeSetData<Node> dataSet = selected::iterator;
        var defaultMethod = XMLSignatureFactory.getInstance("DOM")
            .newCanonicalizationMethod(CanonicalizationMethod.INCLUSIVE,(C14NMethodParameterSpec)null);
        var expected = MessageDigest.getInstance("SHA-256").digest(
            ((OctetStreamData)defaultMethod.transform(dataSet,new DOMCryptoContext(){})).getOctetStream().readAllBytes());
        var claims = explicit.getElementsByTagNameNS("urn:demo:ts","digest");
        if (claims.getLength()!=2) throw new AssertionError("imprints");
        for (int i=0;i<2;i++) {
            var claim = Base64.getDecoder().decode(claims.item(i).getTextContent());
            if (!Arrays.equals(claim,expected)) throw new AssertionError("XML imprint");
            claim[0] ^= 1;
            if (Arrays.equals(claim,expected)) throw new AssertionError("altered XML imprint");
        }
        for (int i=0;i<7;i++) {
            var signed = f.newDocumentBuilder().parse(dir.resolve(i+".signed.xml").toFile());
            var stamp = (Element)signed.getElementsByTagNameNS(X,"SignatureTimeStamp").item(0);
            var methods = stamp.getElementsByTagNameNS(DS,"CanonicalizationMethod");
            var method = methods.getLength()==0?CanonicalizationMethod.INCLUSIVE:((Element)methods.item(0)).getAttribute("Algorithm");
            var factory = XMLSignatureFactory.getInstance("DOM");
            var canonical = factory.newCanonicalizationMethod(method,(C14NMethodParameterSpec)null);
            var value = signed.getElementsByTagNameNS(DS,"SignatureValue").item(0);
            NodeSetData<Node> data = () -> List.of(value,value.getFirstChild()).iterator();
            var octets = (OctetStreamData)canonical.transform(data,new DOMCryptoContext(){});
            if (!Arrays.equals(octets.getOctetStream().readAllBytes(),Files.readAllBytes(dir.resolve(i+".value"))))
                throw new AssertionError("SignatureValue canonicalization "+i);
            if (stamp.getElementsByTagNameNS(X,"XMLTimeStamp").getLength()!=1) throw new AssertionError("one token");
            stamp.appendChild(stamp.getLastChild().cloneNode(true));
            if (stamp.getElementsByTagNameNS(X,"XMLTimeStamp").getLength()==1) throw new AssertionError("duplicate");
            var doc = f.newDocumentBuilder().parse(dir.resolve(i+".xml").toFile());
            var got = input(doc);
            var want = Files.readAllBytes(dir.resolve(i+".bin"));
            if (!Arrays.equals(got,want)) throw new AssertionError(i+": "+new String(got)+" vs "+new String(want));
            doc.getElementsByTagNameNS(DS,"DigestValue").item(1).setTextContent("AAAA");
            try {
                input(doc);
                throw new AssertionError("altered digest");
            } catch (IllegalArgumentException rejected) {}
        }
    }
}
