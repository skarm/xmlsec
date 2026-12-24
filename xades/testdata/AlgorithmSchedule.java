import java.io.ByteArrayInputStream;
import java.nio.file.*;
import java.security.cert.*;
import java.security.interfaces.ECPublicKey;
import java.time.Instant;
import java.util.*;
import javax.xml.crypto.dsig.*;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.*;

class AlgorithmSchedule {
    static final String X = "http://uri.etsi.org/01903/v1.3.2#";
    static final String DS = XMLSignature.XMLNS;
    static Document parse(Path file) throws Exception {
        var f = DocumentBuilderFactory.newNSInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return f.newDocumentBuilder().parse(file.toFile());
    }
    static void require(boolean value) {
        if (!value) throw new AssertionError();
    }
    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        var at = Instant.parse(args[1]);
        var factory = CertificateFactory.getInstance("X.509");
        byte[] expected = Files.readAllBytes(dir.resolve("leaf.der"));
        for (String enc : List.of("default","DER","BER")) {
            var root = parse(dir.resolve(enc+".xml")).getDocumentElement();
            require(X.equals(root.getNamespaceURI()) && "EncapsulatedPKIData".equals(root.getLocalName()));
            require(root.getAttribute("Id").equals("Cert"));
            require(enc.equals("default") ? !root.hasAttribute("Encoding") :
                root.getAttribute("Encoding").equals("http://uri.etsi.org/01903/v1.2.2#"+enc));
            byte[] raw = Base64.getDecoder().decode(root.getTextContent());
            var cert = factory.generateCertificate(new ByteArrayInputStream(raw));
            require(Arrays.equals(expected,cert.getEncoded()));
        }
        Files.writeString(dir.resolve("jdk.xml"),"<EncapsulatedPKIData xmlns=\""+X+"\">\n"+
            Base64.getMimeEncoder().encodeToString(expected)+"\n</EncapsulatedPKIData>");
        var key = (ECPublicKey)factory.generateCertificate(new ByteArrayInputStream(expected)).getPublicKey();
        var doc = parse(dir.resolve("signed.xml"));
        var all = doc.getElementsByTagName("*");
        for (int i=0;i<all.getLength();i++) {
            var node = (Element)all.item(i);
            for (String attr : List.of("Id","ID")) if (node.hasAttribute(attr)) node.setIdAttribute(attr,true);
        }
        var sig = (Element)doc.getElementsByTagNameNS(DS,"Signature").item(0);
        var context = new DOMValidateContext(key,sig);
        var parsed = XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(context);
        require(parsed.validate(context));
        require(parsed.getSignedInfo().getSignatureMethod().getAlgorithm().equals(SignatureMethod.ECDSA_SHA256));
        var digests = sig.getElementsByTagNameNS(DS,"DigestMethod");
        require(digests.getLength()>=3);
        for(int i=0;i<digests.getLength();i++)
            require(((Element)digests.item(i)).getAttribute("Algorithm").equals(DigestMethod.SHA256));
        int bits = key.getParams().getCurve().getField().getFieldSize();
        var signed = (Element)sig.getElementsByTagNameNS(X,"SignedProperties").item(0);
        require(signed.getElementsByTagNameNS(X,"SigningTime").getLength()==1);
        require(signed.getElementsByTagNameNS(X,"CertificateValues").getLength()==0);
        for (int minimum : List.of(256,384))
            for (var test : List.of(at.minusNanos(1),at))
                System.out.println(bits>=minimum && test.isBefore(at));
    }
}
