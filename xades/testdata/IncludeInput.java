import java.io.*;
import java.nio.file.*;
import java.security.cert.CertificateFactory;
import java.util.*;
import javax.xml.crypto.*;
import javax.xml.crypto.dsig.*;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.*;
import org.w3c.dom.*;

class IncludeInput {
    static final String DS = XMLSignature.XMLNS;
    static final String X = "http://uri.etsi.org/01903/v1.3.2#";

    static Document parse(Path file) throws Exception {
        var f = DocumentBuilderFactory.newNSInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var doc = f.newDocumentBuilder().parse(file.toFile());
        var all = doc.getElementsByTagName("*");
        for (int i = 0; i < all.getLength(); i++) {
            var e = (Element)all.item(i);
            if (e.hasAttribute("Id")) e.setIdAttribute("Id", true);
            if (e.hasAttribute("ID")) e.setIdAttribute("ID", true);
        }
        return doc;
    }

    static Element first(Document d, String ns, String name) {
        return (Element)d.getElementsByTagNameNS(ns, name).item(0);
    }

    static byte[] input(Path dir, Document source) throws Exception {
        var signed = parse(dir.resolve("sig.xml"));
        var other = parse(dir.resolve("other.xml"));
        var sig = first(signed,DS,"Signature");
        var factory = XMLSignatureFactory.getInstance("DOM");
        DOMValidateContext context;
        try (var in = Files.newInputStream(dir.resolve("cert.der"))) {
            var cert = CertificateFactory.getInstance("X.509").generateCertificate(in);
            context = new DOMValidateContext(cert.getPublicKey(),sig);
        }
        context.setProperty("javax.xml.crypto.dsig.cacheReference",Boolean.TRUE);
        var signature = factory.unmarshalXMLSignature(context);
        if (!signature.validate(context)) throw new AssertionError("core signature");
        var ref = signature.getSignedInfo().getReferences().get(0);
        var replay = ref.getDigestInputStream().readAllBytes();
        var canonical = factory.newCanonicalizationMethod(CanonicalizationMethod.INCLUSIVE,(C14NMethodParameterSpec)null);
        var xpath = XPathFactory.newInstance().newXPath();
        var parts = source.getElementsByTagNameNS(X,"Include");
        var output = new ByteArrayOutputStream();
        var target = source.getDocumentElement().getAttribute("Target");
        var qp = first(signed,X,"QualifyingPropertiesReference").getAttribute("URI");
        if (!target.equals("sig.xml#sig") || !qp.equals("other.xml#qp")) throw new AssertionError("binding");
        var docs = Map.of("",source,"sig.xml",signed,"other.xml",other);
        for (int i=0;i<parts.getLength();i++) {
            var include = (Element)parts.item(i);
            var uri = include.getAttribute("URI").split("#",2);
            if (uri.length!=2 || !docs.containsKey(uri[0])) throw new IllegalArgumentException();
            var element = docs.get(uri[0]).getElementById(uri[1]);
            if (element==null) throw new IllegalArgumentException();
            if (include.hasAttribute("referencedData")) {
                if (element!=first(signed,DS,"Reference")) throw new IllegalArgumentException();
                switch (include.getAttribute("referencedData")) {
                case "true": case "1": output.write(replay); continue;
                case "false": case "0": break;
                default: throw new IllegalArgumentException();
                }
            }
            var nodes = (NodeList)xpath.evaluate(". | .//node()[not(self::comment())] | .//@*",element,XPathConstants.NODESET);
            var selected = new ArrayList<Node>();
            for (int j=0;j<nodes.getLength();j++) selected.add(nodes.item(j));
            NodeSetData<Node> data = selected::iterator;
            var octets = (OctetStreamData)canonical.transform(data,context);
            octets.getOctetStream().transferTo(output);
        }
        return output.toByteArray();
    }

    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        var source = parse(dir.resolve("source.xml"));
        var got = input(dir,source);
        var want = Files.readAllBytes(dir.resolve("input.bin"));
        if (!Arrays.equals(got,want)) throw new AssertionError(new String(got)+" vs "+new String(want));
        var first = first(source,X,"Include");
        first.setAttribute("referencedData","0");
        try {
            input(dir,source);
            throw new AssertionError("referencedData on non-reference");
        } catch (IllegalArgumentException expected) {}
        first.removeAttribute("referencedData");
        first.setAttribute("URI","unauthorized.xml#part");
        try {
            input(dir,source);
            throw new AssertionError("unapproved resource");
        } catch (IllegalArgumentException expected) {}
    }
}
