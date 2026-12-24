import java.nio.file.*;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.io.ByteArrayInputStream;
import java.util.Base64;
import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.datatype.DatatypeFactory;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.*;

class BaselineProperties {
    static final String DS = "http://www.w3.org/2000/09/xmldsig#";
    static final String X = "http://uri.etsi.org/01903/v1.3.2#";

    static void check(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    static PublicKey key(Path file) throws Exception {
        try (var in = Files.newInputStream(file)) {
            return CertificateFactory.getInstance("X.509").generateCertificate(in).getPublicKey();
        }
    }

    static Document parse(Path file) throws Exception {
        var f = DocumentBuilderFactory.newNSInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var doc = f.newDocumentBuilder().parse(file.toFile());
        doc.getDocumentElement().setIdAttribute("ID", true);
        var all = doc.getElementsByTagName("*");
        for (int i = 0; i < all.getLength(); i++) {
            var e = (Element)all.item(i);
            if (e.hasAttribute("Id")) e.setIdAttribute("Id", true);
        }
        return doc;
    }

    static Element first(Element e, String ns, String name) {
        return (Element)e.getElementsByTagNameNS(ns, name).item(0);
    }

    static boolean valid(Element sig, PublicKey key) throws Exception {
        var context = new DOMValidateContext(key, sig);
        return XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(context).validate(context);
    }

    static boolean container(Element box, Element parent) {
        var child = first(box, DS, "Signature");
        if (child == null || child.getParentNode() != box) return false;
        for (Node n = box.getFirstChild(); n != null; n = n.getNextSibling())
            if (n != child && n instanceof Element) return false;
        var ref = first(child, DS, "Reference");
        return ref.getAttribute("Type").equals("http://uri.etsi.org/01903#CountersignedSignature")
            && ref.getAttribute("URI").equals("#" + first(parent, DS, "SignatureValue").getAttribute("Id"));
    }

    static void counter(Path dir) throws Exception {
        var key = key(dir.resolve("counter.der"));
        var parent = first(parse(dir.resolve("counter.xml")).getDocumentElement(), DS, "Signature");
        var box = first(parent, X, "CounterSignature");
        var child = first(box, DS, "Signature");
        check(valid(parent,key) && valid(child,key) && container(box,parent), "counter pair");
        check(first(child,X,"DataObjectFormat")==null, "counter-only format");
        var mixed = first(parse(dir.resolve("mixed.xml")).getDocumentElement(),X,"CounterSignature");
        var extra = first(mixed,DS,"Signature");
        check(valid(extra,key(dir.resolve("mixed.der"))), "mixed counter");
        check(extra.getElementsByTagNameNS(X,"DataObjectFormat").getLength()==1
            && first(extra,X,"DataObjectFormat").getAttribute("ObjectReference").equals("#extra-data"), "mixed format");
        box.setAttribute("Id","box");
        check(container(box,parent) && valid(child,key), "optional Id");
        box.appendChild(child.cloneNode(true));
        check(!container(box,parent), "duplicate child");
        box.removeChild(box.getLastChild());
        var value = first(child, DS, "SignatureValue");
        var text = value.getTextContent();
        value.setTextContent((text.startsWith("A") ? "B" : "A") + text.substring(1));
        check(valid(parent,key) && !valid(child,key), "unsigned counter must verify separately");
        box.removeChild(child);
        check(!container(box,parent), "empty container");
    }

    static X509Certificate certificate(Element el) throws Exception {
        byte[] raw = Base64.getMimeDecoder().decode(el.getTextContent());
        return (X509Certificate)CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(raw));
    }

    static void generation(Path dir) throws Exception {
        var methods = new String[] {
            CanonicalizationMethod.EXCLUSIVE,
            CanonicalizationMethod.INCLUSIVE, CanonicalizationMethod.INCLUSIVE_WITH_COMMENTS,
            CanonicalizationMethod.INCLUSIVE_11, CanonicalizationMethod.INCLUSIVE_11_WITH_COMMENTS,
            CanonicalizationMethod.EXCLUSIVE, CanonicalizationMethod.EXCLUSIVE_WITH_COMMENTS
        };
        var pinned = key(dir.resolve("leaf.der"));
        var root = key(dir.resolve("root.der"));
        for (int i=0;i<methods.length;i++) {
            var doc = parse(dir.resolve("path-"+i+".xml"));
            var sig = first(doc.getDocumentElement(),DS,"Signature");
            check(valid(sig,pinned), "signature "+i);
            var info = first(sig,DS,"SignedInfo");
            check(first(info,DS,"CanonicalizationMethod").getAttribute("Algorithm").equals(methods[i]), "method "+i);
            var transforms = first(info,DS,"Reference").getElementsByTagNameNS(DS,"Transform");
            if (i==0) check(transforms.getLength()==1, "unexpected canonicalization");
            else check(((Element)transforms.item(1)).getAttribute("Algorithm").equals(methods[i]),"transform "+i);
            var groups = first(sig,DS,"KeyInfo").getElementsByTagNameNS(DS,"X509Data");
            check(groups.getLength()==1, "X509Data groups");
            var certs = ((Element)groups.item(0)).getElementsByTagNameNS(DS,"X509Certificate");
            check(certs.getLength()==2, "path");
            var leaf = certificate((Element)certs.item(0));
            var issuer = certificate((Element)certs.item(1));
            check(leaf.getPublicKey().equals(pinned) && issuer.getBasicConstraints()>=0,"signer");
            issuer.verify(root);
            leaf.verify(issuer.getPublicKey());
            try {
                leaf.verify(root);
                throw new AssertionError("missing intermediate");
            } catch (SignatureException expected) {}
            var formats = sig.getElementsByTagNameNS(X,"DataObjectFormat");
            check(formats.getLength()==1,"format count");
            var format = (Element)formats.item(0);
            check(format.getAttribute("ObjectReference").equals("#invoice-ref")
                && doc.getElementById("invoice-ref")==first(info,DS,"Reference"), "format binding");
            var mime = first(format,X,"MimeType");
            check(mime.getTextContent().equals("application/octet-stream"), "MIME");
            check(first(sig,X,"SigningTime").getTextContent().equals("2026-10-08T12:00:00Z"),"UTC");
            format.removeChild(mime);
            check(!valid(sig,pinned), "removed MIME");
        }
    }

    static void policies(Path dir) throws Exception {
        String ns = "http://uri.etsi.org/01903/v1.4.1#";
        var signer = key(dir.resolve("leaf.der"));
        for (int i=0;i<2;i++) {
            var doc = parse(dir.resolve("policy-"+i+".xml"));
            var sig = first(doc.getDocumentElement(),DS,"Signature");
            check(valid(sig,signer), "policy signature");
            var store = first(first(sig,X,"UnsignedSignatureProperties"),ns,"SignaturePolicyStore");
            var policy = first(sig,X,"SignaturePolicyIdentifier");
            check(first(first(policy,X,"SigPolicyId"),X,"Identifier").getTextContent().equals("urn:policy:1"),"policy id");
            var format = first(first(store,ns,"SPDocSpecification"),X,"Identifier").getTextContent();
            check(format.equals("urn:format:text") && first(first(policy,ns,"SPDocSpecification"),X,"Identifier")
                .getTextContent().equals(format), "specification");
            var pin = Base64.getDecoder().decode(first(first(policy,X,"SigPolicyHash"),DS,"DigestValue").getTextContent());
            byte[] data;
            if (i==0) {
                data = Base64.getDecoder().decode(first(store,ns,"SignaturePolicyDocument").getTextContent());
            } else {
                check(first(store,ns,"SigPolDocLocalURI").getTextContent().equals("file:///offline/policy.txt"), "local binding");
                data = "policy bytes".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            }
            var hash = MessageDigest.getInstance("SHA-256");
            check(MessageDigest.isEqual(pin,hash.digest(data)), "policy digest");
            data[0] ^= 1;
            check(!MessageDigest.isEqual(pin,hash.digest(data)), "tampered policy");
        }
    }

    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        generation(dir);
        policies(dir);
        counter(dir);
        var witness = first(parse(dir.resolve("witness.xml")).getDocumentElement(),DS,"Signature");
        check(valid(witness,key(dir.resolve("witness.der"))), "Bouncy Castle role witness");
        var carrier = first(first(witness,X,"CertifiedRolesV2"),X,"CertifiedRole");
        check(Base64.getDecoder().decode(first(carrier,X,"X509AttributeCertificate").getTextContent()).length>0
                && first(carrier,X,"OtherAttributeCertificate")==null, "exclusive X509 attribute carrier");
        var key = key(dir.resolve("claims.der"));
        var dates = DatatypeFactory.newInstance();
        var reference = dates.newXMLGregorianCalendar("2026-01-01T00:00:00.123456789Z");
        for (int i = 1; i < args.length; i += 2) {
            var lexical = args[i];
            var expected = args[i+1];
            try {
                var date = dates.newXMLGregorianCalendar(lexical);
                check(date.isValid() && Integer.toString(date.compare(reference)).equals(expected), lexical);
            } catch (IllegalArgumentException ex) {
                if (!expected.equals("invalid")) throw ex;
                continue;
            }
            var root = parse(dir.resolve((i-1)/2 + ".xml")).getDocumentElement();
            var sig = first(root, DS, "Signature");
            check(valid(sig,key) && first(sig,X,"SigningTime").getTextContent().equals(lexical), "signed claim");
            var data = first(first(sig,X,"UnsignedProperties"),X,"UnsignedDataObjectProperties");
            var entries = data.getElementsByTagNameNS(X,"UnsignedDataObjectProperty");
            check(entries.getLength()==2 && entries.item(1).getTextContent().equals("second"), "extension order");
            var note = (Element)entries.item(0);
            check(note.getAttributeNS("urn:domain","name").equals("note")
                && note.getTextContent().equals("firstdraft"), "mixed unsigned content");
            note.setTextContent("edited");
            check(valid(sig,key), "unsigned data changed signature");
            check(!first(sig,X,"Cert").hasAttribute("URI"), "prohibited Cert URI");
            var signed = first(first(sig,X,"SignedAssertions"),X,"SignedAssertion");
            var assertion = Base64.getDecoder().decode(signed.getTextContent());
            var verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(key(dir.resolve("authority.der")));
            verifier.update(Files.readAllBytes(dir.resolve("claims.der")));
            check(verifier.verify(assertion),"authority signature");
            verifier.update(Files.readAllBytes(dir.resolve("witness.der")));
            check(!verifier.verify(assertion),"wrong assertion subject");
            var role = first(sig,X,"ClaimedRole");
            check(role.getAttributeNS("urn:roles","id").equals("17")
                && role.getTextContent().equals("firsteditorlast")
                && first(role,"urn:roles","name").getTextContent().equals("editor"), "mixed claim");
            var other = first(sig,X,"OtherAttributeCertificate");
            check(other.getAttributeNS("urn:roles","kind").equals("private")
                && first(other,"urn:roles","name").getTextContent().equals("director"), "domain XML");
            role.setAttributeNS("urn:roles","r:id","18");
            check(!valid(sig,key), "altered namespaced attribute");
        }
    }
}
