import java.security.MessageDigest;
import java.security.cert.*;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.Base64;
import javax.xml.XMLConstants;
import javax.xml.crypto.dom.DOMStructure;
import javax.xml.crypto.dsig.keyinfo.*;
import javax.security.auth.x500.X500Principal;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Element;

class KeyInfoPeer {
    static void emit(String name, byte[] bytes) {
        System.out.println(name + " " + Base64.getEncoder().encodeToString(bytes));
    }

    public static void main(String[] args) throws Exception {
        var f = DocumentBuilderFactory.newNSInstance();
        f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        f.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        var root = f.newDocumentBuilder().parse(System.in).getDocumentElement();
        var factory = KeyInfoFactory.getInstance("DOM");
        var info = factory.unmarshalKeyInfo(new DOMStructure(root));
        if (args.length != 0) {
            checkPath(info, args);
            return;
        }
        for (var item : info.getContent()) {
            if (item instanceof KeyName name) {
                emit("Name", name.getName().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            } else if (item instanceof KeyValue value) {
                var key = value.getPublicKey();
                emit(key.getAlgorithm(), key.getEncoded());
            } else if (item instanceof X509Data group) {
                for (var member : group.getContent()) {
                    var certificate = (X509Certificate)member;
                    emit("DER", certificate.getEncoded());
                    for (String alg : new String[]{"SHA-256","SHA-384","SHA-512"}) {
                        emit(alg, MessageDigest.getInstance(alg).digest(certificate.getEncoded()));
                    }
                }
            } else if (item instanceof PGPData pgp) {
                emit("PGP", pgp.getKeyId());
            } else if (item instanceof DOMStructure node) {
                var e = (Element)node.getNode();
                emit(e.getLocalName(), e.getTextContent().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            } else {
                throw new AssertionError(item);
            }
        }
        // Verify that the JDK rejects an empty KeyInfo rather than returning
        // a result whose contents silently vanished.
        try {
            factory.unmarshalKeyInfo(new DOMStructure(root.cloneNode(false)));
            throw new AssertionError("empty KeyInfo");
        } catch (javax.xml.crypto.MarshalException expected) { }
    }

    static void checkPath(KeyInfo info, String[] args) throws Exception {
        var cf = CertificateFactory.getInstance("X.509");
        var root = (X509Certificate)cf.generateCertificate(
            new java.io.ByteArrayInputStream(Base64.getDecoder().decode(args[0])));
        var params = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
        params.setDate(new Date(Long.parseLong(args[1])));
        params.setRevocationEnabled(false);
        for (var item : info.getContent()) {
            var group = ((X509Data)item).getContent();
            if (group.size() != 3) throw new AssertionError("certificate selectors split");
            var issuer = (X509IssuerSerial)group.get(0);
            var subject = new X500Principal((String)group.get(1));
            var leaf = (X509Certificate)group.get(2);
            if (!leaf.getIssuerX500Principal().equals(new X500Principal(issuer.getIssuerName())) ||
                !leaf.getSubjectX500Principal().equals(subject) ||
                !leaf.getSerialNumber().equals(issuer.getSerialNumber())) {
                throw new AssertionError("certificate identifier mismatch");
            }
            try {
                CertPathValidator.getInstance("PKIX").validate(cf.generateCertPath(List.of(leaf)), params);
                emit("valid", leaf.getPublicKey().getEncoded());
            } catch (CertPathValidatorException e) {
                emit("invalid", leaf.getPublicKey().getEncoded());
            }
        }
    }
}
