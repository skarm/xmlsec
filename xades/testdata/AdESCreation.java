import java.nio.file.*;
import java.util.Arrays;
import java.security.*;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import org.w3c.dom.Element;

class AdESCreation extends BaselineProperties {
    static void compare(Path dir, String bits, String otherBits) throws Exception {
        var root = parse(dir.resolve(bits + ".xml")).getDocumentElement();
        var sig = first(root, DS, "Signature");
        var key = key(dir.resolve(bits + ".der"));
        var issuer = key(dir.resolve(bits+".root"));
        var cf = java.security.cert.CertificateFactory.getInstance("X.509");
        try (var der=Files.newInputStream(dir.resolve(bits+".der"));
             var status=Files.newInputStream(dir.resolve(bits+".crl"))) {
            var cert=(java.security.cert.X509Certificate)cf.generateCertificate(der);
            var crl=(java.security.cert.X509CRL)cf.generateCRL(status);
            var at=java.util.Date.from(java.time.Instant.parse(first(sig,X,"SigningTime").getTextContent()));
            cert.verify(issuer);
            cert.checkValidity(at);
            crl.verify(issuer);
            check(crl.getIssuerX500Principal().equals(cert.getIssuerX500Principal())
                && !crl.isRevoked(cert) && !at.before(crl.getThisUpdate()) && at.before(crl.getNextUpdate()),"status");
        }
        var ctx = new DOMValidateContext(key, sig);
        ctx.setProperty("javax.xml.crypto.dsig.cacheReference", Boolean.TRUE);
        var signed = XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);
        check(signed.validate(ctx), "signature and all references");
        var info = signed.getSignedInfo();
        check(info.getSignatureMethod().getAlgorithm().endsWith("#ecdsa-sha" + bits), "suite");
        var canonical = info.getCanonicalizedData().readAllBytes();
        check(Arrays.equals(canonical, Files.readAllBytes(dir.resolve(bits + ".info"))), "signed info");
        var digest = MessageDigest.getInstance("SHA-" + bits).digest(canonical);
        check(Arrays.equals(digest, Files.readAllBytes(dir.resolve(bits + ".digest"))), "signer input");
        var refs = info.getReferences();
        check(refs.size() == 2 && refs.get(0).getURI().equals("#invoice-1")
            && refs.get(1).getURI().equals("#" + first(sig, X, "SignedProperties").getAttribute("Id")), "reference order");
        for (int i = 0; i < refs.size(); ++i) {
            var ref = refs.get(i);
            var input = ref.getDigestInputStream().readAllBytes();
            check(Arrays.equals(input, Files.readAllBytes(dir.resolve(bits + "." + i))), "digest input " + i);
            check(Arrays.equals(ref.getDigestValue(), MessageDigest.getInstance("SHA-256").digest(input)), "digest " + i);
        }
        check(!valid(sig, key(dir.resolve(otherBits + ".der"))), "wrong key");
        for (var field : new Element[]{first(root,"urn:invoice","amount"), first(sig,X,"MimeType"), first(sig,X,"SigningTime")}) {
            var text = field.getTextContent();
            field.setTextContent(text + "0");
            check(!valid(sig,key), "changed " + field.getLocalName());
            field.setTextContent(text);
            check(valid(sig,key), "restored " + field.getLocalName());
        }
        var si = first(sig,DS,"SignedInfo");
        si.appendChild(first(si,DS,"Reference"));
        check(!valid(sig,key), "changed signed information order");
    }

    public static void main(String[] args) throws Exception {
        compare(Path.of(args[0]), "256", "384");
        compare(Path.of(args[0]), "384", "256");
    }
}
