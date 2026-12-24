import java.nio.file.*;
import java.util.*;
import java.time.*;
import java.security.cert.*;
import java.io.ByteArrayInputStream;
import org.w3c.dom.Element;

class AdESLongTerm extends AdESSealing {
    static boolean current(X509CRL crl, Date at) {
        return !at.before(crl.getThisUpdate()) && at.before(crl.getNextUpdate());
    }

    public static void main(String[] args) throws Exception {
        com.sun.org.apache.xml.internal.security.Init.init();
        var dir = Path.of(args[0]);
        var at = Instant.parse(args[1]);
        var now = Date.from(at);
        var proof = Date.from(at.minusSeconds(7200));
        var root = AdESCertificates.load(dir,"root");
        var leaf = AdESCertificates.load(dir,"leaf");
        var tsa = AdESCertificates.load(dir,"tsa");
        var sig = first(parse(dir.resolve("lt.xml")).getDocumentElement(),DS,"Signature");
        check(valid(sig,leaf.getPublicKey()),"primary signature");
        leaf.verify(root.getPublicKey());
        tsa.verify(root.getPublicKey());
        leaf.checkValidity(proof);
        tsa.checkValidity(now);
        check(now.after(leaf.getNotAfter()),"expired signer");
        var unsigned = first(sig,X,"UnsignedSignatureProperties");
        var stamp = first(unsigned,X,"SignatureTimeStamp");
        var material = first(unsigned,"http://uri.etsi.org/01903/v1.4.1#","TimeStampValidationData");
        check(material==stamp.getNextSibling(),"token association");
        var factory = CertificateFactory.getInstance("X.509");
        var refs = unsigned.getElementsByTagNameNS(X,"EncapsulatedCRLValue");
        check(refs.getLength()==2,"missing CRL");
        for (int i=0;i<2;++i) {
            var raw=Base64.getDecoder().decode(refs.item(i).getTextContent());
            var crl=(X509CRL)factory.generateCRL(new ByteArrayInputStream(raw));
            crl.verify(root.getPublicKey());
            var cert=i==0 ? tsa : leaf;
            check(!crl.isRevoked(cert) && crl.getIssuerX500Principal().equals(cert.getIssuerX500Principal()),"issuer");
            check(current(crl,now)==(i==0) && current(crl,proof)==(i==1),"status control time");
            check((first(material,X,"EncapsulatedCRLValue")==refs.item(i))==(i==0),"association");
        }
        var token = Base64.getDecoder().decode(first(stamp,X,"EncapsulatedTimeStamp").getTextContent());
        check(factory.generateCertificates(new ByteArrayInputStream(token)).contains(tsa),"TSA identity");
        var certificates=unsigned.getElementsByTagNameNS(X,"EncapsulatedX509Certificate");
        check(certificates.getLength()==1 && Arrays.equals(root.getEncoded(),
                Base64.getDecoder().decode(certificates.item(0).getTextContent())),"signer path");
        Files.write(dir.resolve("token.der"),token);
        Files.write(dir.resolve("value.xml"),canonical(first(sig,DS,"SignatureValue")));
    }
}
