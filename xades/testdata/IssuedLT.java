import java.nio.file.*;
import java.util.*;
import java.io.ByteArrayInputStream;
import java.security.cert.*;
import java.time.Instant;
import org.w3c.dom.*;
import com.sun.org.apache.xml.internal.security.Init;

class IssuedLT extends AdESSealing {
    static final String V="http://uri.etsi.org/01903/v1.4.1#";
    static boolean allowed(X509Certificate leaf,X509CRL crl,Instant instant) {
        return instant.isBefore(leaf.getNotAfter().toInstant()) && !crl.isRevoked(leaf);
    }
    public static void main(String[] args) throws Exception {
        Init.init();
        var dir=Path.of(args[0]);
        var factory=CertificateFactory.getInstance("X.509");
        var sig=first(parse(dir.resolve("sig.xml")).getDocumentElement(),DS,"Signature");
        var signer=(X509Certificate)factory.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve("leaf.der"))));
        check(valid(sig,signer.getPublicKey()),"signature");
        var stamp=first(sig,X,"SignatureTimeStamp");
        var material=first(sig,V,"TimeStampValidationData");
        check(stamp.getNextSibling()==material,"timestamp association");
        var authority=(X509Certificate)factory.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve("root.der"))));
        signer.verify(authority.getPublicKey());
        var tsa=(X509Certificate)factory.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve("tsa.der"))));
        tsa.verify(authority.getPublicKey());
        check(factory.generateCertificates(BaselineValidation.content(stamp,"EncapsulatedTimeStamp")).contains(tsa),"TSA identity");
        var clean=(X509CRL)factory.generateCRL(BaselineValidation.content(material,"EncapsulatedCRLValue"));
        var revoked=(X509CRL)factory.generateCRL(new ByteArrayInputStream(Files.readAllBytes(dir.resolve("revoked.crl"))));
        clean.verify(authority.getPublicKey());
        revoked.verify(authority.getPublicKey());
        var time=Instant.parse("2026-10-08T11:59:59Z");
        check(!clean.isRevoked(tsa) && allowed(signer,clean,time) && !allowed(signer,revoked,time)
            && !allowed(signer,clean,signer.getNotAfter().toInstant()),"status or expiry");
        Files.write(dir.resolve("value.bin"),canonical(first(sig,DS,"SignatureValue")));
        Files.write(dir.resolve("token.der"),BaselineValidation.content(stamp,"EncapsulatedTimeStamp").readAllBytes());
    }
}
