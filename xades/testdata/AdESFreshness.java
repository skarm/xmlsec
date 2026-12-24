import java.nio.file.*;
import java.util.*;
import java.time.*;
import java.security.cert.*;

class AdESFreshness extends BaselineProperties {
    static boolean fresh(Instant issued, Instant at, Duration limit) {
        return Duration.between(issued, at).compareTo(limit) < 0;
    }

    public static void main(String[] args) throws Exception {
        com.sun.org.apache.xml.internal.security.Init.init();
        var dir = Path.of(args[0]);
        var at = Instant.parse(args[1]);
        var proof = at.minusSeconds(10);
        var signer = AdESCertificates.load(dir,"leaf");
        var tsa = AdESCertificates.load(dir,"tsa");
        var root = AdESCertificates.load(dir,"root");
        var sig = first(parse(dir.resolve("timed.xml")).getDocumentElement(),DS,"Signature");
        check(valid(sig,signer.getPublicKey()),"signature");
        var token = first(first(sig,X,"SignatureTimeStamp"),X,"EncapsulatedTimeStamp");
        Files.write(dir.resolve("token.der"),Base64.getDecoder().decode(token.getTextContent()));
        Files.write(dir.resolve("value.xml"),AdESSealing.canonical(first(sig,DS,"SignatureValue")));
        try (var source = Files.newInputStream(dir.resolve("status.crl"))) {
            var crl = (X509CRL)CertificateFactory.getInstance("X.509").generateCRL(source);
            crl.verify(root.getPublicKey());
            for (var cert : List.of(signer,tsa)) {
                cert.verify(root.getPublicKey());
                cert.checkValidity(Date.from(at));
                check(cert.getIssuerX500Principal().equals(crl.getIssuerX500Principal()) && !crl.isRevoked(cert),"status");
            }
            var issued = crl.getThisUpdate().toInstant();
            check(fresh(issued,at,Duration.between(issued,crl.getNextUpdate().toInstant())),"default");
            var minute = Duration.ofMinutes(1);
            check(!fresh(issued,at,minute) && fresh(issued,at,minute.plusNanos(1)),"current signer and TSA");
            check(fresh(issued,proof,minute) && !fresh(issued,proof,Duration.ofSeconds(50))
                && fresh(issued,proof,Duration.ofSeconds(50).plusNanos(1)),"signer at proof");
        }
    }
}
