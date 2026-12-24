import java.nio.file.*;
import java.util.*;
import java.time.*;
import java.security.cert.*;

class AdESWithTime extends BaselineProperties {
    static X509CRL verified(Path dir,String id,X509Certificate root,Instant instant) throws Exception {
        try(var in=Files.newInputStream(dir.resolve(id+".crl"))) {
            var crl=(X509CRL)CertificateFactory.getInstance("X.509").generateCRL(in);
            crl.verify(root.getPublicKey());
            check(crl.getIssuerX500Principal().equals(root.getSubjectX500Principal()),"issuer");
            check(!instant.isBefore(crl.getThisUpdate().toInstant()) && instant.isBefore(crl.getNextUpdate().toInstant()),"coverage");
            return crl;
        }
    }

    public static void main(String[] args) throws Exception {
        com.sun.org.apache.xml.internal.security.Init.init();
        var dir=Path.of(args[0]);
        var at=Instant.parse(args[1]);
        var proof=at.minusSeconds(600);
        var signer=AdESCertificates.load(dir,"leaf");
        var tsa=AdESCertificates.load(dir,"tsa");
        var root=AdESCertificates.load(dir,"root");
        var signature=first(parse(dir.resolve("time.xml")).getDocumentElement(),DS,"Signature");
        check(valid(signature,signer.getPublicKey()),"signature");
        var token=first(first(signature,X,"SignatureTimeStamp"),X,"EncapsulatedTimeStamp");
        Files.write(dir.resolve("token.der"),Base64.getDecoder().decode(token.getTextContent()));
        Files.write(dir.resolve("value.xml"),AdESSealing.canonical(first(signature,DS,"SignatureValue")));
        tsa.verify(root.getPublicKey());
        tsa.checkValidity(Date.from(at));
        check(!verified(dir,"tsa",root,at).isRevoked(tsa),"TSA");
        signer.verify(root.getPublicKey());
        signer.checkValidity(Date.from(proof));
        var old=verified(dir,"old",root,proof);
        check(!old.isRevoked(signer),"old revocation");
        for (String id:List.of("after","equal","before","hold-after","hold-equal")) {
            var current=verified(dir,id,root,at);
            check(current.getThisUpdate().after(old.getThisUpdate()),"status selection");
            var entry=current.getRevokedCertificate(signer);
            check(entry!=null && entry.getRevocationReason()==(id.startsWith("hold-")?CRLReason.CERTIFICATE_HOLD:CRLReason.KEY_COMPROMISE),"status");
            var when=entry.getRevocationDate().toInstant();
            check(when.equals(proof.plusSeconds(id.endsWith("after")?1:id.equals("before")?-1:0)),"date");
            check(proof.isBefore(when)==id.endsWith("after"),"strict recovery boundary");
        }
    }
}
