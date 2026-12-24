import java.nio.file.*;
import java.util.*;
import java.time.Instant;
import java.security.*;
import java.security.cert.*;
import java.nio.charset.StandardCharsets;

class AdESAuthorities extends BaselineProperties {
    static boolean accepts(PublicKey authority,String kind,String at,byte[] holder,String encoded) throws Exception {
        var verifier=Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(authority);
        verifier.update((kind+"|editor|"+at+"|").getBytes(StandardCharsets.UTF_8));
        verifier.update(holder);
        return verifier.verify(Base64.getDecoder().decode(encoded));
    }

    public static void main(String[] args) throws Exception {
        var dir=Path.of(args[0]);
        var at=Date.from(Instant.parse(args[1]));
        var root=key(dir.resolve("root.der"));
        var cf=CertificateFactory.getInstance("X.509");
        try (var source=Files.newInputStream(dir.resolve("authority.der")); var status=Files.newInputStream(dir.resolve("status.crl"))) {
            var cert=(X509Certificate)cf.generateCertificate(source);
            var crl=(X509CRL)cf.generateCRL(status);
            cert.verify(root);
            cert.checkValidity(at);
            crl.verify(root);
            check(cert.getIssuerX500Principal().equals(crl.getIssuerX500Principal()) && crl.getThisUpdate().before(at)
                && crl.getNextUpdate().after(at) && !crl.isRevoked(cert),"authority status");
            var holder=Files.readAllBytes(dir.resolve("leaf.der"));
            for (String id:new String[]{"valid","certificate","assertion"}) {
                var sig=first(parse(dir.resolve(id+".xml")).getDocumentElement(),DS,"Signature");
                check(valid(sig,key(dir.resolve("leaf.der"))),"document signature");
                var props=first(sig,X,"SignedProperties");
                var credential=first(props,X,"OtherAttributeCertificate").getTextContent();
                var assertion=first(props,X,"SignedAssertion").getTextContent();
                check(accepts(cert.getPublicKey(),"other-attribute-certificate",args[1],holder,credential)!=id.equals("certificate"),"certificate holder");
                check(accepts(cert.getPublicKey(),"signed-assertion",args[1],holder,assertion)!=id.equals("assertion"),"assertion holder");
            }
        }
    }
}
