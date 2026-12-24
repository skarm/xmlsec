import java.nio.file.*;
import java.util.Base64;
import java.security.cert.*;
import java.time.Instant;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;

class AdESContent extends BaselineProperties {
    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        var factory = CertificateFactory.getInstance("X.509");
        try (var source = Files.newInputStream(dir.resolve("cutoff.crl"));
             var identity = Files.newInputStream(dir.resolve("leaf.der"));
             var authority = Files.newInputStream(dir.resolve("root.pem"))) {
            var crl = (X509CRL)factory.generateCRL(source);
            var leaf = (X509Certificate)factory.generateCertificate(identity);
            var root = (X509Certificate)factory.generateCertificate(authority);
            crl.verify(root.getPublicKey());
            leaf.verify(root.getPublicKey());
            var time = Instant.ofEpochSecond(Long.parseLong(args[1]));
            check(crl.getRevokedCertificate(leaf).getRevocationDate().toInstant().equals(time.minusSeconds(1)),"revocation cutoff");
        }
        for (String id : new String[]{"all","all-mismatch","individual","individual-mismatch"}) {
            var root=parse(dir.resolve(id+".xml")).getDocumentElement();
            var sig=first(root,DS,"Signature");
            var ctx=new DOMValidateContext(key(dir.resolve("leaf.der")),sig);
            ctx.setProperty("javax.xml.crypto.dsig.cacheReference",Boolean.TRUE);
            var signed=XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);
            check(signed.validate(ctx),"signed document");
            var refs=signed.getSignedInfo().getReferences();
            check(refs.size()==2 && refs.get(0).getURI().equals("#invoice-1"),"data reference");
            var props=first(sig,X,"SignedProperties");
            var individual=id.startsWith("individual");
            var stamp=first(props,X,individual?"IndividualDataObjectsTimeStamp":"AllDataObjectsTimeStamp");
            if (individual) {
                var include=first(stamp,X,"Include");
                check(include.getAttribute("URI").equals("#"+refs.get(0).getId())
                        && include.getAttribute("referencedData").equals("true"),"individual reference");
            }
            Files.write(dir.resolve(id+".data"),refs.get(0).getDigestInputStream().readAllBytes());
            Files.write(dir.resolve(id+".der"),Base64.getDecoder().decode(first(stamp,X,"EncapsulatedTimeStamp").getTextContent()));
        }
    }
}
