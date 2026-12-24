import java.nio.file.*;
import java.util.*;
import java.time.Instant;
import java.security.*;
import java.security.cert.*;
import org.w3c.dom.Element;

class AdESCertificates extends BaselineProperties {
    static X509Certificate load(Path dir,String name) throws Exception {
        try(var in=Files.newInputStream(dir.resolve(name+".der"))) {
            return (X509Certificate)CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }

    public static void main(String[] args) throws Exception {
        var dir=Path.of(args[0]);
        var signer=load(dir,"leaf");
        var root=load(dir,"root");
        var path=CertificateFactory.getInstance("X.509").generateCertPath(List.of(signer));
        var settings=new PKIXParameters(Set.of(new TrustAnchor(root,null)));
        settings.setDate(Date.from(Instant.parse(args[1])));
        // Only path membership is compared. The native run also checks its CRL.
        settings.setRevocationEnabled(false);
        var validated=(PKIXCertPathValidatorResult)CertPathValidator.getInstance("PKIX").validate(path,settings);
        var hash=MessageDigest.getInstance("SHA-256");
        var der=Base64.getEncoder();
        String leafHash=der.encodeToString(hash.digest(signer.getEncoded()));
        String anchorHash=der.encodeToString(hash.digest(validated.getTrustAnchor().getTrustedCert().getEncoded()));
        String otherHash=der.encodeToString(hash.digest(load(dir,"foreign").getEncoded()));
        for (String id:new String[]{"missing","path","foreign"}) {
            var sig=first(parse(dir.resolve(id+".xml")).getDocumentElement(),DS,"Signature");
            check(valid(sig,signer.getPublicKey()),"outer signature");
            var list=first(first(sig,X,"SignedProperties"),X,"SigningCertificateV2").getElementsByTagNameNS(X,"CertDigest");
            var hashes=new ArrayList<String>();
            for(int i=0;i<list.getLength();i++) {
                var item=(Element)list.item(i);
                check(first(item,DS,"DigestMethod").getAttribute("Algorithm").endsWith("#sha256"),"digest");
                hashes.add(first(item,DS,"DigestValue").getTextContent());
            }
            check(hashes.get(0).equals(leafHash),"signer");
            check(hashes.equals(List.of(leafHash,anchorHash))==id.equals("path"),"complete path");
            check(hashes.contains(otherHash)==id.equals("foreign"),"non-path certificate");
        }
    }
}
