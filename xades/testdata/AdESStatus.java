import java.nio.file.*;
import java.util.*;
import java.time.*;
import java.security.*;
import java.security.cert.*;

class AdESStatus extends BaselineProperties {
    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        var at = Instant.parse(args[1]);
        var leaf = AdESCertificates.load(dir,"leaf");
        var root = AdESCertificates.load(dir,"root");
        var sig = first(parse(dir.resolve("doc.xml")).getDocumentElement(),DS,"Signature");
        check(valid(sig,leaf.getPublicKey()),"signature");
        var factory = CertificateFactory.getInstance("X.509");
        var path = factory.generateCertPath(List.of(leaf));
        var validator = CertPathValidator.getInstance("PKIX");
        for (String id : List.of("old","good","revoked","hold","changed")) {
            X509CRL crl;
            try(var source=Files.newInputStream(dir.resolve(id+".crl"))) {
                crl = (X509CRL)factory.generateCRL(source);
            }
            try {
                crl.verify(root.getPublicKey());
                check(!id.equals("changed"),"accepted invalid signature");
            } catch(SignatureException failure) {
                check(id.equals("changed"),"rejected original");
                continue;
            }
            var delta = id.equals("old") ? 60 : 0;
            check(crl.getThisUpdate().toInstant().equals(at.minusSeconds(60+delta)) &&
                  crl.getNextUpdate().toInstant().equals(at.plusSeconds(3600-delta)),"wrong interval");
            var params = new PKIXParameters(Set.of(new TrustAnchor(root,null)));
            params.setDate(Date.from(at));
            params.addCertStore(CertStore.getInstance("Collection",new CollectionCertStoreParameters(List.of(crl))));
            var status = (PKIXRevocationChecker)validator.getRevocationChecker();
            status.setOptions(Set.of(PKIXRevocationChecker.Option.PREFER_CRLS,PKIXRevocationChecker.Option.NO_FALLBACK));
            params.addCertPathChecker(status);
            var expected = switch (id) {
                case "revoked" -> CRLReason.KEY_COMPROMISE;
                case "hold" -> CRLReason.CERTIFICATE_HOLD;
                default -> null;
            };
            try {
                validator.validate(path,params);
                check(expected == null,"missed revocation");
            } catch(CertPathValidatorException failure) {
                check(failure.getReason()==CertPathValidatorException.BasicReason.REVOKED && expected != null,"unexpected PKIX failure");
                var revoked = (CertificateRevokedException)failure.getCause();
                check(revoked.getRevocationReason()==expected &&
                    revoked.getRevocationDate().toInstant().equals(at.minusSeconds(90)),"status mismatch");
            }
        }
    }
}
