import java.nio.file.*;
import java.util.*;
import java.time.*;
import java.security.cert.*;
import java.io.ByteArrayInputStream;

class AdESSelection extends AdESSealing {
    public static void main(String[] args) throws Exception {
        com.sun.org.apache.xml.internal.security.Init.init();
        var dir = Path.of(args[0]);
        var at = Instant.parse(args[1]);
        var root = AdESCertificates.load(dir,"root");
        var leaf = AdESCertificates.load(dir,"leaf");
        var tsa = AdESCertificates.load(dir,"tsa");
        var doc = parse(dir.resolve("lt.xml"));
        var sig = first(doc.getDocumentElement(),DS,"Signature");
        check(valid(sig,leaf.getPublicKey()),"primary signature");
        var unsigned = first(sig,X,"UnsignedSignatureProperties");
        var covered = (org.w3c.dom.Element)doc.getDocumentElement().cloneNode(true);
        var excluded = first(covered,DS,"Signature");
        covered.removeChild(excluded);
        check(Arrays.equals(canonical(covered),Files.readAllBytes(dir.resolve("invoice.xml"))),"presented bytes");
        var signed = first(sig,X,"SignedProperties");
        for (var field : List.of("SigningTime","SigningCertificateV2","DataObjectFormat"))
            check(first(signed,X,field)!=null && first(unsigned,X,field)==null,field);
        for (var field : List.of("SignatureTimeStamp","CertificateValues","RevocationValues"))
            check(first(signed,X,field)==null && first(unsigned,X,field)!=null,field);
        check(first(unsigned,"http://uri.etsi.org/01903/v1.4.1#","TimeStampValidationData")!=null,"TSA material");
        var crls = unsigned.getElementsByTagNameNS(X,"EncapsulatedCRLValue");
        check(crls.getLength()>0,"no status");
        var factory = CertificateFactory.getInstance("X.509");
        for (int i=0;i<crls.getLength();i++) {
            var bytes = Base64.getDecoder().decode(crls.item(i).getTextContent());
            var crl = (X509CRL)factory.generateCRL(new ByteArrayInputStream(bytes));
            crl.verify(root.getPublicKey());
            for (var cert : List.of(leaf,tsa)) {
                cert.verify(root.getPublicKey());
                check(crl.getIssuerX500Principal().equals(cert.getIssuerX500Principal()) && !crl.isRevoked(cert),"binding");
                for (var when : List.of(at,at.minusSeconds(1))) {
                    var date = Date.from(when);
                    cert.checkValidity(date);
                    check(!date.before(crl.getThisUpdate()) && date.before(crl.getNextUpdate()),"status time");
                }
            }
        }
        var token = first(first(unsigned,X,"SignatureTimeStamp"),X,"EncapsulatedTimeStamp");
        Files.write(dir.resolve("token.der"),Base64.getDecoder().decode(token.getTextContent()));
        Files.write(dir.resolve("value.xml"),canonical(first(sig,DS,"SignatureValue")));
        first(doc.getDocumentElement(),"urn:test:invoice","Amount").setTextContent("124");
        check(!valid(sig,leaf.getPublicKey()),"changed document");
    }
}
