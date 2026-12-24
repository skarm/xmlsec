import java.nio.file.*;
import java.util.*;
import java.io.*;
import java.security.cert.*;
import java.time.Instant;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import org.w3c.dom.*;
import com.sun.org.apache.xml.internal.security.Init;
import com.sun.org.apache.xml.internal.security.c14n.Canonicalizer;

class HistoryScope extends BaselineProperties {
    static final String V="http://uri.etsi.org/01903/v1.4.1#";
    static byte[] read(Node n) {
        return Base64.getDecoder().decode(n.getTextContent());
    }
    public static void main(String[] args) throws Exception {
        Init.init();
        var dir=Path.of(args[0]);
        var now=Date.from(Instant.parse(args[1]));
        var past=Date.from(Instant.parse(args[2]));
        var factory=CertificateFactory.getInstance("X.509");
        for(String file:List.of("leaf.der","tsa.der")) {
            var cert=(X509Certificate)factory.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve(file))));
            cert.verify(key(dir.resolve("root.der")));
            cert.checkValidity(past);
            try {
                cert.checkValidity(now);
                throw new AssertionError("current validity");
            } catch(CertificateExpiredException expected) {}
        }
        var sig=first(parse(dir.resolve("archive.xml")).getDocumentElement(),DS,"Signature");
        var lt=first(parse(dir.resolve("lt.xml")).getDocumentElement(),DS,"Signature");
        var ctx=new DOMValidateContext(key(dir.resolve("leaf.der")),sig);
        ctx.setProperty("javax.xml.crypto.dsig.cacheReference",Boolean.TRUE);
        var signed=XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);
        check(signed.validate(ctx)&&valid(lt,key(dir.resolve("leaf.der"))),"XML signatures");
        var value=first(sig,DS,"SignatureValue");
        check(Arrays.equals(read(value),read(first(lt,DS,"SignatureValue"))),"same signature");
        check(first(lt,V,"ArchiveTimeStamp")==null,"unprotected");
        var earlier=read(first(first(sig,X,"SignatureTimeStamp"),X,"EncapsulatedTimeStamp"));
        check(Arrays.equals(earlier,read(first(first(lt,X,"SignatureTimeStamp"),X,"EncapsulatedTimeStamp"))),"same token");
        Files.write(dir.resolve("earlier.der"),earlier);
        var input=new ByteArrayOutputStream();
        Canonicalizer.getInstance("http://www.w3.org/2001/10/xml-exc-c14n#").canonicalizeSubtree(value,input);
        Files.write(dir.resolve("value.bin"),input.toByteArray());
        var crl=(X509CRL)factory.generateCRL(new ByteArrayInputStream(read(first(sig,X,"EncapsulatedCRLValue"))));
        crl.verify(key(dir.resolve("root.der")));
        check(crl.getThisUpdate().before(past)&&crl.getNextUpdate().after(now),"status interval");
        String alg="http://www.w3.org/2006/12/xml-c14n11";
        input.reset();
        for(var ref:signed.getSignedInfo().getReferences()) input.write(ref.getDigestInputStream().readAllBytes());
        for(String local:List.of("SignedInfo","SignatureValue","KeyInfo")) Canonicalizer.getInstance(alg).canonicalizeSubtree(first(sig,DS,local),input);
        var omitted=new ByteArrayOutputStream();
        input.writeTo(omitted);
        var unsigned=first(sig,X,"UnsignedSignatureProperties");
        for(Node n=unsigned.getFirstChild();n!=null;n=n.getNextSibling()) {
            if(!(n instanceof Element e))continue;
            if(e.getLocalName().equals("ArchiveTimeStamp")&&V.equals(e.getNamespaceURI())) {
                Files.write(dir.resolve("complete.bin"),input.toByteArray());
                Files.write(dir.resolve("omitted.bin"),omitted.toByteArray());
                Files.write(dir.resolve("archive.der"),read(first(e,X,"EncapsulatedTimeStamp")));
                return;
            }
            Canonicalizer.getInstance(alg).canonicalizeSubtree(e,input);
            if(!e.getLocalName().equals("SignatureTimeStamp"))Canonicalizer.getInstance(alg).canonicalizeSubtree(e,omitted);
        }
        throw new AssertionError("missing protected data");
    }
}
