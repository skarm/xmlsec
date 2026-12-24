import java.nio.file.*;
import java.util.*;
import java.io.*;
import java.security.*;
import java.security.cert.*;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import org.w3c.dom.*;
import com.sun.org.apache.xml.internal.security.Init;
import com.sun.org.apache.xml.internal.security.c14n.Canonicalizer;

class BaselineArchive extends BaselineProperties {
    static final String V="http://uri.etsi.org/01903/v1.4.1#";
    static byte[] read(Node n) {
        return Base64.getDecoder().decode(n.getTextContent());
    }
    static void evidence(Path dir,Element box) throws Exception {
        var certs=box.getElementsByTagNameNS(X,"EncapsulatedX509Certificate");
        boolean found=false;
        for(int i=0;i<certs.getLength();i++)
            found|=Arrays.equals(read(certs.item(i)),Files.readAllBytes(dir.resolve("other-ca.der")));
        check(found,"authority path");
        var lists=box.getElementsByTagNameNS(X,"EncapsulatedCRLValue");
        check(lists.getLength()==2,"status sets");
        var factory=CertificateFactory.getInstance("X.509");
        for(String ca:List.of("root.der","other-ca.der")) {
            int good=0;
            for(int i=0;i<lists.getLength();i++) {
                var crl=(X509CRL)factory.generateCRL(new ByteArrayInputStream(read(lists.item(i))));
                try {
                    crl.verify(key(dir.resolve(ca)));
                    good++;
                } catch(SignatureException expected) {}
            }
            check(good==1,"one CRL per path");
        }
    }
    public static void main(String[] args) throws Exception {
        Init.init();
        var dir=Path.of(args[0]);
        var counter=Boolean.parseBoolean(args[1]);
        var doc=parse(dir.resolve("signed.xml"));
        var sig=first(doc.getDocumentElement(),DS,"Signature");
        var ctx=new DOMValidateContext(key(dir.resolve("leaf.der")),sig);
        var signed=XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);
        check(signed.validate(ctx),"core");
        if(counter) {
            var child=first(sig,DS,"Signature");
            check(valid(child,key(dir.resolve("other.der"))),"child");
        } else {
            var proof=Signature.getInstance("SHA256withECDSA");
            proof.initVerify(key(dir.resolve("other.der")));
            proof.update(Files.readAllBytes(dir.resolve("leaf.der")));
            check(proof.verify(read(first(sig,X,"SignedAssertion"))),"assertion");
        }
        var canon=Canonicalizer.getInstance("http://www.w3.org/2001/10/xml-exc-c14n#");
        var bytes=new ByteArrayOutputStream();
        for(var ref:signed.getSignedInfo().getReferences()) {
            var selected=doc.getElementById(ref.getURI().substring(1));
            if(selected==doc.getDocumentElement()) {
                var copy=(Element)selected.cloneNode(true);
                copy.removeChild(first(copy,DS,"Signature"));
                canon.canonicalizeSubtree(copy,bytes);
            } else canon.canonicalizeSubtree(selected,bytes);
        }
        for(String local:List.of("SignedInfo","SignatureValue","KeyInfo")) canon.canonicalizeSubtree(first(sig,DS,local),bytes);
        var unsigned=first(sig,X,"UnsignedSignatureProperties");
        int group=0,materials=0,renewals=0;
        for(Node n=unsigned.getFirstChild();n!=null;n=n.getNextSibling()) {
            if(!(n instanceof Element e)) continue;
            if(V.equals(e.getNamespaceURI())) switch(e.getLocalName()) {
                case "AnyValidationData":
                    evidence(dir,e);
                    materials++;
                    break;
                case "RenewedDigestsV2":
                    var h=MessageDigest.getInstance(renewals==0?"SHA-384":"SHA-512");
                    check(Arrays.equals(h.digest("first detached object".getBytes()),read(first(e,V,"NewSDODigestValue"))),"renewed digest");
                    renewals++;
                    break;
                case "ArchiveTimeStamp":
                    check(materials==1 && renewals==(counter?0:group+1),"preceding values");
                    var input=new ByteArrayOutputStream();
                    bytes.writeTo(input);
                    if(!counter)canon.canonicalizeSubtree(first(sig,DS,"Manifest").getParentNode(),input);
                    Files.write(dir.resolve(group+".bin"),input.toByteArray());
                    Files.write(dir.resolve(group+".der"),read(first(e,X,"EncapsulatedTimeStamp")));
                    group++;
            }
            canon.canonicalizeSubtree(e,bytes);
        }
        check(group==2,"renewals");
    }
}
