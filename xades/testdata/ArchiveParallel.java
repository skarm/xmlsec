import java.nio.file.*;
import java.util.Base64;
import java.io.ByteArrayOutputStream;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import org.w3c.dom.*;
import com.sun.org.apache.xml.internal.security.Init;
import com.sun.org.apache.xml.internal.security.c14n.Canonicalizer;

class ArchiveParallel extends BaselineProperties {
    static final String V = "http://uri.etsi.org/01903/v1.4.1#";
    public static void main(String[] args) throws Exception {
        Init.init();
        var dir = Path.of(args[0]);
        var sig = first(parse(dir.resolve("signed.xml")).getDocumentElement(),DS,"Signature");
        var ctx = new DOMValidateContext(key(dir.resolve("leaf.der")),sig);
        ctx.setProperty("javax.xml.crypto.dsig.cacheReference",Boolean.TRUE);
        var signed = XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);
        check(signed.validate(ctx),"core signature");
        var canon = Canonicalizer.getInstance("http://www.w3.org/2001/10/xml-exc-c14n#");
        var bytes = new ByteArrayOutputStream();
        for (var ref:signed.getSignedInfo().getReferences()) bytes.write(ref.getDigestInputStream().readAllBytes());
        for (String local:new String[]{"SignedInfo","SignatureValue","KeyInfo"}) canon.canonicalizeSubtree(first(sig,DS,local),bytes);
        var unsigned = first(sig,X,"UnsignedSignatureProperties");
        int group=0,token=0;
        for (Node node=unsigned.getFirstChild();node!=null;node=node.getNextSibling()) {
            if (!(node instanceof Element e)) continue;
            if (V.equals(e.getNamespaceURI()) && e.getLocalName().equals("ArchiveTimeStamp")) {
                Files.write(dir.resolve(group+".bin"),bytes.toByteArray());
                var tokens=e.getElementsByTagNameNS(X,"EncapsulatedTimeStamp");
                check(tokens.getLength()==2-group,"parallel and renewal");
                for (int j=0;j<tokens.getLength();j++) {
                    Files.write(dir.resolve((token++)+".der"),Base64.getDecoder().decode(tokens.item(j).getTextContent()));
                }
                group++;
            }
            canon.canonicalizeSubtree(e,bytes);
        }
        check(group==2 && token==3,"archive count");
    }
}
