import java.nio.file.*;
import java.util.*;
import java.io.ByteArrayOutputStream;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import org.w3c.dom.*;
import com.sun.org.apache.xml.internal.security.Init;
import com.sun.org.apache.xml.internal.security.c14n.Canonicalizer;

class ValidationTime extends BaselineProperties {
    static final String V="http://uri.etsi.org/01903/v1.4.1#";
    static final String EXC="http://www.w3.org/2001/10/xml-exc-c14n#";
    static void run(Path dir,String kind,boolean distributed) throws Exception {
        var doc=parse(dir.resolve("sig.xml"));
        var sig=first(doc.getDocumentElement(),DS,"Signature");
        var ctx=new DOMValidateContext(key(dir.resolve("leaf.der")),sig);
        ctx.setProperty("javax.xml.crypto.dsig.cacheReference",Boolean.TRUE);
        var signed=XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);
        check(signed.validate(ctx),"XML signature");
        var stamp=first(sig,V,kind);
        Files.write(dir.resolve("token.der"),Base64.getDecoder().decode(first(stamp,X,"EncapsulatedTimeStamp").getTextContent()));
        var method=first(stamp,DS,"CanonicalizationMethod").getAttribute("Algorithm");
        check(method.equals(EXC+"WithComments"),"method");
        var canon=Canonicalizer.getInstance(method);
        boolean archive=kind.equals("ArchiveTimeStamp");
        boolean withSignature=!kind.equals("RefsOnlyTimeStampV2");
        var input=new ByteArrayOutputStream();
        if (archive) {
            for (var ref:signed.getSignedInfo().getReferences()) input.write(ref.getDigestInputStream().readAllBytes());
            canon.canonicalizeSubtree(first(sig,DS,"SignedInfo"),input);
        }
        if (withSignature) canon.canonicalizeSubtree(first(sig,DS,"SignatureValue"),input);
        if (archive) canon.canonicalizeSubtree(first(sig,DS,"KeyInfo"),input);
        if (distributed) {
            var other=BaselineValidation.parse(dir.resolve("other.xml"));
            var includes=stamp.getElementsByTagNameNS(X,"Include");
            var expected=new ArrayList<>(List.of("other.xml#cert","#status","#auth","#attr"));
            if (withSignature) expected.add(0,"#time");
            check(includes.getLength()==expected.size(),"include count");
            for (int i=0;i<includes.getLength();i++) {
                String uri=((Element)includes.item(i)).getAttribute("URI");
                check(uri.equals(expected.get(i)),"include order");
                String[] parts=uri.split("#");
                Element target=(parts[0].isEmpty()?doc:other).getElementById(parts[1]);
                Canonicalizer.getInstance(EXC).canonicalizeSubtree(target,input);
            }
        } else {
            for (Node node=stamp.getParentNode().getFirstChild();node!=stamp;node=node.getNextSibling()) {
                if (node instanceof Element e && (withSignature || !e.getLocalName().equals("SignatureTimeStamp")))
                    canon.canonicalizeSubtree(e,input);
            }
        }
        if (archive) {
            for (Node node=sig.getFirstChild();node!=null;node=node.getNextSibling()) {
                if (node instanceof Element e && e.getLocalName().equals("Object") && first(e,X,"QualifyingProperties")==null)
                    canon.canonicalizeSubtree(e,input);
            }
        }
        var expected=Files.readAllBytes(dir.resolve("input.bin"));
        check(Arrays.equals(input.toByteArray(),expected),kind+" input");
        canon.canonicalizeSubtree(doc.getElementById("later"),input);
        Files.write(dir.resolve("later.bin"),input.toByteArray());
        check(!Arrays.equals(input.toByteArray(),expected),"later property included");
    }
    public static void main(String[] args) throws Exception {
        Init.init();
        for (String type:List.of("ArchiveTimeStamp","SigAndRefsTimeStampV2","RefsOnlyTimeStampV2"))
            for (boolean distributed:List.of(false,true))
                run(Path.of(args[0],type+distributed),type,distributed);
    }
}
