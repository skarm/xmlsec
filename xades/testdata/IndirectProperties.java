import java.nio.file.*;
import java.io.*;
import javax.xml.crypto.OctetStreamData;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import org.w3c.dom.*;
import com.sun.org.apache.xml.internal.security.Init;
import com.sun.org.apache.xml.internal.security.c14n.Canonicalizer;

class IndirectProperties extends BaselineProperties {
    static boolean verify(Path dir,boolean mutate) throws Exception {
        var doc=parse(dir.resolve("sig.xml"));
        var other=BaselineValidation.parse(dir.resolve("other.xml"));
        var sig=first(doc.getDocumentElement(),DS,"Signature");
        var ref=first(sig,X,"QualifyingPropertiesReference");
        check(ref.getAttribute("URI").equals("other.xml#qp"),"URI");
        var qp=other.getElementById("qp");
        check(qp.getAttribute("Target").equals("sig.xml#"+sig.getAttribute("Id")),"target");
        var prop=other.getElementById("signed");
        check(prop.getParentNode()==qp && prop.getLocalName().equals("SignedProperties"),"scope");
        if (mutate) first(prop,X,"SigningTime").setTextContent("2026-10-08T13:00:00Z");
        var bytes=new ByteArrayOutputStream();
        Canonicalizer.getInstance("http://www.w3.org/2001/10/xml-exc-c14n#").canonicalizeSubtree(prop,bytes);
        var factory=XMLSignatureFactory.getInstance("DOM");
        var ctx=new DOMValidateContext(key(dir.resolve("leaf.der")),sig);
        ctx.setURIDereferencer((r,c)->{
            if (r.getURI().equals("other.xml#signed"))
                return new OctetStreamData(new ByteArrayInputStream(bytes.toByteArray()));
            return factory.getURIDereferencer().dereference(r,c);
        });
        var signed=factory.unmarshalXMLSignature(ctx);
        check(signed.getSignedInfo().getReferences().get(1).getType().equals("http://uri.etsi.org/01903#SignedProperties"),"type");
        return signed.validate(ctx);
    }
    static boolean counter(Path dir,boolean mutate) throws Exception {
        var parent=parse(dir.resolve("parent.xml"));
        var sig=first(parent.getDocumentElement(),DS,"Signature");
        check(valid(sig,key(dir.resolve("parent.der"))),"parent");
        var target=parent.getElementById("parent-value");
        check(target.getParentNode()==sig && target.getLocalName().equals("SignatureValue"),"SignatureValue");
        if (mutate) target.setTextContent("d3Jvbmc=");
        var bytes=new ByteArrayOutputStream();
        Canonicalizer.getInstance("http://www.w3.org/2001/10/xml-exc-c14n#").canonicalizeSubtree(target,bytes);
        var child=BaselineValidation.parse(dir.resolve("child.xml")).getDocumentElement();
        var factory=XMLSignatureFactory.getInstance("DOM");
        var ctx=new DOMValidateContext(key(dir.resolve("child.der")),child);
        ctx.setURIDereferencer((r,c)->{
            if (r.getURI().equals("parent.xml#parent-value"))
                return new OctetStreamData(new ByteArrayInputStream(bytes.toByteArray()));
            return factory.getURIDereferencer().dereference(r,c);
        });
        var signed=factory.unmarshalXMLSignature(ctx);
        check(signed.getSignedInfo().getReferences().get(0).getType().equals("http://uri.etsi.org/01903#CountersignedSignature"),"counter type");
        return signed.validate(ctx);
    }
    public static void main(String[] args) throws Exception {
        Init.init();
        var dir=Path.of(args[0]);
        check(counter(dir,false) && !counter(dir,true),"detached counter binding");
        check(verify(dir,false) && !verify(dir,true),"signed properties substitution");
    }
}
