import java.nio.file.*;
import java.util.*;
import java.io.*;
import java.security.MessageDigest;
import javax.xml.crypto.OctetStreamData;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import org.w3c.dom.*;
import com.sun.org.apache.xml.internal.security.Init;
import com.sun.org.apache.xml.internal.security.c14n.Canonicalizer;

class RenewedDigests extends BaselineProperties {
    static final String V="http://uri.etsi.org/01903/v1.4.1#";
    static final String EXC="http://www.w3.org/2001/10/xml-exc-c14n#";
    static byte[] read(Element e,String name) {
        return Base64.getDecoder().decode(first(e,V,name).getTextContent());
    }
    static boolean legacy(Path file,Map<String,byte[]> data) throws Exception {
        var doc=parse(file);
        var refs=doc.getElementsByTagNameNS(DS,"Reference");
        var legacy=(Element)doc.getElementsByTagNameNS(V,"RenewedDigests").item(0);
        var values=legacy.getElementsByTagNameNS(V,"RecomputedDigestValue");
        if (values.getLength()!=2 || refs.getLength()!=4) return false;
        var seen=new HashSet<Integer>();
        for(int i=0;i<values.getLength();i++) {
            var item=(Element)values.item(i);
            int order=Integer.parseInt(item.getAttribute("Order"));
            if (!seen.add(order)) return false;
            var ref=(Element)refs.item(order-1);
            if (!ref.getParentNode().getLocalName().equals("Manifest")) return false;
            var input=data.get(ref.getAttribute("URI"));
            if (ref.getElementsByTagNameNS(DS,"Transform").getLength()!=0) input=Base64.getDecoder().decode(input);
            if (!Arrays.equals(MessageDigest.getInstance("SHA-384").digest(input),Base64.getDecoder().decode(item.getTextContent()))) return false;
        }
        return true;
    }
    static byte[] canonical(Element node,String algorithm) throws Exception {
        var stream=new ByteArrayOutputStream();
        Canonicalizer.getInstance(algorithm).canonicalizeSubtree(node,stream);
        return stream.toByteArray();
    }
    static void programs(Path dir) throws Exception {
        var doc=parse(dir.resolve("programs.xml"));
        var si=first(doc.getDocumentElement(),DS,"SignedInfo");
        var c14n=first(si,DS,"CanonicalizationMethod").getAttribute("Algorithm");
        var verifier=java.security.Signature.getInstance("SHA256withECDSAinP1363Format");
        verifier.initVerify(key(dir.resolve("programs.der")));
        verifier.update(canonical(si,c14n));
        check(verifier.verify(readDS(doc.getDocumentElement(),"SignatureValue")),"program signature");
        var refs=si.getElementsByTagNameNS(DS,"Reference");
        var data=first(doc.getDocumentElement(),null,"payload");
        var ignored=first(data,null,"volatile");
        data.removeChild(ignored);
        var digest=MessageDigest.getInstance("SHA-256");
        for (int i=0;i<3;i++) {
            var ref=doc.getElementById("data"+i);
            var expected=List.of("http://www.w3.org/TR/1999/REC-xpath-19991116",
                "http://www.w3.org/2002/06/xmldsig-filter2","http://www.w3.org/TR/1999/REC-xslt-19991116");
            check(first(ref,DS,"Transform").getAttribute("Algorithm").equals(expected.get(i)),"program URI");
            for (String value:List.of("SIGNED-VALUE","tampered")) {
                first(data,null,"fixed").setTextContent(value);
                byte[] input=i==2?value.getBytes(java.nio.charset.StandardCharsets.UTF_8):canonical(data,Canonicalizer.ALGO_ID_C14N_OMIT_COMMENTS);
                check(Arrays.equals(digest.digest(input),readDS(ref,"DigestValue"))==value.equals("SIGNED-VALUE"),"filtered payload");
            }
        }
    }
    static void relationships(Path dir) throws Exception {
        var doc=parse(dir.resolve("opc.xml"));
        var si=first(doc.getDocumentElement(),DS,"SignedInfo");
        var c14n=first(si,DS,"CanonicalizationMethod").getAttribute("Algorithm");
        var verifier=java.security.Signature.getInstance("SHA256withECDSAinP1363Format");
        verifier.initVerify(key(dir.resolve("opc.der")));
        verifier.update(canonical(si,c14n));
        check(verifier.verify(readDS(doc.getDocumentElement(),"SignatureValue")),"OPC signature");
        var digest=MessageDigest.getInstance("SHA-256");
        var refs=si.getElementsByTagNameNS(DS,"Reference");
        for (int i=0;i<refs.getLength();i++) {
            var ref=(Element)refs.item(i);
            var target=doc.getElementById(ref.getAttribute("URI").substring(1));
            var tr=first(ref,DS,"Transform");
            var alg=tr==null?Canonicalizer.ALGO_ID_C14N_OMIT_COMMENTS:tr.getAttribute("Algorithm");
            check(Arrays.equals(digest.digest(canonical(target,alg)),readDS(ref,"DigestValue")),"OPC signed reference");
        }
        var part=first(first(doc.getDocumentElement(),DS,"Manifest"),DS,"Reference");
        var tr=first(part,DS,"Transform");
        String base="http://schemas.openxmlformats.org/package/2006/";
        check(tr.getAttribute("Algorithm").equals(base+"RelationshipTransform"),"OPC transform");
        String id=first(tr,base+"digital-signature","RelationshipReference").getAttribute("SourceId");
        String group=first(tr,base+"digital-signature","RelationshipsGroupReference").getAttribute("SourceType");
        var builder=javax.xml.parsers.DocumentBuilderFactory.newNSInstance().newDocumentBuilder();
        var rels=builder.parse(dir.resolve("rels.xml").toFile());
        var rows=rels.getElementsByTagNameNS(base+"relationships","Relationship");
        var sorted=new TreeMap<String,Element>();
        var output=builder.newDocument();
        var root=output.createElementNS(base+"relationships","Relationships");
        root.setAttributeNS("http://www.w3.org/2000/xmlns/","xmlns",base+"relationships");
        output.appendChild(root);
        for (int i=0;i<rows.getLength();i++) {
            var row=(Element)rows.item(i);
            if (!id.equalsIgnoreCase(row.getAttribute("Id")) && !group.equalsIgnoreCase(row.getAttribute("Type"))) continue;
            var clean=output.createElementNS(base+"relationships","Relationship");
            for (String attr:List.of("Id","Type","Target")) clean.setAttribute(attr,row.getAttribute(attr));
            clean.setAttribute("TargetMode",row.hasAttribute("TargetMode")?row.getAttribute("TargetMode"):"Internal");
            sorted.put(row.getAttribute("Id"),clean);
        }
        check(sorted.size()==2,"OPC selection");
        for (var item:sorted.values()) root.appendChild(item);
        for (String variant:List.of("original","changed")) {
            if (variant.equals("changed")) sorted.firstEntry().getValue().setAttribute("Target","modified");
            var hash=digest.digest(canonical(root,Canonicalizer.ALGO_ID_C14N_OMIT_COMMENTS));
            check(Arrays.equals(hash,readDS(part,"DigestValue"))==variant.equals("original"),"OPC digest");
        }
    }
    static byte[] readDS(Element node,String name) {
        return Base64.getDecoder().decode(first(node,DS,name).getTextContent());
    }
    public static void main(String[] args) throws Exception {
        Init.init();
        var dir=Path.of(args[0]);
        programs(dir);
        relationships(dir);
        var doc=parse(dir.resolve("sig.xml"));
        var sig=first(doc.getDocumentElement(),DS,"Signature");
        var factory=XMLSignatureFactory.getInstance("DOM");
        var ctx=new DOMValidateContext(key(dir.resolve("leaf.der")),sig);
        var original=Map.of("urn:one",Files.readAllBytes(dir.resolve("one")),"urn:two",Files.readAllBytes(dir.resolve("two")));
        check(doc.getElementsByTagNameNS(V,"RenewedDigests").getLength()==0,"no legacy generation");
        check(legacy(dir.resolve("legacy.xml"),original) && !legacy(dir.resolve("wrong.xml"),original),"legacy order");
        ctx.setURIDereferencer((ref,c)->{
            byte[] data=original.get(ref.getURI());
            if (data!=null) return new OctetStreamData(new ByteArrayInputStream(data));
            return factory.getURIDereferencer().dereference(ref,c);
        });
        ctx.setProperty("org.jcp.xml.dsig.validateManifests",Boolean.TRUE);
        var signed=factory.unmarshalXMLSignature(ctx);
        check(signed.validate(ctx),"XML signature and manifest");
        var refs=first(sig,DS,"Manifest").getElementsByTagNameNS(DS,"Reference");
        var renewals=sig.getElementsByTagNameNS(V,"RenewedDigestsV2");
        check(refs.getLength()==2 && renewals.getLength()==2,"renewal counts");
        for (int i=0;i<2;i++) {
            var prop=(Element)renewals.item(i);
            check(prop.getParentNode().getLocalName().equals("UnsignedSignatureProperties"),"placement");
            check(first(prop,DS,"CanonicalizationMethod").getAttribute("Algorithm").equals(EXC),"method");
            var value=first(prop,DS,"DigestMethod").getAttribute("Algorithm");
            check(value.equals(i==0?"http://www.w3.org/2001/04/xmldsig-more#sha384":"http://www.w3.org/2001/04/xmlenc#sha512"),"digest");
            var h=MessageDigest.getInstance(i==0?"SHA-384":"SHA-512");
            var pairs=prop.getElementsByTagNameNS(V,"RecomputedDigestValue");
            check(pairs.getLength()==2,"renew both");
            for (int j=0;j<2;j++) {
                var ref=(Element)refs.item(j);
                var pair=(Element)pairs.item(j);
                var out=new ByteArrayOutputStream();
                Canonicalizer.getInstance(EXC).canonicalizeSubtree(ref,out);
                byte[] originalDigest=read(pair,"OriginalRefDigest");
                check(Arrays.equals(originalDigest,h.digest(out.toByteArray())),"reference");
                byte[] data=original.get(ref.getAttribute("URI"));
                if (j==1) data=Base64.getDecoder().decode(data);
                byte[] newDigest=read(pair,"NewSDODigestValue");
                check(Arrays.equals(newDigest,h.digest(data)),"data");
                check(!Arrays.equals(originalDigest,read((Element)pairs.item(1-j),"OriginalRefDigest")),"swapped binding");
                data[0]^=1;
                check(!Arrays.equals(newDigest,h.digest(data)),"altered data");
                data[0]^=1;
            }
        }
    }
}
