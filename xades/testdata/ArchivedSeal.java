import java.nio.file.*;
import java.util.*;
import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import org.w3c.dom.*;
import com.sun.org.apache.xml.internal.security.Init;

class ArchivedSeal extends AdESSealing {
    static byte[] group(List<byte[]> objects) throws Exception {
        var leaves=new ArrayList<byte[]>();
        for (byte[] object:objects) leaves.add(MessageDigest.getInstance("SHA-256").digest(object));
        leaves.sort(Arrays::compareUnsigned);
        var out=new ByteArrayOutputStream();
        for(byte[] leaf:leaves) out.write(leaf);
        return out.toByteArray();
    }
    public static void main(String[] args) throws Exception {
        Init.init();
        var dir=Path.of(args[0]);
        var sig=first(parse(dir.resolve("sig.xml")).getDocumentElement(),DS,"Signature");
        var ctx=new DOMValidateContext(key(dir.resolve("leaf.der")),sig);
        ctx.setProperty("javax.xml.crypto.dsig.cacheReference",Boolean.TRUE);
        var signed=XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);
        check(signed.validate(ctx) && homogeneous(sig),"signature and seal");
        var objects=new ArrayList<byte[]>();
        for(var ref:signed.getSignedInfo().getReferences()) objects.add(ref.getDigestInputStream().readAllBytes());
        for(String local:List.of("SignedInfo","SignatureValue","KeyInfo")) objects.add(canonical(first(sig,DS,local)));
        var unsigned=first(sig,X,"UnsignedSignatureProperties");
        var seen=new HashSet<String>();
        for(Node n=unsigned.getFirstChild();n!=null;n=n.getNextSibling()){
            if (!(n instanceof Element e)) continue;
            if (e.getLocalName().equals("SealingEvidenceRecords")) {
                check(seen.contains("ArchiveTimeStamp") && seen.contains("RevocationValues") && seen.contains("CertificateValues"),"required material");
                Files.write(dir.resolve("record.der"),Base64.getDecoder().decode(first(e,SEAL,"ASN1EvidenceRecord").getTextContent()));
                Files.write(dir.resolve("seal.bin"),group(objects));
                break;
            }
            if (e.getLocalName().equals("ArchiveTimeStamp")) {
                check(e.getNamespaceURI().equals("http://uri.etsi.org/01903/v1.4.1#"),"archive version");
                var input=new ByteArrayOutputStream();
                for(byte[] part:objects) input.write(part);
                Files.write(dir.resolve("archive.bin"),input.toByteArray());
                Files.write(dir.resolve("archive.der"),Base64.getDecoder().decode(first(e,X,"EncapsulatedTimeStamp").getTextContent()));
                Files.write(dir.resolve("omitted.bin"),group(objects));
            }
            seen.add(e.getLocalName());
            objects.add(canonical(e));
        }
    }
}
