import java.nio.file.*;
import java.util.*;
import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import org.w3c.dom.*;
import com.sun.org.apache.xml.internal.security.Init;
import com.sun.org.apache.xml.internal.security.c14n.Canonicalizer;

class AdESSealing extends BaselineProperties {
    static final String SEAL = "http://uri.etsi.org/19132/v1.1.1#";
    static final String ERS = "urn:ietf:params:xml:ns:ers";

    static byte[] canonical(Element e) throws Exception {
        var out = new ByteArrayOutputStream();
        Canonicalizer.getInstance("http://www.w3.org/2001/10/xml-exc-c14n#").canonicalizeSubtree(e, out);
        return out.toByteArray();
    }

    // Only the two generated forms. DER structure is checked separately.
    static boolean homogeneous(Element sig) {
        var boxes = sig.getElementsByTagNameNS(SEAL,"SealingEvidenceRecords");
        String kind = null;
        for (int i = 0; i < boxes.getLength(); i++) {
            var box = (Element) boxes.item(i);
            if (box.getParentNode()!=first(sig,X,"UnsignedSignatureProperties")) return false;
            int count=0;
            for (Node n=box.getFirstChild(); n!=null; n=n.getNextSibling()) {
                if (!(n instanceof Element e)) {
                    if (!n.getTextContent().isBlank()) return false;
                    continue;
                }
                boolean der = SEAL.equals(e.getNamespaceURI()) && "ASN1EvidenceRecord".equals(e.getLocalName());
                boolean xml = ERS.equals(e.getNamespaceURI()) && "EvidenceRecord".equals(e.getLocalName());
                if (!(der || xml) || kind!=null && !kind.equals(e.getLocalName())) return false;
                kind=e.getLocalName();
                count++;
            }
            if (count==0) return false;
        }
        return kind!=null;
    }

    static void run(Path dir,String kind) throws Exception {
        var sig = first(parse(dir.resolve(kind+".xml")).getDocumentElement(),DS,"Signature");
        var ctx = new DOMValidateContext(key(dir.resolve("leaf.der")),sig);
        ctx.setProperty("javax.xml.crypto.dsig.cacheReference",Boolean.TRUE);
        var signed = XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);
        check(signed.validate(ctx) && homogeneous(sig), "signed input and sealing syntax");
        var objects = new ArrayList<byte[]>();
        for (var ref : signed.getSignedInfo().getReferences()) objects.add(ref.getDigestInputStream().readAllBytes());
        for (String local : new String[]{"SignedInfo","SignatureValue","KeyInfo"}) objects.add(canonical(first(sig,DS,local)));
        var boxes = sig.getElementsByTagNameNS(SEAL,"SealingEvidenceRecords");
        check(boxes.getLength()==2 && objects.size()==5,"direct fixture");
        var stamp=first(sig,X,"SignatureTimeStamp");
        var status=first(sig,"http://uri.etsi.org/01903/v1.4.1#","TimeStampValidationData");
        var revocations = kind.equals("xml") ? (Element)status.getNextSibling() : status;
        check(stamp.getNextSibling()==status && revocations.getNextSibling()==boxes.item(0),"direct timestamp data");
        if (kind.equals("xml")) {
            check(X.equals(revocations.getNamespaceURI()) && "RevocationValues".equals(revocations.getLocalName()),"signer status");
            check(status.getElementsByTagNameNS(X,"EncapsulatedCRLValue").getLength()==0,"no duplicate TSA CRL");
        }
        var cert=Base64.getDecoder().decode(first(status,X,"EncapsulatedX509Certificate").getTextContent());
        var crl=Base64.getDecoder().decode(first(revocations,X,"EncapsulatedCRLValue").getTextContent());
        check(Arrays.equals(cert,Files.readAllBytes(dir.resolve("tsa.der"))),"TSA identity");
        check(Arrays.equals(crl,Files.readAllBytes(dir.resolve("status.crl"))),"CRL identity");
        objects.add(canonical(stamp));
        objects.add(canonical(status));
        if (revocations!=status) objects.add(canonical(revocations));
        for (int i=0; i<2; ++i) {
            var box=(Element)boxes.item(i);
            var leaves=new ArrayList<byte[]>();
            for (byte[] object:objects) leaves.add(MessageDigest.getInstance("SHA-256").digest(object));
            leaves.sort(Arrays::compareUnsigned);
            var out=new ByteArrayOutputStream();
            for(byte[] leaf:leaves) out.write(leaf);
            Files.write(dir.resolve(kind+i+".group"),out.toByteArray());
            var records=kind.equals("der")? box.getElementsByTagNameNS(SEAL,"ASN1EvidenceRecord"):box.getElementsByTagNameNS(ERS,"TimeStampToken");
            check(records.getLength()==2,"parallel pair");
            for (int j=0; j<2; ++j) {
                Files.write(dir.resolve(kind+(2*i+j)+".record"),Base64.getDecoder().decode(records.item(j).getTextContent()));
            }
            objects.add(canonical(box));
        }
        var firstBox=(Element)boxes.item(0);
        check(homogeneous(sig),"same-type parallel");
        var other=kind.equals("der")?sig.getOwnerDocument().createElementNS(ERS,"EvidenceRecord"):sig.getOwnerDocument().createElementNS(SEAL,"ASN1EvidenceRecord");
        firstBox.appendChild(other);
        check(!homogeneous(sig),"mixed parallel");
        firstBox.removeChild(other);
        var secondBox=(Element)boxes.item(1);
        secondBox.setTextContent("");
        check(!homogeneous(sig),"empty property");
        secondBox.appendChild(other);
        check(!homogeneous(sig),"mixed serial");
    }

    static void renewal(Path dir, String kind) throws Exception {
        var sig = first(parse(dir.resolve(kind+"-renewed.xml")).getDocumentElement(),DS,"Signature");
        var ctx = new DOMValidateContext(key(dir.resolve("leaf.der")),sig);
        var signed = XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);
        check(signed.validate(ctx) && homogeneous(sig), "renewed signature");
        var boxes = sig.getElementsByTagNameNS(SEAL,"SealingEvidenceRecords");
        check(boxes.getLength()==2,"renewal must keep the original two properties");
        var last = (Element) boxes.item(1);
        boolean der = kind.equals("der");
        var records = last.getElementsByTagNameNS(der?SEAL:ERS,der?"ASN1EvidenceRecord":"EvidenceRecord");
        check(records.getLength()==2,"renewal must preserve both peers");
        var originalSig = first(parse(dir.resolve(kind+".xml")).getDocumentElement(),DS,"Signature");
        var frozen = first(originalSig,SEAL,"SealingEvidenceRecords");
        check(Arrays.equals(canonical(frozen), canonical((Element) boxes.item(0))),"earlier serial property");
        for (int i=0; i<2; ++i) {
            var peer = kind + (i+2);
            var renewed = (Element) records.item(i);
            byte[] previous, token;
            if (der) {
                previous = Files.readAllBytes(dir.resolve(peer+".record"));
                token = Base64.getDecoder().decode(renewed.getTextContent());
            } else {
                var stamps = renewed.getElementsByTagNameNS(ERS,"TimeStamp");
                check(stamps.getLength()==2,"single XML timestamp renewal");
                var crl = Files.readAllBytes(dir.resolve("status.crl"));
                for (int k = 0; k < stamps.getLength(); k++) {
                    var stamp = (Element) stamps.item(k);
                    var list = first(stamp,ERS,"CryptographicInformationList");
                    check(list.getParentNode()==stamp,"timestamp-local status");
                    var entries = list.getElementsByTagNameNS(ERS,"CryptographicInformation");
                    int matches = 0;
                    for (int j = 0; j < entries.getLength(); j++) {
                        var entry = (Element) entries.item(j);
                        if ("CRL".equals(entry.getAttribute("Type"))) {
                            check(Arrays.equals(crl,Base64.getDecoder().decode(entry.getTextContent())),"selected TSA CRL");
                            matches++;
                        }
                    }
                    check(matches==1,"one CRL per timestamp");
                }
                var prior = (Element) stamps.item(0);
                byte[] original = Base64.getDecoder().decode(first(prior,ERS,"TimeStampToken").getTextContent());
                check(Arrays.equals(original, Files.readAllBytes(dir.resolve(peer+".record"))),"prior XML token");
                previous = canonical(prior);
                token = Base64.getDecoder().decode(first((Element)stamps.item(1),ERS,"TimeStampToken").getTextContent());
            }
            Files.write(dir.resolve(peer+".previous"),previous);
            Files.write(dir.resolve(peer+".renewal"),token);
        }
    }

    static void distributed(Path dir, String kind) throws Exception {
        var sig = first(parse(dir.resolve(kind+"-sig.xml")).getDocumentElement(),DS,"Signature");
        var ctx = new DOMValidateContext(key(dir.resolve("leaf.der")),sig);
        ctx.setProperty("javax.xml.crypto.dsig.cacheReference",Boolean.TRUE);
        var factory = XMLSignatureFactory.getInstance("DOM");
        var links = sig.getElementsByTagNameNS(X,"QualifyingPropertiesReference");
        boolean detached = kind.equals("external");
        check(links.getLength()==(detached?3:2),"link count");
        if (detached) {
            check(((Element)links.item(0)).getAttribute("URI").equals("signed.xml#qp"),"signed link");
            var qp = property(dir,kind,"signed","qp");
            var bytes = canonical(first(qp,X,"SignedProperties"));
            ctx.setURIDereferencer((r,c)->{
                if (r.getURI().equals("signed.xml#signed"))
                    return new javax.xml.crypto.OctetStreamData(new java.io.ByteArrayInputStream(bytes));
                return factory.getURIDereferencer().dereference(r,c);
            });
        }
        var signed = factory.unmarshalXMLSignature(ctx);
        check(signed.validate(ctx),"distributed signature");
        var objects = new ArrayList<byte[]>();
        for (var ref : signed.getSignedInfo().getReferences()) objects.add(ref.getDigestInputStream().readAllBytes());
        for (String local : new String[]{"SignedInfo","SignatureValue","KeyInfo"}) objects.add(canonical(first(sig,DS,local)));
        if (detached) objects.add(canonical(first(sig,DS,"Object")));
        for (int i=0;i<2;i++) {
            var file = i==0?"one":"two";
            var id = i==0?"first":"second";
            var link = (Element)links.item(i+(detached?1:0));
            check(link.getAttribute("URI").equals(file+".xml#"+id),"ordered evidence link");
            var qp = property(dir,kind,file,id);
            check(homogeneous(qp),"homogeneous evidence");
            var box = first(qp,SEAL,"SealingEvidenceRecords");
            var hashes = new ArrayList<byte[]>();
            for (var value : objects) hashes.add(MessageDigest.getInstance("SHA-256").digest(value));
            hashes.sort(Arrays::compareUnsigned);
            var out = new ByteArrayOutputStream();
            for (var hash : hashes) out.write(hash);
            Files.write(dir.resolve(kind+i+".group"),out.toByteArray());
            var records = box.getElementsByTagNameNS(SEAL,"ASN1EvidenceRecord");
            check(records.getLength()==2,"distributed peers");
            for (int j=0;j<2;j++)
                Files.write(dir.resolve(kind+(2*i+j)+".record"),Base64.getDecoder().decode(records.item(j).getTextContent()));
            objects.add(canonical(box));
        }
    }

    static Element property(Path dir,String kind,String file,String id) throws Exception {
        var f = javax.xml.parsers.DocumentBuilderFactory.newNSInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var qp = f.newDocumentBuilder().parse(dir.resolve(kind+"-"+file+".xml").toFile()).getDocumentElement();
        check(X.equals(qp.getNamespaceURI()) && qp.getLocalName().equals("QualifyingProperties"),"property root");
        check(qp.getAttribute("Id").equals(id) && qp.getAttribute("Target").equals("sig.xml#sig"),"property target");
        return qp;
    }

    static void manifest(Path dir) throws Exception {
        var doc = parse(dir.resolve("manifest.xml"));
        var sig = first(doc.getDocumentElement(),DS,"Signature");
        var leaf = (Element)doc.getElementsByTagName("payload").item(0);
        leaf.setIdAttribute("ID",true);
        var ctx = new DOMValidateContext(key(dir.resolve("leaf.der")),sig);
        ctx.setProperty("org.jcp.xml.dsig.validateManifests",Boolean.TRUE);
        var signed = XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);
        check(signed.validate(ctx) && homogeneous(sig),"manifest verification");
        var objects = new ArrayList<Element>();
        for (var ref : signed.getSignedInfo().getReferences()) objects.add(doc.getElementById(ref.getURI().substring(1)));
        for (String local : new String[]{"SignedInfo","SignatureValue","KeyInfo"}) {
            var n = first(sig,DS,local);
            if (n != null) objects.add(n);
        }
        var top = doc.getElementById("top");
        var nested = doc.getElementById("nested");
        check(objects.get(0)==top && first(top,DS,"Reference").getAttribute("URI").equals("#nested"), "top manifest");
        check(first(nested,DS,"Reference").getAttribute("URI").equals("#leaf"),"nested manifest");
        objects.add((Element)top.getParentNode());
        objects.add((Element)nested.getParentNode());
        objects.add(leaf);
        var hashes = new ArrayList<byte[]>();
        for (var value : objects) hashes.add(MessageDigest.getInstance("SHA-256").digest(canonical(value)));
        hashes.sort(Arrays::compareUnsigned);
        var out = new ByteArrayOutputStream();
        for (var hash : hashes) out.write(hash);
        Files.write(dir.resolve("manifest0.group"),out.toByteArray());
        Files.write(dir.resolve("manifest0.record"),Base64.getDecoder().decode(first(sig,SEAL,"ASN1EvidenceRecord").getTextContent()));
        var signedDigests = sig.getElementsByTagNameNS(DS,"DigestValue");
        check(signedDigests.getLength()==6,"two XML references, two manifest references, certificate and policy");
        var ids = new TreeSet<String>();
        var sha = MessageDigest.getInstance("SHA-256");
        for (int i=0;i<signedDigests.getLength();i++) {
            var bytes = Base64.getDecoder().decode(signedDigests.item(i).getTextContent());
            ids.add(HexFormat.of().formatHex(sha.digest(bytes)));
        }
        var policy = "manifest policy".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        var digest = MessageDigest.getInstance("SHA-384").digest(policy);
        check(ids.contains(HexFormat.of().formatHex(sha.digest(digest))),"policy digest");
        Files.write(dir.resolve("manifest.ids"),ids);
        Files.writeString(dir.resolve("policy.id"),HexFormat.of().formatHex(sha.digest(policy)));
        leaf.setTextContent("altered");
        var changed = new DOMValidateContext(key(dir.resolve("leaf.der")),sig);
        changed.setProperty("org.jcp.xml.dsig.validateManifests",Boolean.TRUE);
        check(!XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(changed).validate(changed),"changed manifest leaf");
    }

    public static void main(String[] args) throws Exception {
        Init.init();
        run(Path.of(args[0]),"der");
        run(Path.of(args[0]),"xml");
        renewal(Path.of(args[0]),"der");
        renewal(Path.of(args[0]),"xml");
        manifest(Path.of(args[0]));
        distributed(Path.of(args[0]),"mixed");
        distributed(Path.of(args[0]),"external");
    }
}
