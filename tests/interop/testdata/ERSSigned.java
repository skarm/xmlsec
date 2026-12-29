import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.cms.*;
import org.bouncycastle.asn1.tsp.EvidenceRecord;

// Independently insert and project one ER on the explicitly pinned signer.
// Preserve countersignatures, all other attributes and co-signers.
class ERSSigned {
    static final ASN1ObjectIdentifier INTERNAL = new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.2.49");
    static final ASN1ObjectIdentifier EXTERNAL = new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.2.50");

    static byte[] transfer(byte[] raw, byte[] sid, byte[] record, ASN1ObjectIdentifier oid,
                           boolean embed) throws Exception {
        var info = ContentInfo.getInstance(raw);
        if (!CMSObjectIdentifiers.signedData.equals(info.getContentType())) throw new AssertionError("SignedData");
        var data = SignedData.getInstance(info.getContent());
        var signers = new ASN1EncodableVector();
        int matches = 0;
        for (var item : data.getSignerInfos()) {
            var signer = SignerInfo.getInstance(item);
            boolean selected = sid.length == 0 || Arrays.equals(sid, signer.getSID().getEncoded("DER"));
            if (selected) matches++;
            var attrs = new ASN1EncodableVector();
            int records = 0;
            if (signer.getUnauthenticatedAttributes()!=null) {
                for (var entry : signer.getUnauthenticatedAttributes()) {
                    var attr = Attribute.getInstance(entry);
                    if (!INTERNAL.equals(attr.getAttrType()) && !EXTERNAL.equals(attr.getAttrType())) {
                        attrs.add(entry);
                        continue;
                    }
                    var values = attr.getAttrValues();
                    if (!selected || !oid.equals(attr.getAttrType()) || values.size()!=1 ||
                        !Arrays.equals(record, EvidenceRecord.getInstance(values.getObjectAt(0)).getEncoded("DER")))
                        throw new AssertionError("record placement or DER");
                    records++;
                }
            }
            if (records != (selected && !embed ? 1 : 0)) throw new AssertionError("record count");
            if (!selected) {
                signers.add(item);
                continue;
            }
            if (embed) attrs.add(new Attribute(oid, new DERSet(EvidenceRecord.getInstance(record))));
            signers.add(new SignerInfo(signer.getSID(), signer.getDigestAlgorithm(), signer.getAuthenticatedAttributes(),
                signer.getDigestEncryptionAlgorithm(), signer.getEncryptedDigest(), attrs.size()==0 ? null : new DERSet(attrs)));
        }
        if (matches!=1) throw new AssertionError("signer pin");
        var updated = new SignedData(data.getDigestAlgorithms(), data.getEncapContentInfo(),
            data.getCertificates(), data.getCRLs(), new DERSet(signers));
        return new ContentInfo(info.getContentType(),updated).getEncoded("DER");
    }

    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        var oid = args[1].equals("external") ? EXTERNAL : INTERNAL;
        var raw = Files.readAllBytes(dir.resolve("signed.der"));
        var sid = Files.readAllBytes(dir.resolve("sid.der"));
        for (int i=0; i<5; i++) {
            var record = Files.readAllBytes(dir.resolve("er-"+i+".der"));
            var embedded = Files.readAllBytes(dir.resolve("embedded-"+i+".der"));
            byte[] generated = transfer(raw, sid, record, oid, true);
            if (!Arrays.equals(embedded,generated) || !Arrays.equals(raw,transfer(embedded,sid,record,oid,false)))
                throw new AssertionError("round trip " + i);
            Files.write(dir.resolve("bc-"+i+".der"), generated);
        }
    }
}
