import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.EnvelopedData;
import org.bouncycastle.asn1.tsp.EvidenceRecord;

// BC builds the external ER attribute from a standalone EvidenceRecord.
// After Go renews it, remove only that attribute and compare all original DER.
class ERSEnvelope {
    static final ASN1ObjectIdentifier EXTERNAL = new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.2.50");

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]);
        boolean insert = args[1].equals("insert");
        byte[] original = Files.readAllBytes(dir.resolve("original.der"));
        var info = ContentInfo.getInstance(insert ? original : Files.readAllBytes(dir.resolve("renewed.der")));
        var env = EnvelopedData.getInstance(info.getContent());
        if (!CMSObjectIdentifiers.envelopedData.equals(info.getContentType()) ||
            !env.getVersion().hasValue(2) || env.getEncryptedContentInfo().getEncryptedContent() != null) {
            throw new AssertionError("expected detached EnvelopedData v2");
        }
        var attrs = new ASN1EncodableVector();
        int records = 0;
        for (var item : env.getUnprotectedAttrs()) {
            var attr = Attribute.getInstance(item);
            if (!EXTERNAL.equals(attr.getAttrType())) {
                attrs.add(attr);
                continue;
            }
            records++;
            var values = attr.getAttrValues();
            var er = EvidenceRecord.getInstance(values.getObjectAt(0));
            var chains = er.getArchiveTimeStampSequence().getArchiveTimeStampChains();
            if (values.size() != 1 || chains.length != 2 || chains[0].getArchiveTimestamps().length != 2 ||
                chains[1].getArchiveTimestamps().length != 1) {
                throw new AssertionError("expected both renewals");
            }
        }
        if (records != (insert ? 0 : 1)) throw new AssertionError("unexpected external record count");
        if (insert) {
            var er = EvidenceRecord.getInstance(Files.readAllBytes(dir.resolve("record.der")));
            attrs.add(new Attribute(EXTERNAL, new DERSet(er)));
        }
        var updated = new EnvelopedData(env.getOriginatorInfo(), env.getRecipientInfos(),
            env.getEncryptedContentInfo(), new DERSet(attrs));
        byte[] encoded = new ContentInfo(info.getContentType(), updated).getEncoded(ASN1Encoding.DER);
        if (insert) Files.write(dir.resolve("embedded.der"), encoded);
        else if (!Arrays.equals(original, encoded)) throw new AssertionError("original DER changed");
    }
}
