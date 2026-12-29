import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Date;
import java.util.Base64;
import java.security.MessageDigest;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Element;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.ers.*;

class ERSBatch {
    static final String NS = "urn:ietf:params:xml:ns:ers";

    static byte[] pair(byte[] a, byte[] b) throws Exception {
        var md = MessageDigest.getInstance("SHA-256");
        boolean forward = Arrays.compareUnsigned(a, b) < 0;
        md.update(forward ? a : b);
        return md.digest(forward ? b : a);
    }

    // Independently check this two-group XMLERS profile on generated files.
    static void checkXML(Path dir, int i, byte[] expectedRoot, SignerInformationVerifier verifier) throws Exception {
        var factory = DocumentBuilderFactory.newNSInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var doc = factory.newDocumentBuilder().parse(dir.resolve(i + ".xml").toFile());
        var levels = doc.getElementsByTagNameNS(NS, "Sequence");
        if (levels.getLength() != 2) throw new AssertionError("path length");
        var leaves = ((Element) levels.item(0)).getElementsByTagNameNS(NS, "DigestValue");
        var siblings = ((Element) levels.item(1)).getElementsByTagNameNS(NS, "DigestValue");
        if (leaves.getLength() != 2 || siblings.getLength() != 1) throw new AssertionError("level widths");
        var decoder = Base64.getDecoder();
        var a = decoder.decode(leaves.item(0).getTextContent());
        var b = decoder.decode(leaves.item(1).getTextContent());
        var md = MessageDigest.getInstance("SHA-256");
        var group = pair(md.digest(Files.readAllBytes(dir.resolve(i + "-a"))),
                         md.digest(Files.readAllBytes(dir.resolve(i + "-b"))));
        if (!Arrays.equals(pair(a,b), group)) throw new AssertionError("XML group");
        var root = pair(group, decoder.decode(siblings.item(0).getTextContent()));
        var token = doc.getElementsByTagNameNS(NS, "TimeStampToken").item(0);
        var signed = new TimeStampToken(new CMSSignedData(decoder.decode(token.getTextContent())));
        signed.validate(verifier);
        if (!Arrays.equals(root, expectedRoot) ||
            !Arrays.equals(root, signed.getTimeStampInfo().getMessageImprintDigest()))
            throw new AssertionError("XML root");
    }

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]);
        var at = new Date(Long.parseLong(args[1]) * 1000);
        var digests = new JcaDigestCalculatorProviderBuilder().build();
        var tsa = new X509CertificateHolder(Files.readAllBytes(dir.resolve("tsa.der")));
        var verifier = new JcaSimpleSignerInfoVerifierBuilder().build(tsa);
        var digest = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256, org.bouncycastle.asn1.DERNull.INSTANCE);
        var batch = new ERSArchiveTimeStampGenerator(digests.get(digest));
        var groups = new ERSDataGroup[2];
        for (int i = 0; i < groups.length; i++) {
            groups[i] = new ERSDataGroup(
                new ERSByteData(Files.readAllBytes(dir.resolve(i + "-b"))),
                new ERSByteData(Files.readAllBytes(dir.resolve(i + "-a"))));
            batch.addData(groups[i]);
        }
        var response = new TimeStampResponse(Files.readAllBytes(dir.resolve("response.der")));
        var request = batch.generateTimeStampRequest(new TimeStampRequestGenerator());
        if (!Arrays.equals(request.getMessageImprintDigest(),
                response.getTimeStampToken().getTimeStampInfo().getMessageImprintDigest()))
            throw new AssertionError("different root");
        var stamps = batch.generateArchiveTimeStamps(response);
        if (stamps.size() != groups.length) throw new AssertionError("stamp count");
        for (int i = 0; i < groups.length; i++) {
            checkXML(dir, i, request.getMessageImprintDigest(), verifier);
            var record = new ERSEvidenceRecord(Files.readAllBytes(dir.resolve(i + ".der")), digests);
            record.validate(verifier);
            record.validatePresent(groups[i], at);
            if (record.isContaining(groups[1-i], at)) throw new AssertionError("sibling membership");
            var generated = new ERSEvidenceRecordGenerator(digests).generate(stamps.get(i));
            generated.validatePresent(groups[i], at);
            Files.write(dir.resolve(i + "-bc.der"), generated.toASN1Structure().getEncoded(ASN1Encoding.DER));
        }
    }
}
