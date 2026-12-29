import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.parsers.DocumentBuilderFactory;
import org.apache.xml.security.Init;
import org.apache.xml.security.c14n.Canonicalizer;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.tsp.*;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.ers.*;
import org.w3c.dom.*;
import static java.nio.charset.StandardCharsets.UTF_8;

// Independent fixed-profile reader for local fixture files only.
class ERSEncryptedBatch {
    static final String NS = "urn:ietf:params:xml:ns:ers";
    static final String TYPE = "1.2.3.4.105";
    static final byte[] PARAMS = "batch-gcm-v1".getBytes(UTF_8);
    static final String SHA256 = "2.16.840.1.101.3.4.2.1";
    static final String SHA384 = "2.16.840.1.101.3.4.2.2";
    static final int[] SIZES = {2,3,2,4,2};
    static final Base64.Decoder BASE64 = Base64.getDecoder();

    static void require(boolean valid, String what) {
        if (!valid) throw new AssertionError(what);
    }

    static byte[] combine(String hash, byte[][] values) throws Exception {
        Arrays.sort(values, Arrays::compareUnsigned);
        var md = MessageDigest.getInstance(hash);
        for (byte[] value : values) md.update(value);
        return md.digest();
    }

    static byte[][] leaves(String hash, byte[][] objects) throws Exception {
        var md = MessageDigest.getInstance(hash);
        var out = new byte[objects.length][];
        for (int j = 0; j < out.length; j++) out[j] = md.digest(objects[j]);
        Arrays.sort(out, Arrays::compareUnsigned);
        return out;
    }

    // Sort every layer and promote each unpaired node. Compute this from
    // ciphertext files alone, independently of any supplied proof path.
    static byte[] root(byte[][][] groups) throws Exception {
        var nodes = new byte[groups.length][];
        for (int i = 0; i < groups.length; i++)
            nodes[i] = combine("SHA-256", leaves("SHA-256", groups[i]));
        while (nodes.length > 1) {
            Arrays.sort(nodes, Arrays::compareUnsigned);
            var parents = new byte[(nodes.length+1)/2][];
            for (int i = 0; i < nodes.length; i += 2)
                parents[i/2] = i+1 == nodes.length ? nodes[i]
                    : combine("SHA-256", new byte[][]{nodes[i],nodes[i+1]});
            nodes = parents;
        }
        return nodes[0];
    }

    static void check(byte[] raw, String oid, byte[] digest, SignerInformationVerifier verifier) throws Exception {
        var signed = new TimeStampToken(new CMSSignedData(raw));
        signed.validate(verifier);
        var info = signed.getTimeStampInfo();
        require(info.getMessageImprintAlgOID().getId().equals(oid) &&
            Arrays.equals(info.getMessageImprintDigest(), digest), "wrong timestamp binding");
    }

    static void der(byte[] raw, byte[][] group, byte[] expected, Date at, SignerInformationVerifier verifier) throws Exception {
        var er = EvidenceRecord.getInstance(raw);
        var chains = er.getArchiveTimeStampSequence().getArchiveTimeStampChains();
        require(chains.length == 2, "DER chains");
        var first = chains[0].getArchiveTimestamps();
        var last = chains[1].getArchiveTimestamps();
        require(first.length == 2 && last.length == 1, "DER stamps");
        var pin = new EncryptionInfo(new ASN1ObjectIdentifier(TYPE), new DEROctetString(PARAMS));
        var rebuilt = new EvidenceRecord(er.getDigestAlgorithms(), null, pin, er.getArchiveTimeStampSequence());
        require(Arrays.equals(raw, rebuilt.getEncoded(ASN1Encoding.DER)), "DER metadata");
        var initial = new EvidenceRecord(null, pin, first[0]);
        var proof = new ERSEvidenceRecord(initial, new JcaDigestCalculatorProviderBuilder().build());
        var data = new ArrayList<ERSData>();
        for (var member : group) data.add(new ERSByteData(member));
        proof.validate(verifier);
        proof.validatePresent(new ERSDataGroup(data), at);
        byte[] original = first[0].getTimeStamp().getEncoded(ASN1Encoding.DER);
        check(original, SHA256, expected, verifier);
        check(first[1].getTimeStamp().getEncoded(ASN1Encoding.DER), SHA256,
            MessageDigest.getInstance("SHA-256").digest(original), verifier);
        var md = MessageDigest.getInstance("SHA-384");
        byte[] previous = md.digest(new ArchiveTimeStampSequence(chains[0]).getEncoded(ASN1Encoding.DER));
        byte[][] pairs = leaves("SHA-384", group);
        for (int j = 0; j < pairs.length; j++) {
            md.update(pairs[j]);
            pairs[j] = md.digest(previous);
        }
        check(last[0].getTimeStamp().getEncoded(ASN1Encoding.DER), SHA384, combine("SHA-384", pairs), verifier);
    }

    static byte[] canonical(Node node) throws Exception {
        var out = new ByteArrayOutputStream();
        Canonicalizer.getInstance(Canonicalizer.ALGO_ID_C14N_OMIT_COMMENTS).canonicalizeSubtree(node, out);
        return out.toByteArray();
    }

    static byte[][] values(Node level) {
        var nodes = ((Element)level).getElementsByTagNameNS(NS,"DigestValue");
        byte[][] result = new byte[nodes.getLength()][];
        for (int j = 0; j < result.length; j++) result[j] = BASE64.decode(nodes.item(j).getTextContent());
        return result;
    }

    static void xml(Path file, byte[][] group, byte[] expected, SignerInformationVerifier verifier) throws Exception {
        var factory = DocumentBuilderFactory.newNSInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var doc = factory.newDocumentBuilder().parse(file.toFile());
        require(TYPE.equals(doc.getElementsByTagNameNS(NS,"EncryptionInformationType").item(0).getTextContent()) &&
            Arrays.equals(PARAMS, BASE64.decode(doc.getElementsByTagNameNS(NS,"EncryptionInformationValue").item(0).getTextContent())),
            "XML metadata");
        var stamps = doc.getElementsByTagNameNS(NS,"ArchiveTimeStamp");
        var tokens = doc.getElementsByTagNameNS(NS,"TimeStampToken");
        var chains = doc.getElementsByTagNameNS(NS,"ArchiveTimeStampChain");
        require(stamps.getLength() == 3 && chains.getLength() == 2 && tokens.getLength() == 3, "XML chains");
        var levels = ((Element)stamps.item(0)).getElementsByTagNameNS(NS,"Sequence");
        var hashes = leaves("SHA-256", group);
        require(Arrays.deepEquals(hashes, values(levels.item(0))), "XML leaves");
        byte[] node = combine("SHA-256", hashes);
        for (int j = 1; j < levels.getLength(); j++) {
            var siblings = values(levels.item(j));
            require(siblings.length == 1, "XML branch");
            node = combine("SHA-256", new byte[][]{node,siblings[0]});
        }
        require(Arrays.equals(node, expected), "XML root");
        check(BASE64.decode(tokens.item(0).getTextContent()), SHA256, expected, verifier);
        var time = doc.getElementsByTagNameNS(NS,"TimeStamp").item(0);
        check(BASE64.decode(tokens.item(1).getTextContent()), SHA256,
            MessageDigest.getInstance("SHA-256").digest(canonical(time)), verifier);
        var renewal = BASE64.decode(tokens.item(2).getTextContent());
        var seq = doc.getElementsByTagNameNS(NS,"ArchiveTimeStampSequence").item(0);
        seq.removeChild(chains.item(1));
        var inputs = Arrays.copyOf(leaves("SHA-384",group),group.length+1);
        inputs[group.length] = MessageDigest.getInstance("SHA-384").digest(canonical(seq));
        check(renewal, SHA384, combine("SHA-384",inputs), verifier);
    }

    public static void main(String[] args) throws Exception {
        Init.init();
        Path dir = Path.of(args[0]);
        var at = new Date(Long.parseLong(args[1])*1000);
        var tsa = new X509CertificateHolder(Files.readAllBytes(dir.resolve("tsa.der")));
        var verifier = new JcaSimpleSignerInfoVerifierBuilder().build(tsa);
        var key = new SecretKeySpec(Files.readAllBytes(dir.resolve("fixture.key")), "AES");
        var groups = new byte[SIZES.length][][];
        for (int i = 0; i < SIZES.length; i++) {
            groups[i] = new byte[SIZES[i]][];
            for (int j = 0; j < SIZES[i]; j++) {
                String name = "archive-"+i+"-"+j;
                byte[] raw = Files.readAllBytes(dir.resolve(name));
                var aes = Cipher.getInstance("AES/GCM/NoPadding");
                aes.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, raw, 0, 12));
                require(Arrays.equals(name.getBytes(UTF_8), aes.doFinal(raw,12,raw.length-12)), "wrong plaintext");
                groups[i][j] = raw;
            }
        }
        byte[] expected = root(groups);
        for (int i = 0; i < SIZES.length; i++) {
            der(Files.readAllBytes(dir.resolve(i+".der")), groups[i], expected, at, verifier);
            xml(dir.resolve(i+".xml"), groups[i], expected, verifier);
        }
    }
}
