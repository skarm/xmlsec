import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.parsers.DocumentBuilderFactory;
import org.apache.xml.security.Init;
import org.apache.xml.security.c14n.Canonicalizer;
import org.w3c.dom.*;
import static java.nio.charset.StandardCharsets.UTF_8;

// Independent fixed-profile XMLERS writer. For Go input, verify the signatures
// over locally reconstructed claims and compare the entire canonical record.
class ERSXMLOracle {
    static final String NS = "urn:ietf:params:xml:ns:ers";
    static final String TSA = "urn:test:xmlers:ed25519";
    static final String C14N = Canonicalizer.ALGO_ID_C14N_OMIT_COMMENTS;

    static Document parse(byte[] xml) throws Exception {
        var f = DocumentBuilderFactory.newNSInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return f.newDocumentBuilder().parse(new ByteArrayInputStream(xml));
    }

    static byte[] canonical(Node node) throws Exception {
        var out = new ByteArrayOutputStream();
        Canonicalizer.getInstance(C14N).canonicalizeSubtree(node, out);
        return out.toByteArray();
    }

    static Element add(Element parent, String local) {
        var child = parent.getOwnerDocument().createElementNS(NS, local);
        parent.appendChild(child);
        return child;
    }

    static String base64(byte[] value) {
        return Base64.getEncoder().encodeToString(value);
    }

    interface Token {
        byte[] signed(int index, byte[] claim) throws Exception;
    }

    static byte[] record(long at, byte[] ciphertext, Token tsa, int wrongLink, boolean structured) throws Exception {
        var doc = parse(("<EvidenceRecord xmlns=\"" + NS + "\" Version=\"1.0\"/>").getBytes(UTF_8));
        var info = add(doc.getDocumentElement(), "EncryptionInformation");
        add(info, "EncryptionInformationType").setTextContent(structured ? "1.2.3.4.102" : "1.2.3.4.99");
        var params = add(info, "EncryptionInformationValue");
        if (structured) {
            String ns = "urn:example:archive";
            var profile = doc.createElementNS(ns, "Profile");
            profile.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns", ns);
            profile.setAttribute("rev", "2");
            profile.setAttribute("ref", "key-1");
            var nonce = doc.createElementNS(ns, "Nonce");
            nonce.setTextContent(base64(new byte[12]));
            profile.appendChild(nonce);
            params.appendChild(profile);
        } else {
            params.setTextContent(base64("fixed-gcm-128-vector".getBytes(UTF_8)));
        }
        var sequence = add(doc.getDocumentElement(), "ArchiveTimeStampSequence");
        Element chain = null, previous = null;
        for (int i = 0; i < 6; i++) {
            int bits = 256 + 128 * (i / 2);
            var hash = MessageDigest.getInstance("SHA-" + bits);
            byte[] imprint;
            byte[][] leaves = null;
            if (i % 2 == 0) {
                imprint = hash.digest(ciphertext);
                if (i > 0) {
                    leaves = new byte[][]{imprint, hash.digest(canonical(wrongLink == 4 && i == 4 ? chain : sequence))};
                    Arrays.sort(leaves, Arrays::compareUnsigned);
                    hash.update(leaves[0]);
                    imprint = hash.digest(leaves[1]);
                }
                chain = add(sequence, "ArchiveTimeStampChain");
                chain.setAttribute("Order", Integer.toString(i / 2 + 1));
                add(chain, "DigestMethod").setAttribute("Algorithm", bits == 384 ?
                    "http://www.w3.org/2001/04/xmldsig-more#sha384" : "http://www.w3.org/2001/04/xmlenc#sha" + bits);
                add(chain, "CanonicalizationMethod").setAttribute("Algorithm", C14N);
            } else {
                imprint = hash.digest(canonical(wrongLink == 5 && i == 5 ? previous.getParentNode() : previous));
            }
            var stamp = add(chain, "ArchiveTimeStamp");
            stamp.setAttribute("Order", Integer.toString(i % 2 + 1));
            if (leaves != null) {
                var list = add(add(stamp, "HashTree"), "Sequence");
                list.setAttribute("Order", "1");
                for (var leaf : leaves) add(list, "DigestValue").setTextContent(base64(leaf));
            }
            previous = add(stamp, "TimeStamp");
            var token = add(previous, "TimeStampToken");
            token.setAttribute("Type", TSA);
            byte[] claim = ByteBuffer.allocate(8 + imprint.length).putLong(at + 10L*i).put(imprint).array();
            var assertion = doc.createElementNS(TSA, "t:Proof");
            assertion.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns:t", TSA);
            assertion.setTextContent(base64(tsa.signed(i, claim)));
            token.appendChild(assertion);
        }
        return canonical(doc);
    }

    public static void main(String[] args) throws Exception {
        Init.init();
        var dir = Path.of(args[0]);
        long at = Long.parseLong(args[1]);
        boolean structured = args[2].equals("element");
        var aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "AES"), new GCMParameterSpec(128, new byte[12]));
        byte[] ciphertext = aes.doFinal(new byte[16]);
        Files.write(dir.resolve("jdk.bin"), ciphertext);
        var key = KeyFactory.getInstance("Ed25519").generatePublic(
            new X509EncodedKeySpec(Files.readAllBytes(dir.resolve("go-key.der"))));
        var go = parse(Files.readAllBytes(dir.resolve("go.xml")));
        var proofs = go.getElementsByTagNameNS(TSA, "Proof");
        byte[] expected = record(at, ciphertext, (i, claim) -> {
            byte[] signed = Base64.getDecoder().decode(proofs.item(i).getTextContent());
            var verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(claim);
            if (signed.length != claim.length + 64 || !Arrays.equals(claim, Arrays.copyOf(signed, claim.length))
                || !verifier.verify(signed, claim.length, 64)) throw new AssertionError("Go proof " + i);
            return signed;
        }, 0, structured);
        if (!Arrays.equals(expected, canonical(go))) throw new AssertionError("Go XMLERS projection");

        var pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Files.write(dir.resolve("jdk-key.der"), pair.getPublic().getEncoded());
        Token issuer = (i, claim) -> {
            var signer = Signature.getInstance("Ed25519");
            signer.initSign(pair.getPrivate());
            signer.update(claim);
            return ByteBuffer.allocate(claim.length + 64).put(claim).put(signer.sign()).array();
        };
        Files.write(dir.resolve("jdk.xml"), record(at, ciphertext, issuer, 0, structured));
        Files.write(dir.resolve("short-history.xml"), record(at, ciphertext, issuer, 4, structured));
        Files.write(dir.resolve("wrong-link.xml"), record(at, ciphertext, issuer, 5, structured));
    }
}
