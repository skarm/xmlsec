import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Date;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.tsp.*;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.ers.ERSByteData;
import org.bouncycastle.tsp.ers.ERSEvidenceRecord;

// BC supplies RFC 4998 structures and the RFC 3161 verifier. The private
// test format uses JDK Ed25519 over epoch seconds and a SHA-2 imprint.
// Each side receives its peer's ephemeral public key outside the record.
class ERSOracle {
    static final AlgorithmIdentifier HASH = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256);
    static final AlgorithmIdentifier SHA384 = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha384);
    static final AlgorithmIdentifier SHA512 = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512);
    static final ASN1ObjectIdentifier ALT = new ASN1ObjectIdentifier("1.2.3.4.101");
    static final EncryptionInfo PROFILE = new EncryptionInfo(new ASN1ObjectIdentifier("1.2.3.4.100"),
        new DERSequence(new ASN1Encodable[]{new DEROctetString(new byte[]{1}), new DEROctetString(new byte[12])}));

    static void require(boolean valid, String field) {
        if (!valid) throw new AssertionError(field);
    }

    static byte[] encode(ASN1Object value) throws Exception {
        return value.getEncoded(ASN1Encoding.DER);
    }

    static byte[] record(ArchiveTimeStamp... stamps) throws Exception {
        var sequence = new ArchiveTimeStampSequence(new ArchiveTimeStampChain(stamps));
        return encode(new EvidenceRecord(new AlgorithmIdentifier[]{HASH}, null, PROFILE, sequence));
    }

    static byte[] claim(long at, byte[] input, String hash) throws Exception {
        byte[] digest = MessageDigest.getInstance(hash).digest(input);
        return ByteBuffer.allocate(8 + digest.length).putLong(at).put(digest).array();
    }

    static ArchiveTimeStamp issue(PrivateKey key, long at, byte[] input) throws Exception {
        return issue(key, at, input, HASH, "SHA-256");
    }

    static ArchiveTimeStamp issue(PrivateKey key, long at, byte[] input, AlgorithmIdentifier id, String hash) throws Exception {
        var signer = Signature.getInstance("Ed25519");
        signer.initSign(key);
        byte[] payload = claim(at, input, hash);
        signer.update(payload);
        var signed = ByteBuffer.allocate(payload.length + 64).put(payload).put(signer.sign()).array();
        return new ArchiveTimeStamp(id, null, new ContentInfo(ALT, new DEROctetString(signed)));
    }

    static ArchiveTimeStamp[] checkProfile(EvidenceRecord er, byte[] wire, int count) throws Exception {
        var chains = er.getArchiveTimeStampSequence().getArchiveTimeStampChains();
        require(chains.length == 1, "chain count");
        var stamps = chains[0].getArchiveTimestamps();
        require(stamps.length == count, "stamp count");
        require(Arrays.equals(record(stamps), wire), "exact encryptionInfo and record projection");
        return stamps;
    }

    static PublicKey pin(Path dir, String file) throws Exception {
        return KeyFactory.getInstance("Ed25519").generatePublic(
            new X509EncodedKeySpec(Files.readAllBytes(dir.resolve(file))));
    }

    static byte[] renewalInput(ArchiveTimeStampChain[] prefix, byte[] ciphertext, String hash) throws Exception {
        var md = MessageDigest.getInstance(hash);
        return ByteBuffer.allocate(2 * md.getDigestLength()).put(md.digest(ciphertext))
            .put(md.digest(encode(new ArchiveTimeStampSequence(prefix)))).array();
    }

    static byte[] extend(PrivateKey key, long now, ArchiveTimeStampChain[] prior,
                         byte[] ciphertext, boolean omitHistory) throws Exception {
        byte[] input = omitHistory ? ciphertext : renewalInput(prior, ciphertext, "SHA-384");
        var first = issue(key, now - 40, input, SHA384, "SHA-384");
        var renewal = issue(key, now - 30, encode(first.getTimeStamp()), SHA384, "SHA-384");
        var middle = new ArchiveTimeStampChain(new ArchiveTimeStamp[]{first, renewal});
        var sequence = new ArchiveTimeStampSequence(new ArchiveTimeStampChain[]{prior[0], middle});
        return encode(new EvidenceRecord(new AlgorithmIdentifier[]{HASH, SHA384}, null, PROFILE, sequence));
    }

    static void verifyChain(PublicKey key, long at, ArchiveTimeStamp[] stamps, byte[] input, String hash) throws Exception {
        require(stamps.length == 2, "stamp count");
        for (var stamp : stamps) {
            var token = stamp.getTimeStamp();
            require(ALT.equals(token.getContentType()), "alternative type");
            byte[] signed = ASN1OctetString.getInstance(token.getContent()).getOctets();
            var verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            byte[] expected = claim(at, input, hash);
            verifier.update(expected);
            require(signed.length == expected.length + 64 &&
                Arrays.equals(expected, Arrays.copyOf(signed, expected.length)), "imprint and time");
            require(verifier.verify(signed, expected.length, 64), "timestamp signature");
            input = encode(token);
            at += 10;
        }
    }

    static void verifyHandover(Path dir, long now, byte[] ciphertext) throws Exception {
        var go = pin(dir, "go-key.der");
        var java = pin(dir, "jdk-key.der");
        byte[] wire = Files.readAllBytes(dir.resolve("go-final.der"));
        var sequence = EvidenceRecord.getInstance(wire).getArchiveTimeStampSequence();
        var chains = sequence.getArchiveTimeStampChains();
        require(chains.length == 3, "handover chain count");
        var ids = new AlgorithmIdentifier[]{HASH, SHA384, SHA512};
        require(Arrays.equals(wire, encode(new EvidenceRecord(ids, null, PROFILE, sequence))), "final profile");
        var prior = EvidenceRecord.getInstance(Files.readAllBytes(dir.resolve("jdk-extended.der")));
        var original = prior.getArchiveTimeStampSequence().getArchiveTimeStampChains();
        String[] hashes = {"SHA-256", "SHA-384", "SHA-512"};
        for (int i = 0; i < chains.length; i++) {
            if (i < 2) require(Arrays.equals(encode(original[i]), encode(chains[i])), "prior chain");
            byte[] input = i == 0 ? ciphertext : renewalInput(Arrays.copyOf(chains, i), ciphertext, hashes[i]);
            verifyChain(i == 1 ? java : go, now - 60 + i * 20, chains[i].getArchiveTimestamps(), input, hashes[i]);
        }
    }

    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        long now = Long.parseLong(args[1]);
        var aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "AES"), new GCMParameterSpec(128, new byte[12]));
        byte[] ciphertext = aes.doFinal(new byte[16]);

        if (args.length == 3) {
            verifyHandover(dir, now, ciphertext);
            return;
        }

        byte[] wire = Files.readAllBytes(dir.resolve("go-ts.der"));
        var er = EvidenceRecord.getInstance(wire);
        checkProfile(er, wire, 1);
        var proof = new ERSEvidenceRecord(er, new JcaDigestCalculatorProviderBuilder().build());
        var tsa = new X509CertificateHolder(Files.readAllBytes(dir.resolve("go-tsa.der")));
        proof.validate(new JcaSimpleSignerInfoVerifierBuilder().build(tsa));
        proof.validatePresent(new ERSByteData(ciphertext), new Date(now * 1000));
        require(Arrays.equals(proof.getPrimaryRootHash(), MessageDigest.getInstance("SHA-256").digest(ciphertext)), "RFC 3161 imprint");
        byte[] alt = Files.readAllBytes(dir.resolve("go-alt.der"));
        var original = EvidenceRecord.getInstance(alt);
        verifyChain(pin(dir, "go-key.der"), now - 60, checkProfile(original, alt, 2), ciphertext, "SHA-256");

        var keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Files.write(dir.resolve("jdk-key.der"), keys.getPublic().getEncoded());
        var prior = original.getArchiveTimeStampSequence().getArchiveTimeStampChains();
        Files.write(dir.resolve("jdk-extended.der"), extend(keys.getPrivate(), now, prior, ciphertext, false));
        Files.write(dir.resolve("jdk-truncated.der"), extend(keys.getPrivate(), now, prior, ciphertext, true));
        var first = issue(keys.getPrivate(), now - 60, ciphertext);
        var renewal = issue(keys.getPrivate(), now - 50, encode(first.getTimeStamp()));
        Files.write(dir.resolve("jdk-alt.der"), record(first, renewal));
        // Valid signature on the wrong projection (ArchiveTimeStamp instead of ContentInfo).
        Files.write(dir.resolve("jdk-bad.der"), record(first, issue(keys.getPrivate(), now - 50, encode(first))));
    }
}
