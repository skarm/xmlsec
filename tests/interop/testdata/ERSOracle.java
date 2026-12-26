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
// test format uses JDK Ed25519 over epoch seconds and a SHA-256 imprint.
// Each side receives its peer's ephemeral public key outside the record.
class ERSOracle {
    static final AlgorithmIdentifier HASH = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256);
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

    static byte[] claim(long at, byte[] input) throws Exception {
        return ByteBuffer.allocate(40).putLong(at).put(MessageDigest.getInstance("SHA-256").digest(input)).array();
    }

    static ArchiveTimeStamp issue(PrivateKey key, long at, byte[] input) throws Exception {
        var signer = Signature.getInstance("Ed25519");
        signer.initSign(key);
        byte[] payload = claim(at, input);
        signer.update(payload);
        var signed = ByteBuffer.allocate(104).put(payload).put(signer.sign()).array();
        return new ArchiveTimeStamp(HASH, null, new ContentInfo(ALT, new DEROctetString(signed)));
    }

    static ArchiveTimeStamp[] checkProfile(EvidenceRecord er, byte[] wire, int count) throws Exception {
        var chains = er.getArchiveTimeStampSequence().getArchiveTimeStampChains();
        require(chains.length == 1, "chain count");
        var stamps = chains[0].getArchiveTimestamps();
        require(stamps.length == count, "stamp count");
        require(Arrays.equals(record(stamps), wire), "exact encryptionInfo and record projection");
        return stamps;
    }

    static void verifyAlternative(Path dir, long now, byte[] ciphertext) throws Exception {
        var key = KeyFactory.getInstance("Ed25519").generatePublic(
            new X509EncodedKeySpec(Files.readAllBytes(dir.resolve("go-key.der"))));
        byte[] wire = Files.readAllBytes(dir.resolve("go-alt.der"));
        var stamps = checkProfile(EvidenceRecord.getInstance(wire), wire, 2);
        byte[] input = ciphertext;
        long at = now - 60;
        for (var stamp : stamps) {
            var token = stamp.getTimeStamp();
            require(ALT.equals(token.getContentType()), "alternative type");
            byte[] signed = ASN1OctetString.getInstance(token.getContent()).getOctets();
            var verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(claim(at, input));
            require(signed.length == 104 && Arrays.equals(claim(at, input), Arrays.copyOf(signed, 40)), "imprint and time");
            require(verifier.verify(signed, 40, 64), "Go signature");
            input = encode(token);
            at += 10;
        }
    }

    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        long now = Long.parseLong(args[1]);
        var aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "AES"), new GCMParameterSpec(128, new byte[12]));
        byte[] ciphertext = aes.doFinal(new byte[16]);

        byte[] wire = Files.readAllBytes(dir.resolve("go-ts.der"));
        var er = EvidenceRecord.getInstance(wire);
        checkProfile(er, wire, 1);
        var proof = new ERSEvidenceRecord(er, new JcaDigestCalculatorProviderBuilder().build());
        var tsa = new X509CertificateHolder(Files.readAllBytes(dir.resolve("go-tsa.der")));
        proof.validate(new JcaSimpleSignerInfoVerifierBuilder().build(tsa));
        proof.validatePresent(new ERSByteData(ciphertext), new Date(now * 1000));
        require(Arrays.equals(proof.getPrimaryRootHash(), MessageDigest.getInstance("SHA-256").digest(ciphertext)), "RFC 3161 imprint");
        verifyAlternative(dir, now, ciphertext);

        var keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Files.write(dir.resolve("jdk-key.der"), keys.getPublic().getEncoded());
        var first = issue(keys.getPrivate(), now - 60, ciphertext);
        var renewal = issue(keys.getPrivate(), now - 50, encode(first.getTimeStamp()));
        Files.write(dir.resolve("jdk-alt.der"), record(first, renewal));
        // Valid signature on the wrong projection (ArchiveTimeStamp instead of ContentInfo).
        Files.write(dir.resolve("jdk-bad.der"), record(first, issue(keys.getPrivate(), now - 50, encode(first))));
    }
}
