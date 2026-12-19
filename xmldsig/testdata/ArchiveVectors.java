// Regenerate with java -cp bcprov-jdk18on-1.82.jar ArchiveVectors.java > archive.txt
// Only public keys and signatures leave the process.
import java.security.*;
import java.util.Base64;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.crypto.digests.WhirlpoolDigest;
import org.bouncycastle.crypto.signers.RSADigestSigner;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

class ArchiveVectors {
    static final byte[] input = "XMLDSig archive".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    static void emit(String method, KeyPair pair, byte[] value) {
        Base64.Encoder b = Base64.getEncoder();
        System.out.println(method + " " + b.encodeToString(pair.getPublic().getEncoded()) + " " + b.encodeToString(value));
    }
    static void generate(String family, int size, String... hashes) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance(family);
        gen.initialize(size);
        KeyPair pair = gen.generateKeyPair();
        for (String hash : hashes) {
            String method = hash + "with" + (family.equals("EC") ? "ECDSA" : family);
            Signature s = Signature.getInstance(hash.equals("Whirlpool") ? "NONEwithECDSA" : method, "BC");
            byte[] data = hash.equals("Whirlpool") ? MessageDigest.getInstance(hash, "BC").digest(input) : input;
            s.initSign(pair.getPrivate());
            s.update(data);
            byte[] sig = s.sign();
            s.initVerify(pair.getPublic());
            s.update(data);
            if (!s.verify(sig)) throw new SignatureException(method);
            emit(method, pair, sig);
        }
        if (family.equals("RSA") && size == 2048) {
            RSADigestSigner s = new RSADigestSigner(new WhirlpoolDigest(), new ASN1ObjectIdentifier("1.0.10118.3.0.55"));
            s.init(true, PrivateKeyFactory.createKey(pair.getPrivate().getEncoded()));
            s.update(input, 0, input.length);
            emit("WhirlpoolwithRSA", pair, s.generateSignature());
        }
    }
    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        generate("RSA", 1024, "SHA1", "SHA256");
        generate("EC", 256, "SHA1", "RIPEMD160", "Whirlpool");
        generate("DSA", 1024, "SHA1");
        generate("RSA", 2048, "MD5", "RIPEMD160");
    }
}
