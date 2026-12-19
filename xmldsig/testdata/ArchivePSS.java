// Interop test provider. A fresh key is held only for the life of this process.
import java.security.*;
import java.util.*;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.digests.*;
import org.bouncycastle.crypto.engines.RSABlindedEngine;
import org.bouncycastle.crypto.signers.PSSSigner;
import org.bouncycastle.crypto.util.*;

class ArchivePSS {
    static Digest digest(String name) {
        return switch (name) {
            case "MD2" -> new MD2Digest();
            case "MD5" -> new MD5Digest();
            case "SHA-1" -> new SHA1Digest();
            case "RIPEMD128" -> new RIPEMD128Digest();
            case "RIPEMD160" -> new RIPEMD160Digest();
            case "Whirlpool" -> new WhirlpoolDigest();
            default -> throw new IllegalArgumentException(name);
        };
    }
    public static void main(String[] args) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair pair = gen.generateKeyPair();
        Base64.Encoder enc = Base64.getEncoder();
        Base64.Decoder dec = Base64.getDecoder();
        System.out.println(enc.encodeToString(pair.getPublic().getEncoded()));
        Scanner in = new Scanner(System.in);
        while (in.hasNextLine()) {
            String[] p = in.nextLine().split(" ");
            boolean sign = p[0].equals("sign");
            Digest hash = digest(p[1]);
            if (hash.getDigestSize() != Integer.parseInt(p[2]) || !p[3].equals("188"))
                throw new IllegalArgumentException("Invalid fixed PSS parameters");
            PSSSigner s = new PSSSigner(new RSABlindedEngine(), hash, hash.getDigestSize());
            s.init(sign, sign ? PrivateKeyFactory.createKey(pair.getPrivate().getEncoded())
                              : PublicKeyFactory.createKey(dec.decode(p[5])));
            byte[] data = dec.decode(p[4]);
            s.update(data, 0, data.length);
            System.out.println(sign ? enc.encodeToString(s.generateSignature())
                                    : Boolean.toString(s.verifySignature(dec.decode(p[6]))));
        }
    }
}
