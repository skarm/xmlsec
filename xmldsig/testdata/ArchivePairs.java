import java.security.*;
import java.util.*;

class ArchivePairs {
    public static void main(String[] args) throws Exception {
        boolean dsa = args[0].equals("DSA");
        KeyPairGenerator gen = KeyPairGenerator.getInstance(dsa ? "DSA" : "EC");
        gen.initialize(dsa ? 1024 : 256);
        KeyPair pair = gen.generateKeyPair();
        Base64.Encoder enc = Base64.getEncoder();
        Base64.Decoder dec = Base64.getDecoder();
        System.out.println(enc.encodeToString(pair.getPublic().getEncoded()));
        Scanner in = new Scanner(System.in);
        byte[] info = dec.decode(in.nextLine());
        Signature s = Signature.getInstance("SHA1with" + args[0]);
        s.initSign(pair.getPrivate());
        s.update(info);
        System.out.println(enc.encodeToString(s.sign()));
        Signature v = Signature.getInstance("SHA1with" + args[0] + "inP1363Format");
        v.initVerify(pair.getPublic());
        v.update(info);
        if (!v.verify(dec.decode(in.nextLine()))) throw new SignatureException(args[0]);
    }
}
