import java.security.*;
import java.nio.file.*;
import java.util.Base64;
import java.nio.charset.StandardCharsets;

class DSAVectors {
    public static void main(String[] args) throws Exception {
        var enc = Base64.getEncoder();
        boolean explicit = false;
        for (int size : new int[]{2048, 2048, 3072}) {
            var generator = KeyPairGenerator.getInstance("DSA");
            if (size == 2048 && explicit) {
                var params = AlgorithmParameterGenerator.getInstance("DSA");
                params.init(new java.security.spec.DSAGenParameterSpec(2048, 256));
                generator.initialize(params.generateParameters().getParameterSpec(java.security.spec.DSAParameterSpec.class));
            } else {
                generator.initialize(size);
            }
            explicit = true;
            var pair = generator.generateKeyPair();
            var signer = Signature.getInstance("SHA256withDSA");
            signer.initSign(pair.getPrivate());
            signer.update(args.length == 0 ? "XMLDSig DSA".getBytes(StandardCharsets.US_ASCII) : Files.readAllBytes(Path.of(args[0])));
            System.out.println(enc.encodeToString(pair.getPublic().getEncoded()) + " " +
                    enc.encodeToString(signer.sign()));
        }
    }
}
