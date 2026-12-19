import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

// Independent JCE recipient for the XML Encryption octet fixtures.
class EncryptedOctets {
    public static void main(String[] args) throws Exception {
        var decoder = Base64.getDecoder();
        var key = new SecretKeySpec(decoder.decode(args[0]), "AES");
        if (args[1].equals("check")) {
            String text = new String(decoder.decode(args[2]), StandardCharsets.UTF_8);
            System.out.print(Normalizer.isNormalized(text, Normalizer.Form.NFC));
            return;
        }
        if (!args[1].equals("direct")) {
            var wrap = Cipher.getInstance("AESWrap");
            wrap.init(Cipher.UNWRAP_MODE, key);
            key = new SecretKeySpec(wrap.unwrap(decoder.decode(args[1]), "AES", Cipher.SECRET_KEY).getEncoded(), "AES");
        }
        byte[] frame = decoder.decode(args[2]);
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, frame, 0, 12));
        System.out.write(cipher.doFinal(frame, 12, frame.length - 12));
        System.out.flush();
    }
}
