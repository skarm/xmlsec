import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.interfaces.DHPublicKey;
import javax.crypto.spec.DHParameterSpec;
import javax.crypto.spec.DHPublicKeySpec;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Element;
import static java.nio.charset.StandardCharsets.US_ASCII;

// Independent AES-256-GCM peer with direct agreement or AES-256 Key Wrap.
class FFDHOracle {
    static final String ENC = "http://www.w3.org/2001/04/xmlenc#";
    static final String ENC11 = "http://www.w3.org/2009/xmlenc11#";
    static final String DS = "http://www.w3.org/2000/09/xmldsig#";
    static final String AES = ENC11 + "aes256-gcm";
    static final String DIGEST = "<ds:DigestMethod Algorithm='" + ENC + "sha256'/>";
    static final String CONCAT = "<e:KeyDerivationMethod Algorithm='" + ENC11 + "ConcatKDF'>"
        + "<e:ConcatKDFParams AlgorithmID='00696e7465726f70'>" + DIGEST
        + "</e:ConcatKDFParams></e:KeyDerivationMethod>";
    static final String LEGACY = "<x:KA-Nonce>aW50ZXJvcA==</x:KA-Nonce>" + DIGEST;

    static final String KW = ENC + "kw-aes256";
    static final String PRF = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";
    static final String SALT = "Zml4dHVyZSB0ZXN0IHNhbHQ=";
    static final String PBKDF2 = "<e:KeyDerivationMethod Algorithm='" + ENC11 + "pbkdf2'>"
        + "<e:PBKDF2-params><e:Salt><e:Specified>" + SALT + "</e:Specified></e:Salt>"
        + "<e:IterationCount>2000</e:IterationCount><e:KeyLength>32</e:KeyLength>"
        + "<e:PRF Algorithm='" + PRF + "'/></e:PBKDF2-params></e:KeyDerivationMethod>";

    final boolean legacy, pbkdf2, wrap;

    FFDHOracle(String mode) {
        legacy = mode.startsWith("legacy/");
        pbkdf2 = mode.startsWith("pbkdf2/");
        wrap = mode.endsWith("/wrap");
    }

    // RFC 8018 section 5.2, one SHA-256 block. Preserve binary ZZ without
    // converting it to characters for PBEKeySpec.
    static byte[] pbkdf2(byte[] zz) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(zz, "HmacSHA256"));
        mac.update(Base64.getDecoder().decode(SALT));
        byte[] u = mac.doFinal(new byte[] {0, 0, 0, 1});
        byte[] result = u.clone();
        for (int i = 1; i < 2000; i++) {
            u = mac.doFinal(u);
            for (int j = 0; j < result.length; j++) result[j] ^= u[j];
        }
        return result;
    }

    static BigInteger number(String s) {
        return new BigInteger(1, Base64.getDecoder().decode(s));
    }

    static byte[] publicValue(KeyPair pair) {
        byte[] y = ((DHPublicKey) pair.getPublic()).getY().toByteArray();
        return y[0] == 0 ? Arrays.copyOfRange(y, 1, y.length) : y;
    }

    SecretKeySpec derive(PrivateKey key, BigInteger p, BigInteger g, BigInteger y) throws Exception {
        KeyAgreement dh = KeyAgreement.getInstance("DH");
        dh.init(key);
        dh.doPhase(KeyFactory.getInstance("DH").generatePublic(new DHPublicKeySpec(y, p, g)), true);
        byte[] zz = dh.generateSecret();
        if (zz.length * 8 != p.bitLength()) throw new AssertionError("DH secret width");
        if (pbkdf2) return new SecretKeySpec(pbkdf2(zz), "AES");
        MessageDigest hash = MessageDigest.getInstance("SHA-256");
        if (legacy) {
            hash.update(zz);
            hash.update(("01" + (wrap ? KW : AES) + "interop256").getBytes(US_ASCII));
        } else {
            hash.update(new byte[] {0, 0, 0, 1});
            hash.update(zz);
            hash.update("interop".getBytes(US_ASCII));
        }
        return new SecretKeySpec(hash.digest(), "AES");
    }

    void send(Path dir, BigInteger p, BigInteger g, BigInteger y) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("DH");
        gen.initialize(new DHParameterSpec(p, g));
        // Retain a separate test-only receiver key in the per-case Go TempDir.
        KeyPair receiver = gen.generateKeyPair();
        Files.write(dir.resolve("recipient.key"), receiver.getPrivate().getEncoded());
        Files.write(dir.resolve("recipient.pub"), publicValue(receiver));

        KeyPair sender = gen.generateKeyPair();
        Base64.Encoder b64 = Base64.getEncoder();
        String info = "<x:AgreementMethod Algorithm='" + (legacy ? ENC + "dh" : ENC11 + "dh-es") + "'>"
            + (legacy ? LEGACY : pbkdf2 ? PBKDF2 : CONCAT)
            + "<x:OriginatorKeyInfo><ds:KeyValue><x:DHKeyValue><x:Public>"
            + b64.encodeToString(publicValue(sender))
            + "</x:Public></x:DHKeyValue></ds:KeyValue></x:OriginatorKeyInfo></x:AgreementMethod>";
        Key dataKey = derive(sender.getPrivate(), p, g, y);
        if (wrap) {
            Cipher kw = Cipher.getInstance("AESWrap");
            kw.init(Cipher.WRAP_MODE, dataKey);
            KeyGenerator keys = KeyGenerator.getInstance("AES");
            keys.init(256);
            dataKey = keys.generateKey();
            info = "<x:EncryptedKey><x:EncryptionMethod Algorithm='" + KW + "'/>"
                + "<ds:KeyInfo>" + info + "</ds:KeyInfo><x:CipherData><x:CipherValue>"
                + b64.encodeToString(kw.wrap(dataKey)) + "</x:CipherValue></x:CipherData></x:EncryptedKey>";
        }

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, dataKey);
        byte[] body = cipher.doFinal(System.in.readAllBytes());
        byte[] value = Arrays.copyOf(cipher.getIV(), 12 + body.length);
        System.arraycopy(body, 0, value, 12, body.length);
        String xml = "<x:EncryptedData xmlns:x='" + ENC + "' xmlns:e='" + ENC11 + "' xmlns:ds='" + DS + "'>"
            + "<x:EncryptionMethod Algorithm='" + AES + "'/><ds:KeyInfo>" + info
            + "</ds:KeyInfo><x:CipherData><x:CipherValue>"
            + b64.encodeToString(value) + "</x:CipherValue></x:CipherData></x:EncryptedData>";
        System.out.write(xml.getBytes(US_ASCII));
    }

    static Element one(Element root, String ns, String name) {
        var nodes = root.getElementsByTagNameNS(ns, name);
        if (nodes.getLength() != 1) throw new AssertionError(name);
        return (Element) nodes.item(0);
    }

    // An EncryptedKey has its own EncryptionMethod and CipherData.
    static Element child(Element parent, String name) {
        var nodes = parent.getElementsByTagNameNS(ENC, name);
        for (int i = 0; i < nodes.getLength(); i++) {
            if (nodes.item(i).getParentNode() == parent) return (Element) nodes.item(i);
        }
        throw new AssertionError(name);
    }

    void receive(Path dir) throws Exception {
        var factory = DocumentBuilderFactory.newNSInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        Element root = factory.newDocumentBuilder().parse(System.in).getDocumentElement();
        Element info = wrap ? one(root, ENC, "EncryptedKey") : root;
        Element method = one(info, ENC, "AgreementMethod");
        if (!AES.equals(child(root, "EncryptionMethod").getAttribute("Algorithm"))
                || !(legacy ? ENC + "dh" : ENC11 + "dh-es").equals(method.getAttribute("Algorithm"))
                || (!pbkdf2 && !(ENC + "sha256").equals(one(method, DS, "DigestMethod").getAttribute("Algorithm"))))
            throw new AssertionError("unexpected algorithm");
        if (legacy) {
            if (!"aW50ZXJvcA==".equals(one(method, ENC, "KA-Nonce").getTextContent()))
                throw new AssertionError("KA-Nonce");
        } else if (pbkdf2) {
            Element params = one(method, ENC11, "PBKDF2-params");
            if (!(ENC11 + "pbkdf2").equals(one(method, ENC11, "KeyDerivationMethod").getAttribute("Algorithm"))
                    || !SALT.equals(one(params, ENC11, "Specified").getTextContent())
                    || !"2000".equals(one(params, ENC11, "IterationCount").getTextContent())
                    || !"32".equals(one(params, ENC11, "KeyLength").getTextContent())
                    || !PRF.equals(one(params, ENC11, "PRF").getAttribute("Algorithm")))
                throw new AssertionError("PBKDF2");
        } else if (!(ENC11 + "ConcatKDF").equals(one(method, ENC11, "KeyDerivationMethod").getAttribute("Algorithm"))
                || !"00696e7465726f70".equalsIgnoreCase(one(method, ENC11, "ConcatKDFParams").getAttribute("AlgorithmID"))) {
            throw new AssertionError("ConcatKDF");
        }

        Element origin = one(method, ENC, "OriginatorKeyInfo");
        BigInteger p = number(one(origin, ENC, "P").getTextContent());
        BigInteger g = number(one(origin, ENC, "Generator").getTextContent());
        BigInteger y = number(one(origin, ENC, "Public").getTextContent());
        if (!p.shiftRight(1).equals(number(one(origin, ENC, "Q").getTextContent())))
            throw new AssertionError("Q");
        PrivateKey key = KeyFactory.getInstance("DH").generatePrivate(
            new PKCS8EncodedKeySpec(Files.readAllBytes(dir.resolve("recipient.key"))));
        Key dataKey = derive(key, p, g, y);
        if (wrap) {
            if (!KW.equals(one(info, ENC, "EncryptionMethod").getAttribute("Algorithm")))
                throw new AssertionError("AES Key Wrap");
            Cipher kw = Cipher.getInstance("AESWrap");
            kw.init(Cipher.UNWRAP_MODE, dataKey);
            byte[] wrapped = Base64.getDecoder().decode(one(info, ENC, "CipherValue").getTextContent());
            dataKey = kw.unwrap(wrapped, "AES", Cipher.SECRET_KEY);
        }
        byte[] value = Base64.getDecoder().decode(one(child(root, "CipherData"), ENC, "CipherValue").getTextContent());
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, dataKey, new GCMParameterSpec(128, value, 0, 12));
        System.out.write(cipher.doFinal(value, 12, value.length - 12));
    }

    public static void main(String[] args) throws Exception {
        FFDHOracle peer = new FFDHOracle(args[0]);
        Path dir = Path.of(args[1]);
        if (args.length == 2) peer.receive(dir);
        else peer.send(dir, number(args[2]), number(args[3]), number(args[4]));
        System.out.flush();
    }
}
