import java.io.ByteArrayInputStream;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.security.KeyFactory;
import java.security.Security;
import java.security.interfaces.RSAKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Base64;
import javax.crypto.AEADBadTagException;
import javax.crypto.BadPaddingException;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.apache.xml.security.Init;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.encryption.XMLEncryptionException;
import org.apache.xml.security.keys.KeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

// Read the complete Go envelope. Produce fresh ciphertext in a separate file.
class EncryptionOracle {
    static final String ENC = "http://www.w3.org/2001/04/xmlenc#";
    static final String ENC11 = "http://www.w3.org/2009/xmlenc11#";

    static Key readKey(String kind, Path file) throws Exception {
        if (kind.equals("rsa")) {
            String pem = Files.readString(file).replaceAll("-----[^-]+-----", "");
            return KeyFactory.getInstance("RSA").generatePrivate(
                new PKCS8EncodedKeySpec(Base64.getMimeDecoder().decode(pem)));
        }
        return new SecretKeySpec(Files.readAllBytes(file), kind.equals("des") ? "DESede" : "AES");
    }

    // In 3.0.6 setKeySize marshals bare text. Build the metadata from the
    // actual keys on the new sender DOM before its first serialization.
    static void declareSize(Document doc, int index, int bits) {
        var method = doc.getElementsByTagNameNS(ENC, "EncryptionMethod").item(index);
        var size = doc.createElementNS(ENC, "xenc:KeySize");
        size.setTextContent(Integer.toString(bits));
        method.insertBefore(size, method.getFirstChild());
    }

    static void save(Document doc, String path) throws Exception {
        TransformerFactory.newInstance().newTransformer().transform(
            new DOMSource(doc), new StreamResult(new File(path)));
    }

    public static void main(String[] args) throws Exception {
        Init.init();
        boolean content = args[0].equals("content") || args[0].equals("bad-tag");
        boolean cbc = args[1].equals("des") || args[1].equals("aes");
        Key key = readKey(args[1], Path.of(args[2]));
        var factory = DocumentBuilderFactory.newNSInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var doc = factory.newDocumentBuilder().parse(new File(args[3]));
        var data = (Element) doc.getElementsByTagNameNS(ENC, "EncryptedData").item(0);
        var method = (Element) data.getElementsByTagNameNS(ENC, "EncryptionMethod").item(0);
        String algorithm = method.getAttribute("Algorithm");
        if (cbc) Security.addProvider(new BouncyCastleProvider());
        var reader = cbc ? XMLCipher.getProviderInstance("BC") : XMLCipher.getInstance();
        reader.init(XMLCipher.DECRYPT_MODE, cbc ? key : null);
        if (!cbc) reader.setKEK(key);
        byte[] plain = null;
        if (content) {
            if (!data.getAttribute("Type").equals(ENC + "Content"))
                throw new AssertionError("expected encrypted content");
            try {
                reader.doFinal(doc, data);
            } catch (XMLEncryptionException failure) {
                if (!args[0].equals("bad-tag") || !(failure.getCause() instanceof AEADBadTagException))
                    throw failure;
                return;
            }
            if (args[0].equals("bad-tag")) throw new AssertionError("accepted bad GCM tag");
            save(doc, args[4]);
        } else {
            try {
                plain = reader.decryptToByteArray(data);
            } catch (NumberFormatException failure) {
                if (!args[0].equals("number-error") || !failure.getMessage().contains("\"" + args[5] + "\""))
                    throw failure;
                return;
            } catch (XMLEncryptionException failure) {
                if (!args[0].equals("invalid") || !(failure.getCause() instanceof BadPaddingException))
                    throw failure;
                return;
            }
            if (args[0].equals("invalid")) throw new AssertionError("accepted invalid padding");
            if (args[0].equals("number-error")) throw new AssertionError("expected NumberFormatException for KeySize");
            Files.write(Path.of(args[4]), plain);
            if (args[0].equals("read")) return;
            doc = factory.newDocumentBuilder().newDocument();
        }

        var writer = cbc ? XMLCipher.getProviderInstance(algorithm, "BC") : XMLCipher.getInstance(algorithm);
        Key session = key;
        if (!cbc) {
            var generator = KeyGenerator.getInstance("AES");
            generator.init(Integer.parseInt(args[6]));
            session = generator.generateKey();
        }
        writer.init(XMLCipher.ENCRYPT_MODE, session);
        if (!cbc) {
            boolean rsa = key instanceof RSAPrivateCrtKey;
            if (key instanceof RSAPrivateCrtKey priv) {
                key = KeyFactory.getInstance("RSA").generatePublic(
                    new RSAPublicKeySpec(priv.getModulus(), priv.getPublicExponent()));
            }
            var wrapper = rsa ? XMLCipher.getInstance(ENC11 + "rsa-oaep", null, ENC + "sha256")
                : XMLCipher.getInstance(ENC + "kw-aes" + (8 * key.getEncoded().length));
            wrapper.init(XMLCipher.WRAP_MODE, key);
            var wrapped = rsa ? wrapper.encryptKey(doc, session, ENC11 + "mgf1sha256", null)
                : wrapper.encryptKey(doc, session);
            var info = new KeyInfo(doc);
            info.add(wrapped);
            writer.getEncryptedData().setKeyInfo(info);
        }
        if (content) {
            var secret = (Element) doc.getElementsByTagNameNS("urn:shadow", "secret").item(0);
            if (!secret.getTextContent().isEmpty()) throw new AssertionError("nonempty plaintext");
            writer.doFinal(doc, secret, true);
        } else {
            var encrypted = writer.encryptData(doc, null, new ByteArrayInputStream(plain));
            doc.appendChild(writer.martial(doc, encrypted));
            if (!cbc) {
                declareSize(doc, 0, session.getEncoded().length * 8);
                declareSize(doc, 1, key instanceof RSAKey rsa ? rsa.getModulus().bitLength() : key.getEncoded().length * 8);
            }
        }
        save(doc, args[5]);
    }
}
