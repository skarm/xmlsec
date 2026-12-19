// Rebuild with "java ReferencePeer.java > references.xml" (OpenJDK JSR 105).
import java.io.ByteArrayInputStream;
import java.util.*;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.crypto.OctetStreamData;
import javax.xml.crypto.dsig.*;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.spec.*;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.*;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import static java.nio.charset.StandardCharsets.UTF_8;

class ReferencePeer {
    public static void main(String[] args) throws Exception {
        var doc = DocumentBuilderFactory.newDefaultNSInstance().newDocumentBuilder().parse(
            new ByteArrayInputStream("<!--before--><root><item xmlns:p='urn:p' xmlns:q='urn:q' ID='data'>value<!--note--></item></root>".getBytes(UTF_8)));
        var root = doc.getDocumentElement();
        var key = new SecretKeySpec("0123456789abcdef0123456789abcdef".getBytes(UTF_8), "HmacSHA256");
        var ctx = new DOMSignContext(key, root);
        ctx.setIdAttributeNS((org.w3c.dom.Element)root.getFirstChild(), null, "ID");
        var f = XMLSignatureFactory.getInstance("DOM");
        ctx.setURIDereferencer((ref, context) -> {
            String uri = ref.getURI();
            if (uri != null && (uri.isEmpty() || uri.startsWith("#"))) {
                return f.getURIDereferencer().dereference(ref, context);
            }
            String data = uri == null ? "application" : switch (uri) {
                case "urn:raw%2Fdata" -> "not XML";
                case "urn:encoded" -> "PGUgeG1sbnM6cD0idXJuOnAiIHhtbG5zOnE9InVybjpxIi8+";
                default -> throw new AssertionError(uri);
            };
            return new OctetStreamData(new ByteArrayInputStream(data.getBytes(UTF_8)));
        });
        var digest = f.newDigestMethod(DigestMethod.SHA256, null);
        var env = f.newTransform(Transform.ENVELOPED, (TransformParameterSpec)null);
        var comments = f.newTransform(CanonicalizationMethod.INCLUSIVE_WITH_COMMENTS, (TransformParameterSpec)null);
        var decode = f.newTransform(Transform.BASE64, (TransformParameterSpec)null);
        var exclusive = f.newTransform(CanonicalizationMethod.EXCLUSIVE, new ExcC14NParameterSpec(List.of("p")));
        var refs = List.of(
            f.newReference("", digest, List.of(env, comments), null, null),
            f.newReference("#xpointer(/)", digest, List.of(env, comments), null, null),
            f.newReference("#data", digest, List.of(comments), null, null),
            f.newReference("#xpointer(id('data'))", digest, List.of(comments), null, null),
            f.newReference("#data", digest),
            f.newReference("urn:raw%2Fdata", digest),
            f.newReference("urn:encoded", digest, List.of(decode, comments), "urn:result", null),
            f.newReference(null, digest), f.newReference("#data",digest,List.of(exclusive), null,null));
        var info = f.newSignedInfo(
            f.newCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE, (C14NMethodParameterSpec)null),
            f.newSignatureMethod(SignatureMethod.HMAC_SHA256, null), refs);
        f.newXMLSignature(info, null).sign(ctx);
        TransformerFactory.newInstance().newTransformer().transform(new DOMSource(doc), new StreamResult(System.out));
    }
}
