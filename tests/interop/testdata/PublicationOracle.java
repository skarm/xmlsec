import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dom.DOMStructure;
import javax.xml.crypto.dsig.keyinfo.KeyValue;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.datatype.DatatypeFactory;

final class PublicationOracle {
    public static void main(String[] args) throws Exception {
        var entity = URI.create(args[0]);
        try (var client = AssertionURIOracle.client(args[1])) {
            var redirect = client.send(HttpRequest.newBuilder(entity).GET().build(),HttpResponse.BodyHandlers.discarding());
            var target = entity.resolve(redirect.headers().firstValue("Location").orElseThrow());
            if (redirect.statusCode()!=302 || !entity.resolve("/metadata").equals(target))
                throw new IllegalStateException("redirect");
            var result = client.send(HttpRequest.newBuilder(target).GET().build(),HttpResponse.BodyHandlers.ofByteArray());
            if (result.statusCode()!=200 || !"application/samlmetadata+xml".equals(result.headers().firstValue("Content-Type").orElse(""))
                    || !"no-store".equals(result.headers().firstValue("Cache-Control").orElse("")))
                throw new IllegalStateException("publication");
            var digest = java.security.MessageDigest.getInstance("SHA-256").digest(result.body());
            if (!java.util.HexFormat.of().formatHex(digest).equals(args[4]))
                throw new IllegalStateException("publication digest");
            var root = DetachedOracle.builder().parse(new ByteArrayInputStream(result.body())).getDocumentElement();
            if (!AssertionURIOracle.MD.equals(root.getNamespaceURI()) || !"EntityDescriptor".equals(root.getLocalName())
                    || !args[0].equals(root.getAttribute("entityID"))
                    || !DatatypeFactory.newInstance().newDuration("PT1M").equals(DatatypeFactory.newInstance().newDuration(root.getAttribute("cacheDuration"))))
                throw new IllegalStateException("entity or lifetime");
            CoreOracle.ids(root);
            var factory = XMLSignatureFactory.getInstance("DOM");
            var descriptors = root.getElementsByTagNameNS(AssertionURIOracle.MD,"KeyDescriptor");
            if (descriptors.getLength()!=1) throw new IllegalStateException("stale descriptor");
            var ki = factory.getKeyInfoFactory().unmarshalKeyInfo(new DOMStructure(descriptors.item(0).getFirstChild()));
            if (ki.getContent().size()!=1 || !(ki.getContent().get(0) instanceof KeyValue key)
                    || !key.getPublicKey().equals(DetachedOracle.key(Path.of(args[3]),false)))
                throw new IllegalStateException("published key");
            var ctx = new DOMValidateContext(DetachedOracle.key(Path.of(args[2]),false),root.getFirstChild());
            ctx.setURIDereferencer(CoreOracle.resolver(factory));
            var sig = factory.unmarshalXMLSignature(ctx);
            if (!sig.validate(ctx) || sig.getSignedInfo().getReferences().size()!=1
                    || !("#"+root.getAttribute("ID")).equals(sig.getSignedInfo().getReferences().get(0).getURI()))
                throw new IllegalStateException("signature");
        }
    }
}
