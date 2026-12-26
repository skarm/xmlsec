import java.io.StringReader;
import javax.swing.text.MutableAttributeSet;
import javax.swing.text.html.HTML;
import javax.swing.text.html.HTMLEditorKit;
import javax.swing.text.html.parser.ParserDelegator;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HashMap;
import java.security.PublicKey;
import java.security.Signature;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import org.w3c.dom.Element;

// Read both Web SSO carriers as a user agent and validate their signatures
// independently of the sender, including exact URL-encoded signed octets.
final class DeliveryOracle {
    static final String P = "urn:oasis:names:tc:SAML:2.0:protocol";

    static HashMap<String,String> form(HttpResponse<String> response, String recipient) throws Exception {
        var fields = new HashMap<String,String>();
        var forms = new java.util.ArrayList<String>();
        var parser = new HTMLEditorKit.ParserCallback() {
            public void handleStartTag(HTML.Tag tag, MutableAttributeSet a, int pos) {
                if (tag==HTML.Tag.FORM && "post".equalsIgnoreCase((String)a.getAttribute(HTML.Attribute.METHOD)))
                    forms.add((String)a.getAttribute(HTML.Attribute.ACTION));
            }
            public void handleSimpleTag(HTML.Tag tag, MutableAttributeSet a, int pos) {
                if (tag==HTML.Tag.INPUT && "hidden".equals(a.getAttribute(HTML.Attribute.TYPE)))
                    fields.put((String)a.getAttribute(HTML.Attribute.NAME),(String)a.getAttribute(HTML.Attribute.VALUE));
            }
        };
        new ParserDelegator().parse(new StringReader(response.body()),parser,true);
        if (!forms.equals(java.util.List.of(recipient)) || fields.size()!=2 || response.body().contains("<script>"))
            throw new IllegalStateException("wrong form");
        return fields;
    }

    static void check(HttpClient peer, String[] args, boolean reply, boolean redirect) throws Exception {
        String recipient = args[reply?4:3], parameter = reply?"SAMLResponse":"SAMLRequest";
        var key = (PublicKey)DetachedOracle.key(Path.of(args[2]), false);
        var uri = URI.create(args[0]+(redirect?"/redirect":"/form")+"?response="+reply);
        var res = peer.send(HttpRequest.newBuilder(uri).GET().build(),HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (!"no-cache, no-store".equals(res.headers().firstValue("Cache-Control").orElse(""))
                || !"no-cache".equals(res.headers().firstValue("Pragma").orElse("")))
            throw new IllegalStateException("cache control");
        byte[] xml;
        if (redirect) {
            String location = res.headers().firstValue("Location").orElse("");
            if (res.statusCode()!=303 || !location.startsWith(recipient+"&"+parameter+"="))
                throw new IllegalStateException("redirect");
            var query = location.substring(recipient.length()+1);
            var fields = new HashMap<String,String>();
            String[] order = {parameter,"RelayState","SigAlg","Signature"};
            for (String part:query.split("&")) {
                var pair = part.split("=",2);
                if (!order[fields.size()].equals(pair[0])) throw new IllegalStateException("field order");
                fields.put(pair[0],URLDecoder.decode(pair[1],StandardCharsets.UTF_8));
            }
            if (!args[5].equals(fields.get("RelayState")) || !"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256".equals(fields.get("SigAlg")))
                throw new IllegalStateException("relay or method");
            var verifier = Signature.getInstance("SHA256withRSA");
            verifier.initVerify(key);
            verifier.update(query.substring(0,query.indexOf("&Signature=")).getBytes(StandardCharsets.US_ASCII));
            if (!verifier.verify(Base64.getDecoder().decode(fields.get("Signature"))))
                throw new IllegalStateException("Redirect signature");
            var inflater = new Inflater(true);
            try (var data = new InflaterInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(fields.get(parameter))),inflater)) {
                xml = data.readAllBytes();
            } finally {
                inflater.end();
            }
        } else {
            if (res.statusCode()!=200 || !"text/html; charset=utf-8".equals(res.headers().firstValue("Content-Type").orElse("")))
                throw new IllegalStateException("form response");
            var fields = form(res,recipient);
            if (!args[5].equals(fields.get("RelayState"))) throw new IllegalStateException("relay mismatch");
            xml = Base64.getDecoder().decode(fields.get(parameter));
        }
        Element root = DetachedOracle.builder().parse(new ByteArrayInputStream(xml)).getDocumentElement();
        if (!P.equals(root.getNamespaceURI()) || !(reply?"Response":"AuthnRequest").equals(root.getLocalName())
                || !recipient.equals(root.getAttribute("Destination"))) throw new IllegalStateException("message");
        if (reply && (!"_request".equals(root.getAttribute("InResponseTo"))
                || !"urn:oasis:names:tc:SAML:2.0:status:RequestDenied".equals(((Element)root.getElementsByTagNameNS(P,"StatusCode").item(1)).getAttribute("Value"))))
            throw new IllegalStateException("status");
        var signatures = root.getElementsByTagNameNS(CoreOracle.DS,"Signature");
        if (signatures.getLength()!=(redirect?0:1)) throw new IllegalStateException("signature count");
        if (!redirect) {
            CoreOracle.ids(root);
            var factory = XMLSignatureFactory.getInstance("DOM");
            var ctx = new DOMValidateContext(key,signatures.item(0));
            ctx.setURIDereferencer(CoreOracle.resolver(factory));
            var sig = factory.unmarshalXMLSignature(ctx);
            if (!sig.validate(ctx) || sig.getSignedInfo().getReferences().size()!=1
                    || !("#"+root.getAttribute("ID")).equals(sig.getSignedInfo().getReferences().get(0).getURI()))
                throw new IllegalStateException("POST signature");
        }
    }

    public static void main(String[] args) throws Exception {
        try (var peer=AssertionURIOracle.client(args[1])) {
            for (boolean reply:new boolean[]{false,true}) {
                check(peer,args,reply,true);
                check(peer,args,reply,false);
            }
        }
    }
}
