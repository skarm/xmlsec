import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;
import java.util.HashMap;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;
import javax.xml.crypto.dom.DOMStructure;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.crypto.dsig.keyinfo.KeyValue;
import org.w3c.dom.Element;

// A browser carrying a solicited login between the SP and IdP HTTP handlers.
final class BrowserOracle {
    static final String P = DeliveryOracle.P;
    static final String A = "urn:oasis:names:tc:SAML:2.0:assertion";
    static final String MD = AssertionURIOracle.MD;

    static Element one(Element parent,String ns,String name) {
        var list = parent.getElementsByTagNameNS(ns,name);
        if (list.getLength()!=1) throw new IllegalStateException(name);
        return (Element)list.item(0);
    }

    static PublicKey key(Element role) throws Exception {
        var factory = XMLSignatureFactory.getInstance("DOM").getKeyInfoFactory();
        var info = factory.unmarshalKeyInfo(new DOMStructure(role.getElementsByTagNameNS(CoreOracle.DS,"KeyInfo").item(0)));
        return ((KeyValue)info.getContent().get(0)).getPublicKey();
    }

    static HttpResponse<String> send(HttpClient client,String acs,String body,String cookie) throws Exception {
        var req = HttpRequest.newBuilder(URI.create(acs)).header("Content-Type","application/x-www-form-urlencoded")
            .header("Cookie",cookie).POST(HttpRequest.BodyPublishers.ofString(body)).build();
        return client.send(req,HttpResponse.BodyHandlers.ofString());
    }

    static void attempt(HttpClient client,String[] args,boolean authenticated,boolean unsigned,boolean encrypted) throws Exception {
        Element metadata = DetachedOracle.builder().parse(Path.of(args[2]).toFile()).getDocumentElement();
        var sp = one(metadata,MD,"SPSSODescriptor");
        var idp = one(metadata,MD,"IDPSSODescriptor");
        var acs = one(sp,MD,"AssertionConsumerService").getAttribute("Location");
        var sso = one(idp,MD,"SingleSignOnService").getAttribute("Location");
        var resource = HttpRequest.newBuilder(URI.create(args[0]+"/resource")).GET();
        if (encrypted) resource.header("X-Fixture-Encrypted","yes");
        var begin = client.send(resource.build(),HttpResponse.BodyHandlers.discarding());
        var location = begin.headers().firstValue("Location").orElseThrow();
        var cookie = begin.headers().firstValue("Set-Cookie").orElseThrow().split(";",2)[0];
        if (begin.statusCode()!=303 || !location.startsWith(sso+"?SAMLRequest=")) throw new IllegalStateException("redirect");
        var query = URI.create(location).getRawQuery();
        var parts = new HashMap<String,String>();
        for (String part:query.split("&")) {
            var pair = part.split("=",2);
            if (parts.put(pair[0],URLDecoder.decode(pair[1],StandardCharsets.UTF_8))!=null)
                throw new IllegalStateException("duplicate field");
        }
        var verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(key(sp));
        verifier.update(query.substring(0,query.indexOf("&Signature=")).getBytes(StandardCharsets.US_ASCII));
        if (!verifier.verify(Base64.getDecoder().decode(parts.get("Signature")))) throw new IllegalStateException("request signature");
        Element request;
        var inflater = new Inflater(true);
        try (var data = new InflaterInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(parts.get("SAMLRequest"))),inflater)) {
            request = DetachedOracle.builder().parse(data).getDocumentElement();
        } finally {
            inflater.end();
        }
        if (!sso.equals(request.getAttribute("Destination")) || !acs.equals(request.getAttribute("AssertionConsumerServiceURL"))
                || !"urn:test:sp".equals(one(request,A,"Issuer").getTextContent())
                || !"true".equals(request.getAttribute("ForceAuthn"))) throw new IllegalStateException("request");
        if (unsigned) location=location.substring(0,location.indexOf("&SigAlg="));
        var login = HttpRequest.newBuilder(URI.create(location)).GET();
        if (encrypted) {
            login.header("X-Fixture-Encrypted","yes");
            String persistent="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
            if (!"urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted".equals(one(request,P,"NameIDPolicy").getAttribute("Format"))
                    || !persistent.equals(one(sp,MD,"NameIDFormat").getTextContent())
                    || !persistent.equals(one(idp,MD,"NameIDFormat").getTextContent()))
                throw new IllegalStateException("encrypted ID negotiation");
        }
        if (unsigned) login.header("X-Fixture-Authentication","unsigned");
        if (authenticated) login.header("X-Fixture-Authentication","authenticated");
        var form = client.send(login.build(),HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (form.statusCode()!=200) throw new IllegalStateException("HTTP "+form.statusCode());
        var fields = DeliveryOracle.form(form,acs);
        if (!parts.get("RelayState").equals(fields.get("RelayState"))) throw new IllegalStateException("state");
        Element response = DetachedOracle.builder().parse(new ByteArrayInputStream(Base64.getDecoder().decode(fields.get("SAMLResponse")))).getDocumentElement();
        CoreOracle.ids(response);
        var signatures = response.getElementsByTagNameNS(CoreOracle.DS,"Signature");
        if (signatures.getLength()!=(authenticated?2:1) || !request.getAttribute("ID").equals(response.getAttribute("InResponseTo"))
                || !acs.equals(response.getAttribute("Destination"))) throw new IllegalStateException("response");
        var factory = XMLSignatureFactory.getInstance("DOM");
        for (int i=0;i<signatures.getLength();i++) {
            var node = signatures.item(i);
            var target = (Element)node.getParentNode();
            var ctx = new DOMValidateContext(key(idp),node);
            ctx.setURIDereferencer(CoreOracle.resolver(factory));
            var sig = factory.unmarshalXMLSignature(ctx);
            if (!sig.validate(ctx) || sig.getSignedInfo().getReferences().size()!=1
                    || !("#"+target.getAttribute("ID")).equals(sig.getSignedInfo().getReferences().get(0).getURI()))
                throw new IllegalStateException("response signature");
        }
        if (authenticated) {
            if (encrypted && (response.getElementsByTagNameNS(A,"NameID").getLength()!=0
                    || one(response,A,"EncryptedID").getElementsByTagNameNS("http://www.w3.org/2001/04/xmlenc#","EncryptedData").getLength()!=1))
                throw new IllegalStateException("encrypted ID response");
            var confirmation = one(response,A,"SubjectConfirmationData");
            if (!acs.equals(confirmation.getAttribute("Recipient")) || confirmation.hasAttribute("NotBefore")
                    || !request.getAttribute("ID").equals(confirmation.getAttribute("InResponseTo"))
                    || !confirmation.hasAttribute("NotOnOrAfter") || !"urn:test:sp".equals(one(response,A,"Audience").getTextContent())
                    || !"_session".equals(one(response,A,"AuthnStatement").getAttribute("SessionIndex")))
                throw new IllegalStateException("bearer");
        } else if (response.getElementsByTagNameNS(A,"Assertion").getLength()!=0
                || !("urn:oasis:names:tc:SAML:2.0:status:"+(unsigned?"RequestDenied":"AuthnFailed")).equals(((Element)response.getElementsByTagNameNS(P,"StatusCode").item(1)).getAttribute("Value")))
            throw new IllegalStateException("refusal");
        var body = "SAMLResponse="+URLEncoder.encode(fields.get("SAMLResponse"),StandardCharsets.UTF_8)
            +"&RelayState="+URLEncoder.encode(fields.get("RelayState"),StandardCharsets.UTF_8);
        if (send(client,acs,body,cookie+"x").statusCode()!=401) throw new IllegalStateException("browser binding");
        if (!(authenticated?"granted":"denied").equals(send(client,acs,body,cookie).body())) throw new IllegalStateException("grant");
        if (send(client,acs,body,cookie).statusCode()!=409) throw new IllegalStateException("replay");
    }

    public static void main(String[] args) throws Exception {
        try (var client = AssertionURIOracle.client(args[1])) {
            attempt(client,args,true,false,false);
            attempt(client,args,true,false,true);
            attempt(client,args,false,false,false);
            attempt(client,args,false,true,false);
        }
    }
}
