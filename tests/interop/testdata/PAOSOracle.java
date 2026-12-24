import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import javax.xml.XMLConstants;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.w3c.dom.Element;

// An ECP implemented with the JDK. Metadata supplies both service URLs.
final class PAOSOracle {
    static final String ECP = "urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp";
    static final String PAOS = "urn:liberty:paos:2003-08";
    static final String TYPE = "application/vnd.paos+xml";
    static final String SOAP = "http://schemas.xmlsoap.org/soap/envelope/";
    static final String P = "urn:oasis:names:tc:SAML:2.0:protocol";

    static Element one(Element parent,String ns,String name) {
        var elements = parent.getElementsByTagNameNS(ns,name);
        if (elements.getLength()!=1 || elements.item(0).getParentNode()!=parent)
            throw new IllegalStateException(name);
        return (Element)elements.item(0);
    }

    static Element targeted(Element parent,String ns,String name) {
        var h = one(parent,ns,name);
        if (!"1".equals(h.getAttributeNS(SOAP,"mustUnderstand"))
                || !"http://schemas.xmlsoap.org/soap/actor/next".equals(h.getAttributeNS(SOAP,"actor")))
            throw new IllegalStateException("routing");
        return h;
    }

    static String endpoint(String path,String kind,String binding) throws Exception {
        var md = DetachedOracle.builder().parse(Path.of(path).toFile());
        var service = (Element)md.getElementsByTagNameNS(AssertionURIOracle.MD,kind).item(0);
        if (!("urn:oasis:names:tc:SAML:2.0:bindings:"+binding).equals(service.getAttribute("Binding")))
            throw new IllegalStateException("binding");
        return service.getAttribute("Location");
    }

    static Element read(HttpResponse<byte[]> res,String type,String key,int count) throws Exception {
        if (res.statusCode()!=200 || !res.headers().firstValue("Content-Type").orElse("").startsWith(type)
                || !"no-cache, no-store, must-revalidate, private".equals(res.headers().firstValue("Cache-Control").orElse(""))
                || !"no-cache".equals(res.headers().firstValue("Pragma").orElse(""))
                || res.headers().firstValue("ETag").isPresent() || res.headers().firstValue("Last-Modified").isPresent())
            throw new IllegalStateException("cache or media: "+res.headers());
        var env = DetachedOracle.builder().parse(new ByteArrayInputStream(res.body())).getDocumentElement();
        CoreOracle.ids(env);
        var signatures = env.getElementsByTagNameNS(CoreOracle.DS,"Signature");
        if (signatures.getLength()!=count) throw new IllegalStateException("signature count");
        var factory = XMLSignatureFactory.getInstance("DOM");
        for (int i=0;i<count;i++) {
            var node = signatures.item(i);
            var target = (Element)node.getParentNode();
            var ctx = new DOMValidateContext(DetachedOracle.key(Path.of(key),false),node);
            ctx.setURIDereferencer(CoreOracle.resolver(factory));
            var sig = factory.unmarshalXMLSignature(ctx);
            if (!sig.validate(ctx) || sig.getSignedInfo().getReferences().size()!=1
                    || !("#"+target.getAttribute("ID")).equals(sig.getSignedInfo().getReferences().get(0).getURI()))
                throw new IllegalStateException("invalid signature");
        }
        return env;
    }

    static HttpResponse<byte[]> post(HttpClient client,String endpoint,Element env,String type) throws Exception {
        var bytes = new ByteArrayOutputStream();
        var factory = TransformerFactory.newInstance();
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,"");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET,"");
        factory.newTransformer().transform(new DOMSource(env),new StreamResult(bytes));
        var request = HttpRequest.newBuilder(URI.create(endpoint)).header("Content-Type",type)
            .header("Cache-Control","no-cache, no-store").header("Pragma","no-cache")
            .header("SOAPAction","\"http://www.oasis-open.org/committees/security\"")
            .POST(HttpRequest.BodyPublishers.ofByteArray(bytes.toByteArray())).build();
        return client.send(request,HttpResponse.BodyHandlers.ofByteArray());
    }

    public static void main(String[] args) throws Exception {
        var acs = endpoint(args[4],"AssertionConsumerService","PAOS");
        var idp = endpoint(args[5],"SingleSignOnService","SOAP");
        try (var client = AssertionURIOracle.client(args[1])) {
            var req = HttpRequest.newBuilder(URI.create(args[0]+"/resource")).header("Accept",TYPE)
                .header("PAOS","ver=\""+PAOS+"\"; \""+ECP+"\"").GET().build();
            var challenge = read(client.send(req,HttpResponse.BodyHandlers.ofByteArray()),TYPE,args[2],1);
            var header = one(challenge,SOAP,"Header");
            var paos = targeted(header,PAOS,"Request");
            var authn = one(one(challenge,SOAP,"Body"),P,"AuthnRequest");
            var ecp = targeted(header,ECP,"Request");
            var relay = targeted(header,ECP,"RelayState");
            if (!acs.equals(paos.getAttribute("responseConsumerURL")) || !ECP.equals(paos.getAttribute("service"))
                    || !"paos-correlation".equals(paos.getAttribute("messageID"))
                    || !"state+<&>".equals(relay.getTextContent())
                    || !"false".equals(ecp.getAttribute("IsPassive"))
                    || !"urn:example:sp".equals(one(ecp,"urn:oasis:names:tc:SAML:2.0:assertion","Issuer").getTextContent())
                    || !idp.equals(authn.getAttribute("Destination")) || !acs.equals(authn.getAttribute("AssertionConsumerServiceURL")))
                throw new IllegalStateException("challenge");
            challenge.removeChild(header);
            var result = read(post(client,idp,challenge,"text/xml"),"text/xml",args[3],2);
            var returned = one(result,SOAP,"Header");
            var route = targeted(returned,ECP,"Response");
            var response = one(one(result,SOAP,"Body"),P,"Response");
            if (!acs.equals(route.getAttribute("AssertionConsumerServiceURL")) || !acs.equals(response.getAttribute("Destination"))
                    || !authn.getAttribute("ID").equals(response.getAttribute("InResponseTo")))
                throw new IllegalStateException("wrong ACS");
            returned.removeChild(route);
            var doc = result.getOwnerDocument();
            var confirmation = doc.createElementNS(PAOS,"paos:Response");
            confirmation.setAttributeNS(SOAP,"soap:mustUnderstand","1");
            confirmation.setAttributeNS(SOAP,"soap:actor","http://schemas.xmlsoap.org/soap/actor/next");
            confirmation.setAttribute("refToMessageID",paos.getAttribute("messageID"));
            returned.appendChild(confirmation);
            returned.appendChild(doc.importNode(relay,true));
            if (post(client,acs,result,TYPE).statusCode()!=204) throw new IllegalStateException("SP rejected");
        }
    }
}
