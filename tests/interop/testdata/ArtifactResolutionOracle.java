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
import javax.xml.XMLConstants;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.w3c.dom.Element;

// Independent requester for a single-use type 0x0004 artifact over SOAP.
final class ArtifactResolutionOracle {
    static final String P = "urn:oasis:names:tc:SAML:2.0:protocol";
    static final String A = "urn:oasis:names:tc:SAML:2.0:assertion";
    static final String SOAP = "http://schemas.xmlsoap.org/soap/envelope/";

    static byte[] request(String[] args, String id, String artifact) throws Exception {
        var doc = DetachedOracle.builder().newDocument();
        Element env = doc.createElementNS(SOAP,"env:Envelope");
        env.setAttributeNS(XMLConstants.XMLNS_ATTRIBUTE_NS_URI,"xmlns:env",SOAP);
        doc.appendChild(env);
        Element body = doc.createElementNS(SOAP,"env:Body");
        env.appendChild(body);
        Element resolve = doc.createElementNS(P,"p:ArtifactResolve");
        resolve.setAttributeNS(XMLConstants.XMLNS_ATTRIBUTE_NS_URI,"xmlns:p",P);
        resolve.setAttributeNS(XMLConstants.XMLNS_ATTRIBUTE_NS_URI,"xmlns:a",A);
        body.appendChild(resolve);
        resolve.setAttribute("ID",id);
        resolve.setAttribute("Destination",args[1]);
        resolve.setAttribute("IssueInstant",args[3]);
        resolve.setAttribute("Version","2.0");
        Element issuer = doc.createElementNS(A,"a:Issuer");
        issuer.setTextContent(args[4]);
        resolve.appendChild(issuer);
        Element token = doc.createElementNS(P,"p:Artifact");
        token.setTextContent(artifact);
        resolve.appendChild(token);
        CoreOracle.ids(env);
        CoreOracle.signSAMLTarget(XMLSignatureFactory.getInstance("DOM"),DetachedOracle.key(Path.of(args[5]),true),resolve,args[6]);
        var factory = TransformerFactory.newInstance();
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,"");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET,"");
        var out = new ByteArrayOutputStream();
        factory.newTransformer().transform(new DOMSource(doc),new StreamResult(out));
        return out.toByteArray();
    }

    static void resolve(HttpClient peer, String[] args, String token, String id, boolean present) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(args[1])).header("Content-Type","text/xml")
            .header("SOAPAction","\"http://www.oasis-open.org/committees/security\"")
            .POST(HttpRequest.BodyPublishers.ofByteArray(request(args,id,token))).build();
        var result = peer.send(request,HttpResponse.BodyHandlers.ofByteArray());
        if (result.statusCode()!=200) throw new IllegalStateException("HTTP "+result.statusCode());
        var doc = DetachedOracle.builder().parse(new ByteArrayInputStream(result.body()));
        CoreOracle.ids(doc.getDocumentElement());
        var response = (Element) doc.getElementsByTagNameNS(P,"ArtifactResponse").item(0);
        if (!SOAP.equals(response.getParentNode().getNamespaceURI())
                || !"Body".equals(response.getParentNode().getLocalName())
                || !id.equals(response.getAttribute("InResponseTo"))
                || !args[8].equals(response.getElementsByTagNameNS(A,"Issuer").item(0).getTextContent())
                || !args[9].equals(response.getAttribute("Destination"))
                || !"urn:oasis:names:tc:SAML:2.0:status:Success".equals(((Element)response.getElementsByTagNameNS(P,"StatusCode").item(0)).getAttribute("Value")))
            throw new IllegalStateException("response shape or correlation");
        var signatures = response.getElementsByTagNameNS(CoreOracle.DS,"Signature");
        var payloads = response.getElementsByTagNameNS(P,args[11]);
        boolean sso = "Response".equals(args[11]);
        if (present) {
            var nested=(Element)payloads.item(0);
            if (!args[9].equals(nested.getAttribute("Destination"))
                    || !args[8].equals(nested.getElementsByTagNameNS(A,"Issuer").item(0).getTextContent()))
                throw new IllegalStateException("nested peer");
            if (sso) {
                if (!"_authn".equals(nested.getAttribute("InResponseTo"))
                        || !args[4].equals(nested.getElementsByTagNameNS(A,"Audience").item(0).getTextContent())
                        || !"reader".equals(nested.getElementsByTagNameNS(A,"NameID").item(0).getTextContent()))
                    throw new IllegalStateException("SSO assertion");
            } else if (!"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact".equals(nested.getAttribute("ProtocolBinding")))
                throw new IllegalStateException("SSO request");
        }
        if (signatures.getLength()!=(present?(sso?3:2):1)||payloads.getLength()!=(present?1:0))
            throw new IllegalStateException("unexpected nested message");
        var factory = XMLSignatureFactory.getInstance("DOM");
        for (int i=0;i<signatures.getLength();i++) {
            var ctx = new DOMValidateContext(DetachedOracle.key(Path.of(args[7]),false),signatures.item(i));
            ctx.setURIDereferencer(CoreOracle.resolver(factory));
            var sig = factory.unmarshalXMLSignature(ctx);
            Element target = i==0?response:i==1?(Element)payloads.item(0):(Element)response.getElementsByTagNameNS(A,"Assertion").item(0);
            if (!sig.validate(ctx)||sig.getSignedInfo().getReferences().size()!=1
                    || !("#"+target.getAttribute("ID")).equals(sig.getSignedInfo().getReferences().get(0).getURI()))
                throw new IllegalStateException("bad signature binding");
        }
    }

    static void checkSOAP(HttpClient peer, URI endpoint, String header, boolean duplicate, String expected) throws Exception {
        String logout = "<p:LogoutRequest ID='_status' Version='2.0' IssueInstant='2026-01-01T00:00:00Z'>"
                + "<a:NameID>reader</a:NameID></p:LogoutRequest>";
        String xml = "<env:Envelope xmlns:env='"+SOAP+"' xmlns:p='"+P+"' xmlns:a='"+A+"'><env:Header>"
                + header + "</env:Header><env:Body>" + logout + (duplicate?logout:"") + "</env:Body></env:Envelope>";
        var request = HttpRequest.newBuilder(endpoint.resolve("/status")).header("Content-Type","text/xml")
                .POST(HttpRequest.BodyPublishers.ofString(xml)).build();
        var result = peer.send(request,HttpResponse.BodyHandlers.ofByteArray());
        var h = result.headers();
        if (result.statusCode()!=(expected==null?200:500)
                || !"no-cache, no-store, must-revalidate, private".equals(h.firstValue("Cache-Control").orElse(""))
                || !"no-cache".equals(h.firstValue("Pragma").orElse(""))
                || h.firstValue("ETag").isPresent() || h.firstValue("Last-Modified").isPresent()
                || !"text/xml; charset=utf-8".equals(h.firstValue("Content-Type").orElse("")))
            throw new IllegalStateException("SOAP header or status mapping");
        var doc = DetachedOracle.builder().parse(new ByteArrayInputStream(result.body()));
        if (expected==null) {
            var code=(Element)doc.getElementsByTagNameNS(P,"StatusCode").item(1);
            if (!"urn:oasis:names:tc:SAML:2.0:status:RequestDenied".equals(code.getAttribute("Value"))
                    || doc.getElementsByTagNameNS(SOAP,"Fault").getLength()!=0)
                throw new IllegalStateException("wrong protocol error");
        } else {
            var fault=(Element)doc.getElementsByTagNameNS(SOAP,"Fault").item(0);
            if (!fault.getElementsByTagName("faultcode").item(0).getTextContent().endsWith(":"+expected))
                throw new IllegalStateException("wrong SOAP fault");
        }
    }

    static void delivery(HttpClient peer, URI endpoint, String recipient, String target, HashMap<String,String> query) throws Exception {
        for (String path : new String[]{"/redirect", "/form"}) {
            var response = peer.send(HttpRequest.newBuilder(endpoint.resolve(path)).GET().build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (!"no-cache, no-store".equals(response.headers().firstValue("Cache-Control").orElse(""))
                    || !"no-cache".equals(response.headers().firstValue("Pragma").orElse("")))
                throw new IllegalStateException("cache control");
            if (path.equals("/redirect")) {
                if (response.statusCode()!=303 || !target.equals(response.headers().firstValue("Location").orElse("")))
                    throw new IllegalStateException("artifact redirect");
                continue;
            }
            if (response.statusCode()!=200 || !"text/html; charset=utf-8".equals(response.headers().firstValue("Content-Type").orElse("")))
                throw new IllegalStateException("artifact form response");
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
            if (!forms.equals(java.util.List.of(recipient)) || !fields.equals(query))
                throw new IllegalStateException("artifact form controls");
        }
    }

    public static void main(String[] args) throws Exception {
        var md = DetachedOracle.builder().parse(Path.of(args[0]).toFile());
        var service = (Element)md.getElementsByTagNameNS(AssertionURIOracle.MD,"ArtifactResolutionService").item(0);
        if (!args[1].equals(service.getAttribute("Location")) || !"urn:oasis:names:tc:SAML:2.0:bindings:SOAP".equals(service.getAttribute("Binding")))
            throw new IllegalStateException("resolution endpoint");
        var query = new HashMap<String,String>();
        for (String part:URI.create(args[10]).getRawQuery().split("&")) {
            var pair = part.split("=",2);
            if (query.put(pair[0],URLDecoder.decode(pair[1],StandardCharsets.UTF_8))!=null)
                throw new IllegalStateException("duplicate field");
        }
        if (query.size()!=2 || !"state+&,=".equals(query.get("RelayState")))
            throw new IllegalStateException("relay");
        var token = query.get("SAMLart");
        byte[] raw = Base64.getDecoder().decode(token);
        if (raw.length!=44 || raw[0]!=0 || raw[1]!=4 || raw[4]!=81
                || ((raw[2]&255)*256+(raw[3]&255))!=Integer.parseInt(service.getAttribute("index")))
            throw new IllegalStateException("wrong binary artifact");
        try (var peer=AssertionURIOracle.client(args[2])) {
            delivery(peer,URI.create(args[1]),args[9],args[10],query);
            checkSOAP(peer,URI.create(args[1]),"<notice xmlns='urn:fixture'/>",false,null);
            checkSOAP(peer,URI.create(args[1]),"<notice xmlns='urn:fixture' env:mustUnderstand='1'/>",false,"MustUnderstand");
            checkSOAP(peer,URI.create(args[1]),"",true,"Client");
            raw[4]++;
            resolve(peer,args,Base64.getEncoder().encodeToString(raw),"_wrongSource",false);
            resolve(peer,args,token,"_first",true);
            resolve(peer,args,token,"_second",false);
        }
    }
}
