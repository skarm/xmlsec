// Loopback test IdP, mapping service and PDP. A single pinned presenter represents alice.
import com.sun.net.httpserver.*;
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.time.Instant;
import java.util.*;
import javax.net.ssl.*;
import javax.xml.crypto.dsig.*;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.transform.*;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.opensaml.core.config.InitializationService;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.saml2.core.*;
import org.w3c.dom.*;

public class OpenSAMLServer {
    static final String SOAP = OpenSAMLHoKOracle.SOAP;
    static final String DS = XMLSignature.XMLNS;
    static final String SECURITY = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd";
    static final Set<String> seen = new HashSet<>();

    static Element only(Element parent, String ns, String name) {
        NodeList list = parent.getElementsByTagNameNS(ns, name);
        if (list.getLength()!=1 || list.item(0).getParentNode()!=parent)
            throw new IllegalArgumentException(name);
        return (Element)list.item(0);
    }

    static void presenter(Element header, String certificate, boolean compat) throws Exception {
        var cert = OpenSAMLHoKOracle.certificate(certificate);
        Element sig = only(only(header, SECURITY, "Security"), DS, "Signature");
        Element data = only(only(sig, DS, "KeyInfo"), DS, "X509Data");
        byte[] der = Base64.getMimeDecoder().decode(only(data, DS, "X509Certificate").getTextContent());
        if (!Arrays.equals(cert.getEncoded(), der)) throw new GeneralSecurityException("unregistered presenter");
        if (compat) {
            ECPProofOracle.verifyProjection(sig, cert.getPublicKey());
            return;
        }
        var factory = XMLSignatureFactory.getInstance("DOM");
        var ctx = new DOMValidateContext(cert.getPublicKey(), sig);
        ctx.setProperty("org.jcp.xml.dsig.secureValidation", true);
        ctx.setURIDereferencer(CoreOracle.resolver(factory));
        var proof = factory.unmarshalXMLSignature(ctx);
        var refs = proof.getSignedInfo().getReferences();
        if (refs.size()!=1 || !"".equals(refs.get(0).getURI()) ||
            refs.get(0).getTransforms().size()!=1 ||
            !Transform.ENVELOPED.equals(refs.get(0).getTransforms().get(0).getAlgorithm()) ||
            !proof.validate(ctx)) throw new GeneralSecurityException("invalid proof");
    }

    static byte[] reply(HttpExchange exchange, String[] a) throws Exception {
        String path = exchange.getRequestURI().toString();
        boolean compat = path.equals("/cs01");
        boolean login = compat || path.equals("/sso");
        byte[] raw = exchange.getRequestBody().readNBytes(1024*1024);
        if (raw.length == 1024*1024) throw new IllegalArgumentException("size limit");
        if (a.length == 6) return OpenSAMLMapping.reply(raw, path, a, seen);
        if (!login && !path.equals("/pdp")) throw new IllegalArgumentException(path);
        var doc = DetachedOracle.builder().parse(new ByteArrayInputStream(raw));
        Element env = doc.getDocumentElement();
        if (!SOAP.equals(env.getNamespaceURI()) || !"Envelope".equals(env.getLocalName()))
            throw new IllegalArgumentException("SOAP");
        Element body = only(env, SOAP, "Body");
        Element message = only(body, OpenSAMLAuthorityOracle.NS, login?"AuthnRequest":"AuthzDecisionQuery");
        if (login) presenter(only(env, SOAP, "Header"), a[4], compat);
        var request = (RequestAbstractType)XMLObjectSupport.getUnmarshaller(message).unmarshall(message);
        OpenSAMLAuthorityOracle.verify(request, OpenSAMLHoKOracle.certificate(a[3]).getPublicKey());
        if (!a[6].equals(request.getIssuer().getValue()) || !(a[0]+path).equals(request.getDestination()) ||
            !seen.add(request.getID())) throw new GeneralSecurityException("request policy");
        String at = Instant.now().toString();
        Path file = Path.of("issued.xml");
        if (request instanceof AuthnRequest authn) {
            if (!a[7].equals(authn.getAssertionConsumerServiceURL()) ||
                !"urn:oasis:names:tc:SAML:2.0:bindings:PAOS".equals(authn.getProtocolBinding()))
                throw new GeneralSecurityException("ACS");
            OpenSAMLHoKOracle.issue(new String[]{"issue",a[1],a[2],a[4],file.toString(),a[5],a[6],a[7],request.getID(),at});
            return Files.readAllBytes(file);
        }
        var query = (AuthzDecisionQuery)request;
        if (!"alice".equals(query.getSubject().getNameID().getValue()) ||
            !"urn:example:resource".equals(query.getResource()) || query.getActions().size()!=1 ||
            !"urn:example:actions".equals(query.getActions().get(0).getNamespace()) ||
            !"read".equals(query.getActions().get(0).getValue()))
            throw new GeneralSecurityException("unknown decision");
        var serializer = TransformerFactory.newInstance().newTransformer();
        serializer.transform(new DOMSource(message), new StreamResult(new File("query.xml")));
        OpenSAMLAuthorityOracle.response(new String[]{"response","query.xml",a[1],a[2],file.toString(),a[5],at});
        var result = DetachedOracle.builder().parse(file.toFile());
        body.replaceChild(doc.importNode(result.getDocumentElement(), true), message);
        var out = new ByteArrayOutputStream();
        serializer.transform(new DOMSource(doc),new StreamResult(out));
        return out.toByteArray();
    }

    public static void main(String[] args) throws Exception {
        InitializationService.initialize();
        if (!"5.2.3".equals(org.opensaml.core.Version.getVersion())) throw new IllegalStateException("version");
        var addr = new InetSocketAddress("127.0.0.1",URI.create(args[0]).getPort());
        var server = HttpsServer.create(addr,0);
        server.setHttpsConfigurator(new HttpsConfigurator(SSLContext.getDefault()));
        server.createContext("/", exchange -> {
            try (exchange) {
                if (!"POST".equals(exchange.getRequestMethod())) { exchange.sendResponseHeaders(405,-1); return; }
                byte[] result;
                try { result = reply(exchange,args); }
                catch (Exception e) { e.printStackTrace(); exchange.sendResponseHeaders(403,-1); return; }
                exchange.getResponseHeaders().set("Content-Type","text/xml;charset=UTF-8");
                exchange.sendResponseHeaders(200,result.length);
                exchange.getResponseBody().write(result);
            }
        });
        server.start();
    }
}
