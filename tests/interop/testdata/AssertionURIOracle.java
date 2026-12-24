import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.Arrays;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

// Read the endpoint from metadata, then fetch the assertion with a JDK peer
// that trusts only the local test server certificate.
final class AssertionURIOracle {
    static final String MD = "urn:oasis:names:tc:SAML:2.0:metadata";
    static final String SAML = "urn:oasis:names:tc:SAML:2.0:assertion";
    static final String MIME = "application/samlassertion+xml";
    static final String BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:URI";

    static byte[] exchange(HttpClient client, URI endpoint, String query, boolean authenticated, int status) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(endpoint.resolve(endpoint.getPath()+"?"+query))
            .timeout(Duration.ofSeconds(5)).GET().header("Accept", MIME);
        if (authenticated) request.header("Authorization", "Bearer local-fixture");
        var response = client.send(request.build(),HttpResponse.BodyHandlers.ofByteArray());
        if (response.statusCode()!=status
                || !"no-cache, no-store".equals(response.headers().firstValue("Cache-Control").orElse(""))
                || !"no-cache".equals(response.headers().firstValue("Pragma").orElse("")))
            throw new IllegalStateException("wrong status or cache headers: " + query + " " + response.statusCode());
        if (status==200) {
            if (!MIME.equals(response.headers().firstValue("Content-Type").orElse("")))
                throw new IllegalStateException("wrong assertion MIME type");
            Element root = DetachedOracle.builder().parse(new ByteArrayInputStream(response.body())).getDocumentElement();
            if (!SAML.equals(root.getNamespaceURI()) || !"Assertion".equals(root.getLocalName())
                    || !"_held".equals(root.getAttribute("ID")))
                throw new IllegalStateException("wrong assertion");
        }
        return response.body();
    }

    static HttpClient client(String certificate) throws Exception {
        KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
        trust.load(null,null);
        try (var stream = Files.newInputStream(Path.of(certificate))) {
            trust.setCertificateEntry("authority", CertificateFactory.getInstance("X.509").generateCertificate(stream));
        }
        var managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        managers.init(trust);
        var context = SSLContext.getInstance("TLS");
        context.init(null,managers.getTrustManagers(),null);
        return HttpClient.newBuilder().sslContext(context).version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(5)).build();
    }

    public static void main(String[] args) throws Exception {
        var doc = DetachedOracle.builder().parse(Path.of(args[0]).toFile());
        NodeList services = doc.getElementsByTagNameNS(MD,"AssertionIDRequestService");
        if (services.getLength()!=1) throw new IllegalArgumentException("endpoint count");
        Element service = (Element) services.item(0);
        URI endpoint = URI.create(service.getAttribute("Location"));
        if (!BINDING.equals(service.getAttribute("Binding")) || !endpoint.toString().equals(args[1])
                || endpoint.getRawQuery()!=null || endpoint.getFragment()!=null)
            throw new IllegalArgumentException("metadata endpoint");
        try (var peer = client(args[2])) {
            exchange(peer, endpoint, "ID=_held", false, 403);
            exchange(peer, endpoint, "ID=_missing", true, 404);
            for (String invalid : new String[]{"ID=*","ID=_held&ID=_other","id=_held","ID=_held&x=1"})
                exchange(peer, endpoint, invalid, true, 400);
            byte[] assertion = exchange(peer, endpoint, "ID=_held", true, 200);
            if (!Arrays.equals(assertion,exchange(peer,endpoint,"ID=_held",true,200)))
                throw new IllegalStateException("changed assertion");
            var signed = DetachedOracle.builder().parse(new ByteArrayInputStream(assertion));
            var methods = signed.getElementsByTagNameNS(SAML,"SubjectConfirmation");
            if (methods.getLength()!=2) throw new IllegalStateException("presentation alternatives");
            String[] ids={"holder-of-key","sender-vouches"};
            for (int i=0;i<ids.length;i++) {
                Element c=(Element)methods.item(i);
                Element data=(Element)c.getElementsByTagNameNS(SAML,"SubjectConfirmationData").item(0);
                if (!("urn:oasis:names:tc:SAML:2.0:cm:"+ids[i]).equals(c.getAttribute("Method"))
                        || !args[6].equals(data.getAttribute("Recipient")))
                    throw new IllegalStateException("confirmation constraints");
                if (i==0) {
                    var infos=data.getElementsByTagNameNS(CoreOracle.DS,"KeyInfo");
                    if (infos.getLength()!=2 || !"Snow Dog".equals(infos.item(1).getTextContent()))
                        throw new IllegalStateException("keys");
                }
            }
            var signature=java.security.Signature.getInstance("SHA256withRSA");
            signature.initSign((java.security.PrivateKey)DetachedOracle.key(Path.of(args[4]),true));
            signature.update(assertion);
            Files.write(Path.of(args[5]),signature.sign());
            Files.write(Path.of(args[3]),assertion);
        }
    }
}
