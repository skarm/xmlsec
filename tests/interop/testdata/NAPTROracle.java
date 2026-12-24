import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.regex.Pattern;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import org.w3c.dom.Element;

// Independently process decoded DNS records. The test does not issue DNS queries.
final class NAPTROracle {
    public static void main(String[] args) throws Exception {
        var zone = Files.readAllLines(Path.of(args[0])).stream().map(line -> line.split("\t")).toList();
        var fqdn = URI.create(args[1]).getHost()+".";
        var first = zone.stream().filter(r -> fqdn.equals(r[0]) && "-".equals(r[3])).findFirst().orElseThrow();
        var terminal = zone.stream().filter(r -> first[6].equals(r[0]) && "U".equals(r[3])
                && r[4].startsWith("PID2U+https:") && (!r[4].contains(":spsso")))
            .min(Comparator.<String[]>comparingInt(a -> Integer.parseInt(a[1])).thenComparingInt(a -> Integer.parseInt(a[2]))).orElseThrow();
        var pattern = terminal[5].split("!");
        var matcher = Pattern.compile(pattern[1]).matcher(args[1]);
        if (!matcher.matches() || !"PID2U+https:entitygroup:idpsso".equals(terminal[4]))
            throw new IllegalStateException("profile");
        var location = URI.create(pattern[2].replace("ORIGIN",args[2]).replace("\\1",matcher.group(1)));
        if (!location.equals(URI.create(args[2]+"/metadata/Reader"))) throw new IllegalStateException("location");
        String principal="Reader@example.test";
        var idp=zone.stream().filter(r -> (principal.split("@")[1]+".").equals(r[0])
                && "NID2U+https:entitygroup:idp".equals(r[4])).findFirst().orElseThrow();
        var rule=idp[5].split("!");
        var name=Pattern.compile(rule[1]).matcher(principal);
        if (!name.matches() || !location.equals(URI.create(rule[2].replace("ORIGIN",args[2]).replace("\\1",name.group(1)))))
            throw new IllegalStateException("principal location");
        var wsdl=zone.stream().filter(r -> fqdn.equals(r[0]) && "PID2U+uddi:entity:si:foo".equals(r[4]))
                .findFirst().orElseThrow();
        if (!URI.create(args[2]+"/service.wsdl").equals(URI.create(wsdl[5].split("!")[2].replace("ORIGIN",args[2]))))
            throw new IllegalStateException("service instance");
        try (var client = AssertionURIOracle.client(args[3])) {
            var res = client.send(HttpRequest.newBuilder(location).GET().build(),HttpResponse.BodyHandlers.ofByteArray());
            if (res.statusCode()!=200 || !"application/samlmetadata+xml".equals(res.headers().firstValue("Content-Type").orElse("")))
                throw new IllegalStateException("media type");
            var root = DetachedOracle.builder().parse(new ByteArrayInputStream(res.body())).getDocumentElement();
            CoreOracle.ids(root);
            var factory = XMLSignatureFactory.getInstance("DOM");
            var ctx = new DOMValidateContext(DetachedOracle.key(Path.of(args[4]),false),root.getFirstChild());
            ctx.setURIDereferencer(CoreOracle.resolver(factory));
            var sig = factory.unmarshalXMLSignature(ctx);
            if (!sig.validate(ctx) || !"EntitiesDescriptor".equals(root.getLocalName())
                    || !args[1].equals(((Element)root.getElementsByTagNameNS(AssertionURIOracle.MD,"EntityDescriptor").item(0)).getAttribute("entityID")))
                throw new IllegalStateException("membership");
        }
    }
}
