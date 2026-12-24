import java.nio.file.*;
import java.time.Instant;
import java.security.cert.*;
import java.util.Date;
import org.w3c.dom.Element;

// Generated single-signature fixtures only. The JDK authenticates the
// signature and its references before examining the signed claims.
class HistoricalClaims extends BaselineProperties {
    static Element claim(Element props, String name) {
        var items = props.getElementsByTagNameNS(X, name);
        check(items.getLength() == 1, name);
        return (Element)items.item(0);
    }

    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        var signer = key(dir.resolve("signer.der"));
        var bound = Instant.parse(args[1]);
        var rootKey = key(dir.resolve("root.der"));
        var cf = CertificateFactory.getInstance("X.509");
        try (var source = Files.newInputStream(dir.resolve("signer.der"));
             var status = Files.newInputStream(dir.resolve("status.crl"))) {
            var cert = (X509Certificate)cf.generateCertificate(source);
            var crl = (X509CRL)cf.generateCRL(status);
            var at = Date.from(bound);
            cert.verify(rootKey);
            cert.checkValidity(at);
            crl.verify(rootKey);
            check(cert.getIssuerX500Principal().equals(crl.getIssuerX500Principal())
                && crl.getThisUpdate().before(at) && crl.getNextUpdate().after(at)
                && !crl.isRevoked(cert), "signer status");
        }
        for (String file : new String[]{"match", "time", "country", "absent", "format", "mismatch"}) {
            var root = parse(dir.resolve(file + ".xml")).getDocumentElement();
            var sig = first(root, DS, "Signature");
            check(valid(sig, signer), file);
            var props = claim(sig, "SignedProperties");
            var refs = first(sig, DS, "SignedInfo").getElementsByTagNameNS(DS, "Reference");
            check(refs.getLength() == 2, "reference count");
            var body = (Element)refs.item(0);
            check(body.getAttribute("URI").equals("#invoice-1"), "body");
            check(((Element)refs.item(1)).getAttribute("URI").equals("#" + props.getAttribute("Id")), "claim coverage");
            var time = claim(props, "SigningTime");
            var format = claim(props, "DataObjectFormat");
            var mime = claim(format, "MimeType");
            var country = file.equals("absent") ? null : claim(props, "CountryName");
            if (country == null) check(props.getElementsByTagNameNS(X, "SignatureProductionPlaceV2").getLength() == 0, "missing place");
            boolean allFailed = file.equals("mismatch");
            check(Instant.parse(time.getTextContent()).equals(bound) != (allFailed || file.equals("time")), "time");
            check(format.getAttribute("ObjectReference").equals("#" + body.getAttribute("Id")), "object binding");
            check(mime.getTextContent().equals("application/xml") != (allFailed || file.equals("format")), "format");
            check((country != null && country.getTextContent().equals("KZ")) != (allFailed || file.equals("country") || file.equals("absent")), "place");
            for (var field : new Element[]{time, mime, country}) {
                if (field == null) continue;
                var old = field.getTextContent();
                field.setTextContent(old + "0");
                check(!valid(sig, signer), "changed " + field.getLocalName());
                field.setTextContent(old);
                check(valid(sig, signer), "restored " + field.getLocalName());
            }
        }
    }
}
