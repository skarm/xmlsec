import java.nio.file.*;
import java.util.Base64;
import java.time.Instant;

class AdESTimed extends BaselineProperties {
    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        var key = key(dir.resolve("leaf.der"));
        var at = Instant.parse(args[1]).plusSeconds(1);
        try (var in = Files.newInputStream(dir.resolve("leaf.der"))) {
            var cert = (java.security.cert.X509Certificate)java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(in);
            cert.checkValidity(java.util.Date.from(at));
            try {
                cert.checkValidity(java.util.Date.from(at.plusSeconds(48 * 3600)));
                throw new AssertionError("signer must expire");
            } catch (java.security.cert.CertificateExpiredException expected) {
                // A signing-time claim cannot extend validity.
            }
        }
        var doc = parse(dir.resolve("timed.xml"));
        var sig = first(doc.getDocumentElement(),DS,"Signature");
        check(valid(sig,key),"invalid timed signature");
        var props = first(sig,X,"SignedProperties");
        check(first(props,X,"SignatureProductionPlaceV2")==null,"unexpected place");
        var located = first(parse(dir.resolve("place.xml")).getDocumentElement(),DS,"Signature");
        check(valid(located,key),"invalid place signature");
        var place = first(first(located,X,"SignedProperties"),X,"SignatureProductionPlaceV2");
        var country = first(place,X,"CountryName");
        check(first(place,X,"City").getTextContent().equals("Almaty")
                && country.getTextContent().equals("KZ") && !country.getTextContent().equals("DE"),"place claim");
        country.setTextContent("DE");
        check(!valid(located,key),"altered country");
        var time = first(props,X,"SigningTime");
        var claimed = Instant.parse(time.getTextContent());
        var boundary = Instant.parse(args[1]);
        check(claimed.equals(boundary) && claimed.isBefore(boundary.plusNanos(1))
                && claimed.isAfter(boundary.minusNanos(1)), "signed time limits");
        var format = first(props,X,"DataObjectFormat");
        var ref = first(sig,DS,"Reference");
        check(format.getAttribute("ObjectReference").equals("#" + ref.getAttribute("Id"))
                && !format.getAttribute("ObjectReference").equals(ref.getAttribute("URI")), "wrong reference");
        var mime = first(format,X,"MimeType");
        check(mime.getTextContent().equals("application/xml"), "wrong MIME");
        var stamp = first(sig,X,"SignatureTimeStamp");
        check(first(stamp,DS,"CanonicalizationMethod").getAttribute("Algorithm").equals("http://www.w3.org/2001/10/xml-exc-c14n#"), "algorithm");
        var value = first(sig,DS,"SignatureValue");
        // This fixture has a single text child and no attributes. Its
        // exclusive canonical form needs just the visible namespace.
        check(value.getTagName().equals("ds:SignatureValue") && !value.hasAttributes()
                && value.getChildNodes().getLength()==1, "unexpected SignatureValue");
        var text = value.getTextContent();
        Base64.getDecoder().decode(text);
        Files.writeString(dir.resolve("value.xml"), "<ds:SignatureValue xmlns:ds=\"" + DS + "\">" + text + "</ds:SignatureValue>");
        Files.write(dir.resolve("token.der"),Base64.getDecoder().decode(first(stamp,X,"EncapsulatedTimeStamp").getTextContent()));
        for (var field : new org.w3c.dom.Element[]{time,mime}) {
            var old = field.getTextContent();
            field.setTextContent(old + "0");
            check(!valid(sig,key),"changed claim");
            field.setTextContent(old);
            check(valid(sig,key),"restored claim");
        }
    }
}
