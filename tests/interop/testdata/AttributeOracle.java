import java.net.SocketPermission;
import java.nio.file.Path;
import java.util.HashMap;
import javax.security.auth.x500.X500Principal;
import javax.xml.datatype.DatatypeFactory;
import org.w3c.dom.Element;

// Independently read the non-XSD types in XACML 2.0 A.2 from the signed
// assertion. CoreOracle verifies the original response and assertion.
final class AttributeOracle {
    public static void main(String[] args) throws Exception {
        var doc=DetachedOracle.builder().parse(Path.of(args[0]).toFile());
        String saml="urn:oasis:names:tc:SAML:2.0:assertion";
        var attributes=doc.getElementsByTagNameNS(saml,"Attribute");
        var values=new HashMap<String,String>();
        for (int i=0;i<attributes.getLength();i++) {
            Element attr=(Element)attributes.item(i);
            if ("urn:oid:2.5.4.35".equals(attr.getAttribute("Name"))) {
                String ns="urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500";
                var v=(Element)attr.getElementsByTagNameNS(saml,"AttributeValue").item(0);
                if (!"LDAP".equals(attr.getAttributeNS(ns,"Encoding")) || v.hasAttributeNS(ns,"Encoding")
                        || !java.util.Arrays.equals(new byte[]{0,1,-1},java.util.Base64.getDecoder().decode(v.getTextContent())))
                    throw new IllegalStateException("wrong LDAP binary octets or encoding location");
            }
            String type=attr.getAttributeNS("urn:oasis:names:tc:SAML:2.0:profiles:attribute:XACML","DataType");
            if (type.isEmpty() || type.startsWith("http://www.w3.org/2001/XMLSchema#")) continue;
            var value=(Element)attr.getElementsByTagNameNS(saml,"AttributeValue").item(0);
            if (value.hasAttributeNS("http://www.w3.org/2001/XMLSchema-instance","type")
                    || values.put(type,value.getTextContent())!=null) throw new IllegalStateException("datatype");
        }
        String id="urn:oasis:names:tc:xacml:1.0:data-type:";
        String network="urn:oasis:names:tc:xacml:2.0:data-type:";
        String duration="http://www.w3.org/TR/2002/WD-xquery-operators-20020816#";
        var types=DatatypeFactory.newInstance();
        if (values.size()!=6 || !new X500Principal("CN=Alice,O=Test").equals(new X500Principal(values.get(id+"x500Name")))
                || !"alice@example.test".equals(values.get(id+"rfc822Name"))
                || !"*.example.test:443".equals(new SocketPermission(values.get(network+"dnsName"),"connect").getName())
                || !"[2001:db8::1]:443".equals(new SocketPermission(values.get(network+"ipAddress"),"connect").getName())
                || types.newDurationDayTime(values.get(duration+"dayTimeDuration")).getDays()!=2
                || types.newDurationYearMonth(values.get(duration+"yearMonthDuration")).getYears()!=2)
            throw new IllegalStateException("XACML values");
    }
}
