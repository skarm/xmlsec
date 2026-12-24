import java.nio.file.Path;
import javax.xml.XMLConstants;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

// Read the published descriptor independently, then return a second language,
// an alternative contact and an alternate supplementary metadata namespace.
final class MetadataDetailsOracle {
    static final String MD = "urn:oasis:names:tc:SAML:2.0:metadata";

    static Element one(Element parent, String local) {
        NodeList matches = parent.getElementsByTagNameNS(MD, local);
        if (matches.getLength() != 1 || matches.item(0).getParentNode() != parent)
            throw new IllegalArgumentException(local);
        return (Element) matches.item(0);
    }

    public static void main(String[] args) throws Exception {
        Document doc = DetachedOracle.builder().parse(Path.of(args[0]).toFile());
        Element root = doc.getDocumentElement();
        Element sp = one(root, "SPSSODescriptor");
        NodeList services = sp.getElementsByTagNameNS(MD, "AttributeConsumingService");
        Element first = (Element) services.item(0);
        Element second = (Element) services.item(1);
        Element idp = one(root,"IDPSSODescriptor");
        Element logout = one(idp,"SingleLogoutService");
        Element profile = one(idp,"AttributeProfile");
        Element advertised = (Element)idp.getElementsByTagNameNS("urn:oasis:names:tc:SAML:2.0:assertion","Attribute").item(0);
        Element office = (Element)advertised.getElementsByTagNameNS("urn:example","city").item(0);
        Element wanted = (Element)one(first,"RequestedAttribute").getElementsByTagNameNS("urn:example","city").item(0);
        if (!"https://example.test/help".equals(idp.getAttribute("errorURL"))
                || !"https://example.test/logout".equals(logout.getAttribute("Location"))
                || !"https://example.test/result".equals(logout.getAttribute("ResponseLocation"))
                || !"urn:example:office".equals(profile.getTextContent())
                || !"office".equals(advertised.getAttribute("Name"))
                || !"Lyon".equals(office.getTextContent()) || !"Lyon".equals(wanted.getTextContent()))
            throw new IllegalArgumentException("IdP declarations");
        idp.setAttribute("errorURL","https://example.test/docs");
        logout.setAttribute("ResponseLocation","https://example.test/alternate");
        profile.setTextContent("urn:partner:office");
        office.setTextContent("Nice");
        wanted.setTextContent("Paris");
        var extension = one(first,"RequestedAttribute").getAttributeNodeNS("urn:example","kind");
        if (!"regional".equals(extension.getValue())) throw new IllegalStateException("extension");
        extension.setValue("national");
        Element req = one(second, "RequestedAttribute");
        if (services.getLength() != 2 || !"false".equals(first.getAttribute("isDefault"))
                || second.hasAttribute("isDefault") || !"2".equals(second.getAttribute("index"))
                || !"Payroll".equals(one(second, "ServiceName").getTextContent())
                || !"department".equals(req.getAttribute("Name")) || req.hasAttribute("NameFormat")
                || !"true".equals(req.getAttribute("isRequired"))
                || !"HR".equals(req.getElementsByTagNameNS("urn:oasis:names:tc:SAML:2.0:assertion", "AttributeValue").item(0).getTextContent()))
            throw new IllegalArgumentException("requested service");
        one(second, "ServiceName").setAttributeNS(XMLConstants.XML_NS_URI, "xml:lang", "fr");
        one(second, "ServiceName").setTextContent("Paie");
        req.setAttribute("isRequired", "1");
        Element org = one(root, "Organization");
        Element contact = one(root, "ContactPerson");
        Element location = one(root, "AdditionalMetadataLocation");
        if (!(org.getNextSibling() == contact && contact.getNextSibling() == location))
            throw new IllegalArgumentException("descriptor order");
        Element name = one(org, "OrganizationName");
        if (!"en".equals(name.getAttributeNS(XMLConstants.XML_NS_URI, "lang"))
                || !"Example".equals(name.getTextContent())
                || !"Example".equals(one(org, "OrganizationDisplayName").getTextContent())
                || !"https://example.test/".equals(one(org, "OrganizationURL").getTextContent())
                || !"technical".equals(contact.getAttribute("contactType"))
                || !"mailto:ops@example.test".equals(one(contact, "EmailAddress").getTextContent())
                || !"urn:extra".equals(location.getAttribute("namespace"))
                || !"https://example.test/more".equals(location.getTextContent()))
            throw new IllegalArgumentException("descriptor content");
        Element language = (Element) name.cloneNode(true);
        language.setAttributeNS(XMLConstants.XML_NS_URI, "xml:lang", "fr");
        language.setTextContent("Société");
        org.insertBefore(language, name.getNextSibling());
        contact.setAttribute("contactType", "support");
        location.setAttribute("namespace", "urn:alternate");
        TransformerFactory factory = TransformerFactory.newInstance();
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
        factory.newTransformer().transform(new DOMSource(doc),new StreamResult(Path.of(args[1]).toFile()));
    }
}
