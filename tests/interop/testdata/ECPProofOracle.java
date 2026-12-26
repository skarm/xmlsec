// Whole-SOAP proof producer using the independent JDK JSR 105 implementation.
// Default output declares the enveloped transform. An explicit compatibility
// mode signs a second SignedInfo with the projected digest and no transforms.
import java.nio.file.*;
import java.security.cert.*;
import java.util.*;
import javax.xml.XMLConstants;
import javax.xml.crypto.dsig.*;
import javax.xml.crypto.dsig.dom.*;
import javax.xml.crypto.dsig.spec.*;
import javax.xml.transform.*;
import javax.xml.transform.dom.*;
import javax.xml.transform.stream.*;
import org.w3c.dom.*;

public class ECPProofOracle {
    static final String SOAP = "http://schemas.xmlsoap.org/soap/envelope/";
    static final String WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd";

    // Independently check exactly which node is excluded. Generic validation
    // of the intact document is performed separately by CoreOracle.
    static void project(String[] args) throws Exception {
        Document doc = DetachedOracle.builder().parse(Path.of(args[2]).toFile());
        Element security = (Element)doc.getElementsByTagNameNS(WSSE, "Security").item(0);
        Element signature = (Element)security.getElementsByTagNameNS(XMLSignature.XMLNS,"Signature").item(0);
        var key = (java.security.PublicKey)DetachedOracle.key(Path.of(args[1]), false);
        verifyProjection(signature, key);
    }

    static void verifyProjection(Element signature, java.security.PublicKey key) throws Exception {
        Document doc = signature.getOwnerDocument();
        Node security = signature.getParentNode();
        var factory = XMLSignatureFactory.getInstance("DOM");
        var ctx = new DOMValidateContext(key,signature);
        ctx.setProperty("org.jcp.xml.dsig.secureValidation", true);
        ctx.setURIDereferencer(CoreOracle.resolver(factory));
        var proof = factory.unmarshalXMLSignature(ctx);
        var refs = proof.getSignedInfo().getReferences();
        if (!proof.getSignatureValue().validate(ctx) || refs.size()!=1 ||
            !"".equals(refs.get(0).getURI()) || !refs.get(0).getTransforms().isEmpty())
            throw new java.security.GeneralSecurityException("unexpected proof");
        security.removeChild(signature);
        if (doc.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature").getLength()!=1 ||
            !refs.get(0).validate(ctx))
            throw new java.security.GeneralSecurityException("projection must retain the nested signature");
    }

    public static void main(String[] args) throws Exception {
        if (args[0].equals("project")) { project(args); return; }
        // private.pem certificate.pem input.xml output.xml C14N signature-method
        Document document = DetachedOracle.builder().parse(Path.of(args[2]).toFile());
        Element root = document.getDocumentElement();
        if (!SOAP.equals(root.getNamespaceURI()) || !"Envelope".equals(root.getLocalName()))
            throw new IllegalArgumentException("SOAP Envelope required");
        Element header = null;
        for (Node n = root.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n instanceof Element e && SOAP.equals(e.getNamespaceURI()) && "Header".equals(e.getLocalName()))
                header = e;
        }
        if (header == null) {
            header = document.createElementNS(SOAP, "soap:Header");
            header.setAttributeNS(XMLConstants.XMLNS_ATTRIBUTE_NS_URI, "xmlns:soap", SOAP);
            root.insertBefore(header, root.getFirstChild());
        }
        if (document.getElementsByTagNameNS(WSSE, "Security").getLength() != 0)
            throw new IllegalArgumentException("existing proof header");
        Element security = document.createElementNS(WSSE, "wsse:Security");
        security.setAttributeNS(XMLConstants.XMLNS_ATTRIBUTE_NS_URI, "xmlns:wsse", WSSE);
        security.setAttributeNS(XMLConstants.XMLNS_ATTRIBUTE_NS_URI, "xmlns:soap", SOAP);
        security.setAttributeNS(SOAP, "soap:actor", "http://schemas.xmlsoap.org/soap/actor/next");
        security.setAttributeNS(SOAP, "soap:mustUnderstand", "1");
        header.appendChild(security);
        XMLSignatureFactory factory = XMLSignatureFactory.getInstance("DOM");
        Reference reference = factory.newReference("",
            factory.newDigestMethod(DigestMethod.SHA256, null),
            List.of(factory.newTransform(Transform.ENVELOPED, (TransformParameterSpec) null)), null, null);
        SignedInfo info = factory.newSignedInfo(
            factory.newCanonicalizationMethod(args[4], (C14NMethodParameterSpec) null),
            factory.newSignatureMethod(args[5], null), List.of(reference));
        X509Certificate certificate;
        try (var input = Files.newInputStream(Path.of(args[1]))) {
            certificate = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(input);
        }
        var keyInfo = factory.getKeyInfoFactory().newKeyInfo(
            List.of(factory.getKeyInfoFactory().newX509Data(List.of(certificate))));
        DOMSignContext context = new DOMSignContext(DetachedOracle.key(Path.of(args[0]), true), security);
        context.setDefaultNamespacePrefix("proofds");
        context.setProperty("org.jcp.xml.dsig.secureValidation", Boolean.TRUE);
        context.setURIDereferencer(CoreOracle.resolver(factory));
        factory.newXMLSignature(info, keyInfo).sign(context);
        if (args.length == 7 && args[6].equals("cs01-compat")) {
            // The first pass lets JSR 105 compute the digest excluding only the
            // outer proof. Discard that proof, retaining the WSSE header and
            // all nested signatures. JSR 105 signs the supplied digest as-is.
            security.removeChild(security.getFirstChild());
            Reference projected = factory.newReference("", reference.getDigestMethod(),
                List.of(), null, null, reference.getDigestValue());
            SignedInfo compat = factory.newSignedInfo(info.getCanonicalizationMethod(),
                info.getSignatureMethod(), List.of(projected));
            DOMSignContext second = new DOMSignContext(DetachedOracle.key(Path.of(args[0]), true), security);
            second.setDefaultNamespacePrefix("proofds");
            second.setProperty("org.jcp.xml.dsig.secureValidation", Boolean.TRUE);
            second.setURIDereferencer(CoreOracle.resolver(factory));
            factory.newXMLSignature(compat, keyInfo).sign(second);
        }
        TransformerFactory transformers = TransformerFactory.newInstance();
        transformers.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        transformers.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
        Transformer serializer = transformers.newTransformer();
        serializer.setOutputProperty(OutputKeys.INDENT, "no");
        serializer.transform(new DOMSource(document), new StreamResult(Path.of(args[3]).toFile()));
        System.out.println("JDK whole-SOAP proof signed");
    }
}
