import java.nio.file.Path;
import java.security.cert.CertificateFactory;
import java.io.ByteArrayInputStream;
import java.util.Base64;
import java.util.List;
import javax.xml.XMLConstants;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dom.DOMStructure;
import javax.xml.crypto.dsig.keyinfo.KeyValue;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.w3c.dom.Element;

// Validate a nested aggregate and return a modified one signed with a second key.
final class MetadataAggregateOracle {
    public static void main(String[] args) throws Exception {
        var doc = DetachedOracle.builder().parse(Path.of(args[0]).toFile());
        var root = doc.getDocumentElement();
        CoreOracle.ids(root);
        var signature = (Element)root.getFirstChild();
        var factory = XMLSignatureFactory.getInstance("DOM");
        var ctx = new DOMValidateContext(DetachedOracle.key(Path.of(args[2]),false),signature);
        ctx.setURIDereferencer(CoreOracle.resolver(factory));
        var sig = factory.unmarshalXMLSignature(ctx);
        var info = sig.getSignedInfo();
        var ref = info.getReferences().get(0);
        if (!sig.validate(ctx) || info.getReferences().size()!=1 || !"#_root".equals(ref.getURI())
                || !args[4].equals(info.getSignatureMethod().getAlgorithm())
                || !CoreOracle.EXC.equals(info.getCanonicalizationMethod().getAlgorithm())
                || ref.getTransforms().size()!=2 || !Transform.ENVELOPED.equals(ref.getTransforms().get(0).getAlgorithm())
                || !CoreOracle.EXC.equals(ref.getTransforms().get(1).getAlgorithm())
                || sig.getKeyInfo()==null) throw new IllegalStateException("aggregate signature");
        root.removeChild(signature);
        var group = MetadataDetailsOracle.one(root,"EntitiesDescriptor");
        var entries = group.getElementsByTagNameNS(MetadataDetailsOracle.MD,"EntityDescriptor");
        if (entries.getLength()!=2) throw new IllegalStateException("entities");
        var entity = (Element)entries.item(0);
        var affiliation = MetadataDetailsOracle.one((Element)entries.item(1),"AffiliationDescriptor");
        var member = MetadataDetailsOracle.one(affiliation,"AffiliateMember");
        if (!"urn:owner".equals(affiliation.getAttribute("affiliationOwnerID"))
                || !"urn:example:both".equals(member.getTextContent()))
            throw new IllegalStateException("membership");
        var owner = (Element)member.cloneNode(true);
        owner.setTextContent("urn:owner");
        affiliation.insertBefore(owner,MetadataDetailsOracle.one(affiliation,"KeyDescriptor"));
        if (!"urn:example:both".equals(entity.getAttribute("entityID"))
                || !"PT30M".equals(root.getAttribute("cacheDuration"))
                || !"PT20M".equals(group.getAttribute("cacheDuration"))) throw new IllegalStateException("group");
        var sp = MetadataDetailsOracle.one(entity,"SPSSODescriptor");
        var idp = MetadataDetailsOracle.one(entity,"IDPSSODescriptor");
        if (!"true".equals(sp.getAttribute("AuthnRequestsSigned")) || !"true".equals(sp.getAttribute("WantAssertionsSigned"))
                || !"true".equals(idp.getAttribute("WantAuthnRequestsSigned"))
                || !"https://idp.test/sso".equals(MetadataDetailsOracle.one(idp,"SingleSignOnService").getAttribute("Location")))
            throw new IllegalStateException("signing declarations");
        if (!"urn:oasis:names:tc:SAML:2.0:protocol urn:example:custom".equals(idp.getAttribute("protocolSupportEnumeration")))
            throw new IllegalStateException("mixed protocol support");
        idp.setAttribute("protocolSupportEnumeration","urn:example:custom urn:oasis:names:tc:SAML:2.0:protocol");
        var acs = sp.getElementsByTagNameNS(MetadataDetailsOracle.MD,"AssertionConsumerService");
        if (acs.getLength()!=2 || !"65535".equals(((Element)acs.item(0)).getAttribute("index"))
                || !"true".equals(((Element)acs.item(0)).getAttribute("isDefault"))) throw new IllegalStateException("index");
        ((Element)acs.item(1)).setAttribute("isDefault","1");
        for (var role:List.of(sp,idp)) {
            var keys = role.getElementsByTagNameNS(MetadataDetailsOracle.MD,"KeyDescriptor");
            if (keys.getLength()!=3 || !"encryption".equals(((Element)keys.item(2)).getAttribute("use"))) throw new IllegalStateException("descriptor count");
            for (int i=0;i<2;i++) {
                var k = (Element)keys.item(i);
                var value = k.getElementsByTagNameNS(CoreOracle.DS,"X509Certificate").item(0).getTextContent();
                var cert = CertificateFactory.getInstance("X.509").generateCertificate(
                    new ByteArrayInputStream(Base64.getMimeDecoder().decode(value)));
                if (!"signing".equals(k.getAttribute("use"))
                        || !cert.getPublicKey().equals(DetachedOracle.key(Path.of(args[i==0?2:5]),false)))
                    throw new IllegalStateException("rollover");
                var ki = k.getElementsByTagNameNS(CoreOracle.DS,"KeyInfo").item(0);
                var kif = factory.getKeyInfoFactory();
                if (i==0) {
                    var parsed = kif.unmarshalKeyInfo(new DOMStructure(ki));
                    if (parsed.getContent().size()!=2 || !(parsed.getContent().get(0) instanceof KeyValue publicValue)
                            || !publicValue.getPublicKey().equals(cert.getPublicKey()))
                        throw new IllegalStateException("KeyValue and X509Data mismatch");
                } else {
                    k.removeChild(ki);
                    var newInfo = kif.newKeyInfo(List.of(kif.newKeyName("rotation"),kif.newKeyValue(cert.getPublicKey())));
                    newInfo.marshal(new DOMStructure(k),null);
                }
            }
            role.setAttribute("cacheDuration","PT10M");
        }
        var r = CoreOracle.ref(factory,"#_root",List.of(Transform.ENVELOPED,CoreOracle.EXC),false);
        var si = factory.newSignedInfo(factory.newCanonicalizationMethod(CoreOracle.EXC,(C14NMethodParameterSpec)null),
                factory.newSignatureMethod(args[4],null),List.of(r));
        var sign = new DOMSignContext(DetachedOracle.key(Path.of(args[3]),true),root,group);
        sign.setDefaultNamespacePrefix("ds");
        sign.setURIDereferencer(CoreOracle.resolver(factory));
        factory.newXMLSignature(si,null).sign(sign);
        var writer = TransformerFactory.newInstance();
        writer.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,"");
        writer.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET,"");
        writer.newTransformer().transform(new DOMSource(doc),new StreamResult(Path.of(args[1]).toFile()));
    }
}
