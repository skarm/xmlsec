import java.nio.file.*;
import java.security.cert.CertificateFactory;
import java.io.ByteArrayInputStream;
import java.util.Base64;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.*;

class ProxyExchange {
    static final String DS = "http://www.w3.org/2000/09/xmldsig#";
    static final String A = "urn:oasis:names:tc:SAML:2.0:assertion";
    static final String P = "urn:oasis:names:tc:SAML:2.0:protocol";

    static void check(boolean ok,String name) {
        if (!ok) throw new AssertionError(name);
    }

    static Element one(Element root,String ns,String name) {
        var list=root.getElementsByTagNameNS(ns,name);
        check(list.getLength()==1,name);
        return (Element)list.item(0);
    }

    static Element verify(Path dir,int index,int cert) throws Exception {
        String field=index<2?"SAMLRequest=":"SAMLResponse=";
        byte[] raw=null;
        for (String part: Files.readString(dir.resolve(""+index)).split("&")) {
            if (part.startsWith(field)) {
                check(raw==null,"duplicate form field");
                raw=Base64.getDecoder().decode(URLDecoder.decode(part.substring(field.length()), StandardCharsets.UTF_8));
            }
        }
        var factory=DocumentBuilderFactory.newNSInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);
        Element root=factory.newDocumentBuilder().parse(new ByteArrayInputStream(raw)).getDocumentElement();
        root.setIdAttribute("ID",true);
        if (index>=2) one(root,A,"Assertion").setIdAttribute("ID",true);
        var signatures=root.getElementsByTagNameNS(DS,"Signature");
        check(signatures.getLength()==(index<2?1:2),"signature count");
        try (var in=Files.newInputStream(dir.resolve(""+cert))) {
            var key=CertificateFactory.getInstance("X.509").generateCertificate(in).getPublicKey();
            for(int i=0;i<signatures.getLength();i++){
                var node=signatures.item(i);
                var context=new DOMValidateContext(key,node);
                context.setProperty("org.jcp.xml.dsig.secureValidation",true);
                var signature=XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(context);
                var refs=signature.getSignedInfo().getReferences();
                String target=((Element)node.getParentNode()).getAttribute("ID");
                check(refs.size()==1 && refs.get(0).getURI().equals("#"+target),"binding");
                check(signature.validate(context),"signature "+index);
            }
        }
        return root;
    }

    public static void main(String[] args) throws Exception {
        Path dir=Path.of(args[0]);
        Element first=verify(dir,0,4), second=verify(dir,1,5), upstream=verify(dir,2,6), downstream=verify(dir,3,5);
        String consumer="https://consumer.test/entity", source="https://upstream.test/entity";
        check(one(first,P,"Scoping").getAttribute("ProxyCount").equals("2"),"request count");
        check(one(second,P,"Scoping").getAttribute("ProxyCount").equals("1"),"forward count");
        check(one(second,P,"RequesterID").getTextContent().equals(consumer),"requester");
        for (Element req:new Element[]{first,second}) {
            var entry=one(req,P,"IDPEntry");
            check(entry.getAttribute("ProviderID").equals(source) && entry.getAttribute("Loc").equals("../login-hint"),"provider");
            check(one(req,P,"GetComplete").getTextContent().equals("../complete-idps.xml"),"list");
            check(req.getAttribute("ForceAuthn").equals("true") && req.getAttribute("IsPassive").equals("true"),"flags");
            check(one(req,A,"AuthnContextClassRef").getTextContent().equals("urn:test:password"),"class");
        }
        check(!first.getAttribute("ID").equals(second.getAttribute("ID")),"different request ids");
        check(second.getAttribute("ID").equals(upstream.getAttribute("InResponseTo")),"upstream correlation");
        check(first.getAttribute("ID").equals(downstream.getAttribute("InResponseTo")),"downstream correlation");
        check(one(downstream,A,"AuthenticatingAuthority").getTextContent().equals(source),"authority");
        var before=one(upstream,A,"ProxyRestriction");
        var after=one(downstream,A,"ProxyRestriction");
        check(before.getAttribute("Count").equals("1") && after.getAttribute("Count").equals("0"),"restriction");
        for(Element restriction:new Element[]{before,after})
            check(one(restriction,A,"Audience").getTextContent().equals(consumer),"audience");
        var expiry=Instant.parse(one(upstream,A,"Conditions").getAttribute("NotOnOrAfter"));
        check(!Instant.parse(one(downstream,A,"Conditions").getAttribute("NotOnOrAfter")).isAfter(expiry),"expiry");
    }
}
