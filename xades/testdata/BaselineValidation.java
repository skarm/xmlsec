import java.nio.file.*;
import java.util.*;
import java.io.ByteArrayInputStream;
import java.security.cert.*;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.*;

class BaselineValidation {
    static final String X = "http://uri.etsi.org/01903/v1.3.2#";
    static final String V = "http://uri.etsi.org/01903/v1.4.1#";
    static Document parse(Path file) throws Exception {
        var f = DocumentBuilderFactory.newNSInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var doc = f.newDocumentBuilder().parse(file.toFile());
        var all = doc.getElementsByTagName("*");
        for (int i=0;i<all.getLength();i++) {
            var e = (Element)all.item(i);
            if (e.hasAttribute("Id")) e.setIdAttribute("Id",true);
        }
        return doc;
    }
    static ByteArrayInputStream content(Element node,String name) {
        var item = node.getElementsByTagNameNS(X,name).item(0);
        return new ByteArrayInputStream(Base64.getDecoder().decode(item.getTextContent()));
    }
    static final String DS = "http://www.w3.org/2000/09/xmldsig#";
    static boolean refs(Document doc,String group,byte[]... values) throws Exception {
        var prop = (Element)doc.getElementsByTagNameNS(V,group).item(0);
        var list = (Element)prop.getElementsByTagNameNS(V,"CertRefs").item(0);
        var entries = list.getElementsByTagNameNS(X,"Cert");
        if (entries.getLength()!=values.length) return false;
        for (int i=0;i<values.length;i++) {
            var item = (Element)entries.item(i);
            if (item.hasAttribute("URI") || item.getElementsByTagNameNS(X,"IssuerSerialV2").getLength()!=0) return false;
            var digest = (Element)item.getElementsByTagNameNS(DS,"DigestMethod").item(0);
            if (!digest.getAttribute("Algorithm").equals("http://www.w3.org/2001/04/xmlenc#sha256")) return false;
            var sum = Base64.getDecoder().decode(item.getElementsByTagNameNS(DS,"DigestValue").item(0).getTextContent());
            if (!Arrays.equals(sum,java.security.MessageDigest.getInstance("SHA-256").digest(values[i]))) return false;
        }
        return true;
    }
    static void revocationReferences(Path dir,CertificateFactory factory) throws Exception {
        var doc=parse(dir.resolve("refs.xml"));
        doc.getDocumentElement().setIdAttribute("ID",true);
        var signer=factory.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve("refs.der"))));
        var context = new javax.xml.crypto.dsig.dom.DOMValidateContext(signer.getPublicKey(),doc.getElementsByTagNameNS(DS,"Signature").item(0));
        if (!javax.xml.crypto.dsig.XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(context).validate(context))
            throw new AssertionError("refs signature");
        for (String role:List.of("Complete","Attribute")) {
            var refs=(Element)doc.getElementsByTagNameNS(X,role+"RevocationRefs").item(0);
            var values=(Element)doc.getElementsByTagNameNS(X,(role.equals("Complete")?"":"Attribute")+"RevocationValues").item(0);
            if (!refs.getParentNode().isSameNode(values.getParentNode())) throw new AssertionError("refs placement");
            var issuer=(X509Certificate)factory.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve(role+".der"))));
            var crl=(X509CRL)factory.generateCRL(content(values,"EncapsulatedCRLValue"));
            crl.verify(issuer.getPublicKey());
            var ocsp=content(values,"EncapsulatedOCSPValue").readAllBytes();
            if (!Arrays.equals(ocsp,Files.readAllBytes(dir.resolve(role+".ocsp")))) throw new AssertionError("full response");
            var byName=refs.getElementsByTagNameNS(X,"ByName").item(0).getTextContent();
            var issued=refs.getElementsByTagNameNS(X,"ProducedAt").item(0).getTextContent();
            if (!new javax.security.auth.x500.X500Principal(byName).equals(issuer.getSubjectX500Principal()) || !issued.equals("2026-10-08T12:00:00Z"))
                throw new AssertionError("OCSP identifier");
            var h=java.security.MessageDigest.getInstance("SHA-256");
            for (String type:List.of("CRL","OCSP")) {
                var ref=(Element)refs.getElementsByTagNameNS(X,type+"Ref").item(0);
                var value=Base64.getDecoder().decode(ref.getElementsByTagNameNS(DS,"DigestValue").item(0).getTextContent());
                var der=type.equals("CRL")?crl.getEncoded():ocsp;
                if (!Arrays.equals(value,h.digest(der)) || Arrays.equals(value,h.digest(Arrays.copyOfRange(der,1,der.length))))
                    throw new AssertionError("DER binding");
            }
        }
    }
    static void paths(Path dir,CertificateFactory factory) throws Exception {
        var doc=parse(dir.resolve("paths.xml"));
        doc.getDocumentElement().setIdAttribute("ID",true);
        var certs=doc.getElementsByTagNameNS(X,"EncapsulatedX509Certificate");
        var signs=doc.getElementsByTagNameNS(DS,"Signature");
        if (certs.getLength()!=2 || signs.getLength()!=2) throw new AssertionError("path count");
        var anchors=new ArrayList<X509Certificate>();
        for (String who:List.of("parent","counter")) {
            int i=anchors.size();
            var ca=(X509Certificate)factory.generateCertificate(new ByteArrayInputStream(Base64.getDecoder().decode(certs.item(i).getTextContent())));
            if (!Arrays.equals(ca.getEncoded(),Files.readAllBytes(dir.resolve(who+"-ca.der")))) throw new AssertionError("wrong anchor");
            anchors.add(ca);
            var signer=(X509Certificate)factory.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve(who+".der"))));
            signer.verify(ca.getPublicKey());
            var context=new javax.xml.crypto.dsig.dom.DOMValidateContext(signer.getPublicKey(),signs.item(i));
            if (!javax.xml.crypto.dsig.XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(context).validate(context))
                throw new AssertionError("signature "+who);
        }
        var crls=doc.getElementsByTagNameNS(X,"EncapsulatedCRLValue");
        if (crls.getLength()!=2 || doc.getElementsByTagNameNS(X,"EncapsulatedOCSPValue").getLength()!=1)
            throw new AssertionError("status coverage");
        int deltas=0;
        for(int i=0;i<2;i++) {
            var crl=(X509CRL)factory.generateCRL(new ByteArrayInputStream(Base64.getDecoder().decode(crls.item(i).getTextContent())));
            crl.verify(anchors.get(0).getPublicKey());
            try {
                crl.verify(anchors.get(1).getPublicKey());
                throw new AssertionError("unrelated signer");
            } catch(java.security.SignatureException expected) {}
            if(crl.getExtensionValue("2.5.29.27")!=null) {
                if(!Arrays.equals(crl.getExtensionValue("2.5.29.27"),new byte[]{4,3,2,1,1})) throw new AssertionError("wrong base");
                deltas++;
            } else if(!Arrays.equals(crl.getExtensionValue("2.5.29.20"),new byte[]{4,3,2,1,1}))
                throw new AssertionError("wrong CRL number");
        }
        if(deltas!=1) throw new AssertionError("missing delta");
    }
    static boolean column(Document doc,int index) {
        if (doc.getElementsByTagNameNS(X,"SigningTime").getLength()!=1
            || doc.getElementsByTagNameNS(X,"SigningCertificateV2").getLength()!=1) return false;
        if (index>0 && doc.getElementsByTagNameNS(X,"SignatureTimeStamp").getLength()==0) return false;
        if (index>=2) {
            for (String prop:List.of("CompleteRevocationRefs","CompleteCertificateRefsV2","AttributeCertificateRefsV2",
                "AttributeRevocationRefs","SigAndRefsTimeStampV2","RefsOnlyTimeStampV2"))
                if (doc.getElementsByTagNameNS(prop.endsWith("V2")?V:X,prop).getLength()!=0) return false;
            if (doc.getElementsByTagNameNS(X,"EncapsulatedCRLValue").getLength()==0
                || doc.getElementsByTagNameNS(X,"EncapsulatedX509Certificate").getLength()==0) return false;
        }
        return index<3 || doc.getElementsByTagNameNS(V,"ArchiveTimeStamp").getLength()>0;
    }
    static void levels(Path dir,CertificateFactory factory) throws Exception {
        var cert=factory.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve("levels.der"))));
        for (int i=0;i<4;i++) {
            var doc=parse(dir.resolve("level"+i+".xml"));
            doc.getDocumentElement().setIdAttribute("ID",true);
            var context=new javax.xml.crypto.dsig.dom.DOMValidateContext(cert.getPublicKey(),doc.getElementsByTagNameNS(DS,"Signature").item(0));
            if (!javax.xml.crypto.dsig.XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(context).validate(context))
                throw new AssertionError("level signature "+i);
            for (int j=0;j<4;j++) if (column(doc,j)!=(j<=i)) throw new AssertionError("level "+i+" checked as "+j);
            if (i>=2) {
                var parent=doc.getElementsByTagNameNS(X,"UnsignedSignatureProperties").item(0);
                for (String prop:List.of("CompleteRevocationRefs","CompleteCertificateRefsV2","AttributeCertificateRefsV2",
                    "AttributeRevocationRefs","SigAndRefsTimeStampV2","RefsOnlyTimeStampV2")) {
                    var node=parent.appendChild(doc.createElementNS(prop.endsWith("V2")?V:X,prop));
                    if (column(doc,i)) throw new AssertionError(prop);
                    parent.removeChild(node);
                }
            }
        }
    }
    static void legacy(Path dir,CertificateFactory factory) throws Exception {
        var signer=(X509Certificate)factory.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve("legacy.der"))));
        var root=(X509Certificate)factory.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve("legacy-root.der"))));
        signer.verify(root.getPublicKey());
        String signature=null;
        for (String phase:List.of("before","after")) {
            var doc=parse(dir.resolve("legacy-"+phase+".xml"));
            doc.getDocumentElement().setIdAttribute("ID",true);
            var sig=doc.getElementsByTagNameNS(DS,"Signature").item(0);
            var ctx=new javax.xml.crypto.dsig.dom.DOMValidateContext(signer.getPublicKey(),sig);
            var xml=javax.xml.crypto.dsig.XMLSignatureFactory.getInstance("DOM");
            if (!xml.unmarshalXMLSignature(ctx).validate(ctx)) throw new AssertionError("legacy signature");
            var value=doc.getElementsByTagNameNS(DS,"SignatureValue").item(0).getTextContent();
            if (signature!=null && !signature.equals(value)) throw new AssertionError("changed legacy value");
            signature=value;
            var old=(Element)doc.getElementsByTagNameNS(X,"SigningCertificate").item(0);
            if (old==null || doc.getElementsByTagNameNS(X,"SigningCertificateV2").getLength()!=0) throw new AssertionError("version");
            var hash=Base64.getDecoder().decode(old.getElementsByTagNameNS(DS,"DigestValue").item(0).getTextContent());
            var serial=old.getElementsByTagNameNS(DS,"X509SerialNumber").item(0);
            var issuer=old.getElementsByTagNameNS(DS,"X509IssuerName").item(0).getTextContent();
            if (!java.security.MessageDigest.isEqual(hash,java.security.MessageDigest.getInstance("SHA-256").digest(signer.getEncoded()))
                || !serial.getTextContent().equals(signer.getSerialNumber().toString())
                || !new javax.security.auth.x500.X500Principal(issuer).equals(signer.getIssuerX500Principal()))
                throw new AssertionError("legacy binding");
            var data=doc.getElementsByTagNameNS(V,"AnyValidationData");
            if (data.getLength()!=(phase.equals("before")?0:1)) throw new AssertionError("current property");
            if (phase.equals("after")) {
                var crl=(X509CRL)factory.generateCRL(content((Element)data.item(0),"EncapsulatedCRLValue"));
                crl.verify(root.getPublicKey());
            }
            serial.setTextContent("88");
            ctx=new javax.xml.crypto.dsig.dom.DOMValidateContext(signer.getPublicKey(),sig);
            if (xml.unmarshalXMLSignature(ctx).validate(ctx)) throw new AssertionError("legacy substitution");
        }
    }
    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        var factory = CertificateFactory.getInstance("X.509");
        paths(dir,factory);
        levels(dir,factory);
        legacy(dir,factory);
        revocationReferences(dir,factory);
        var issuer = factory.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve("root.der"))));
        var subject = factory.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve("signer.der"))));
        for (String file:List.of("signer.xml","supplement.xml")) {
            var doc = parse(dir.resolve(file));
            doc.getDocumentElement().setIdAttribute("ID",true);
            var ctx = new javax.xml.crypto.dsig.dom.DOMValidateContext(subject.getPublicKey(),doc.getElementsByTagNameNS(DS,"Signature").item(0));
            if (!javax.xml.crypto.dsig.XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx).validate(ctx))
                throw new AssertionError("signer material signature");
            String expected = file.equals("signer.xml")?"UnsignedSignatureProperties":"AnyValidationData";
            for (String prop:List.of("CertificateValues","RevocationValues")) {
                var nodes = doc.getElementsByTagNameNS(X,prop);
                if (nodes.getLength()!=1 || !expected.equals(nodes.item(0).getParentNode().getLocalName()))
                    throw new AssertionError("misplaced "+prop);
            }
            if (doc.getElementsByTagNameNS(DS,"X509CRL").getLength()!=0
                || doc.getElementsByTagNameNS(X,"EncapsulatedCRLValue").getLength()!=1
                || doc.getElementsByTagNameNS(X,"EncapsulatedX509Certificate").getLength()!=1
                || doc.getElementsByTagNameNS(DS,"X509Certificate").getLength()!=1)
                throw new AssertionError("unexpected certificate or status");
            var caCert = factory.generateCertificate(content(doc.getDocumentElement(),"EncapsulatedX509Certificate"));
            if (!caCert.equals(issuer) || caCert.equals(subject)) throw new AssertionError("signer chain");
            subject.verify(caCert.getPublicKey());
            var crl = (X509CRL)factory.generateCRL(content(doc.getDocumentElement(),"EncapsulatedCRLValue"));
            crl.verify(caCert.getPublicKey());
            if (crl.isRevoked(subject)) throw new AssertionError("revoked signer");
            try {
                crl.verify(subject.getPublicKey());
                throw new AssertionError("wrong status key");
            } catch (java.security.SignatureException expectedFailure) {}
        }
        var signed = parse(dir.resolve("assertion.xml"));
        signed.getDocumentElement().setIdAttribute("ID",true);
        var signer = factory.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve("leaf.der"))));
        var context = new javax.xml.crypto.dsig.dom.DOMValidateContext(signer.getPublicKey(),signed.getElementsByTagNameNS(DS,"Signature").item(0));
        if (!javax.xml.crypto.dsig.XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(context).validate(context))
            throw new AssertionError("outer signature");
        var authority = (Element)signed.getElementsByTagNameNS(X,"AttrAuthoritiesCertValues").item(0);
        var status = (Element)signed.getElementsByTagNameNS(X,"AttributeRevocationValues").item(0);
        if (!status.getParentNode().isSameNode(authority.getParentNode())
            || !status.getParentNode().getLocalName().equals("UnsignedSignatureProperties")) throw new AssertionError("role placement");
        var aa = factory.generateCertificate(content(authority,"EncapsulatedX509Certificate"));
        var anchor = factory.generateCertificate(new ByteArrayInputStream(Files.readAllBytes(dir.resolve("authority.der"))));
        var certs = authority.getElementsByTagNameNS(X,"EncapsulatedX509Certificate");
        if (certs.getLength()!=2 || !Arrays.equals(anchor.getEncoded(),Base64.getDecoder().decode(certs.item(1).getTextContent())))
            throw new AssertionError("authority path");
        aa.verify(anchor.getPublicKey());
        if (signed.getElementsByTagNameNS(X,"IssuerSerialV2").getLength()!=0) throw new AssertionError("issuer serial");
        var path = signed.getElementsByTagNameNS(DS,"X509Certificate");
        var ca = new ArrayList<X509Certificate>();
        for (int i=0;i<path.getLength();i++) {
            var der = Base64.getDecoder().decode(path.item(i).getTextContent());
            if (!Arrays.equals(der,signer.getEncoded())) ca.add((X509Certificate)factory.generateCertificate(new ByteArrayInputStream(der)));
        }
        signer.verify(ca.get(0).getPublicKey());
        ca.get(0).verify(ca.get(1).getPublicKey());
        if (!refs(signed,"CompleteCertificateRefsV2",ca.get(0).getEncoded(),ca.get(1).getEncoded())
            || !refs(signed,"AttributeCertificateRefsV2",aa.getEncoded(),anchor.getEncoded())
            || refs(signed,"CompleteCertificateRefsV2",signer.getEncoded(),ca.get(1).getEncoded())
            || refs(signed,"AttributeCertificateRefsV2",aa.getEncoded(),ca.get(1).getEncoded()))
            throw new AssertionError("certificate reference sets");
        var list = (X509CRL)factory.generateCRL(content(status,"EncapsulatedCRLValue"));
        list.verify(anchor.getPublicKey());
        if (list.isRevoked(aa)) throw new AssertionError("revoked authority");
        var assertion = signed.getElementsByTagNameNS(X,"SignedAssertion").item(0);
        var encoded = Base64.getDecoder().decode(assertion.getTextContent());
        var verifier = java.security.Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(aa.getPublicKey());
        verifier.update(Files.readAllBytes(dir.resolve("leaf.der")));
        if (!verifier.verify(encoded)) throw new AssertionError("assertion");
        verifier.update(Files.readAllBytes(dir.resolve("tsa.der")));
        if (verifier.verify(encoded)) throw new AssertionError("wrong subject");
        var external = parse(dir.resolve("adjacent.xml"));
        var cases = Map.of("any","","signed","data","adjacent","sig","conflict","sig","ignored","","external","sig");
        for (var test:cases.entrySet()) {
            var doc = parse(dir.resolve(test.getKey()+".xml"));
            boolean any = test.getKey().equals("any");
            var prop = (Element)doc.getElementsByTagNameNS(V,any?"AnyValidationData":"TimeStampValidationData").item(0);
            if (any && prop.hasAttribute("URI")) throw new AssertionError("forbidden URI");
            if (!prop.getParentNode().getLocalName().equals("UnsignedSignatureProperties")) throw new AssertionError("placement");
            var previous = prop.getPreviousSibling();
            Element target = null;
            if (previous instanceof Element && previous.getLocalName().equals("SignatureTimeStamp")) target = (Element)previous;
            else if (prop.hasAttribute("URI")) {
                var parts = prop.getAttribute("URI").split("#");
                var resource = Map.of("",doc,"adjacent.xml",external).get(parts[0]);
                target = resource.getElementById(parts[1]);
            }
            if (!test.getValue().equals(target==null?"":target.getAttribute("Id"))) throw new AssertionError(test.getKey());
            var cert = factory.generateCertificate(content(prop,"EncapsulatedX509Certificate"));
            if (!Arrays.equals(cert.getEncoded(),Files.readAllBytes(dir.resolve("tsa.der")))) throw new AssertionError("certificate");
            cert.verify(issuer.getPublicKey());
            var crl = (X509CRL)factory.generateCRL(content(prop,"EncapsulatedCRLValue"));
            crl.verify(issuer.getPublicKey());
            try {
                crl.verify(cert.getPublicKey());
                throw new AssertionError("wrong CRL issuer");
            } catch (java.security.SignatureException expected) {}
        }
    }
}
