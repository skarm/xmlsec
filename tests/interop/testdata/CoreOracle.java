// Independent SAME-DOCUMENT XMLDSig oracle, public JSR 105 API only.
// Reuses the hardened XML parser/PEM loader from DetachedOracle. It never falls
// back to external URI fetching; this helper is TEST tooling, not library code.
import java.nio.file.*;
import java.security.*;
import java.util.*;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.XMLConstants;
import javax.xml.crypto.*;
import javax.xml.crypto.dom.*;
import javax.xml.crypto.dsig.*;
import javax.xml.crypto.dsig.dom.*;
import javax.xml.crypto.dsig.spec.*;
import javax.xml.transform.*;
import javax.xml.transform.dom.*;
import javax.xml.transform.stream.*;
import org.w3c.dom.*;

public class CoreOracle {
    static final String DS=XMLSignature.XMLNS;
    static final String EXC="http://www.w3.org/2001/10/xml-exc-c14n#";
    static final String C11="http://www.w3.org/2006/12/xml-c14n11";
    static final String SHA256="http://www.w3.org/2001/04/xmlenc#sha256";
    static final Set<String> ID_ELEMENTS=Set.of("Signature","SignedInfo","SignatureValue","Reference","KeyInfo","Object","Manifest","SignatureProperties","SignatureProperty");
    static void ids(Element e) {
        if(e.hasAttribute("ID"))e.setIdAttribute("ID",true);
        if(DS.equals(e.getNamespaceURI())&&ID_ELEMENTS.contains(e.getLocalName())&&e.hasAttribute("Id"))e.setIdAttribute("Id",true);
        for(Node n=e.getFirstChild();n!=null;n=n.getNextSibling())if(n instanceof Element)ids((Element)n);
    }
    static URIDereferencer resolver(XMLSignatureFactory f) {
        return (r,c)->{
            String uri=r.getURI();
            if(uri==null||(!uri.isEmpty()&&!uri.startsWith("#")))throw new URIReferenceException("external URI forbidden");
            return f.getURIDereferencer().dereference(r,c);
        };
    }
    static Element item(Document d,String id,String text) {
        Element e=d.createElement("item");e.setAttribute("ID",id);e.appendChild(d.createTextNode(text));
        e.appendChild(d.createComment("comment"));return e;
    }
    static Reference ref(XMLSignatureFactory f,String uri,List<String> algorithms,boolean bad) throws Exception{
        List<Transform> ts=new ArrayList<>();
        for(String a:algorithms)ts.add(f.newTransform(a,(TransformParameterSpec)null));
        DigestMethod dm=f.newDigestMethod(SHA256,null);
        return bad?f.newReference(uri,dm,ts,null,null,new byte[32]):f.newReference(uri,dm,ts,null,null);
    }
    static void signSAMLTarget(XMLSignatureFactory factory, Key signer, Element target, String method) throws Exception {
        signSAMLTarget(factory,signer,target,method,EXC);
    }
    static void signSAMLTarget(XMLSignatureFactory factory, Key signer, Element target, String method, String canonicalization) throws Exception {
        Element issuer = (Element) target.getFirstChild();
        if (!"Issuer".equals(issuer.getLocalName())) {
            throw new IllegalArgumentException("expected SAML Issuer before Signature");
        }
        Reference reference = ref(factory, "#" + target.getAttribute("ID"), List.of(Transform.ENVELOPED, canonicalization), false);
        SignedInfo info = factory.newSignedInfo(factory.newCanonicalizationMethod(canonicalization, (C14NMethodParameterSpec) null),
                factory.newSignatureMethod(method, null), List.of(reference));
        DOMSignContext context = new DOMSignContext(signer, target, issuer.getNextSibling());
        context.setDefaultNamespacePrefix("ds");
        context.setProperty("org.jcp.xml.dsig.secureValidation", Boolean.TRUE);
        context.setURIDereferencer(resolver(factory));
        factory.newXMLSignature(info, null).sign(context);
    }

    static void signSAML(XMLSignatureFactory factory, String[] args) throws Exception {
        Document document = DetachedOracle.builder().parse(Path.of(args[2]).toFile());
        Element root = document.getDocumentElement();
        ids(root);
        Key signer = DetachedOracle.key(Path.of(args[1]), true);
        NodeList assertions = root.getElementsByTagNameNS("urn:oasis:names:tc:SAML:2.0:assertion", "Assertion");
        if (args[0].equals("sign-saml-envelope")) {
            if (assertions.getLength() != 0) throw new IllegalArgumentException("unexpected assertion");
        } else if (args[0].equals("sign-saml-set")) {
            if (assertions.getLength() != 2) throw new IllegalArgumentException("expected pair");
            for (int i=0;i<2;i++) signSAMLTarget(factory,signer,(Element)assertions.item(i),args[4]);
        } else if (assertions.getLength() != 1) {
            throw new IllegalArgumentException("expected one SAML assertion");
        }
        String canonicalization = args[0].equals("sign-saml-inclusive") ? CanonicalizationMethod.INCLUSIVE : EXC;
        if (assertions.getLength() == 1) signSAMLTarget(factory, signer, (Element) assertions.item(0), args[4], canonicalization);
        signSAMLTarget(factory, signer, root, args[4], canonicalization);

        TransformerFactory transformers = TransformerFactory.newInstance();
        transformers.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        transformers.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
        Transformer transformer = transformers.newTransformer();
        transformer.setOutputProperty(OutputKeys.INDENT, "no");
        transformer.transform(new DOMSource(document), new StreamResult(Path.of(args[3]).toFile()));
    }

    static void legacyFixture(XMLSignatureFactory f,String method,Path publicFile,Path output,Path saml) throws Exception {
        // Dedicated compatibility fixture mode. Ordinary oracle modes retain
        // JSR 105 secure validation. No legacy private key is written to disk.
        String sha1=DS+"sha1";
        Key signingKey; PublicKey publicKey=null;
        if(method.equals(DS+"hmac-sha1")){
            byte[] secret=new byte[80];Arrays.fill(secret,(byte)0xaa);
            signingKey=new SecretKeySpec(secret,"HmacSHA1");
        }else{
            String algorithm=method.equals(DS+"dsa-sha1")?"DSA":method.equals(DS+"rsa-sha1")?"RSA":null;
            if(algorithm==null)throw new IllegalArgumentException("legacy method");
            KeyPairGenerator generator=KeyPairGenerator.getInstance(algorithm);generator.initialize(algorithm.equals("DSA")?1024:2048);
            KeyPair pair=generator.generateKeyPair();signingKey=pair.getPrivate();publicKey=pair.getPublic();
            Files.writeString(publicFile,"-----BEGIN PUBLIC KEY-----\n"+Base64.getMimeEncoder(64,new byte[]{10}).encodeToString(publicKey.getEncoded())+"\n-----END PUBLIC KEY-----\n");
        }
        Document d;
        Element root;
        if(saml==null){
            d=DetachedOracle.builder().newDocument();root=d.createElement("root");root.setAttribute("ID","root");d.appendChild(root);
            root.appendChild(item(d,"data","legacy fixture"));
        }else{
            d=DetachedOracle.builder().parse(saml.toFile());root=d.getDocumentElement();
        }
        ids(root);
        DigestMethod digest=f.newDigestMethod(sha1,null);
        List<Reference> refs=List.of(
            f.newReference("#"+root.getAttribute("ID"),digest,List.of(f.newTransform(Transform.ENVELOPED,(TransformParameterSpec)null),f.newTransform(EXC,(TransformParameterSpec)null)),null,null),
            f.newReference("#data",digest,List.of(f.newTransform(EXC,(TransformParameterSpec)null)),null,null));
        if(saml!=null)refs=List.of(refs.get(0));
        SignedInfo si=f.newSignedInfo(f.newCanonicalizationMethod(EXC,(C14NMethodParameterSpec)null),f.newSignatureMethod(method,null),refs);
        javax.xml.crypto.dsig.keyinfo.KeyInfo ki=publicKey==null?null:f.getKeyInfoFactory().newKeyInfo(List.of(f.getKeyInfoFactory().newKeyValue(publicKey)));
        DOMSignContext ctx=new DOMSignContext(signingKey,root);
        if(saml!=null)ctx.setNextSibling(root.getFirstChild().getNextSibling());
        ctx.setDefaultNamespacePrefix("ds");ctx.setProperty("org.jcp.xml.dsig.secureValidation",Boolean.FALSE);ctx.setURIDereferencer(resolver(f));
        f.newXMLSignature(si,ki).sign(ctx);
        DOMValidateContext check=new DOMValidateContext(publicKey==null?signingKey:publicKey,d.getElementsByTagNameNS(DS,"Signature").item(0));
        check.setProperty("org.jcp.xml.dsig.secureValidation",Boolean.FALSE);check.setURIDereferencer(resolver(f));
        if(!f.unmarshalXMLSignature(check).validate(check))throw new GeneralSecurityException("legacy fixture self verification");
        TransformerFactory tf=TransformerFactory.newInstance();tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,"");tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET,"");
        Transformer t=tf.newTransformer();t.setOutputProperty(OutputKeys.INDENT,"no");t.transform(new DOMSource(d),new StreamResult(output.toFile()));
        System.out.println("legacy fixture signed and independently verified");
    }
    public static void main(String[] args) throws Exception {
        XMLSignatureFactory f=XMLSignatureFactory.getInstance("DOM");
        String mode=args[0];
        if(mode.equals("legacy-fixture")){
            legacyFixture(f,args[1],Path.of(args[2]),Path.of(args[3]),args.length==5?Path.of(args[4]):null);return;
        }
        if (mode.equals("sign-saml-inclusive") || mode.equals("sign-saml") || mode.equals("sign-saml-envelope") || mode.equals("sign-saml-set")) {
            signSAML(f, args);
            return;
        }
        if(mode.equals("verify")||mode.equals("verify-legacy")||mode.equals("verify-legacy-hmac")){
            // verify public.pem input.xml signature-index
            Document d=DetachedOracle.builder().parse(Path.of(args[2]).toFile());ids(d.getDocumentElement());
            NodeList signatures=d.getElementsByTagNameNS(DS,"Signature");int index=Integer.parseInt(args[3]);
            if(index<0||index>=signatures.getLength())throw new IllegalArgumentException("index");
            Key key;
            if(mode.equals("verify-legacy-hmac")){
                byte[] secret=new byte[80];Arrays.fill(secret,(byte)0xaa);key=new SecretKeySpec(secret,"HmacSHA1");
            }else key=DetachedOracle.key(Path.of(args[1]),false);
            DOMValidateContext ctx=new DOMValidateContext(key,signatures.item(index));
            ctx.setProperty("org.jcp.xml.dsig.secureValidation",mode.equals("verify"));ctx.setURIDereferencer(resolver(f));
            XMLSignature s=f.unmarshalXMLSignature(ctx);
            boolean sv=s.getSignatureValue().validate(ctx);
            List<Boolean> refs=new ArrayList<>();for(Reference r:s.getSignedInfo().getReferences())refs.add(r.validate(ctx));
            System.out.println("{\"signature_value\":"+sv+",\"references\":"+refs+",\"core\":"+s.validate(ctx)+"}");return;
        }
        // sign[-bad-second] private.pem output.xml CM SIGMETHOD form
        boolean bad=mode.equals("sign-bad-second");
        if(!mode.equals("sign")&&!bad)throw new IllegalArgumentException("mode");
        String cm=args[3],method=args[4],form=args[5];
        Document d=DetachedOracle.builder().newDocument();
        Element root=null;
        if(!form.equals("enveloping")){
            root=d.createElement("root");root.setAttribute("ID","root");root.setAttributeNS(XMLConstants.XMLNS_ATTRIBUTE_NS_URI,"xmlns:z","urn:unused");d.appendChild(root);
            root.appendChild(item(d,"data","one"));root.appendChild(item(d,"other","two"));ids(root);
        }
        int count=form.equals("multi")?2:1;
        for(int index=0;index<count;index++){
            List<Reference> refs=new ArrayList<>();List<XMLObject> objects=new ArrayList<>();
            if(form.equals("enveloping")){
                Element payload=d.createElementNS("urn:payload","p:item");payload.setAttributeNS(XMLConstants.XMLNS_ATTRIBUTE_NS_URI,"xmlns:p","urn:payload");payload.appendChild(d.createTextNode("one"));payload.appendChild(d.createComment("comment"));
                objects.add(f.newXMLObject(List.of(new DOMStructure(payload)),"data","text/xml",null));
                objects.add(f.newXMLObject(List.of(new DOMStructure(d.createTextNode("aGVsbG8="))),"bin",null,null));
                refs.add(ref(f,"#data",List.of(cm),false));refs.add(ref(f,"#bin",List.of(Transform.BASE64),bad));refs.add(ref(f,"#data",List.of(EXC),false));
            }else if(form.equals("whole")){
                refs.add(ref(f,"",List.of(Transform.ENVELOPED,cm),false));refs.add(ref(f,"#root",List.of(Transform.ENVELOPED,EXC),bad));
            }else if(form.equals("xpointer")){
                refs.add(ref(f,"#xpointer(id('data'))",List.of(EXC+"WithComments"),false));refs.add(ref(f,"#data",List.of(EXC+"WithComments"),bad));
            }else if(form.equals("sibling")||form.equals("multi")){
                refs.add(ref(f,"#data",List.of(cm),false));refs.add(ref(f,"#other",List.of(C11),bad));
            }else throw new IllegalArgumentException("form");
            SignedInfo si=f.newSignedInfo(f.newCanonicalizationMethod(cm,(C14NMethodParameterSpec)null),f.newSignatureMethod(method,null),refs);
            DOMSignContext ctx=new DOMSignContext(DetachedOracle.key(Path.of(args[1]),true),root==null?d:root);
            ctx.setDefaultNamespacePrefix("ds");ctx.setProperty("org.jcp.xml.dsig.secureValidation",Boolean.TRUE);ctx.setURIDereferencer(resolver(f));
            f.newXMLSignature(si,null,objects,"s"+index,null).sign(ctx);
        }
        TransformerFactory tf=TransformerFactory.newInstance();tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,"");tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET,"");
        Transformer t=tf.newTransformer();t.setOutputProperty(OutputKeys.INDENT,"no");t.transform(new DOMSource(d),new StreamResult(Path.of(args[2]).toFile()));
        System.out.println("signed");
    }
}
