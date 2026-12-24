import java.io.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.time.Instant;
import java.util.Base64;
import java.util.zip.*;
import javax.xml.XMLConstants;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.transform.*;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.w3c.dom.*;

final class SessionControls {
    static final String P="urn:oasis:names:tc:SAML:2.0:protocol", A="urn:oasis:names:tc:SAML:2.0:assertion";
    static final String MD="urn:oasis:names:tc:SAML:2.0:metadata", SOAP="http://schemas.xmlsoap.org/soap/envelope/";
    static final String SP="https://sp.test/entity", IDP="https://idp.test/entity";
    static final String RELAY="a +&=state";
    static void check(boolean ok,String message) {
        if (!ok) throw new AssertionError(message);
    }
    static String encode(String s) { return URLEncoder.encode(s,StandardCharsets.UTF_8); }
    static String decode(String s) { return URLDecoder.decode(s,StandardCharsets.UTF_8); }
    static Element one(Element root,String ns,String local) {
        var list=root.getElementsByTagNameNS(ns,local);
        check(list.getLength()==1,local);
        return (Element) list.item(0);
    }
    static String redirect(String[] args,byte[] input) throws Exception {
        var buffer=new ByteArrayOutputStream();
        var raw=new Deflater(6,true);
        try (var out=new DeflaterOutputStream(buffer,raw)) {
            out.write(input);
        } finally { raw.end(); }
        String signed="SAMLRequest="+encode(Base64.getEncoder().encodeToString(buffer.toByteArray()))
            +"&RelayState="+encode(RELAY)+"&SigAlg="+encode(args[6]);
        var signature=Signature.getInstance("SHA256withRSA");
        signature.initSign((PrivateKey)DetachedOracle.key(Path.of(args[5]),true));
        signature.update(signed.getBytes(StandardCharsets.US_ASCII));
        return signed+"&Signature="+encode(Base64.getEncoder().encodeToString(signature.sign()));
    }
    static Element redirectResult(HttpResponse<byte[]> response, String[] args) throws Exception {
        check(response.statusCode()==302,"redirect "+response.statusCode());
        URI location=URI.create(response.headers().firstValue("location").orElseThrow());
        check(location.toString().startsWith(args[4]+"/return?"),"return endpoint");
        String query=location.getRawQuery();
        String[] parts=query.split("&");
        check(parts.length==4 && parts[0].startsWith("SAMLResponse=")
            && decode(parts[1]).equals("RelayState="+RELAY)
            && decode(parts[2]).equals("SigAlg="+args[6]) && parts[3].startsWith("Signature="),"signed fields");
        var signature=Signature.getInstance("SHA256withRSA");
        signature.initVerify((PublicKey)DetachedOracle.key(Path.of(args[7]),false));
        signature.update(query.substring(0,query.lastIndexOf('&')).getBytes(StandardCharsets.US_ASCII));
        check(signature.verify(Base64.getDecoder().decode(decode(parts[3].substring(10)))),"redirect signature");
        byte[] raw=Base64.getDecoder().decode(decode(parts[0].substring(13)));
        var inflater=new Inflater(true);
        try (var stream=new InflaterInputStream(new ByteArrayInputStream(raw),inflater)) {
            byte[] data=stream.readNBytes(65537);
            check(data.length<=65536,"message bound");
            return DetachedOracle.builder().parse(new ByteArrayInputStream(data)).getDocumentElement();
        } finally { inflater.end(); }
    }
    static Element soapResult(HttpResponse<byte[]> response, String[] args) throws Exception {
        check(response.statusCode()==200,"SOAP "+response.statusCode());
        var root=DetachedOracle.builder().parse(new ByteArrayInputStream(response.body())).getDocumentElement();
        CoreOracle.ids(root);
        var body=one(root,SOAP,"Body");
        var sig=one(body,CoreOracle.DS,"Signature");
        var target=(Element)sig.getParentNode();
        var ctx=new DOMValidateContext(DetachedOracle.key(Path.of(args[7]),false),sig);
        var factory=XMLSignatureFactory.getInstance("DOM");
        ctx.setURIDereferencer(CoreOracle.resolver(factory));
        var parsed=factory.unmarshalXMLSignature(ctx);
        var refs=parsed.getSignedInfo().getReferences();
        check(target.getParentNode().isSameNode(body)&&parsed.validate(ctx)&&refs.size()==1
            &&refs.get(0).getURI().equals("#"+target.getAttribute("ID")),"SOAP signature");
        return target;
    }
    static void exchange(HttpClient client,String[] args,String operation) throws Exception {
        boolean terminate=operation.equals("terminate");
        boolean change=!operation.equals("logout");
        var md=DetachedOracle.builder().parse(Path.of(args[0]).toFile()).getDocumentElement();
        var endpoint=one(md,MD,change?"ManageNameIDService":"SingleLogoutService");
        check(md.getAttribute("entityID").equals(args[8]) && endpoint.getAttribute("Binding").equals(args[2]),"metadata");
        String target=endpoint.getAttribute("Location");
        String kind=change?"ManageNameID":"Logout",id="_"+operation;
        boolean soap=args[2].endsWith(":SOAP");
        String primary=terminate?"bob":!change&&args[4].equals(IDP)?"new":"alice";
        String alias=terminate?"bob-alias":!change&&args[4].equals(SP)?"new":"old";
        String expiry=change?"":" Reason=\"../user-logout\" NotOnOrAfter=\""+Instant.parse(args[3]).plusSeconds(60)+"\"";
        String xml="<p:"+kind+"Request xmlns:p=\""+P+"\" xmlns:a=\""+A+"\" Version=\"2.0\" ID=\""+id
            +"\" Destination=\""+target+"\" IssueInstant=\""+args[3]+"\""+expiry+"><a:Issuer>"+args[4]+"</a:Issuer>"
            +"<a:NameID Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent\" NameQualifier=\""+IDP
            +"\" SPNameQualifier=\""+SP+"\" SPProvidedID=\""+alias+"\">"+primary+"</a:NameID>"
            +(terminate?"<p:Terminate/>":change?"<p:NewID>new</p:NewID>":"<p:SessionIndex>index</p:SessionIndex>")+"</p:"+kind+"Request>";
        HttpRequest req;
        if (soap) {
            var envelope="<env:Envelope xmlns:env=\""+SOAP+"\"><env:Body>"+xml+"</env:Body></env:Envelope>";
            var doc=DetachedOracle.builder().parse(new ByteArrayInputStream(envelope.getBytes(StandardCharsets.UTF_8)));
            CoreOracle.ids(doc.getDocumentElement());
            CoreOracle.signSAMLTarget(XMLSignatureFactory.getInstance("DOM"),DetachedOracle.key(Path.of(args[5]),true),
                one(doc.getDocumentElement(),P,kind+"Request"),args[6]);
            var transformer=TransformerFactory.newInstance();
            transformer.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD,"");
            transformer.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET,"");
            var out=new ByteArrayOutputStream();
            transformer.newTransformer().transform(new DOMSource(doc),new StreamResult(out));
            req=HttpRequest.newBuilder(URI.create(target)).header("Content-Type","text/xml")
                .header("SOAPAction","\"http://www.oasis-open.org/committees/security\"")
                .POST(HttpRequest.BodyPublishers.ofByteArray(out.toByteArray())).build();
        } else {
            req=HttpRequest.newBuilder(URI.create(target+"?"+redirect(args,xml.getBytes(StandardCharsets.UTF_8)))).GET().build();
        }
        var result=client.send(req,HttpResponse.BodyHandlers.ofByteArray());
        var reply=soap?soapResult(result,args):redirectResult(result,args);
        boolean partial=!change && args[8].equals(IDP);
        var codes=one(reply,P,"Status").getElementsByTagNameNS(P,"StatusCode");
        check(codes.getLength()==(partial?2:1),"status depth");
        var top=(Element)codes.item(0);
        if(partial) check(one(top,P,"StatusCode").getAttribute("Value").equals("urn:oasis:names:tc:SAML:2.0:status:PartialLogout"),"partial logout");
        check(P.equals(reply.getNamespaceURI())&&reply.getLocalName().equals(kind+"Response")
            &&reply.getAttribute("InResponseTo").equals(id)&&reply.getAttribute("Destination").equals(args[4]+"/return")
            &&one(reply,A,"Issuer").getTextContent().equals(args[8])
            &&top.getAttribute("Value").equals("urn:oasis:names:tc:SAML:2.0:status:Success"),"reply");
        check(client.send(req,HttpResponse.BodyHandlers.discarding()).statusCode()==400,"replay");
    }
    public static void main(String[] args) throws Exception {
        try(var client=AssertionURIOracle.client(args[1])){
            exchange(client,args,"terminate");
            exchange(client,args,"change");
            exchange(client,args,"logout");
        }
    }
}
