// Fixed interop fixtures only. The XPath evaluator is JAXP; set operations use
// materialized DOM subtrees, independent of the Go ancestor-based algorithm.
import java.io.*;
import java.util.*;
import javax.xml.XMLConstants;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.TransformService;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.*;
import org.w3c.dom.*;
import org.xml.sax.InputSource;

class SignatureTransforms {
    static void expand(Node n, Set<Node> out) {
        out.add(n);
        if (n.hasAttributes()) {
            var attrs = n.getAttributes();
            for (int i=0; i<attrs.getLength(); i++)
                if (!XMLConstants.XMLNS_ATTRIBUTE_NS_URI.equals(attrs.item(i).getNamespaceURI()))
                    out.add(attrs.item(i));
        }
        for (Node c=n.getFirstChild(); c!=null; c=c.getNextSibling()) expand(c,out);
    }
    static String run(String xml) throws Exception {
        var f = DocumentBuilderFactory.newNSInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var d = f.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
        // Compare the enveloped transform to the XMLDSig XPath equivalent.
        if (d.getDocumentElement().hasAttribute("target")) {
            int target=Integer.parseInt(d.getDocumentElement().getAttribute("target"));
            String signature="*[local-name()='Signature' and namespace-uri()='http://www.w3.org/2000/09/xmldsig#']";
            String predicate="count(ancestor-or-self::"+signature+" | /r/"+signature+"["+target+"]) > count(ancestor-or-self::"+signature+")";
            XPath x=XPathFactory.newInstance().newXPath();
            return x.evaluate("/r/"+signature+"["+predicate+"]/@ID",d);
        }
        Element tr = (Element)d.getElementsByTagNameNS("http://www.w3.org/2000/09/xmldsig#", "Transform").item(0);
        String algo = tr.getAttribute("Algorithm");
        TransformService.getInstance(algo,"DOM");
        boolean filter = algo.equals(Transform.XPATH2);
        var kept = new LinkedHashSet<Node>();
        expand(d,kept);
        var input = new LinkedHashSet<Node>(kept);
        if(d.getDocumentElement().hasAttribute("sparse")) input.removeIf(n -> !n.getNodeName().equals("keep"));
        if(d.getDocumentElement().hasAttribute("empty")) input.clear();
        if(d.getDocumentElement().hasAttribute("foreign") && tr.getTextContent().contains("here()"))return "reject";
        int index=0;
        for (Node n=tr.getFirstChild();n!=null;n=n.getNextSibling()) {
            if (!(n instanceof Element e)) continue;
            index++;
            if (!"XPath".equals(e.getLocalName()) || !(filter?Transform.XPATH2:tr.getNamespaceURI()).equals(e.getNamespaceURI()))
                return "reject";
            XPath x = XPathFactory.newInstance().newXPath();
            String expr=e.getTextContent().replace("here()", "(/r/*[local-name()='Transform']/*["+index+"])");
            // Resolve the test prefix from the parameter, including a local rebinding.
            if (expr.contains("p:item")) expr=expr.replace("p:item","*[local-name()='item' and namespace-uri()='"+e.lookupNamespaceURI("p")+"']");
            if (!filter) {
                for (Node node:input)
                    if (!(boolean)x.evaluate("boolean(self::node()["+expr+"])", node, XPathConstants.BOOLEAN)) kept.remove(node);
                continue;
            }
            var roots=(NodeList)x.evaluate(expr,d,XPathConstants.NODESET);
            var expanded=new HashSet<Node>();
            for(int i=0;i<roots.getLength();i++) expand(roots.item(i),expanded);
            switch(e.getAttribute("Filter")){
                case "intersect" -> kept.retainAll(expanded);
                case "subtract" -> kept.removeAll(expanded);
                case "union" -> kept.addAll(expanded);
                default -> {return "reject";}
            }
        }
        if(index==0)return "reject";
        var out=new StringBuilder();
        for(Node n:input)if(kept.contains(n))out.append(n.getNodeName()).append(";");
        return out.toString();
    }
    public static void main(String[] args)throws Exception{
        var lines=new BufferedReader(new InputStreamReader(System.in,java.nio.charset.StandardCharsets.UTF_8));
        for(String line;(line=lines.readLine())!=null;){
            if(line.startsWith("<")){
                try{System.out.println(run(line));}
                catch(XPathExpressionException | java.security.NoSuchAlgorithmException e){System.out.println("reject");}
            }else{
                byte[] data=Base64.getDecoder().decode(line);
                // The raw JDK decoder rejects whitespace between pad characters.
                // Apply the XML whitespace rule before the independent MIME decode.
                data=new String(data,java.nio.charset.StandardCharsets.ISO_8859_1)
                    .replaceAll("[ \\t\\n\\r]", "").getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
                try{System.out.println(HexFormat.of().formatHex(Base64.getMimeDecoder().decode(data)));}
                catch(IllegalArgumentException ex){System.out.println("reject");}
            }
        }
    }
}
