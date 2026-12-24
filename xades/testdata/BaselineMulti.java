import java.nio.file.*;
import java.util.Base64;
import org.w3c.dom.Element;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;

class BaselineMulti extends BaselineProperties {
    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        var doc = parse(dir.resolve("signed.xml"));
        var sig = first(doc.getDocumentElement(),DS,"Signature");
        var context = new DOMValidateContext(key(dir.resolve("leaf.der")),sig);
        context.setProperty("javax.xml.crypto.dsig.cacheReference",Boolean.TRUE);
        var signature = XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(context);
        check(signature.validate(context),"core signature");
        var reference = signature.getSignedInfo().getReferences().get(0);
        var data = reference.getDigestInputStream().readAllBytes();
        var props = first(sig,X,"SignedDataObjectProperties");
        String[] names = {"AllDataObjectsTimeStamp","IndividualDataObjectsTimeStamp"};
        for (int i=0;i<2;i++) {
            var container = first(props,X,names[i]);
            var tokens = container.getElementsByTagNameNS(X,"EncapsulatedTimeStamp");
            check(tokens.getLength()==2,"two tokens");
            for (int j=0;j<2;j++) {
                Files.write(dir.resolve((i*2+j)+".der"),Base64.getDecoder().decode(tokens.item(j).getTextContent()));
            }
            var includes = container.getElementsByTagNameNS(X,"Include");
            check(includes.getLength()==2*i,"include count");
            try (var out = Files.newOutputStream(dir.resolve(i+".bin"))) {
                if (i==0) out.write(data);
                for (int j=0;j<includes.getLength();j++) {
                    var include = (Element)includes.item(j);
                    check(include.getAttribute("URI").equals("#"+reference.getId())
                        && include.getAttribute("referencedData").equals("true"),"include");
                    out.write(data);
                }
            }
        }
    }
}
