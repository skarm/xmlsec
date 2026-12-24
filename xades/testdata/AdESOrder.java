import java.nio.file.*;
import java.util.List;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;

class AdESOrder extends BaselineProperties {
    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        var signer = key(dir.resolve("leaf.der"));
        var factory = XMLSignatureFactory.getInstance("DOM");
        for (var label : List.of("valid","signature","both","missing")) {
            var doc = parse(dir.resolve(label+".xml"));
            var sig = first(doc.getDocumentElement(),DS,"Signature");
            var context = new DOMValidateContext(signer,sig);
            var signature = factory.unmarshalXMLSignature(context);
            var refs = signature.getSignedInfo().getReferences();
            check(refs.size()==2 && refs.get(0).getURI().equals("#invoice-1")
                    && refs.get(1).getURI().equals("#signed-properties"),"order");
            var missing = refs.stream().filter(r->doc.getElementById(r.getURI().substring(1))==null)
                    .map(r->r.getURI()).toList();
            check(missing.equals(label.equals("missing") ? List.of("#signed-properties") : List.of()),"resolution");
            check(refs.get(0).validate(context)==(label.equals("valid") || label.equals("signature")),"data");
            if (missing.isEmpty()) check(refs.get(1).validate(context),"attributes");
            check(signature.getSignatureValue().validate(context)==label.equals("valid"),"signature");
        }
    }
}
