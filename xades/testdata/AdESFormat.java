import java.nio.file.*;
import java.util.List;
import javax.xml.crypto.MarshalException;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;

class AdESFormat extends BaselineProperties {
    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        var signer = key(dir.resolve("leaf.der"));
        var factory = XMLSignatureFactory.getInstance("DOM");
        for (var label : List.of("valid","SignedInfo","SignatureValue","SignatureMethod",
                "CanonicalizationMethod","Reference","DigestMethod","DigestValue","Transforms")) {
            var sig = first(parse(dir.resolve(label+".xml")).getDocumentElement(),DS,"Signature");
            var context = new DOMValidateContext(signer,sig);
            try {
                var signature = factory.unmarshalXMLSignature(context);
                check(label.equals("valid") && signature.validate(context),label);
            } catch (MarshalException malformed) {
                check(!label.equals("valid"),malformed.toString());
            }
        }
    }
}
