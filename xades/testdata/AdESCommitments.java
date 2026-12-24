import java.nio.file.*;
import java.util.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import org.w3c.dom.Element;

class AdESCommitments extends BaselineProperties {
    static final String V="http://uri.etsi.org/01903/v1.4.1#";
    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        var signer = key(dir.resolve("leaf.der"));
        for (var label : List.of("valid","other")) {
            var sig = first(parse(dir.resolve(label+".xml")).getDocumentElement(),DS,"Signature");
            check(valid(sig,signer),label);
            var props=first(sig,X,"SignedProperties");
            var store=first(first(sig,X,"UnsignedSignatureProperties"),V,"SignaturePolicyStore");
            check(first(first(store,V,"SPDocSpecification"),X,"Identifier").getTextContent().equals("urn:format:uri-list"),"syntax");
            var raw=Base64.getDecoder().decode(first(store,V,"SignaturePolicyDocument").getTextContent());
            var digest=Base64.getDecoder().decode(first(first(props,X,"SigPolicyHash"),DS,"DigestValue").getTextContent());
            check(Arrays.equals(digest,MessageDigest.getInstance("SHA-256").digest(raw)),"hash");
            check(first(first(props,X,"SigPolicyId"),X,"Identifier").getTextContent().equals("urn:policy:commitments"),"policy");
            var allowed=Set.of(new String(raw,StandardCharsets.UTF_8).split("\n"));
            var list=props.getElementsByTagNameNS(X,"CommitmentTypeIndication");
            check(list.getLength()==2,"commitments");
            var one=(Element)list.item(0);
            var two=(Element)list.item(1);
            check(first(one,X,"ObjectReference").getTextContent().equals("#"+first(sig,DS,"Reference").getAttribute("Id"))
                && first(one,X,"CommitmentTypeQualifier").getTextContent().equals("approved"),"binding");
            check(first(two,X,"AllSignedDataObjects")!=null,"all");
            check(allowed.contains(first(one,X,"Identifier").getTextContent())
                && allowed.contains(first(two,X,"Identifier").getTextContent())==label.equals("valid"),"decision");
            check(first(props,X,"ClaimedRole").getTextContent().equals("author")
                && first(props,X,"City").getTextContent().equals("Almaty")
                && first(props,X,"MimeType").getTextContent().equals("application/xml"),"signed claims");
            first(one,X,"Identifier").setTextContent("urn:commit:other");
            check(!valid(sig,signer),"modified commitment");
        }
    }
}
