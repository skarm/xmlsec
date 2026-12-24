import java.nio.file.*;
import java.util.*;
import java.security.*;
import org.w3c.dom.Element;

class AdESIdentification extends AdESCertificates {
    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        var leaf = load(dir,"leaf");
        var hash = MessageDigest.getInstance("SHA-256");
        for (var label : List.of("direct","later","signed","unsigned")) {
            var sig = first(parse(dir.resolve(label+".xml")).getDocumentElement(),DS,"Signature");
            check(valid(sig,leaf.getPublicKey()),label);
            var info = first(sig,DS,"KeyInfo");
            var embedded = Base64.getMimeDecoder().decode(first(info,DS,"X509Certificate").getTextContent());
            check(Arrays.equals(leaf.getEncoded(),embedded),"embedded signer");
            var identifiers = first(sig,X,"SigningCertificateV2");
            if (identifiers==null) {
                check(label.equals("signed") || label.equals("unsigned"),label);
                var value = first(info,DS,"X509Certificate");
                value.setTextContent(Base64.getEncoder().encodeToString(load(dir,"tsa").getEncoded()));
                check(valid(sig,leaf.getPublicKey())==label.equals("unsigned"),"KeyInfo coverage");
                continue;
            }
            var list = identifiers.getElementsByTagNameNS(X,"CertDigest");
            var hashes = new ArrayList<String>();
            for (int i=0;i<list.getLength();i++) {
                var item=(Element)list.item(i);
                check(first(item,DS,"DigestMethod").getAttribute("Algorithm").endsWith("#sha256"),"method");
                hashes.add(first(item,DS,"DigestValue").getTextContent());
            }
            for (var id : List.of("leaf","root","tsa")) {
                var digest = Base64.getEncoder().encodeToString(hash.digest(load(dir,id).getEncoded()));
                int index = id.equals("leaf") ? 0 : (id.equals("root") && label.equals("later") ? 1 : -1);
                check(hashes.indexOf(digest)==index,"identifier "+label+" "+id);
            }
        }
    }
}
