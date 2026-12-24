import java.nio.file.*;
import java.util.*;
import java.security.*;
import java.nio.charset.StandardCharsets;

class AdESPolicy extends BaselineProperties {
    static String digest(String document) throws Exception {
        return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256")
            .digest(document.getBytes(StandardCharsets.UTF_8)));
    }

    public static void main(String[] args) throws Exception {
        var dir = Path.of(args[0]);
        var signer = key(dir.resolve("leaf.der"));
        var policies = Map.of("urn:policy:kz","KZ","urn:policy:de","DE","urn:policy:changed","KZ","urn:policy:missing","KZ");
        for (String id : List.of("absent","implied","kz","de","unknown","missing","changed","tampered")) {
            var sig = first(parse(dir.resolve(id+".xml")).getDocumentElement(),DS,"Signature");
            check(valid(sig,signer)!=id.equals("tampered"),"XML authentication: "+id);
            if (id.equals("tampered")) continue;
            var props = first(sig,X,"SignedProperties");
            var place = first(props,X,"CountryName").getTextContent();
            var policy = first(props,X,"SignaturePolicyIdentifier");
            check((policy==null)==id.equals("absent"),"absent");
            if (policy==null || first(policy,X,"SignaturePolicyImplied")!=null) {
                check((id.equals("absent") || id.equals("implied")) && place.equals("KZ"),"default");
                continue;
            }
            var uri = first(first(policy,X,"SigPolicyId"),X,"Identifier").getTextContent();
            var hash = first(policy,X,"SigPolicyHash");
            check(first(hash,DS,"DigestMethod").getAttribute("Algorithm").endsWith("#sha256"),"method");
            var signed = first(hash,DS,"DigestValue").getTextContent();
            check(uri.equals("urn:policy:"+id) && signed.equals(digest("signed rules")),"document binding");
            check(policies.containsKey(uri)!=id.equals("unknown"),"unknown mapping");
            check(policies.getOrDefault(uri,"KZ").equals(place)!=id.equals("de"),"country");
            if (id.equals("changed")) check(!signed.equals(digest("changed rules")),"changed document");
        }
    }
}
