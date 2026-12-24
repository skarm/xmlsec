import java.nio.file.*;
import java.util.Base64;
import org.w3c.dom.Element;

class AdESCounter extends BaselineProperties {
    static boolean targets(Element parent, Element child) {
        var value=first(parent,DS,"SignatureValue");
        var ref=first(child,DS,"Reference");
        return ref.getAttribute("Type").equals("http://uri.etsi.org/01903#CountersignedSignature")
            && ref.getAttribute("URI").equals("#"+value.getAttribute("Id"))
            && child.getOwnerDocument().getElementById(value.getAttribute("Id"))==value;
    }

    public static void main(String[] args) throws Exception {
        var dir=Path.of(args[0]);
        var signer=key(dir.resolve("leaf.der"));
        var doc=parse(dir.resolve("nested.xml"));
        var sigs=doc.getElementsByTagNameNS(DS,"Signature");
        check(sigs.getLength()==3,"expected two counter levels");
        var parent=(Element)sigs.item(0);
        var child=(Element)sigs.item(1);
        var leaf=(Element)sigs.item(2);
        check(valid(parent,signer)&&valid(child,signer)&&valid(leaf,signer),"nested signatures");
        check(targets(parent,child)&&targets(child,leaf)&&!targets(parent,leaf),"nested parent selection");
        var value=first(leaf,DS,"SignatureValue");
        var raw=Base64.getDecoder().decode(value.getTextContent());
        raw[0]^=1;
        value.setTextContent(Base64.getEncoder().encodeToString(raw));
        check(valid(parent,signer)&&valid(child,signer)&&!valid(leaf,signer),"independent nested signature");
        var other=parse(dir.resolve("foreign.xml")).getElementsByTagNameNS(DS,"Signature");
        var main=(Element)other.item(0);
        var unrelated=(Element)other.item(1);
        check(valid(main,signer)&&valid(unrelated,signer)&&!targets(main,unrelated),"unrelated signed properties");
    }
}
