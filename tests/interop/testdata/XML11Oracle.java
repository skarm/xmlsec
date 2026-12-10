import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Base64;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

public class XML11Oracle {
    private static String encoded(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    public static void main(String[] args) throws Exception {
        Document document = DetachedOracle.builder().parse(Path.of(args[0]).toFile());
        if (args.length > 1) {
            return;
        }

        Element root = document.getDocumentElement();
        Element child = (Element) root.getFirstChild();
        String childBinding = child.lookupNamespaceURI("p");
        System.out.println(document.getXmlVersion());
        System.out.println(encoded(root.getAttribute("a")));
        System.out.println(encoded(child.getTextContent()));
        System.out.println(encoded(root.lookupNamespaceURI("p")));
        System.out.println(encoded(childBinding == null ? "" : childBinding));
    }
}
