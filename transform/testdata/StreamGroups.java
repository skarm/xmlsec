import java.nio.file.Files;
import java.nio.file.Path;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;

class StreamGroups {
    // One forward read. Retain the current key and its running sum only.
    static void aggregate(Path input) throws Exception {
        var factory = XMLInputFactory.newDefaultFactory();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        try (var in = Files.newInputStream(input)) {
            var xml = factory.createXMLStreamReader(in);
            int depth = 0, key = -1, sum = 0;
            while (xml.hasNext()) {
                int event = xml.next();
                if (event == XMLStreamConstants.END_ELEMENT) depth--;
                if (event != XMLStreamConstants.START_ELEMENT) continue;
                depth++;
                if (depth == 1 && !xml.getName().toString().equals("r"))
                    throw new IllegalArgumentException("unexpected root");
                if (depth != 2 || !xml.getName().toString().equals("v")) continue;
                int next = Integer.parseInt(xml.getAttributeValue(null, "k"));
                if (next < key) throw new IllegalArgumentException("out of order");
                if (key != next) {
                    if (key >= 0) System.out.print(key + ":" + sum + ";");
                    key = next;
                    sum = 0;
                }
                sum = Math.addExact(sum, Integer.parseInt(xml.getAttributeValue(null, "n")));
            }
            xml.close();
            if (key >= 0) System.out.print(key + ":" + sum + ";");
        }
    }

    public static void main(String[] args) throws Exception {
        aggregate(Path.of(args[0]));
        System.out.println();
        try {
            aggregate(Path.of(args[1]));
            throw new AssertionError("malformed input accepted");
        } catch (XMLStreamException expected) {
            System.out.println("invalid");
        }
        try {
            aggregate(Path.of(args[2]));
            throw new AssertionError("inverted key accepted");
        } catch (IllegalArgumentException expected) {
            if (!"out of order".equals(expected.getMessage())) throw expected;
            System.out.println("unsorted");
        }
    }
}
