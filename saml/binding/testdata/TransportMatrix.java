import java.nio.ByteBuffer;
import java.nio.file.*;
import java.util.*;
import static java.nio.charset.StandardCharsets.ISO_8859_1;

// Offline observer. No TLS configuration is changed in this JVM.
class TransportMatrix {
    static void require(boolean ok, String label) {
        if (!ok) throw new AssertionError(label);
    }
    static int word(ByteBuffer b) {
        return Short.toUnsignedInt(b.getShort());
    }
    static void checkHello(byte[] wire, boolean modern, String label) {
        var b = ByteBuffer.wrap(wire);
        require(b.get()==22, label);
        int recordVersion = word(b);
        int size = word(b);
        require(size>=42 && b.get()==2,label);
        int body = (Byte.toUnsignedInt(b.get())<<16) | word(b);
        require(body+4<=size && body>=38,label);
        int protocol = word(b);
        b.position(b.position()+32);
        int session = Byte.toUnsignedInt(b.get());
        require(session<=32,label);
        b.position(b.position()+session);
        int suite = word(b);
        require(b.get()==0,label);
        if (!modern) {
            require(recordVersion==0x0301 && protocol==0x0301 && suite==0x000a,label);
            return;
        }
        require(protocol==0x0303 && suite>=0x1301 && suite<=0x1303,label);
        int end = word(b)+b.position();
        boolean v13 = false;
        while (b.position()<end) {
            int type = word(b), n = word(b);
            if (type==43) v13 = n==2 && word(b)==0x0304;
            else b.position(b.position()+n);
        }
        require(v13,label);
    }
    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]);
        for (String op : List.of("soap","uri")) {
            for (String mode : List.of("plain","basic","server","secure-basic","mutual","modern")) {
                String label = op+"-"+mode;
                String raw = Files.readString(dir.resolve(label+".http"),ISO_8859_1);
                var fields = raw.substring(0,raw.indexOf("\r\n\r\n")).split("\r\n");
                String line = op.equals("soap") ? "POST /soap HTTP/1.1" : "GET /uri?ID=_held HTTP/1.1";
                require(fields[0].equals(line),label);
                int seen = 0;
                for (String h : fields) if (h.regionMatches(true,0,"Authorization:",0,14)) {
                    String prefix = "Authorization: Basic ";
                    require(h.startsWith(prefix),label);
                    require(new String(Base64.getDecoder().decode(h.substring(prefix.length())),ISO_8859_1).equals("fixture:dummy"),label);
                    seen++;
                }
                require(seen==(mode.endsWith("basic")?1:0),label);
                byte[] server = Files.readAllBytes(dir.resolve(label+".server"));
                if (mode.equals("plain") || mode.equals("basic"))
                    require(new String(server,ISO_8859_1).startsWith("HTTP/1.1 200"),label);
                else checkHello(server,mode.equals("modern"),label);
            }
        }
    }
}
