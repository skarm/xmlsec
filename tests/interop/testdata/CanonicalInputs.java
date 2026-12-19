import java.net.URI;
import java.nio.charset.Charset;
import java.text.Normalizer;
import java.util.Base64;

// Character conversion and relative path resolution independent of the Go parser.
class CanonicalInputs {
    public static void main(String[] args) throws Exception {
        byte[] source = Base64.getDecoder().decode(args[0]);
        String text = new String(source, Charset.forName("windows-1258"));
        System.out.println(Normalizer.normalize(text, Normalizer.Form.NFC));
        URI base = new URI("https", "example.org", "/a b/", null);
        URI child = new URI(null, null, "c d/../é f", null);
        URI joined = base.resolve(child);
        System.out.print(joined.getScheme() + "://" + joined.getAuthority() + joined.getPath());
    }
}
