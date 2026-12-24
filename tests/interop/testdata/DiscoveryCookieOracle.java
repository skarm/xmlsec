import java.net.HttpCookie;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

// Independent codec for the common-domain discovery exchange (Profiles 4.3).
final class DiscoveryCookieOracle {
    public static void main(String[] args) {
        String first = "https://one.test/idp";
        String second = "urn:example:two";
        List<HttpCookie> cookies = HttpCookie.parse(args[0]);
        if (cookies.size() != 1) throw new IllegalArgumentException("expected one cookie");
        HttpCookie c = cookies.get(0);
        if (!c.getName().equals("_saml_idp") || !c.getSecure() || !"/".equals(c.getPath())
                || !".federation.test".equals(c.getDomain()) || c.getMaxAge() != -1) {
            throw new IllegalArgumentException("incorrect discovery scope");
        }
        String[] parts = URLDecoder.decode(c.getValue(), StandardCharsets.UTF_8).split(" ", -1);
        if (parts.length != 2 || !decode(parts[0]).equals(first) || !decode(parts[1]).equals(second)) {
            throw new IllegalArgumentException("incorrect discovery order");
        }
        String updated = encode(second) + " " + encode(first);
        System.out.print("_saml_idp=" + URLEncoder.encode(updated, StandardCharsets.UTF_8));
    }

    private static String encode(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static String decode(String s) {
        return new String(Base64.getDecoder().decode(s), StandardCharsets.UTF_8);
    }
}
