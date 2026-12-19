import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.spec.*;
import java.util.Base64;

class ExplicitEC {
    static byte[] octets(BigInteger x) {
        byte[] raw = x.toByteArray();
        byte[] field = new byte[32];
        int n = Math.min(raw.length, field.length);
        System.arraycopy(raw, raw.length - n, field, field.length - n, n);
        return field;
    }

    static String encode(BigInteger x) {
        return Base64.getEncoder().encodeToString(octets(x));
    }

    public static void main(String[] args) throws Exception {
        var alg = AlgorithmParameters.getInstance("EC");
        alg.init(new ECGenParameterSpec("secp256r1"));
        var p = alg.getParameterSpec(ECParameterSpec.class);
        var c = p.getCurve();
        var g = p.getGenerator();
        if (args.length > 0) {
            System.out.printf("<ECDSAKeyValue xmlns='http://www.w3.org/2001/04/xmldsig-more#' " +
                "xmlns:xsi='http://www.w3.org/2001/XMLSchema-instance'>" +
                "<DomainParameters><NamedCurve URN='urn:oid:1.2.840.10045.3.1.7'/></DomainParameters>" +
                "<PublicKey><X xsi:type='PrimeFieldElemType' Value='%d'/>" +
                "<Y xsi:type='PrimeFieldElemType' Value='%d'/></PublicKey></ECDSAKeyValue>",
                g.getAffineX(), g.getAffineY());
            return;
        }
        byte[] base = new byte[65];
        base[0] = 4;
        System.arraycopy(octets(g.getAffineX()), 0, base, 1, 32);
        System.arraycopy(octets(g.getAffineY()), 0, base, 33, 32);
        System.out.printf("<ECParameters xmlns='http://www.w3.org/2009/xmldsig11#'>" +
            "<FieldID><Prime><P>%s</P></Prime></FieldID><Curve><A>%s</A><B>%s</B></Curve>" +
            "<Base>%s</Base><Order>%s</Order><CoFactor>%d</CoFactor></ECParameters>",
            encode(((ECFieldFp)c.getField()).getP()), encode(c.getA()), encode(c.getB()),
            Base64.getEncoder().encodeToString(base), encode(p.getOrder()), p.getCofactor());
    }
}
