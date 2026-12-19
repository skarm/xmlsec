import java.text.Normalizer;

class NormalForm {
    public static void main(String[] args) {
        for (String xml : args) {
            System.out.print(Normalizer.isNormalized(xml, Normalizer.Form.NFC) ? 1 : 0);
        }
    }
}
