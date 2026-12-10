import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Set;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.*;
import org.bouncycastle.tsp.ers.*;
import org.bouncycastle.util.CollectionStore;

// Generates disposable public RFC 4998 fixtures using bc-java 1.87.
class GenerateBouncyCastleERS {
    private static final Instant START = Instant.parse("2026-10-08T11:00:00Z");
    private static final AlgorithmIdentifier SHA256 = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256);
    private static final AlgorithmIdentifier SHA384 = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha384);

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPairGenerator keys = KeyPairGenerator.getInstance("EC", "BC");
        keys.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair rootKey = keys.generateKeyPair();
        KeyPair tsaKey = keys.generateKeyPair();
        X500Name rootName = new X500Name("CN=RFC 4998 Bouncy Castle witness root");
        X500Name tsaName = new X500Name("CN=RFC 4998 Bouncy Castle witness TSA");
        X509CertificateHolder root = issue(rootName, rootName, rootKey, rootKey, 1, true);
        X509CertificateHolder tsa = issue(rootName, tsaName, rootKey, tsaKey, 2, false);
        DigestCalculatorProvider digests = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        var signer = new JcaSignerInfoGeneratorBuilder(digests).build(
            new JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(tsaKey.getPrivate()), tsa);
        var token = new TimeStampTokenGenerator(signer, digests.get(SHA256), new ASN1ObjectIdentifier("1.3.6.1.4.1.55555.4998"));
        token.addCertificates(new CollectionStore<>(List.of(tsa)));
        token.setAccuracyMillis(5);
        var responses = new TimeStampResponseGenerator(token, Set.of(TSPAlgorithms.SHA256, TSPAlgorithms.SHA384));
        var requests = new TimeStampRequestGenerator();
        requests.setCertReq(true);
        ERSDataGroup members = new ERSDataGroup(List.of(data("Bouncy Castle archive object A"), data("Bouncy Castle archive object B")));
        var initial = new ERSArchiveTimeStampGenerator(digests.get(SHA256));
        initial.addData(members);
        initial.addData(data("independent sibling"));
        var initialTime = respond(responses, initial.generateTimeStampRequest(requests), 10, 0);
        var record = new ERSEvidenceRecordGenerator(digests).generate(initial.generateArchiveTimeStamps(initialTime).get(0));
        var timeRenewal = respond(responses, record.generateTimeStampRenewalRequest(requests), 11, 60);
        record = record.renewTimeStamp(timeRenewal);
        var hashRenewal = respond(responses, record.generateHashRenewalRequest(digests.get(SHA384), members, requests), 12, 120);
        record = record.renewHash(digests.get(SHA384), members, hashRenewal);
        record.validatePresent(members, Date.from(START.plusSeconds(180)));
        Path out = Path.of(args[0]);
        Files.write(out.resolve("bouncycastle-ers.der"), record.toASN1Structure().getEncoded(ASN1Encoding.DER));
        Files.write(out.resolve("bouncycastle-ers-root.der"), root.getEncoded());
        var crl = new X509v2CRLBuilder(rootName, Date.from(START.minusSeconds(60)));
        crl.setNextUpdate(Date.from(START.plusSeconds(3600)));
        crl.addExtension(Extension.cRLNumber, false, new CRLNumber(BigInteger.ONE));
        Files.write(out.resolve("bouncycastle-ers-crl.der"), crl.build(
            new JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(rootKey.getPrivate())).getEncoded());
    }

    private static TimeStampResponse respond(TimeStampResponseGenerator generator, TimeStampRequest request, long serial, long seconds) throws Exception {
        return generator.generateGrantedResponse(request, BigInteger.valueOf(serial), Date.from(START.plusSeconds(seconds)));
    }

    private static ERSData data(String text) {
        return new ERSByteData(text.getBytes(StandardCharsets.UTF_8));
    }

    private static X509CertificateHolder issue(X500Name issuer, X500Name subject, KeyPair signing, KeyPair subjectKey, long serial, boolean ca) throws Exception {
        var builder = new JcaX509v3CertificateBuilder(issuer, BigInteger.valueOf(serial), Date.from(START.minusSeconds(86400)),
            Date.from(START.plusSeconds(86400)), subject, subjectKey.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(ca ? KeyUsage.keyCertSign | KeyUsage.cRLSign : KeyUsage.digitalSignature));
        if (!ca) {
            builder.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        }
        return builder.build(new JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(signing.getPrivate()));
    }
}
