// Generate and independently verify the countersignature fixture with .NET 10.
// dotnet run --project cms/testdata/countersignature-dotnet -- cms/testdata/countersignature-dotnet.der
// Each run generates new ephemeral keys. The algorithms, names, and message are fixed.
using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

if (args.Length != 1)
{
    throw new ArgumentException("Supply the output path for the DER fixture.");
}

var at = new DateTimeOffset(2026, 10, 8, 12, 0, 0, TimeSpan.Zero);
using var primaryKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
using var firstKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
using var secondKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
using var primary = MakeCertificate("CMS fixture primary", primaryKey, 1);
using var first = MakeCertificate("CMS fixture SHA256 counter", firstKey, 2);
using var second = MakeCertificate("CMS fixture SHA384 counter", secondKey, 3);

var signed = new SignedCms(new ContentInfo("Independent .NET countersignature fixture"u8.ToArray()));
var primarySigner = MakeSigner(primary, primaryKey, SubjectIdentifierType.IssuerAndSerialNumber, "2.16.840.1.101.3.4.2.1");
signed.ComputeSignature(primarySigner);
signed.SignerInfos[0].ComputeCounterSignature(MakeSigner(first, firstKey, SubjectIdentifierType.IssuerAndSerialNumber, "2.16.840.1.101.3.4.2.1"));
signed.SignerInfos[0].ComputeCounterSignature(MakeSigner(second, secondKey, SubjectIdentifierType.SubjectKeyIdentifier, "2.16.840.1.101.3.4.2.2"));

byte[] der = signed.Encode();
var check = new SignedCms();
check.Decode(der);
check.CheckSignature(verifySignatureOnly: true);
if (check.SignerInfos[0].CounterSignerInfos.Count != 2)
{
    throw new CryptographicException("Expected two independently verified countersignatures.");
}

File.WriteAllBytes(args[0], der);

X509Certificate2 MakeCertificate(string name, ECDsa key, byte serial)
{
    var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
    request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
    return request.Create(request.SubjectName, X509SignatureGenerator.CreateForECDsa(key), at.AddDays(-1), at.AddDays(1), new byte[] { serial });
}

CmsSigner MakeSigner(X509Certificate2 certificate, ECDsa key, SubjectIdentifierType id, string digest)
{
    var signer = new CmsSigner(id, certificate, key)
    {
        IncludeOption = X509IncludeOption.EndCertOnly,
        DigestAlgorithm = new Oid(digest),
    };
    signer.SignedAttributes.Add(new Pkcs9SigningTime(at.UtcDateTime));
    return signer;
}
