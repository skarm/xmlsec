using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;

// The fixture certificate chain is deliberately outside this comparison.
// Check both the co-signature case and the original .NET countersignatures.
foreach (string path in args)
{
    var message = new SignedCms();
    message.Decode(File.ReadAllBytes(path));
    message.CheckSignature(verifySignatureOnly: true);
    int expected = int.Parse(File.ReadAllText(Path.Combine(Path.GetDirectoryName(path), "signers.txt")));
    if (message.SignerInfos.Count != expected ||
        (expected == 1 && message.SignerInfos[0].CounterSignerInfos.Count != 2))
        throw new CryptographicException("Unexpected signer or countersigner count");
}
