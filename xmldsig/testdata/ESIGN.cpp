// Test peer for RFC 9231 §2.3.7. Built only in a temporary directory.
#include <cryptopp/esign.h>
#include <cryptopp/files.h>
#include <cryptopp/osrng.h>
#include <cryptopp/sha.h>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

using namespace CryptoPP;

template<class H>
int exercise(const InvertibleESIGNFunction& key, const std::string& action) {
    std::string input(std::istreambuf_iterator<char>{std::cin}, {});
    const auto* data = reinterpret_cast<const CryptoPP::byte*>(input.data());
    if (action == "sign") {
        AutoSeededRandomPool rng;
        typename ESIGN<H>::Signer signer(key);
        std::vector<CryptoPP::byte> sig(signer.MaxSignatureLength());
        const auto size = signer.SignMessage(rng, data, input.size(), sig.data());
        std::cout.write(reinterpret_cast<const char*>(sig.data()), size);
        return std::cout ? 0 : 2;
    }
    if (action != "verify") return 2;
    typename ESIGN<H>::Verifier verifier(key);
    const auto n = verifier.SignatureLength();
    if (input.size() < n) return 1;
    return verifier.VerifyMessage(data + n, input.size() - n, data, n) ? 0 : 1;
}

int main(int argc, char** argv) {
    if (argc != 4) return 2;
    InvertibleESIGNFunction key;
    const std::string hash(argv[3]);
    if (std::string(argv[2]) == "keygen") {
        AutoSeededRandomPool rng;
        key.Initialize(rng, 3072);
        FileSink out(argv[1]);
        key.Save(out);
        return 0;
    }
    FileSource in(argv[1], true);
    key.Load(in);
    if (hash == "SHA-1") return exercise<SHA1>(key, argv[2]);
    if (hash == "SHA-224") return exercise<SHA224>(key, argv[2]);
    if (hash == "SHA-256") return exercise<SHA256>(key, argv[2]);
    if (hash == "SHA-384") return exercise<SHA384>(key, argv[2]);
    if (hash == "SHA-512") return exercise<SHA512>(key, argv[2]);
    return 2;
}
