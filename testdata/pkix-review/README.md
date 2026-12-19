# PKI and CMS review vectors

Run `go run ./testdata/pkix-review` from the repository root to regenerate
`vectors.json.gz` using Go and OpenSSL. Each JSON value is one base64 DER
object. Regeneration changes keys, signatures and hashes. The generator
uses the Go standard library and OpenSSL and has no dependency on the
library being tested. The archive contains only public objects.

Run the checks from the same directory.

```sh
go test -count=1 ./pki -run 'Test(IndependentCRLIssuerVersions|GeneralNameDomainLimits)'
go test -count=1 -tags interop ./tests/interop -run 'Test(CMS|CRL|Evidence|OCSP|HistoricalPKI|PKIX)'
```

The registry lists individual checks and the scope of each comparison.
The signed field controls use a fresh signature except where the test
specifically changes the signed body or outer signature identifier.
The certificate and CRL verification time is 2026-01-01 00:00:00 UTC.
Historical OCSP tests use one hour later and vary the signed retention
boundary relative to certificate expiry.

## Independent observations

The December 2026 review used OpenSSL 4.1.1 and a separate, one-time
Bouncy Castle C# 2.6.2 check. The latter is not a build or test dependency.

* OpenSSL CAdES validated the ESS chain and dual-version controls and
  rejected each altered identifier, duplicate and multi-value attribute.
  The generic CMS verification paths do not enforce every RFC 6211 rule.
  The separate check decoded the signed and unsigned attribute tables with
  Bouncy Castle, counted instances and values of OID 1.2.840.113549.1.9.52,
  decoded CmsAlgorithmProtection and compared the two identifiers with
  SignerInfo. The malformed choices had one or three sequence fields.
  The altered digest and signature identifiers disagreed independently.
  The placement, duplicate and multiple-value controls failed their
  respective checks. The NULL/default case kept both identifiers.
* OpenSSL accepted the wrong content-type control under CAdES verification.
  Bouncy Castle rejected it in SignerInformation.Verify, as did the library.
  The library also rejects inconsistent versions and prohibited ECDSA
  parameters even where verification of signature octets alone succeeds.
* Bouncy Castle X509Name.Equivalent matched both intl and intl-utf8
  against intl-root, rejecting intl-wrong and intl-other. OpenSSL path
  building failed to locate that issuer even for the equivalent spellings.
  The comparison follows [RFC 5280 sections 7.1 and 7.3](https://www.rfc-editor.org/rfc/rfc5280.html#section-7.1).
* Bouncy Castle verified the CRL signature for all three issuer encodings
  and decoded versions 1, 2 and 3 with no key usage. The authorization
  decision uses [RFC 10007](https://www.rfc-editor.org/rfc/rfc10007.html).
  The public verifier still requires explicitly configured CA trust anchors.
* Bouncy Castle verified all three signed cutoff responses and extracted
  2025-12-31 23:00:00, 2026-01-01 00:00:00 and 2026-01-01 00:00:01 UTC.
  The historical acceptance decision is checked locally. Random-source
  tests compare consecutive nonce bytes with the Go cryptographic random
  stream under a test-only override. OpenSSL separately decodes real requests.
  This checks source selection and wire encoding, not entropy quality.

## OCSP source review

The external references are [verified erratum 7961](https://www.rfc-editor.org/errata/eid7961)
and [verified erratum 7962](https://www.rfc-editor.org/errata/eid7962).
The replacement target for the 2008 module is RFC 5912 section 4 and
RFC 6277 Appendix A.1. The corrected import uses Extensions{} and
EXTENSION from PKIX-CommonTypes-2009 without ATTRIBUTE. The package
documentation records these references. Both corrections concern schema
text and do not change DER bytes. The independent RFC 9919 wire examples
are regression checks only. They cannot establish an ASN.1 import list.

## Additional verification on 2026-12-19

The 36 remaining contracts were checked in registry order with the listed
positive, negative and interoperability tests. The generator in
[remaining.go](remaining.go) builds OCSP requests and signed responses,
ESS bindings, policy controls and CMS certificate and revocation choices.
The new controls use independent encoders. They do not rely on a round trip
through the implementation under test.

A separate Bouncy Castle run verified 21 OCSP response signatures and
rejected the deliberately damaged signature. It decoded all four requests
and verified the 11 additional CMS signatures, including those on containers
whose policy or ESS binding must fail. This checked signature validity and
wire decoding. Trust, application policy and status acceptance are separate
assertions in the Go tests. The external program is outside the build.
OpenSSL verifies preferred OCSP signature selection, the explicit hash
override, and both directions of ECDH and AES KEK envelope exchange.

[Verified erratum 6546](https://www.rfc-editor.org/errata/eid6546)
points the AttributeCertificateV1 import to section 12.2 of RFC 5652.
This is an editorial correction. The v1 attribute certificate wire test
checks the associated choice independently of the source review.
