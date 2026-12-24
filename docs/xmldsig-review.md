# XMLDSig requirement review

The [ordered checklist](xmldsig-review.tsv) follows the 269 previously open
rows of the [register](conformance.json). It lists the local and independent
checks and the scope of each result. A test shared by several requirements
runs once per configuration. An exclusion test establishes rejection only.

269 of 269 checklist rows have implementation and test evidence in the
selected profile. Together with 35 prior rows this covers 304 of 304 applicable
requirements. Another 19 rows address other roles. Of the 304 rows, 303
have peer checks or independent vectors. The error disclosure recommendation
is an application boundary with an executable example and no peer wire
format. These figures describe the register, not certification.

## Optional methods and archive interchange

The additional methods cover optional algorithms and historical encodings.
For octet-level operations callers must pin the method
and key independently, canonicalize SignedInfo, check XML structure and
validate references separately. Never use an archive result to establish
trust in a document. These operations are unavailable in FIPS mode.
Ordinary XML signing and verification policies are unchanged.

- 87 checks archived RSA-1024 values for SHA-1 and SHA-256 against Bouncy
  Castle fixtures. The document API keeps its 2048-bit minimum.
- 124 and 128 use an external signer. The JDK supplies DER and checks the
  resulting raw ECDSA and DSA pairs. Go checks the values before release.
- 183, 186 and 188 compare MD5, Whirlpool and HMAC-MD5 with OpenSSL. The
  historical MAC diagnostic supports 80 through 128 bits.
- 192 compares a SipHash-2-4 tag with OpenSSL.
- 193 provides explicit XMSS and XMSSMT verification outside FIPS mode.
  `VerifyXMSSSignature` checks the selected XML signature and its references.
  `VerifyXMSSMessage` checks exact octets. Both require an independently
  trusted method and public key. [C reference fixtures](../xmldsig/testdata/xmss/README.md)
  cover four signatures and the encodings of all 77 parameter sets.
  The package provides no stateful signing operation for these families.
- 194 and 198 check RSA-MD5 and RSA-RIPEMD160. 199 extends ECDSA checks
  to SHA-1, RIPEMD160 and Whirlpool. Go verifies Bouncy Castle fixtures.
- 200 exercises all five ESIGN methods with Crypto++ as the external provider
  and direct peer. 201 checks RSA-Whirlpool with the RFC 9231 DigestInfo.
- 202 retains eight SHA-2 and SHA-3 fixed PSS methods and adds an external
  provider contract for MD2, MD5, SHA-1, RIPEMD128, RIPEMD160 and Whirlpool.
  Bouncy Castle exercises the six parameter sets. Go independently checks
  the SHA-1 result. For ESIGN and the other five historical PSS methods
  the test covers provider integration with a single cryptographic engine.

## Application boundaries

- Validate grammar separately with [schema.Compile](../xmldsig/schema/schema.go).
  Supply the exact [core](https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/xmldsig-core-schema.xsd)
  and [additional](https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/xmldsig11-schema.xsd)
  files. The compiler checks their SHA-256 values before binding the import
  locally. The 39 type probes exercise both acceptance and rejection in the Go
  validator and libxml2. Grammar validation does not permit an algorithm or
  authorize a key. Verify the original snapshot.
- Call CheckNFC on parsed inputs and generated documents if the application
  requires stream-safe NFC. Canonicalization preserves the original spelling.
  ParseSignatureProperties retains mixed content. Bind Target and verify
  coverage before interpreting any property.
- KeyInfo descriptions, foreign extensions, explicit EC and RFC 4050 parameters
  carry no trust. CheckX509Data needs independently validated PKIX paths.
  PGPData supports bounded V4 RSA, DSA and Elgamal public packet descriptions.
  SPKIData accepts canonical lists. CheckHMACKeyInfo compares a single XML
  Encryption key description with an independently supplied 256-bit secret.
- MapAnyURI authorizes resolved absolute resource names. ExpectedURIs compares
  signed spellings. OmittedURI requires an explicit application binding and
  stays distinct from an empty URI. The HTTP adapter uses an application fetch
  callback with exact authorization per hop, a redirect limit, no HTTPS
  downgrade and no proxy selection from a 305 response. No network client is
  installed. The callback owns transport policy and must disable automatic
  redirects.
- AllowXMLDTD enables internal declarations for reference parsing only.
  External entities stay disabled in that conversion. WriteFilter2 can test
  membership during canonical output. Minimal canonicalization applies to
  original UTF-8/16 reference octets, never reconstructed SignedInfo.
  XPointer transforms support the bounded scheme set and the QName predicate
  fallback in [RFC 9231](https://www.rfc-editor.org/rfc/rfc9231.html#section-2.5.1).
  They do not execute arbitrary XPath.
- Signing defaults are unchanged. A Poly1305 key is consumed even on error.
  Copies share consumption state. Applications must not reimport the same key
  material for a different message. The two erroneous RFC 6931 index spellings
  require AllowRFC6931Aliases for SignedInfo verification. The original signed
  bytes and the signature method URI on the wire remain intact.

## Reproduction

Set XMLDSIG_SCHEMA and XMLDSIG11_SCHEMA to the pinned schema files above.
Set BCPROV_JAR to bcprov-jdk18on 1.82 and CRYPTOPP_PREFIX to the Crypto++
8.9.0 installation containing the headers and static library. These are test
dependencies. The Go library does not launch external programs.
Use Go with the repository module, OpenSSL, xmlsec1, JDK, xmllint, xsltproc,
GnuPG, pkg-config and libgcrypt. The URI vectors also use recorded Saxon-HE,
uriparser and libxml2 results. Check the verbose output for skipped prerequisites.

```sh
make check
go test -count=1 -tags interop ./xmldsig/... ./reference ./keyinfo ./transform ./c14n ./xmlenc ./internal/uriref
GODEBUG=fips140=on go test -count=1 ./xmldsig -run '^(TestEdDSAVariantsRejectedInFIPS|TestArchivePolicy|TestWhirlpoolDigest|TestSipHash|TestESIGNMethods)$'
go test -tags interop -count=1 -timeout=18m ./tests/interop \
  -run '^(TestXMLSecStage4Vectors|TestXMLSecRetrievalMethods|TestLegacySignatureFixtures|TestXMLSecX509DataGroups|TestKeyInfoFixtures|TestParameters|TestEdDSAVariantsOpenSSL|TestCoreSignatures|TestXMLSecHMAC|TestXMLSecKeyInfoReference|TestXMLSecExternalManifestURIContext|TestXPointerLibXML2|TestAESKeyWrapOpenSSL|TestXMLSecSignatures|TestCanonicalVectorsAgainstJDK|TestDetachedSignatures)$' \
  -args -suite=portable,xmlsec
```

The two XMLSec versions use the same local resource mappings. Version 1.3.13
classifies mapped URNs as remote and prints hexadecimal pre-digest buffers.
The test harness supplies the URI classes for the fixed mapped fixtures and
checks the decoded bytes against the original expectations.

## Verification results

All 230 distinct top-level tests linked to the applicable XMLDSig rows
passed across the selected configurations. Of these, 66 provide peer or
vector evidence. The single FIPS-only check skipped in the normal run passed in
a separate FIPS process. The 16 linked tests in tests/interop passed with
both xmlsec1 1.3.10 and 1.3.13, with 521 passing test and subtest records
per version and no skips. This count includes the portable controls.

The complete Go test run, make check, the repository linter and the race
detector on the changed packages passed. In the earlier catalog run,
XML and XSD catalog status and
case identifiers matched the previous baseline after the URI and entity
changes. XML had 2,226 matches and 359 skips. XSD had 80,983 matches,
46 differences, 20 input errors and 177 skipped or unscored cases out of
81,226. Those existing XSD results are outside this XMLDSig review.
