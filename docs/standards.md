# Standards

These sources define the selected profiles. Exact editions, adopted errata and
remaining requirements are recorded in the [conformance register](conformance.md).
Supported behavior and exclusions are in [compatibility](compatibility.md).

## XML, canonicalization and signatures

- [XML 1.0](https://www.w3.org/TR/xml/) and [Namespaces](https://www.w3.org/TR/xml-names/)
- [XML 1.1](https://www.w3.org/TR/xml11/) and [Namespaces 1.1](https://www.w3.org/TR/xml-names11/):
  opt-in parsing and ordinary serialization
- [XML Schema datatypes](https://www.w3.org/TR/xmlschema-2/): lexical rules for supported time values
- [XML Schema 1.0 structures](https://www.w3.org/TR/xmlschema-1/) and
  [XSD 1.1 structures](https://www.w3.org/TR/xmlschema11-1/): explicit schema validation
- [Canonical XML 1.0](https://www.w3.org/TR/2001/REC-xml-c14n-20010315),
  [1.1](https://www.w3.org/TR/xml-c14n11/) and [1.1 errata](https://www.w3.org/2008/05/xml-c14n11-errata)
- [Exclusive C14N](https://www.w3.org/TR/xml-exc-c14n/) and [errata](https://www.w3.org/2002/07/xml-exc-c14n-errata)
- [XML Signature 1.1](https://www.w3.org/TR/xmldsig-core1/) and [best practices](https://www.w3.org/TR/xmldsig-bestpractices/)
- [XPath 2.0](https://www.w3.org/TR/xpath20/),
  [XPath 3.0](https://www.w3.org/TR/xpath-30/) and
  [XPath 3.1](https://www.w3.org/TR/xpath-31/);
  [XSLT 2.0](https://www.w3.org/TR/xslt20/) and
  [XSLT 3.0](https://www.w3.org/TR/xslt-30/)
- [XPath functions and operators 3.1](https://www.w3.org/TR/xpath-functions-31/)
  and [serialization 3.1](https://www.w3.org/TR/xslt-xquery-serialization-31/)
- [XPath 1.0](https://www.w3.org/TR/1999/REC-xpath-19991116/),
  [Filter2](https://www.w3.org/TR/xmldsig-filter2/) and [XSLT 1.0](https://www.w3.org/TR/xslt-10/)
- [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986.html),
  [RFC 2045](https://www.rfc-editor.org/rfc/rfc2045.html) and [RFC 9231](https://www.rfc-editor.org/rfc/rfc9231.html)
- [XML Base, Second Edition](https://www.w3.org/TR/2009/REC-xmlbase-20090128/):
  explicit URI resolution context; its LEIRI and complete processor obligations
  exceed the selected XMLDSig URI profile

## Trust and evidence

- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html): PKIX and CRL
- [RFC 10007](https://www.rfc-editor.org/rfc/rfc10007.html), June 2026:
  selected update requiring explicit `keyUsage/cRLSign` in version 3 certificates
  of CRL issuers;
  this selection does not imply implementation of every other RFC 5280 update
- [RFC 5652](https://www.rfc-editor.org/rfc/rfc5652.html): CMS SignedData,
  countersignatures and selected DigestedData, AuthenticatedData, EnvelopedData
  and EncryptedData profiles
- [RFC 3560](https://www.rfc-editor.org/rfc/rfc3560.html) and [RFC 3565](https://www.rfc-editor.org/rfc/rfc3565.html):
  CMS RSA-OAEP key transport and AES-CBC content encryption
- [RFC 5753](https://www.rfc-editor.org/rfc/rfc5753.html) and [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394.html) cover the selected ECDH and AES key wrap modes.
- [RFC 5940](https://www.rfc-editor.org/rfc/rfc5940.html) defines the embedded OCSP response choice.
- [RFC 6211](https://www.rfc-editor.org/rfc/rfc6211.html): Algorithm Identifier Protection
- [RFC 5035](https://www.rfc-editor.org/rfc/rfc5035.html): ESSCertIDv2
- [RFC 6960](https://www.rfc-editor.org/rfc/rfc6960.html) and [RFC 9654](https://www.rfc-editor.org/rfc/rfc9654.html): OCSP and nonce
- [RFC 9919](https://www.rfc-editor.org/rfc/rfc9919.html): explicitly selected lightweight OCSP wire, freshness and HTTP caching profile
- [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161.html) and [RFC 5816](https://www.rfc-editor.org/rfc/rfc5816.html):
  timestamp tokens, verification and an application-backed HTTP TSA
- [ETSI EN 319 132-1 V1.3.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf): XAdES properties
- [ETSI TS 119 132-3 V1.1.1](https://www.etsi.org/deliver/etsi_ts/119100_119199/11913203/01.01.01_60/ts_11913203v010101p.pdf)
  specifies the selected direct XAdES sealing evidence record property.
- [ETSI EN 319 102-1 V1.4.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf): bounded historical-validation workflow; complete EN processing remains unsupported
- [RFC 4998](https://www.rfc-editor.org/rfc/rfc4998.html) and
  [RFC 6283](https://www.rfc-editor.org/rfc/rfc6283.html) specify the supported
  DER and XML archive evidence record formats and their renewal modes.
- [RFC 5755](https://www.rfc-editor.org/rfc/rfc5755.html) specifies the selected
  X.509 attribute certificate format used in historical XAdES verification.

## Protocols and encryption

- SAML 2.0 [Core](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf),
  [Bindings](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf),
  [Profiles](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf),
  [Metadata](https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf) and
  [metadata trust](https://docs.oasis-open.org/security/saml/Post2.0/sstc-metadata-iop-os.html)
- SAML 2.0 [Conformance](https://docs.oasis-open.org/security/saml/v2.0/saml-conformance-2.0-os.pdf)
  and [Approved Errata 05](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.html)
- [XML Encryption 1.1](https://www.w3.org/TR/xmlenc-core1/) covers the selected
  GCM/CBC, OAEP, key wrap, ECDH and finite-field DH, ConcatKDF and PBKDF2 profiles.
  The APIs provide Element/Content replacement, EXI octet protection and
  explicit CipherReference transforms.
- [Decryption Transform for XML Signature](https://www.w3.org/TR/xmlenc-decrypt/)
  covers opt-in XML and binary modes with an application-selected decryptor.
- [XPointer Framework](https://www.w3.org/TR/xptr-framework/) covers optional
  scheme fallback, `element()`, `xmlns()` and bounded `xpointer()` child paths.
- [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017.html): RSA-OAEP and PKCS#1 encodings
- [RFC 5208](https://www.rfc-editor.org/rfc/rfc5208.html),
  [RFC 5915](https://www.rfc-editor.org/rfc/rfc5915.html) and
  [RFC 7468](https://www.rfc-editor.org/rfc/rfc7468.html): key and textual encodings
- [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018.html): PBES2, PBKDF2 and PBMAC1
- [RFC 7292](https://www.rfc-editor.org/rfc/rfc7292.html) and
  [RFC 9879](https://www.rfc-editor.org/rfc/rfc9879.html): PKCS#12 and PBMAC1 password integrity
- [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394.html) and
  [RFC 5649](https://www.rfc-editor.org/rfc/rfc5649.html): AES Key Wrap and the
  standalone padded variant
- [RFC 7914](https://www.rfc-editor.org/rfc/rfc7914.html): scrypt for optional
  PBMAC1 key derivation
- [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html) and
  [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.html): EdDSA signatures and
  Ed448 SPKI and PKCS#8 keys
- [RFC 3217](https://www.rfc-editor.org/rfc/rfc3217.html): explicit legacy TripleDES Key Wrap

The [ECP integration guide](saml.md#ecp-2013-holder-of-key) uses
[ECP 2.0 CS01](https://docs.oasis-open.org/security/saml/Post2.0/saml-ecp/v2.0/cs01/saml-ecp-v2.0-cs01.html),
[Channel Binding Extensions CS01](https://docs.oasis-open.org/security/saml/Post2.0/saml-channel-binding-ext/v1.0/saml-channel-binding-ext-v1.0.html),
[HoK SSO CS02](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-holder-of-key-browser-sso-cs-02.pdf)
and [HoK Assertion Profile CS02](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml2-holder-of-key-cs-02.pdf).
Whole-SOAP proof uses [XMLDSig Second Edition §§4.3.3.3, 6.6.4](https://www.w3.org/TR/2008/REC-xmldsig-core-20080610/);
channel bindings use [RFC 5929 §4.1](https://www.rfc-editor.org/rfc/rfc5929.html#section-4.1)
and [RFC 9266](https://www.rfc-editor.org/rfc/rfc9266.html).

Schema imports and includes require explicit resolver authorization.
