# Integration review for seven XML security profiles

The original seven-profile review starts at `1052c72`. The follow-up
uses `4263b19` as its baseline. This review records the operations
exercised together and the limits of the evidence. The
[conformance register](conformance.md) tracks individual contracts.

## 1. XAdES and historical validation

Direct, mixed and ordered external qualifying properties support serial
and parallel sealing, selected-record renewal and historical replay.
[The historical review](ades-review.md#sealing-records) describes the
opt-in embedded material and time checks. JDK and OpenSSL independently
check selected group and timestamp renewal inputs. The opt-in SignedData
path adds certificates, CRLs and OCSP responses to a new or preceding
RFC 3161 token. DER and XMLERS renewal check the original token binding
and revalidate before requesting the next timestamp. OpenSSL verifies
the CMS signature before and after the edit.

The caller supplies material for every parallel record before serial
sealing. Automatic collection, full XAdES-E-ERS lifecycle coverage and
cross-vendor end-to-end preservation remain open. Authority, signer role, countersignature,
policy, algorithm and historical indication checks retain their documented
scope.

[The DSS comparison](ades-review.md#historical-pki-controls) records two
differences with EU DSS 6.5.1. Without an archive, both decisions are
indeterminate with different detailed codes. With one-day CRL freshness,
the native signer control time precedes the earliest signature proof by
119 seconds. DSS retains its original control time and overall success.

## 2. SAML

The SP optionally accepts up to eight correlated plaintext assertions,
selects one session and consumes the IDs atomically. The OpenSAML HTTPS
test IdP accepts separate enveloped and CS01-compatible proof formats.
Both paths check the presenter, recipient, signed response, session and
replay. [Configured peer testing](saml.md#ecp-2013-holder-of-key) takes
explicit certificate pins and an HTTPS endpoint. The tests used loopback.
Production HoK deployment and the CS01 proof interpretation remain open.

The [Authority review](saml-authority.md) covers the selected roles.
Stock OpenAM needs an explicit signed mapping order exception and
encrypts for the requester. Target-only decryption is a local control.
GSA returns HTTP 400 with Destination and an unsigned response without it.
The SP still requires the configured signatures.

## 3. XPath and XSLT

The `preceding` axis now filters during reverse traversal. Its visit
budget still includes discarded nodes. The suite resolver opens resources
relative to the checkout root and retains the size and path checks.
The unmodified `catalog-005b` assertion passed at the default 45-second
deadline both during profiling and on the integrated code. The baseline
had timed out intermittently. Timing remains host-dependent.

Compatibility-mode number and string construction use the first value
after atomization. Bounded boolean predicates extend forward streaming.
Saxon-HE 12.10 checked selected controls. Licensed Saxon-EE and complete
Basic XSLT verification remain open.

The [open cases](xslt-open-cases.md) track 47 schema-aware and 28
streaming differences. The original expectations remain in the pinned
catalog. The [suite runner](language-suites.md) uses local resource
snapshots for the two HTTP-dependent unparsed-text cases.

## 4. XML and XSD

Explicit XML 1.1 preprocessing accepts trees representable in XML 1.0.
The JDK comparison covered 18 combinations. Bare NOTATION values now
fail even through dynamic types, list items and union members. XSD 1.1
uses case-sensitive Unicode 17 block names. Additional URI controls
distinguish whitespace collapse from percent decoding.

The [XSD review](xml-profile-review.md) records 80,983 matches out of
81,226 observations, 46 disagreements, 20 input problems and 177 other
observations outside binary comparison. The new value checks leave
these counts unchanged. Xerces agreed with Go on 26 of the 46, with
the publisher on 18 and rejected two earlier. The review documents
the edition choices and unresolved publisher differences.

## 5. OCSP and PKI

[TLS stapling and responder admission](../pki/ocsphttp/README.md) were
exercised with Go TLS and OpenSSL. Limits are per responder instance.
Production clock, refresh scheduling, shared budgets, key custody and
durable TSA serial allocation remain application responsibilities.

## 6. ERS

[The optional extensions](ers-extensions.md) cover encrypted-object
reconstruction and recovery, caller-pinned alternative timestamps and
selected DER CMS layouts. Multi-signer SignedData requires an exact,
unique first signer ID from trusted signing history. OpenSSL checks the
original imprint and both signatures after DER reordering and renewal.
It also checks ciphertext imprints and a .NET CMS signature across
insertion. The alternative Ed25519 TSA is a test provider. Cross-vendor
ERS extension exchange, further CMS layouts and other encryption metadata
profiles remain open.

## 7. XML Encryption

[Native controls](profile-review-211.md) retain the original RSA-OAEP
KeySize and empty-content cases. Apache Santuario Java 3.0.6 and Go
exchanged explicit AES-GCM 256 and RSA-OAEP 2048 sizes, twelve empty
Content combinations and four CBC variants in both directions. The Java
sender declares the sizes from the keys before serialization. Both Go and
Santuario with Bouncy Castle rejected zero-length CBC padding.

xmlsec1 1.3.10 and 1.3.13 reject explicit RSA KeySize 2048 during
parameter parsing and fail to replace empty XML content after successful
buffer decryption. Version 1.3.10 also accepts a zero CBC padding length.
These peer differences remain visible.

## Verification

The local checks included Go tests, targeted race tests, vet, lint and
the documentation checker. The isolated Linux native interoperability
run reported 2,364 passing tests across 13 reports and zero skips.
The latest XAdES renewal checks also ran separately with JDK and OpenSSL
on Linux. The native run used the locally cached image with pinned
dnsjava and stock OpenAM inputs mounted read-only. Remote workflow and
release packaging results are separate from these local checks.
