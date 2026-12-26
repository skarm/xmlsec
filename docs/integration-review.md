# Integration review for seven XML security profiles

The original seven-profile review starts at `1052c72`. Follow-ups
started at `4263b19` and `f782be3`. This review records the operations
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

With `CollectPreviousSignedData`, serial sealing collects authenticated
path and status material from local validation for each record in the
last parallel group. It replays the edited records without detached TSA
evidence. The new timestamp still takes explicit material. Collection
cannot recover absent historical evidence. Full XAdES-E-ERS lifecycle
coverage and cross-vendor end-to-end preservation remain open. Authority, signer role,
countersignature, policy, algorithm and historical indication checks retain
their documented scope.

[The DSS comparison](ades-review.md#historical-pki-controls) records two
differences with EU DSS 6.5.1. Without an archive, both decisions are
indeterminate with different detailed codes. With one-day CRL freshness,
the native signer control time precedes the earliest signature proof by
119 seconds. DSS retains its original control time and overall success.

## 2. SAML

The SP optionally accepts up to eight correlated plaintext assertions,
selects one session and consumes the IDs atomically. The OpenSAML HTTPS
test IdP accepts separate enveloped and CS01-compatible proof formats.
A JDK producer also exercises the CS01-compatible return proof.
[Configured peer testing](saml.md#ecp-2013-holder-of-key) takes explicit
certificate pins and an HTTPS endpoint. These tests used loopback.
Production HoK and the CS01 proof interpretation remain open.

The [Authority review](saml-authority.md) covers the selected roles.
Go and OpenSAML 5.2.3 exchange signed SOAP files with target-only
encryption for both NameID and a restricted assertion. The keys are
explicit. This does not check deployed key selection. Stock OpenAM
requires an explicit signed mapping order exception and encrypts for
the requester. GSA returns HTTP 400 with Destination and an unsigned
response without it. The SP still requires the configured signatures.

## 3. XPath and XSLT

The `preceding` axis filters during reverse traversal. Its visit budget
includes discarded nodes. The suite resolver opens resources relative
to the checkout root and retains the size and path checks.
Compatibility-mode number and string construction use the first value
after atomization. Bounded boolean predicates extend forward streaming.

Basic XSLT resolves annotation names before checking schema capabilities.
Mode declarations merge explicit typing by precedence and reject
conflicts at the winning precedence. Saxon-HE 12.10 checked selected
controls. No Saxon-EE checks ran in this round.

Full runs used [offline resource snapshots](language-suites.md) and
original publisher assertions.

- Basic XSLT passed 8,053 of 8,091 applicable cases, including
  `context-item-903`. Two earlier runs alongside the other suites
  timed out in `catalog-007`, with 8,052 passes each. The repeat with
  two Go processors passed that case at the default 45-second deadline.
  Timing remains host-dependent. Of the 38 remaining differences,
  36 also occur with schema awareness. The two additional cases are
  `mode-1439` and `json-to-xml-typed-010`.
- Schema-aware XSLT passed 8,761 of 8,808 applicable cases, including
  `catalog-005b`. Streaming passed 2,829 of 2,857 selected cases.
  The differences match all 47 and 28 [tracked cases](xslt-open-cases.md).
  Separate runs passed all 75 reviewed expectations without changing
  the publisher results.

## 4. XML and XSD

Standard canonicalization still requires XML 1.0 representability.
The separate `c14n.XML11Fragment` writer handles XML 1.1 character
references and namespace resets. It has no XMLDSig algorithm URI.
The JDK comparison covers 18 canonicalization combinations and three
XML 1.1 DOM round trips.

The [XSD review](xml-profile-review.md) records 80,983 matches out of
81,226 observations, 46 disagreements, 20 input problems and 177 other
observations outside binary comparison. Xerces agreed with Go on 26 of
the 46, with the publisher on 18 and rejected two earlier. An independent
Xerces replay classified all 20 input failures. Six failed while parsing
instances, eight while parsing schema XML and six while compiling schemas.
The original publisher outcomes remain visible.

## 5. OCSP and PKI

[TLS stapling and responder admission](../pki/ocsphttp/README.md)
support opt-in polling and a shared request budget. A private broker
can enforce the same limits across workers. Process tests cover worker
exit, timeout, lost connections and missing confirmation. A broker restart
resets in-memory counters. Deployments must authenticate the transport
and bound connections and server I/O.

The refresher checks both MaxAge and NextUpdate at publication and use.
The [TSA journal checks](profile-review-211.md) include concurrent issuer
processes and reconciliation of two offline journals before failover.
Operators must stop issuers first. Reconciliation cannot recover markers
lost in both copies. Production clocks, refresh intervals, key custody
and durable storage remain deployment decisions.

## 6. ERS

[The optional extensions](ers-extensions.md) cover encrypted-object
recovery, caller-pinned alternative timestamps and selected DER CMS
layouts. DER supports a pinned, nonempty SEQUENCE as an alternative to
the default OCTET STRING for encryption parameters. XMLERS rejects it.
Applications validate their metadata schema.

Bouncy Castle 1.84 verifies a Go RFC 3161 record over ciphertext.
Go and Java exchange DER records and renewals with a test Ed25519
provider. OpenSSL checks the original imprint and both signatures after
multi-signer DER reordering and renewal. The first signer ID must be
unique and pinned from signing history. OpenSSL also checks ciphertext
imprints and a .NET CMS signature across insertion. Deployed alternative
TSAs, further CMS layouts and other metadata profiles remain open.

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

Go tests, targeted race tests, vet with the interop build tag, lint,
module verification and the documentation checker passed. The isolated
Linux interoperability run reported 2,387 passing tests across 13 reports
and zero skips. It used the cached native image with pinned dnsjava and
stock OpenAM inputs mounted read-only. Independent JDK and OpenSSL checks
also ran on the host. The W3C results above use the combined language and
schema code and retain the publisher differences. Remote workflow and
release packaging results are separate from these local checks.
