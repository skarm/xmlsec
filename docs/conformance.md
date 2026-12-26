# Normative traceability

[conformance.json](conformance.json) is a development register linking standards
requirements to implementation and evidence. It is read by `make docs`, language
proof capture and the [language validation gate](language-suites.md#executable-clause-and-failure-evidence).
It is not runtime configuration and application users do not need to read it.

The [review of 211 profile requirements](profile-review-211.md) records the
checks and [local deployment controls](profile-review-211.md#local-deployment-controls) for canonicalization, XML Encryption,
lightweight OCSP, timestamping and key containers.

The [XML profile review](xml-profile-review.md) records the 194 XML Security,
XML 1.1 and XML Schema validation checks, including independent comparisons
and unresolved publisher cases.

The [XMLDSig review](xmldsig-review.md) links the 269 checks in register order,
including the scope of the optional archive and external provider APIs.

The [XAdES property checks](xades-review.md) and [historical AdES review](ades-review.md)
distinguish signed claims from independently authenticated evidence.
The [ERS comparisons](testing.md) cover the direct RFC 3161 profile.
[Additional ERS tests](ers-extensions.md) check encrypted objects, explicit
timestamp providers and CMS placement. Cross-vendor exchange of those
extensions remains open.

The [SAML Core review](saml-core-review.md) explains the independent Web SSO
checks and the optional offline schema set. See also the
[Authority comparisons](saml-authority.md) for the deployed services and
their application-specific trust conditions.

The review started with 926 SAML, 282 XAdES, 31 historical AdES and six
ERS entries with gaps. These counts describe the entries under review,
not the complete inventories of the standards. The register keeps the
restricted claims for these profiles. In particular, the Authority, ERS
and XAdES sealing inventories are partial. For historical validation,
the [DSS comparison](ades-review.md#historical-pki-controls) records where
the two implementations produce different diagnostics and control times.

## Register structure

- `documents`: selected standard editions, sources and reviewed errata.
- `profiles`: roles, operation modes and their requirement matrix.
- `requirements`: supported capabilities and their test files.
- `normative_requirements`: individual contracts, applicability, implementation,
  positive/negative tests, independent evidence, policy and remaining gaps.
- `residual_evidence`: reviewed explanations and causal checks for remaining
  publisher-suite failures.

Capability counts and suite pass rates are not percentages of standards coverage.
The pinned standard and adopted corrections control the meaning of each contract.

## Implementation, policy and applicability

Implementation, policy and evidence are separate states. An implemented algorithm
may be forbidden by default; denying it does not close an implementation gap.
Missing code does not make a mandatory requirement inapplicable.

Incomplete profiles retain their gaps and closure criteria. A full claim needs a
complete reviewed inventory, implemented applicable requirements and sufficient
local and independent evidence. The full claims for PKI and CMS apply to the
specific roles and operations in their matrices. The December 2026 review
covers 142 applicable PKI and 70 CMS contracts. Three PKI issuance duties
do not apply to the verifier role.

The PKI profile uses explicit roots and offline evidence. Historical Teletex
characters outside the invariant repertoire require exact DER comparison.
The CMS profile supports RSA-OAEP, ephemeral-static ECDH with SHA-256 and
pre-shared AES wrapping keys. Password recipients and private recipient
algorithms are outside this set. BER input is schema-specific. Protected
attributes, certificates and CRLs retain DER requirements. Embedded revocation
evidence requires explicit configuration and authentication. The register
does not claim every optional algorithm, private syntax or application policy.
See the [independent review](../testdata/pkix-review/README.md).

## Evidence and validation

```sh
make docs
```

The checker validates schema, IDs, states, document/profile/mode associations,
source editions, errata, policy and matrix consistency. Referenced code, fixtures,
exported APIs and test functions must exist inside the repository.

Local coverage names real Go tests, including positive and negative cases.
Independent coverage needs external fixtures or a declared processor/publisher
case; an internal round trip alone is insufficient. The static checker does not
run those tests or assess the quality of their assertions.

Language proofs additionally bind reports and exact passing subtests to current
source/register hashes. The executable gate rejects stale captures, skipped
witnesses and unclassified failures. See the [capture commands](language-suites.md#executable-clause-and-failure-evidence).

## Current boundaries

Supported profiles and exclusions live in [compatibility](compatibility.md),
primary sources in [standards](standards.md), and full-catalog configurations in
[language-baseline](language-baseline.md). The register tracks selected contracts separately from
publisher discrepancies and deployment assumptions. A consistent register does not establish complete conformance or an
independent security audit.
