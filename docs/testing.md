# Testing

Run from the module root using the Go version in [go.mod](../go.mod).
Make requires a POSIX shell; the interoperability targets also require Bash.
[CI](../.github/workflows/ci.yml) pins tool versions.

```sh
make check                 # modules, docs, vet, tests, CGO-free build
make race
make lint                  # requires golangci-lint
make fmt
make examples
make fuzz FUZZ_ARGS='-time=5s'
```

Without make, use `go test ./...`, `go test -race ./...` and
`go run ./tests/cmd/dev docs`. Ordinary tests need no external XML engines.
FIPS policy tests rerun themselves in a FIPS-only child process when needed.

## Test layout

- Component tests, fuzz targets and benchmarks live beside their implementation.
  Use external test packages for public APIs and internal tests for private state.
- `tests/integration` covers workflows across packages. `tests/testdata/consumer`
  is a separate module; ordinary root tests run it, forwarding `-race` when set.
- Shared helpers live in `internal/testutil`; fixed vectors live in `testdata`.
  Keep generated reports, disposable keys and external checkouts outside Git.

Use test-owned contexts, `t.TempDir`, `t.Cleanup` and `b.Loop`. Test contexts are
canceled before cleanup: a helper that exits during cleanup needs its own bounded
context. Use `testing/synctest` for in-process timer/cancellation tests and
`httptest.NewTestServer` for HTTP tests. External processes and load/memory
measurements retain real clocks; external HTTP clients need a loopback listener.

Keep process-wide allocation, heap and GC measurements sequential. Independent
functional tests may use `t.Parallel`; cleanup must wait for their subtests.

`make docs` checks Markdown links and the [conformance register](conformance.md).
It does not execute cited tests or prove standards conformance.

## Performance

See [performance](performance.md#measure-the-current-code) for benchmarks,
profiles and the optional sustained-load harness.

## Independent engines

The complete Linux interoperability run uses Docker:

```sh
make interop-docker
```

The [image](../build/interop.Dockerfile) supplies native tools, Saxon, released
Shibboleth/Jetty, OpenAM/Tomcat, Google GSA and DSS runtimes, and published schemas/vectors. The build step
downloads the [pinned inputs](../build/interop-inputs.txt) with retries and verifies
SHA-256 on the host and again inside Docker. Transform inputs are pinned in
[a separate manifest](../build/interop-transform-inputs.txt). Override
`INTEROP_INPUT_CACHE` to reuse a prepared cache. CI keys each download cache by
its manifest hash and verifies checksums on restore. A dependency update can
reuse unchanged archives from the preceding cache. System package versions
follow Debian repositories.

The ordinary pull request workflow runs Go checks, including race tests, on
each update. The [interoperability workflow](../.github/workflows/interop.yml)
waits for approval before testing GitHub's proposed merge commit. When the PR is
ready, open its latest interoperability run in Actions and approve the `interop`
environment. After the checks pass, merge the PR manually. New commits cancel
the previous interoperability run and create a new run awaiting approval.

Before using this workflow, create the `interop` environment in the repository
settings and configure **Required reviewers**. Leave **Prevent self-review**
off if you need to approve your own PRs. After the first successful PR run,
require the `interop` status check for `master` and enable **Require branches
to be up to date before merging**. Both workflows also support manual runs for
a branch. A manual interoperability run reports `interop (manual)`.

The interoperability workflow runs two transform partitions and one job with
external engines and deployed services in parallel. It assigns discovered
`TestCompare` functions to partitions in round-robin order. Each transform job
builds an image with Saxon and XML tools. The `interop` check requires all three
jobs to pass.

To rerun one CI job locally:

```sh
XMLSEC_INTEROP_TRANSFORM_PARTS=2 XMLSEC_INTEROP_TRANSFORM_PART=1 make interop-docker INTEROP_DOCKER_TARGET=transforms
make interop-docker INTEROP_DOCKER_TARGET=native
```

Runtime networking is disabled except for the container's loopback. The full
recipe runs race tests, generates local historical fixtures, starts official DSS
6.5.1 and performs both external suites. `XMLSEC_REQUIRE_INTEROP=1` makes every
skipped test, failure, empty run or incomplete JSON test stream fail the gate.
Transform comparisons use two workers in the image (`XMLSEC_INTEROP_SHARDS`,
1–8). Each worker takes the next comparison when free and runs it in an isolated
Go process with a 45-minute limit. Independent cases in the largest tables run
in parallel, bounded by `XMLSEC_INTEROP_PARALLEL` (1–8, two in the image).
Together these settings allow at most four active comparison JVMs at once in the
image. Saxon 12.10 query and serialization helpers reuse a bounded pool of JVMs
within each comparison. Every request loads isolated Saxon classes and creates a
fresh CLI processor, configuration and document pool, including fresh static
serializer tables; output bytes and failure diagnostics are still checked for
every case. Saxon 9.4 and the specialized compiler invocations retain their
separate processes. Set `XMLSEC_SAXON_PROCESS=1` to use separate processes for all
Saxon requests when comparing behavior or timing. Both parallelism settings
default to one on a prepared host.

For a prepared host:

```sh
make interop
make interop INTEROP_ARGS='-suite=all -xmlsec1=/absolute/path/to/xmlsec1'
```

The portable suite needs OpenSSL 3+, JDK 21+, a C compiler, pkg-config and libxml2
headers. Optional checks skip when unconfigured; tests never install dependencies.
Known disagreements are recorded in [compatibility](compatibility.md#known-oracle-differences).

### OCSP interoperability

The RFC 9919 Appendix B request and response are checked by the ordinary
`pki` suite. On a host with OpenSSL, run the signed and batched transaction
exchange and the loopback HTTP exchange:

```sh
go test -tags=interop -count=1 ./tests/interop \
  -run '^TestOCSP(SignedBatchRequest|BatchResponse|HTTP)OpenSSL$' -args -suite=portable
```

### SAML interoperability

The `opensaml` suite uses OpenSAML 5.2.3 from the pinned Shibboleth distribution.
Set `OPENSAML_CLASSPATH` to its JARs and dependencies. A selected run fails for
missing dependencies or another engine version:

```sh
go test -tags=interop -count=1 -timeout=5m ./tests/interop \
  -run '^TestOpenSAML' -args -suite=opensaml
go test -tags=interop -count=1 -timeout=5m ./tests/interop \
  -run '^TestECPProofJava$' -args -suite=portable
```

OpenSAML checks HoK certificates, channel comparison, independently generated ECP
return messages, authority queries, assertion-ID requests and NameID Mapping.
The JDK's JSR 105 implementation exchanges whole-SOAP RSA/ECDSA proofs across all
six C14N forms. These checks cover components and messages, not a deployed HoK IdP.
`TestUnsolicitedSAMLNativeSignatures` uses JSR 105 and OpenSSL to check an
IdP-initiated login and signed responses with forbidden request correlation.

Deployed-server tests use the production Go authority client and test-owned
accounts, keys and loopback listeners. All are included by `-suite=all`:

- `-suite=shibboleth`: set `SHIBBOLETH_DIST` and `JETTY_HOME` for Shibboleth IdP
  5.2.3 and Jetty 12.1.14. `TestShibbolethAuthorityHTTP` checks signed,
  AES-128-GCM/OAEP-SHA256 AttributeQuery results. Early security errors can be
  unsigned; the test checks their TLS-authenticated status separately, while the
  Go signature verifier rejects them.
- `-suite=authority-http`: set `OPENAM_DIST`, `TOMCAT_HOME` and `GSA_DIST` for
  OpenAM 16.1.4, Tomcat 11.0.27 and Google GSA adaptor 4.1.4. Select with:

```sh
go test -race -tags=interop ./tests/interop \
  -run '^Test(OpenAM|GoogleGSA)AuthorityHTTP$' -args -suite=authority-http
```

OpenAM covers AuthnQuery, AssertionIDRequest and NameID Mapping. Its test WAR
requires a [serializer-order patch](../build/openam-nameid-order.patch), built by
[patch-openam.sh](../build/patch-openam.sh); this does not establish stock OpenAM
Mapping compatibility. The test rejects OpenAM's nonconforming top-level
InvalidNameIDPolicy status. Mapping uses explicitly permitted AES-128-CBC/RSA-v1.5
after signature verification and encrypts to the requester, without proving the
target-only encryption profile. OpenAM's loopback HTTP connector uses explicit
HTTP permission.

GSA covers AuthzDecisionQuery over HTTPS and returns unsigned XML. The Go verifier
rejects those responses; wire checks do not grant verified authorization. Requests
omit the optional Destination because GSA cannot determine its receiver URI when
that field is present. Selected deployments fail on missing runtimes or server
startup errors. See [authority integration](saml-authority.md) for API contracts.

### Transform comparison inputs

Transform comparisons additionally use prepared inputs outside the repository:

- `SAXON_CLASSPATH`: [Saxon HE 12.10](https://github.com/Saxonica/Saxon-HE/releases/tag/SaxonHE12-10)
  and resolver dependencies. Archive SHA-256:
  `1c7db9f726df835349c64edd631de0310eca31291100230064eba153f607b0be`.
- `SAXON20_CLASSPATH`: [Saxon HE 9.4.0-9](https://repo.maven.apache.org/maven2/net/sf/saxon/Saxon-HE/9.4.0-9/Saxon-HE-9.4.0-9.jar)
  for strict XSLT 2.0 comparisons. JAR SHA-256:
  `c52862d33cd5bb34ed20d48a5ff62bc475e4279c16fd13460a19f726d1dcf62f`.
- `SERIALIZATION_SCHEMA_DIR`: extracted W3C Serialization 3.0/3.1 schemas;
  `JSON_SCHEMA_FILE`: the XSLT JSON schema. The tests verify their pinned hashes.
  See [language evidence](language-suites.md#executable-clause-and-failure-evidence).

Pinned QT3/XSLT catalogs have a separate [runner](language-suites.md).
A selected passing run is not a complete language-conformance result.

After preparing the inputs described in
[language evidence](language-suites.md#executable-clause-and-failure-evidence),
run `go run ./tests/cmd/dev proof configure` once with the six input variables
and a working Java executable on PATH. This stores their paths in a
checkout-specific directory under the OS user cache, outside the repository.
The four language evidence/residual tests then run from an ordinary IDE or
`go test` invocation. Missing or stale captures and all thirteen catalog reports
are rebuilt automatically for the current sources and register. The first run
can take several minutes; subsequent runs reuse the matching snapshot.
Explicit environment inputs override cached paths. Unconfigured checkouts retain
optional external tests. `go run ./tests/cmd/dev proof prepare` warms the evidence
cache without running the final gate.
Published reference values (`P3_VECTOR`) are logged only during `proof capture`;
the runner enables `XMLSEC_PROOF_CAPTURE=1` in its child process automatically.

## xmlsec1 comparisons

The `xmlsec` suite requires OpenSSL-backed xmlsec1 1.3.10+ and matching headers;
EdDSA/PBMAC1 checks require OpenSSL 3.5+. Select the executable with `XMLSEC1`
or `-xmlsec1`.

```sh
go test -tags=interop -count=1 -timeout=15m ./tests/interop \
  -run '^TestXMLSec' -args -suite=xmlsec
```

## XAdES baseline and historical checks

`TestXAdESBaselineFormats` uses xmlsec1, OpenSSL and xmllint. Set `XADES_SCHEMA_DIR`
to the ETSI XAdES V1.3.1 schemas and W3C2008 XMLDSig import; tests verify their pins.
`XMLSEC_REQUIRE_P7_PROOFS=1` makes missing proof dependencies fail.

Historical DSS comparisons use the official
[DSS 6.5.1 bundle](https://ec.europa.eu/digital-building-blocks/artifact/repository/esignaturedss/eu/europa/ec/joinup/sd-dss/dss-demo-bundle/6.5.1/dss-demo-bundle-6.5.1.zip),
SHA-256 `f0e10bb218795b966824887a8c73b555ab9d88a8e84997882d3e5a807cc9cb37`.
Extract its Tomcat directory, then run:

```sh
XMLSEC_P7_EXPORT_FIXTURES=/tmp/xmlsec-history go test ./xades \
  -run '^TestHistoricalExpiredTSAArchiveEvidence$' -count=1
XMLSEC_DSS_TOMCAT=/path/to/extracted/apache-tomcat-11.0.27 \
XMLSEC_DSS_FIXTURE_DIR=/tmp/xmlsec-history XMLSEC_DSS_CA_PEM=root.pem \
XMLSEC_DSS_IMAGE=xmlsec-interop:local sh build/dss.sh
```

The [script](../build/dss.sh) verifies the WAR, uses only the fixture CA and runs
DSS and Go inside an offline container. `XMLSEC_DSS_REPORT_DIR` selects saved
reports. These checks compare the documented historical subset, not complete
ETSI validation.

`TestDERRecordBouncyCastleFixture` verifies independently generated DER ERS
with a reduced hash tree and both renewal kinds. `TestXMLERSNativeRenewals`
uses libxml2 and OpenSSL to verify canonicalized XMLERS inputs and timestamp
imprints. `TestERSGroupBindings` checks three-object groups, both DER digest
orders, SHA-512 hash renewal and timestamp renewal after DER hash renewal.
OpenSSL verifies each reconstructed input and rejects a one-bit change.
Both record verifiers reject an incomplete group.

```sh
go test -count=1 ./evidence/ers
go test -count=1 -tags interop ./tests/interop -run '^Test(ERSGroupBindings|XMLERSNativeRenewals)$' -args -suite portable
```

The XAdES tests also cover local Manifest inputs, historical recovery
of a serial predecessor and composition with nested countersignatures.

Interop command failures save stdout/stderr in `t.ArtifactDir()`. Retain artifacts
with `go test -artifacts -outputdir=/absolute/path`; `-json` includes suite metadata.
