# xmlsec

## Contents

- [What you can do](#what-you-can-do)
- [Quick start](#quick-start)
- [API principles](#api-principles)
- [Status and compatibility](#status-and-compatibility)
- [Documentation and examples](#documentation-and-examples)

A Go library for signing, verifying and encrypting XML. It also provides XML
canonicalization, XPath/XSLT, offline certificate and signature evidence
verification, and supported SAML WebSSO flows. Builds without CGO.

## What you can do

- **Sign and verify XML documents** with XMLDSig, including enveloped, enveloping
  and detached signatures.
- **Encrypt and decrypt XML or bytes** with AES-GCM, using direct keys, RSA-OAEP,
  AES Key Wrap or ECDH-ES/ConcatKDF.
- **Select, transform and canonicalize XML** with XPath, XSLT and canonicalization
  APIs for documents, subtrees and node sets.
- **Work with keys, certificates and signature evidence** using PEM/DER,
  protected PKCS#8/PKCS#12 containers, offline PKIX validation, CMS, timestamps
  and supported XAdES profiles.
- **Build solicited SAML WebSSO flows** for service providers and identity
  providers, with signed metadata, POST/Redirect/Artifact bindings, bearer and
  holder-of-key ECP, and state/replay stores. Separate APIs handle logout,
  identifier management, authority queries and assertion retrieval.

The optional [CLI](docs/cli.md) exposes operations through the same public APIs.

## Quick start

Requires **Go 1.27.4 or later**.
To try the library in a new project:

```sh
mkdir invoice-demo
cd invoice-demo
go mod init example.com/invoice-demo
go get github.com/skarm/xmlsec
```

Save the following as `main.go`. It generates a temporary ECDSA key, signs an
invoice, serializes and reparses the signed XML, then verifies the signature
against that key and the expected root element.

```go
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"log"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xmldsig"
)

func main() {
	ctx := context.Background()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	doc, err := document.Parse(ctx, []byte(
		`<Invoice xmlns="urn:example:invoice" ID="invoice-1"><Amount currency="EUR">125.00</Amount></Invoice>`,
	), document.DefaultLimits())
	if err != nil {
		log.Fatal(err)
	}

	signed, err := xmldsig.SignEnveloped(ctx, doc, key, xmldsig.SignOptions{})
	if err != nil {
		log.Fatal(err)
	}

	xml, err := signed.XML(ctx)
	if err != nil {
		log.Fatal(err)
	}

	received, err := document.Parse(ctx, xml, document.DefaultLimits())
	if err != nil {
		log.Fatal(err)
	}

	verified, err := xmldsig.Verify(ctx, received, key.Public(), xmldsig.VerifyOptions{
		ExpectedRoot: document.Name{Space: "urn:example:invoice", Local: "Invoice"},
	})
	if err != nil {
		log.Fatal(err)
	}

	// Read application data from the verified snapshot.
	fmt.Println("Verified:", verified.Root().Name().Local)
}
```

Run it with `go run .`. Expected output:

```text
Verified: Invoice
```

The generated key is only for this example. In an application, use your own
signing key and obtain the verification key from a trusted configuration.
Keys and certificates embedded in XML do not establish trust.

Public APIs live in packages such as `document`, `xmldsig`, `xmlenc` and
`transform` under `github.com/skarm/xmlsec`; the module root has no Go package.
If you already have this repository checked out, run `go run ./examples/basic`
for a similar signing and verification example.

## API principles

- **Immutable XML snapshots.** Signing, decrypting and replacing XML return new
  documents. Use element and node handles from the relevant snapshot; after
  verification, read the authenticated content from the verified result.
- **Explicit trust and coverage.** The application supplies trusted keys and
  identifies the content it expects to be signed. Certificate trust and protocol
  validation are separate from XML signature verification.
- **Controlled resource access.** Parsers and operations expose limits; external
  resources require explicit resolvers and policies. Offline trust verification
  does not automatically fetch certificates or revocation data.
- **Context-aware operations.** Operations accept `context.Context` for
  cancellation. See the [API guide](docs/usage.md) for ownership, concurrency and
  I/O contracts, and [streaming and memory](docs/streaming.md) for storage behavior
  and record processing.

## Status and compatibility

Starting with v1.0.0, the module preserves source compatibility for the public
Go API of every importable public package across 1.x releases. See the
[compatibility policy](docs/compatibility.md#public-api) for details.
The library implements specific profiles of the listed standards. Full standards
conformance and an independent security audit have not been established.

The default document parser rejects DTDs and external entities. Select
`document.DTDProfile` for bounded, nonvalidating DTD processing. XPath/XSLT
language input also supports bounded DTD processing. Both require an explicit
resolver for external entities. See [XML input profiles](docs/transforms.md#xml-input-profiles).
XML 1.1 uses an opt-in parser profile. The `xsd` package validates documents
against explicitly selected schemas. The XPath/XSLT engine implements selected XPath 1.0/2.0/3.0/3.1
and XSLT 1.0/2.0/3.0 features. Complete Basic XSLT conformance remains open;
[validation profiles](docs/language-baseline.md) define the required suite checks.
The engine supports selected schema-aware operations and a bounded
[forward streaming profile](docs/streaming.md#guaranteed-streamable-forward-selection).
SAML support covers solicited and IdP-initiated WebSSO, including encrypted assertions, identifiers and attributes,
SLO, Artifact/SOAP, bearer and X.509 holder-of-key ECP/PAOS, and NameID management.
See [SAML integration](docs/saml.md) for supported editions and state contracts,
and [authority integration](docs/saml-authority.md) for queries, assertion retrieval
and NameID Mapping.

See [compatibility](docs/compatibility.md) for supported profiles, exclusions and
known interoperability differences, and [standards](docs/standards.md) for primary
sources. Contributors maintain a [requirements and evidence register](docs/conformance.md);
its consistency checks do not establish full standards conformance.

## Documentation and examples

- **XML signatures:** [basic signing](examples/basic),
  [detached signatures](examples/detached), [multiple signatures](examples/multisig)
  and [KeyInfo](examples/keyinfo).
- **Encryption and trust:** [encryption](examples/encryption),
  [key formats](examples/keys) and [certificate and evidence verification](examples/trust).
- **XML processing:** [XPath/XSLT guide](docs/transforms.md),
  [transform examples](examples/transforms) and [streaming and memory](docs/streaming.md).
- **SAML:** [integration guide](docs/saml.md),
  [authority queries and mapping](docs/saml-authority.md),
  [WebSSO example](examples/sso) and [Redirect binding](examples/redirect).
- **Reference:** [API guide](docs/usage.md), [all examples](examples),
  [CLI](docs/cli.md), [package architecture](docs/architecture.md) and
  [security policy](SECURITY.md).

### Development

From the repository root, with Go, make and a POSIX shell:

```sh
make check race examples
```

See [testing and profiling](docs/testing.md) for lint, fuzzing and optional native
interoperability checks. Build the CLI with `make build` (`bin/xmlsec`), or run
`go run ./cmd/xmlsec --help`.

### License

[MIT](LICENSE). Third-party notices are retained in adapted sources and
[licenses](licenses). See [XPath/XSLT source provenance](docs/engine-origin.md)
for origins and local modifications.
