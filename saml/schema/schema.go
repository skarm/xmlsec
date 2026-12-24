// Package schema compiles the published SAML 2.0 protocol, assertion and
// metadata schemas with a closed set of W3C dependencies. Schema validity
// alone provides no message authentication or authorization.
package schema

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"

	"github.com/skarm/xmlsec/saml/internal/profile"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/resource"
	"github.com/skarm/xmlsec/xsd"
)

// ErrSource indicates an absent or unrecognized schema source.
var ErrSource = errors.New("invalid SAML schema source")

// Set contains an immutable XSD 1.0 schema for offline validation.
type Set struct{ compiled *xsd.Schema }

const (
	base      = "https://docs.oasis-open.org/security/saml/v2.0/"
	assertion = "saml-schema-assertion-2.0.xsd"
	protocol  = "saml-schema-protocol-2.0.xsd"
	metadata  = "saml-schema-metadata-2.0.xsd"
	dsig      = "xmldsig-core-schema.xsd"
	enc       = "xenc-schema.xsd"
	xml       = "xml.xsd"
)

// Digests returns the required basenames and hexadecimal SHA-256 digests.
func Digests() map[string]string {
	return map[string]string{
		assertion: "006eb7553843cb7baa9b08da2a9d444346c0e982fb9d9293babe08ede680924b",
		metadata:  "204bc7991055dbb889307abbd2ff58022753897dd7064a4d1ca13eb737d2617a",
		protocol:  "554250583cd5eacc6ce5f094f6ff50fc2547972c436dc96e2e7eb41abf2c817e",
		enc:       "5dd57f074870e1d91f7eb814aa92967cefcce9011a86adf5e12a769fcf2a237e",
		xml:       "61960fb3131e38022caad5360e2f33a3382578ab3c80cd58bd74320ede61b20c",
		dsig:      "35cf8197da812c85e40d57891b35c94187569ed474a2dac813ce5090dafcd35c",
	}
}

// Compile accepts the six original files keyed by basename. It never follows
// schema hints from instance documents or performs network retrieval.
func Compile(ctx context.Context, files map[string][]byte) (*Set, error) {
	return compile(ctx, files, nil)
}

// CompileWithExtension adds one trusted application schema in a separate
// namespace. Its imports may only resolve to the pinned documents. It cannot
// grant protocol permissions or replace a published SAML component.
func CompileWithExtension(ctx context.Context, files map[string][]byte, extension []byte) (*Set, error) {
	if len(extension) == 0 || len(extension) > 1<<20 {
		return nil, ErrSource
	}

	return compile(ctx, files, extension)
}

func compile(ctx context.Context, files map[string][]byte, extension []byte) (*Set, error) {
	if ctx == nil {
		return nil, ErrSource
	}

	pins := Digests()

	sources := make(map[string][]byte, len(pins))
	for name, pin := range pins {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		data := files[name]
		if len(data) > 1<<20 {
			return nil, ErrSource
		}

		digest := sha256.Sum256(data)
		if hex.EncodeToString(digest[:]) != pin {
			return nil, ErrSource
		}
		// These two pinned documents explicitly declare their namespace bindings.
		// Exclude the external DTD, whose entities the schemas do not reference.
		if name == dsig || name == enc {
			_, data, _ = bytes.Cut(data, []byte("]>"))
		}
		// The pinned ASCII assertion file is also valid UTF-8.
		if name == assertion {
			_, data, _ = bytes.Cut(data, []byte("?>"))
		}

		sources[name] = data
	}

	locations := map[string]string{
		base + protocol: protocol, base + metadata: metadata, base + assertion: assertion,
		"http://www.w3.org/TR/2002/REC-xmldsig-core-20020212/" + dsig: dsig,
		"http://www.w3.org/TR/2002/REC-xmlenc-core-20021210/" + enc:   enc,
		"http://www.w3.org/2001/xml.xsd":                              xml,
	}
	resolver := resource.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
		name, ok := locations[uri]
		if !ok {
			return nil, ErrSource
		}

		return io.NopCloser(bytes.NewReader(sources[name])), nil
	})

	wrapper := `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
 <xs:import namespace="urn:oasis:names:tc:SAML:2.0:protocol" schemaLocation="saml-schema-protocol-2.0.xsd"/>
 <xs:import namespace="urn:oasis:names:tc:SAML:2.0:metadata" schemaLocation="saml-schema-metadata-2.0.xsd"/>
 </xs:schema>`

	if extension != nil {
		data := bytes.Clone(extension)

		ns, err := extensionNamespace(ctx, data)
		if err != nil {
			return nil, err
		}

		const file = "application.xsd"

		locations[base+file] = file
		sources[file] = data
		wrapper = strings.TrimSuffix(wrapper, "</xs:schema>") + `<xs:import namespace="` + ns + `" schemaLocation="application.xsd"/></xs:schema>`
	}

	root, err := document.Parse(ctx, []byte(wrapper), document.DefaultLimits())
	if err != nil {
		return nil, err
	}

	compiled, err := xsd.Compile(ctx, root, xsd.CompileOptions{Version: xsd.Version10, BaseURI: base + "all.xsd", Resolver: resolver})
	if err != nil {
		return nil, err
	}

	return &Set{compiled}, nil
}

// Validate returns annotations for the original document. Use the original
// snapshot for signature verification, without inserting schema defaults.
func (s *Set) Validate(ctx context.Context, d *document.Document) (*xsd.Result, error) {
	if s == nil || s.compiled == nil {
		return nil, ErrSource
	}

	return s.compiled.Validate(ctx, d)
}

func extensionNamespace(ctx context.Context, data []byte) (string, error) {
	d, err := document.Parse(ctx, data, document.DefaultLimits())
	if err != nil {
		return "", err
	}

	const xs = "http://www.w3.org/2001/XMLSchema"

	ns, _ := d.Root().Attribute(document.Name{Local: "targetNamespace"})
	if d.Root().Name() != (document.Name{Space: xs, Local: "schema"}) || !profile.URI(ns) || strings.ContainsAny(ns, "<>&\"'") {
		return "", ErrSource
	}

	if strings.HasPrefix(ns, "urn:oasis:names:tc:SAML:") || strings.HasPrefix(ns, "http://www.w3.org/") {
		return "", ErrSource
	}

	for _, child := range d.Root().Children() {
		if child.Name().Space != xs {
			continue
		}

		switch child.Name().Local {
		case "include", "redefine", "override":
			return "", ErrSource
		case "import":
			loc, _ := child.Attribute(document.Name{Local: "schemaLocation"})
			if loc != assertion && loc != protocol && loc != metadata {
				return "", ErrSource
			}
		}
	}

	return ns, nil
}
