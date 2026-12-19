// Package schema compiles the W3C XMLDSig 1.1 grammars for offline syntax
// validation. Schema validity does not authenticate any content, establish key
// trust or permit a signature algorithm. Verify the original snapshot separately.
package schema

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/resource"
	"github.com/skarm/xmlsec/xsd"
)

const (
	coreHash  = "d102ad3df7664c307e0c2c776ba4a90513b1969974d8a940bae1a77f9f21e15d"
	extraHash = "5e01d78590a7d362a14b743be118dc0d1a4b184a26dd4ca56d6db1536a342de2"
	coreURI   = "https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/xmldsig-core-schema.xsd"
)

// Compile accepts the original xmldsig-core-schema.xsd and xmldsig11-schema.xsd
// from the 11 April 2013 Recommendation, in that order. Both inputs are pinned
// by SHA-256. No network or filesystem access is performed. Reuse the result
// with Validate for a standalone Signature or ValidateType for a named type.
func Compile(ctx context.Context, core, extra []byte) (*xsd.Schema, error) {
	if fmt.Sprintf("%x", sha256.Sum256(core)) != coreHash || fmt.Sprintf("%x", sha256.Sum256(extra)) != extraHash {
		return nil, errors.New("xmldsig: unexpected W3C schema revision")
	}
	// The pinned core schema already declares xmlns:ds explicitly. Its DTD
	// contributes no other referenced declarations. Remove it before parsing.
	_, body, _ := bytes.Cut(core, []byte("]>"))
	src := bytes.Replace(extra, []byte("<import namespace"), []byte(`<import schemaLocation="`+coreURI+`" namespace`), 1)

	doc, err := document.Parse(ctx, src, document.DefaultLimits())
	if err != nil {
		return nil, err
	}

	return xsd.Compile(ctx, doc, xsd.CompileOptions{Resolver: resource.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
		if uri != coreURI {
			return nil, xsd.ErrLocationAbsent
		}

		return io.NopCloser(bytes.NewReader(body)), nil
	})})
}
