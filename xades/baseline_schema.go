package xades

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/resource"
	"github.com/skarm/xmlsec/xsd"
)

// PropertySchemas validates XML against the published EN 319 132-1 V1.3.1
// schemas and their 2008 XMLDSig dependency. It confers no cryptographic trust.
type PropertySchemas struct{ schema *xsd.Schema }

// CompilePropertySchemas checks the exact published file hashes before compiling
// 1913201-XAdES01903v132.xsd, 1913201-XAdES01903v141.xsd and the W3C 2008
// xmldsig-core-schema.xsd. Compilation performs no external retrieval.
func CompilePropertySchemas(ctx context.Context, v132, v141, dsig []byte) (*PropertySchemas, error) {
	if ctx == nil {
		return nil, ErrProfile
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	for _, file := range []struct {
		raw []byte
		pin string
	}{
		{v132, "457745286eaa292ae1aaa6e976e0f30eeceb0a37cc2301151576175e0ae1986c"},
		{v141, "286bd63f122aafb907c03724c5959455d114020e523631cc22e90c5f5aa667e2"},
		{dsig, "35cf8197da812c85e40d57891b35c94187569ed474a2dac813ce5090dafcd35c"},
	} {
		const maxFile = 1 << 20
		if len(file.raw) > maxFile {
			return nil, ErrProfile
		}

		sum := sha256.Sum256(file.raw)
		if hex.EncodeToString(sum[:]) != file.pin {
			return nil, ErrProfile
		}
	}
	// The pinned W3C file explicitly declares xmlns:ds and never uses the
	// internal entities. Omit its external DTD, keeping the schema unchanged.
	_, dsig, ok := bytes.Cut(dsig, []byte("]>"))
	if !ok {
		return nil, ErrProfile
	}

	root, err := document.Parse(ctx, v141, document.DefaultLimits())
	if err != nil {
		return nil, err
	}

	resolver := resource.ResolverFunc(func(_ context.Context, uri string) (io.ReadCloser, error) {
		switch uri {
		case "http://www.w3.org/TR/2008/REC-xmldsig-core-20080610/xmldsig-core-schema.xsd":
			return io.NopCloser(bytes.NewReader(dsig)), nil
		case "https://forge.etsi.org/rep/esi/x19_13201_XAdES/raw/v1.3.1/1913201-XAdES01903v132.xsd":
			return io.NopCloser(bytes.NewReader(v132)), nil
		default:
			return nil, ErrProfile
		}
	})

	schema, err := xsd.Compile(ctx, root, xsd.CompileOptions{Version: xsd.Version10, Resolver: resolver})
	if err != nil {
		return nil, err
	}

	return &PropertySchemas{schema}, nil
}

// Validate checks an entire signature or property document, including typed
// ID uniqueness within the document. It never mutates the selected snapshot.
func (s *PropertySchemas) Validate(ctx context.Context, doc *document.Document) (*xsd.Result, error) {
	if s == nil || s.schema == nil {
		return nil, ErrProfile
	}

	return s.schema.Validate(ctx, doc)
}

func (s *PropertySchemas) checkSignature(ctx context.Context, selected document.Element) error {
	if s == nil {
		return nil
	}

	owner, node := tree.Unwrap(selected)
	fragment := tree.FromNodes([]*tree.Node{tree.ExtractSubtree(node)}, tree.Policy(owner))

	snapshot, err := tree.Reparse(ctx, fragment, tree.Policy(owner))
	if err != nil {
		return err
	}

	_, err = s.Validate(ctx, snapshot)

	return err
}
