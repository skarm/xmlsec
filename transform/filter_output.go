package transform

import (
	"context"
	"io"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/reference"
)

// WriteFilter2 evaluates an approved Filter 2.0 transform and tests final
// membership during canonical output. It does not construct an intermediate
// expanded node set. The caller must discard partial output on error.
func (e *Engine) WriteFilter2(ctx context.Context, dst io.Writer, tr reference.Transform, in reference.Data, ec reference.ExtensionContext, opt c14n.Options) error {
	if e == nil || tr.Algorithm != reference.XPathFilter2 {
		return reference.ErrPolicy
	}

	if opt.MaxOutputBytes == 0 || opt.MaxOutputBytes > e.limits.MaxOutputBytes {
		opt.MaxOutputBytes = e.limits.MaxOutputBytes
	}

	_, err := e.v1.apply(ctx, tr, in, ec, func(ctx context.Context, set document.NodeSet, filters []filterSelection) error {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()

		var failure error

		include := func(n document.Node) bool {
			if failure != nil {
				return false
			}

			keep, err := filterMember(ctx, n, filters)
			if err != nil {
				failure = executionError(err)

				cancel()
			}

			return keep
		}
		err := tree.Canonical(ctx, dst, set.Document(), nil, &set, tree.CanonicalOptions{Algorithm: opt.Algorithm, Comments: opt.WithComments, InclusivePrefixes: opt.InclusivePrefixes, MaxBytes: opt.MaxOutputBytes, Include: include})

		if failure != nil {
			return failure
		}

		return err
	})

	return err
}
