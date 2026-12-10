package xsd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/uriref"
	"github.com/skarm/xmlsec/resource"
)

// Helium retains this FS in its compiled schema for instance hints. Seal it
// after compilation so the compiled object never retains fetch authority.
type schemaLoader struct {
	ctx       context.Context
	resolver  resource.Resolver
	limits    document.Limits
	remaining int
	documents int
}

func (l *schemaLoader) seal() {
	l.ctx = nil
	l.resolver = nil
}

type schemaLoadError struct{ error }

func (e schemaLoadError) Unwrap() error       { return e.error }
func (schemaLoadError) FatalSchemaLoad() bool { return true }

func (l *schemaLoader) Open(uri string) (fs.File, error) {
	f, err := l.open(uri)
	if err != nil {
		return nil, schemaLoadError{fmt.Errorf("schemaLocation %q: %w", uri, err)}
	}

	return f, nil
}

func (l *schemaLoader) open(uri string) (fs.File, error) {
	if l.ctx == nil || l.resolver == nil {
		return nil, resource.ErrPolicy
	}

	if err := l.ctx.Err(); err != nil {
		return nil, err
	}

	base, err := uriref.Base(uri)
	if err != nil || base == nil || strings.Contains(uri, "#") {
		return nil, resource.ErrPolicy
	}

	if l.documents <= 0 || l.remaining <= 0 {
		return nil, ErrLimit
	}

	r, err := l.resolver.Resolve(l.ctx, uri)
	if !nilcheck.IsNil(r) {
		defer func() { _ = r.Close() }()
	}

	if err != nil || nilcheck.IsNil(r) {
		return nil, errors.Join(resource.ErrResource, err)
	}

	limit := min(l.remaining, l.limits.MaxBytes)

	raw, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, err
	}

	if len(raw) > limit {
		return nil, ErrLimit
	}

	// Run repository parser policy before handing a fetched document to the
	// schema backend. Re-encode validated XML so both parsers see the same tree.
	parsed, err := document.Parse(l.ctx, raw, l.limits)
	if err != nil {
		return nil, errors.Join(ErrSchema, err)
	}

	var clean bytes.Buffer

	if _, err := parsed.WriteXML(l.ctx, &clean, l.limits.MaxBytes); err != nil {
		return nil, err
	}

	l.remaining -= len(raw)
	l.documents--

	return schemaFile{Reader: bytes.NewReader(clean.Bytes())}, nil
}

// The backend only reads and closes the file; resource metadata is unknown.
type schemaFile struct{ *bytes.Reader }

func (schemaFile) Close() error               { return nil }
func (schemaFile) Stat() (fs.FileInfo, error) { return nil, fs.ErrInvalid }
