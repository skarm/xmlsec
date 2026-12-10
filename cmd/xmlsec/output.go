package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/streamio"
)

const cliOutputBufferBytes = 32 << 10

func writeOutputContext(ctx context.Context, path string, w io.Writer, b []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if len(b) > execution(ctx).output {
		return fmt.Errorf("output exceeds %d bytes", execution(ctx).output)
	}

	if path == stdioPath {
		if file, ok := w.(*os.File); ok {
			stream, cleanup, err := prepareFileIO(file)
			if err != nil {
				return err
			}
			defer cleanup()

			w = stream
		}

		stop := interruptIO(ctx, w)
		defer stop()
	}

	return withContextError(ctx, writeAtomicOutput(ctx, path, w, b))
}

func writeAtomicOutput(ctx context.Context, path string, w io.Writer, b []byte) error {
	return writeAtomicOutputFunc(ctx, path, w, func(target io.Writer) error {
		n, err := target.Write(b)
		if err == nil && n != len(b) {
			err = io.ErrShortWrite
		}

		return err
	})
}

func writeAtomicOutputFunc(ctx context.Context, path string, w io.Writer, produce func(io.Writer) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if path == stdioPath {
		return produce(w)
	}
	// Same-directory temporary output; rename atomicity depends on the OS.
	parent, _ := filepath.Split(path)
	if parent == "" {
		parent = "."
	}

	f, err := os.CreateTemp(parent, ".xmlsec-*") // #nosec G703 -- The operator selects the CLI output directory.
	if err != nil {
		return err
	}

	temp := f.Name()
	defer func() { _ = os.Remove(temp) }() // #nosec G703 -- Remove only the uncommitted file created by CreateTemp.

	stopWrite := interruptIO(ctx, f)
	defer stopWrite()

	if err := errors.Join(produce(f), f.Close()); err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	return os.Rename(temp, path) // #nosec G703 -- The operator selects the CLI output path.
}

// produceOutput streams local output to the same-directory temporary file.
// Stdout is collected first so serialization errors cannot publish a prefix.
func produceOutput(ctx context.Context, path string, w io.Writer, produce func(io.Writer) error) error {
	limit := execution(ctx).output
	limitErr := fmt.Errorf("output exceeds %d bytes", limit)

	if path == stdioPath {
		var output bytes.Buffer
		if err := produce(&streamio.Writer{Context: ctx, Target: &output, Limit: int64(limit), LimitError: limitErr}); err != nil {
			return withContextError(ctx, err)
		}

		return writeOutputContext(ctx, path, w, output.Bytes())
	}

	err := writeAtomicOutputFunc(ctx, path, w, func(target io.Writer) error {
		// Serializers emit short markup and 4 KiB escaped text fragments. Batch
		// disk writes without collecting the complete serialized document.
		buffered := bufio.NewWriterSize(target, cliOutputBufferBytes)
		if err := produce(&streamio.Writer{Context: ctx, Target: buffered, Limit: int64(limit), LimitError: limitErr}); err != nil {
			return err
		}

		return buffered.Flush()
	})

	return withContextError(ctx, err)
}

func documentOutput(ctx context.Context, path string, w io.Writer, doc *document.Document) error {
	return produceOutput(ctx, path, w, func(target io.Writer) error {
		_, err := doc.WriteXML(ctx, target, execution(ctx).output)
		return err
	})
}

func jsonOutput(ctx context.Context, path string, w io.Writer, v any) error {
	if path == stdioPath {
		return produceOutput(ctx, path, w, func(dst io.Writer) error { return writeJSON(dst, v) })
	}

	// encoding/json already stages one complete value. Another disk buffer
	// adds fixed storage without combining any of its writes.
	limit := execution(ctx).output

	err := writeAtomicOutputFunc(ctx, path, w, func(dst io.Writer) error {
		return writeJSON(&streamio.Writer{Context: ctx, Target: dst, Limit: int64(limit), LimitError: fmt.Errorf("output exceeds %d bytes", limit)}, v)
	})

	return withContextError(ctx, err)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")

	return enc.Encode(v)
}
