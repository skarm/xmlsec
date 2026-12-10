package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/streamio"
)

func readInputContext(ctx context.Context, path string, stdin io.Reader, maximum int) (data []byte, err error) {
	err = consumeInput(ctx, path, stdin, maximum, func(r io.Reader) error {
		var readErr error

		data, readErr = io.ReadAll(r)

		return readErr
	})
	if err != nil {
		return nil, err
	}

	return data, nil
}

// consumeInput owns local descriptors through parsing and completion. Consumers
// must read to EOF on success so terminal errors and byte-limit probes are seen.
func consumeInput(ctx context.Context, path string, stdin io.Reader, maximum int, consume func(io.Reader) error) (resultErr error) {
	if err := ctx.Err(); err != nil {
		return err
	}

	if maximum < 1 || maximum > cliMaxBytes {
		return usageError("input byte limit must be 1..67108864")
	}

	r := stdin

	if path != stdioPath {
		f, err := openRegular(path)
		if err != nil {
			return err
		}
		defer func() { resultErr = errors.Join(resultErr, f.Close()) }()

		r = f
	}

	if r == nil {
		return usageError("stdin is unavailable")
	}
	// Enroll inherited streams in the runtime poller before installing cancellation.
	if file, ok := r.(*os.File); ok {
		stream, cleanup, err := prepareFileIO(file)
		if err != nil {
			return err
		}
		defer cleanup()

		r = stream
	}
	// Cancel the actual descriptor/pipe, never leave a goroutine blocked in Read.
	stop := interruptIO(ctx, r)
	defer stop()

	reader := &streamio.Reader{Context: ctx, Source: r, Limit: int64(maximum), LimitError: fmt.Errorf("input exceeds %d bytes", maximum)}

	return withContextError(ctx, consume(reader))
}

func withContextError(ctx context.Context, err error) error {
	canceled := ctx.Err()
	if canceled == nil || errors.Is(err, canceled) {
		return err
	}

	if err == nil {
		return canceled
	}

	return errors.Join(err, canceled)
}

func openRegular(path string) (*os.File, error) {
	stat, err := os.Stat(path) // #nosec G703 -- Only an explicit operator-selected local input is opened.
	if err != nil {
		return nil, err
	}

	if !stat.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: input must be a regular file; use stdin for streams", path)
	}

	f, err := openLocalFile(path)
	if err != nil {
		return nil, err
	}

	openedStat, statErr := f.Stat()
	if statErr != nil || !openedStat.Mode().IsRegular() {
		_ = f.Close()

		if statErr == nil {
			statErr = errors.New("input must be a regular file")
		}

		return nil, statErr
	}

	return f, nil
}

func interruptIO(ctx context.Context, v any) func() {
	c, ok := v.(io.Closer)
	if !ok {
		return func() {}
	}

	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = c.Close(); close(done) })

	return func() {
		if !stop() {
			<-done
		}
	}
}

func readDocument(ctx context.Context, path string, stdin io.Reader) (doc *document.Document, err error) {
	err = consumeInput(ctx, path, stdin, execution(ctx).xml.MaxBytes, func(r io.Reader) error {
		var parseErr error

		doc, parseErr = document.ParseReader(ctx, r, execution(ctx).xml)

		return parseErr
	})
	if err != nil {
		return nil, err
	}

	return doc, nil
}

func readNonceFile(ctx context.Context, path string) ([]byte, error) {
	nonce, err := readInputContext(ctx, path, nil, cliMaxNonceBytes)
	if err != nil {
		return nil, err
	}

	if len(nonce) == 0 {
		return nil, usageError("-nonce-file must contain a nonempty nonce")
	}

	return nonce, nil
}
