package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	go func() { <-ctx.Done(); stop() }() // A second signal regains its terminating behavior.

	jsonErrors := len(os.Args) > 1 && os.Args[1] == jsonErrorsFlag

	var diagnostics bytes.Buffer

	stderr := io.Writer(os.Stderr)
	if jsonErrors {
		stderr = &diagnostics
	}

	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, stderr)

	if err == nil && diagnostics.Len() > 0 {
		if writeErr := writeOutputContext(ctx, stdioPath, os.Stderr, diagnostics.Bytes()); writeErr != nil {
			stop()
			os.Exit(exitCode(writeErr))
		}
	}

	stop()

	if err != nil {
		// Retrying the same blocked diagnostics stream here could hang after
		// cancellation interrupted its first write.
		if errors.Is(err, errDiagnosticOutput) {
			os.Exit(exitCode(err))
		}

		if jsonErrors {
			report := map[string]any{"schema_version": cliReportSchemaVersion, fieldStatus: "error", "error": err.Error(), "exit_code": exitCode(err)}
			if diagnostics.Len() > 0 {
				report["diagnostics"] = diagnostics.String()
			}

			_ = writeJSON(os.Stderr, report)
		} else {
			_, _ = fmt.Fprintln(os.Stderr, "xmlsec:", err)
		}

		os.Exit(exitCode(err))
	}
}
