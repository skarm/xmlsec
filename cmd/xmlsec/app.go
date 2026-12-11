package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"strings"

	"github.com/skarm/xmlsec/internal/lexicon"
)

// Exit statuses are the OS-facing CLI contract for usage, cancellation and deadlines; report status strings have a separate vocabulary.
const (
	cliExitSuccess  = 0
	cliExitFailure  = 1
	cliExitUsage    = 2
	cliExitDeadline = 124
	cliExitCanceled = 130
)

// Command groups and action names are shared by registration and dispatch.
const (
	groupCMS           = "cms"
	groupKey           = "key"
	groupKeyInfo       = "keyinfo"
	groupPKI           = "pki"
	groupSAML          = "saml"
	groupSignature     = "signature"
	groupTimestamp     = "timestamp"
	groupTransform     = "transform"
	groupXAdES         = "xades"
	nameArchive        = "archive"
	nameArchiveRequest = "archive-request"
	nameBuild          = "build"
	nameConvert        = "convert"
	nameExternalize    = "externalize"
	nameGenerate       = "generate"
	nameMaterial       = "material"
	nameMetadataVerify = "metadata-verify"
	nameOCSPIssue      = "ocsp-issue"
	nameOCSPRequest    = "ocsp-request"
	nameOCSPVerify     = "ocsp-verify"
	namePostDecode     = "post-decode"
	nameRequestBuild   = "request-build"
	nameRequestVerify  = "request-verify"
	nameResponseBuild  = "response-build"
	nameResponseVerify = "response-verify"
	nameTimestamp      = "timestamp"
	nameValidate       = "validate"
)

type (
	commandHandler func(context.Context, []string, io.Reader, io.Writer, io.Writer) error

	commandSpec struct {
		name    string
		summary string
		handler commandHandler
	}
)

func commands() []commandSpec {
	return []commandSpec{
		{groupSignature + " " + nameSign, "Sign a root-enveloped XML document", runXML},
		{groupSignature + " " + nameVerify, "Verify a root-enveloped signature with an explicit key pin", runXML},
		{groupSignature + " " + nameBuild, "Build an unsigned XMLDSig template from trusted JSON", runSignatureBuild},
		{groupSignature + " " + nameSignTemplate, "Sign a selected template, preserving explicitly trusted signatures", runCore},
		{groupSignature + " " + nameVerifyKeyInfo, "Verify a selected KeyInfo candidate against an explicit external key pin", runCore},
		{groupSignature + " " + nameVerifyCore, "Verify a selected signature, references, coverage and Manifests", runCore},
		{groupSignature + " " + nameSignDetached, "Sign exact external resources from a local manifest", runDetached},
		{groupSignature + " " + nameVerifyDetached, "Verify the exact resource set in a local manifest", runDetached},
		{groupSignature + " " + nameInspect, "List untrusted signatures, algorithms, references and IDs", runInspect},
		{nameC14N, "Canonicalize XML, an element or an XPath node set", runXML},
		{nameEncryption + " " + nameEncrypt, "Encrypt bytes, a document, an element or element content", runEncryption},
		{nameEncryption + " " + nameDecrypt, "Authenticate and decrypt explicitly selected XML ciphertext", runEncryption},
		{nameEncryption + " " + nameExternalize, "Extract selected ciphertext into a CipherReference", runEncryption},
		{groupKey + " " + nameGenerate, "Generate RSA, ECDSA, Ed25519 or a random symmetric key", runKey},
		{groupKey + " " + namePublic, "Export a public key from a private key or certificate", runKey},
		{groupKey + " " + nameConvert, "Export plain/encrypted PKCS#8 or PKCS#12", runKey},
		{groupKey + " " + nameInspect, "Inspect public metadata without printing private material", runKey},
		{groupKeyInfo + " " + nameBuild, "Build untrusted XML KeyInfo descriptions", runKeyInfo},
		{groupKeyInfo + " " + nameInspect, "Inspect bounded KeyInfo candidates and references", runKeyInfo},
		{groupTransform + " " + nameXPath, "Evaluate XPath 1.0, 2.0, 3.0 or 3.1", runTransform},
		{groupTransform + " " + nameXSLT, "Run XSLT 1.0 or Basic XSLT 2.0/3.0", runTransform},
		{groupPKI + " " + nameVerify, "Verify a certificate with explicit offline trust and time", runPKI},
		{groupPKI + " " + nameOCSPRequest, "Build an OCSP request for a certificate and issuer", runPKI},
		{groupPKI + " " + nameOCSPVerify, "Verify an offline OCSP response", runPKI},
		{groupPKI + " " + nameOCSPIssue, "Issue an OCSP response from explicit trusted configuration", runPKI},
		{groupCMS + " " + nameSign, "Create CMS SignedData with explicit signers", runCMS},
		{groupCMS + " " + nameVerify, "Verify all CMS signers against explicit certificate pins", runCMS},
		{groupCMS + " " + nameInspect, "Inspect unauthenticated CMS container metadata", runCMS},
		{groupTimestamp + " " + nameRequest, "Create an RFC 3161 request with a random nonce", runTimestamp},
		{groupTimestamp + " " + nameInspect, "Inspect an unauthenticated RFC 3161 request, response or token", runTimestamp},
		{groupTimestamp + " " + nameIssue, "Issue a response with explicit time, serial and policy", runTimestamp},
		{groupTimestamp + " " + nameVerify, "Verify a response or token with explicit TSA trust", runTimestamp},
		{groupXAdES + " " + nameSign, "Create a basic enveloped XAdES signature", runXAdES},
		{groupXAdES + " " + nameVerify, "Verify basic XAdES with a certificate pin", runXAdES},
		{groupXAdES + " " + nameTimestampRequest, "Create an offline TSA request for SignatureValue", runXAdES},
		{groupXAdES + " " + nameArchiveRequest, "Create an offline TSA request for an archive timestamp", runXAdES},
		{groupXAdES + " " + nameTimestamp, "Attach and verify a supplied signature timestamp token", runXAdES},
		{groupXAdES + " " + nameMaterial, "Attach validation material to a verified signature", runXAdES},
		{groupXAdES + " " + nameArchive, "Attach and verify an archive timestamp", runXAdES},
		{groupXAdES + " " + nameValidate, "Validate B-B/B-T/B-LT/B-LTA or the with-time profile", runXAdES},
		{groupSAML + " " + namePostEncode, "Encode a SAML POST form (no authentication)", runSAML},
		{groupSAML + " " + namePostDecode, "Decode an unauthenticated SAML POST form", runSAML},
		{groupSAML + " " + nameRedirectSign, "Sign a SAML Redirect query", runSAML},
		{groupSAML + " " + nameRedirectVerify, "Authenticate a SAML Redirect query before inflation", runSAML},
		{groupSAML + " " + nameMetadataBuild, "Build SP or IdP metadata from trusted JSON", runSAML},
		{groupSAML + " " + nameMetadataVerify, "Read metadata with explicit signature trust or document pin", runSAML},
		{groupSAML + " " + nameRequestBuild, "Build a SAML AuthnRequest", runSAML},
		{groupSAML + " " + nameRedirectRequestVerify, "Validate an authenticated Redirect AuthnRequest offline", runSAML},
		{groupSAML + " " + nameRequestVerify, "Validate an AuthnRequest against explicit expectations", runSAML},
		{groupSAML + " " + nameResponseBuild, "Create a signed solicited WebSSO response", runSAML},
		{groupSAML + " " + nameResponseVerify, "Validate a solicited WebSSO response offline", runSAML},
	}
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == jsonErrorsFlag {
		args = args[1:]
	}

	if ctx == nil {
		return usageError("nil context")
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if len(args) == 0 {
		return showHelp(ctx, nil, stdin, stdout, stderr)
	}

	switch args[0] {
	case "-h", "--help", nameHelp:
		return showHelp(ctx, args[1:], stdin, stdout, stderr)
	case "version", "--version":
		if len(args) != 1 {
			return usageError("version takes no arguments")
		}

		return jsonOutput(ctx, stdioPath, stdout, versionInfo())
	case "algorithms":
		if len(args) != 1 {
			return usageError("algorithms takes no arguments")
		}

		return jsonOutput(ctx, stdioPath, stdout, algorithmInfo())
	}

	args = expandAlias(args)
	if command, tail, ok := findCommand(args); ok {
		return command.run(ctx, append([]string{lastWord(command.name)}, tail...), stdin, stdout, stderr)
	}

	if isGroupHelp(args) {
		return showHelp(ctx, args[:1], stdin, stdout, stderr)
	}

	return usageError("unknown command %q; use xmlsec --help", strings.Join(args, " "))
}

var errDiagnosticOutput = errors.New("could not write command diagnostics")

func (command commandSpec) run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	// flag.FlagSet discards errors from its help and diagnostics writer.
	// Publish that output through the same checked path as command results.
	var diagnostics bytes.Buffer

	err := command.handler(ctx, args, stdin, stdout, &diagnostics)
	if diagnostics.Len() != 0 {
		if writeErr := writeOutputContext(ctx, stdioPath, stderr, diagnostics.Bytes()); writeErr != nil {
			return errors.Join(err, errDiagnosticOutput, writeErr)
		}
	}

	return err
}

func showHelp(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	path := strings.Join(args, " ")
	for _, command := range commands() {
		if command.name == path {
			return command.run(ctx, []string{lastWord(path), "-h"}, stdin, stdout, stderr)
		}
	}

	return produceOutput(ctx, stdioPath, stdout, func(dst io.Writer) error { return writeCommandList(dst, path) })
}

func writeCommandList(dst io.Writer, path string) error {
	found := path == ""
	for _, command := range commands() {
		if path != "" && !strings.HasPrefix(command.name, path+" ") {
			continue
		}

		found = true

		if _, err := fmt.Fprintf(dst, "  %-30s %s\n", command.name, command.summary); err != nil {
			return err
		}
	}

	if !found {
		return usageError("unknown help topic %q", path)
	}

	_, err := fmt.Fprintln(dst, "\nRoot options: --json-errors (before command).\nUse xmlsec help COMMAND or xmlsec GROUP COMMAND -h. Flags follow the command.\nFiles use - for stdin/stdout where supported. Trust and resource access are explicit.\nExit codes: 0 success/help, 1 operation or verification failed, 2 usage, 130 canceled, 124 timeout.")

	return err
}

func expandAlias(args []string) []string {
	aliases := map[string]string{
		nameSign:           groupSignature + " " + nameSign,
		nameVerify:         groupSignature + " " + nameVerify,
		nameSignTemplate:   groupSignature + " " + nameSignTemplate,
		nameVerifyCore:     groupSignature + " " + nameVerifyCore,
		nameSignDetached:   groupSignature + " " + nameSignDetached,
		nameVerifyDetached: groupSignature + " " + nameVerifyDetached,
		nameInspect:        groupSignature + " " + nameInspect,
		nameEncrypt:        nameEncryption + " " + nameEncrypt,
		nameDecrypt:        nameEncryption + " " + nameDecrypt,
		nameXPath:          groupTransform + " " + nameXPath,
		nameXSLT:           groupTransform + " " + nameXSLT,
	}
	if path, ok := aliases[args[0]]; ok {
		return append(strings.Fields(path), args[1:]...)
	}

	return args
}

func findCommand(args []string) (commandSpec, []string, bool) {
	for _, command := range commands() {
		parts := strings.Fields(command.name)
		if len(args) < len(parts) {
			continue
		}

		matches := true

		for i := range parts {
			if parts[i] != args[i] {
				matches = false
				break
			}
		}

		if matches {
			return command, args[len(parts):], true
		}
	}

	return commandSpec{}, nil, false
}

func isGroupHelp(args []string) bool {
	if len(args) != 1 && (len(args) != 2 || (args[1] != "-h" && args[1] != "--help")) {
		return false
	}

	for _, command := range commands() {
		if strings.HasPrefix(command.name, args[0]+" ") {
			return true
		}
	}

	return false
}

func lastWord(s string) string { fields := strings.Fields(s); return fields[len(fields)-1] }

type usageFailure struct{ error }

func usageError(format string, args ...any) error { return usageFailure{fmt.Errorf(format, args...)} }

func exitCode(err error) int {
	if err == nil {
		return cliExitSuccess
	}

	if errors.Is(err, context.Canceled) {
		return cliExitCanceled
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return cliExitDeadline
	}

	if _, ok := errors.AsType[usageFailure](err); ok {
		return cliExitUsage
	}

	return cliExitFailure
}

func versionInfo() any {
	version, revision, modified := "devel", "", false

	if b, ok := debug.ReadBuildInfo(); ok {
		if b.Main.Version != "" {
			version = b.Main.Version
		}

		for _, s := range b.Settings {
			switch s.Key {
			case "vcs.revision":
				revision = s.Value
			case "vcs.modified":
				modified = s.Value == lexicon.ValueTrue
			}
		}
	}

	return map[string]any{"name": "xmlsec", "version": version, "revision": revision, "modified": modified}
}
