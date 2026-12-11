package main

import (
	"context"
	"crypto"
	"crypto/rsa"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/xmlenc"
)

// Plaintext, OAEP labels and direct AES key material have independent byte bounds.
const (
	cliDefaultPlaintextBytes = 8 << 20
	cliMaxPlaintextBytes     = 32 << 20
	cliMaxOAEPLabelBytes     = 1024
	cliMaxAESKeyBytes        = 32
)

func runEncryption(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	cmd := args[0]
	fs := flag.NewFlagSet(nameEncryption+" "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	exec := registerExecutionFlags(fs)
	input := fs.String(flagNameIn, stdioPath, "input XML or plaintext bytes")
	output := fs.String(flagNameOut, stdioPath, "output XML or decrypted plaintext (CBC is unauthenticated)")
	keyFile := fs.String(flagNameKey, "", "RSA public/private key or raw symmetric key file")
	transport := fs.String(flagNameTransport, nameRSA, "key transport: rsa, wrap or direct")
	scope := fs.String(flagNameScope, scopeBytes, "plaintext scope: bytes, exi, document, element or content")
	algorithm := fs.String(flagNameAlgorithm, xmlenc.AES256GCM, "data encryption algorithm URI")
	allowLegacy := fs.Bool(flagNameAllowLegacyData, false, "explicitly permit unauthenticated CBC and legacy TripleDES key wrap; denied in FIPS mode")
	wrap := fs.String(flagNameWrapAlgorithm, xmlenc.AES256KeyWrap, "symmetric key wrap algorithm URI")
	name := fs.String(flagNameKeyName, "", "exact untrusted KeyName hint for direct-key mode")
	oaepHash := fs.String(flagNameOAEPHash, cliDefaultHashName, "RSA-OAEP digest and MGF1 hash")
	labelFile := fs.String(flagNameOAEPLabelFile, "", "optional exact OAEP label bytes")
	maximum := fs.Int(flagNameMaxPlaintextBytes, cliDefaultPlaintextBytes, "maximum plaintext bytes (up to 32 MiB)")
	id := fs.String(flagNameID, "", "exact selected element ID (element/content encryption or EncryptedData selection)")
	idAttr := fs.String(flagNameIDAttr, cliDefaultIDAttribute, "selection ID attribute local name")
	idNS := fs.String(flagNameIDNS, "", "selection ID namespace")
	index := fs.Int(flagNameIndex, -1, "explicit zero-based EncryptedData index for decrypt/externalize")
	resources := fs.String(flagNameResources, "", "trusted URI/path-only manifest containing one external ciphertext")
	uri := fs.String(flagNameURI, "", "absolute URI for externalize")
	cipherOut := fs.String(flagNameCipherOut, "", "raw ciphertext output path for externalize (required)")
	keyFlags := registerPrivateKeyFlags(fs)

	specific := []string{
		flagNameIn, flagNameOut, flagNameID, flagNameIDAttr, flagNameIDNS, flagNameIndex, flagNameURI,
		flagNameCipherOut,
	}
	if cmd != nameExternalize {
		specific = []string{
			flagNameIn, flagNameOut, flagNameKey, flagNameTransport, flagNameScope, flagNameAlgorithm,
			flagNameAllowLegacyData, flagNameWrapAlgorithm, flagNameKeyName, flagNameOAEPHash, flagNameOAEPLabelFile,
			flagNameMaxPlaintextBytes, flagNameID, flagNameIDAttr, flagNameIDNS,
		}
		if cmd == nameDecrypt {
			specific = append(specific, flagNameIndex, flagNameResources)
			specific = append(specific, privateKeyFlagNames()...)
		}
	}

	fs = commandFlags(fs, false, specific...)

	done, err := parseFlags(fs, args[1:])
	if done || err != nil {
		return err
	}

	ctx, cancel, err := exec.start(ctx)
	if err != nil {
		return err
	}
	defer cancel()

	options := encryptionCommand{
		command:     cmd,
		input:       *input,
		output:      *output,
		key:         *keyFile,
		transport:   *transport,
		scope:       *scope,
		algorithm:   *algorithm,
		wrap:        *wrap,
		keyName:     *name,
		oaepHash:    *oaepHash,
		labelFile:   *labelFile,
		maximum:     *maximum,
		id:          *id,
		idName:      document.Name{Space: *idNS, Local: *idAttr},
		index:       *index,
		resources:   *resources,
		uri:         *uri,
		cipherOut:   *cipherOut,
		keyFlags:    keyFlags,
		allowLegacy: *allowLegacy,
	}

	return options.run(ctx, stdin, stdout)
}

type encryptionOperations struct {
	encryptBytes    func([]byte) (*document.Document, error)
	decryptBytes    func(*document.Document) ([]byte, error)
	encryptDocument func(*document.Document) (*document.Document, error)
	decryptDocument func(*document.Document) (*document.Document, error)
	encryptElement  func(*document.Document, document.Element) (*document.Document, document.Element, error)
	decryptElement  func(*document.Document, document.Element) (*document.Document, document.Element, error)
	encryptContent  func(*document.Document, document.Element) (*document.Document, document.Element, error)
	decryptContent  func(*document.Document, document.Element) (*document.Document, document.Element, error)
}

type encryptionOptions struct {
	rsa        xmlenc.RSAOptions
	decryption xmlenc.DecryptOptions
}

type encryptionCommand struct {
	command     string
	input       string
	output      string
	key         string
	transport   string
	scope       string
	algorithm   string
	wrap        string
	keyName     string
	oaepHash    string
	labelFile   string
	id          string
	resources   string
	uri         string
	cipherOut   string
	idName      document.Name
	maximum     int
	index       int
	keyFlags    *privateKeyFlags
	allowLegacy bool
}

func (c encryptionCommand) run(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	if c.index < -1 {
		return usageError("-index must be nonnegative when supplied")
	}

	if c.command == nameExternalize {
		return c.externalize(ctx, stdin, stdout)
	}

	byteInput := c.scope == scopeBytes || c.scope == scopeEXI

	wholeInput := byteInput || c.scope == scopeDocument
	if wholeInput && c.command == nameEncrypt && c.id != "" {
		return usageError("-id requires -scope element or content for encryption")
	}

	opt, err := c.options(ctx)
	if err != nil {
		return err
	}

	operations, closeKey, err := c.operations(ctx, opt)
	if err != nil {
		return err
	}
	defer closeKey()

	if c.command == nameEncrypt && byteInput {
		raw, err := readInputContext(ctx, c.input, stdin, min(execution(ctx).xml.MaxBytes, c.maximum))
		if err != nil {
			return err
		}

		result, err := operations.encryptBytes(raw)
		if err != nil {
			return err
		}

		return documentOutput(ctx, c.output, stdout, result)
	}

	doc, err := readDocument(ctx, c.input, stdin)
	if err != nil {
		return err
	}

	if wholeInput && c.command == nameDecrypt && (c.id != "" || c.index >= 0) {
		selected, err := c.selection(doc)
		if err != nil {
			return err
		}

		if !selected.Same(doc.Root()) {
			return usageError("-scope %s requires selecting the root EncryptedData element", c.scope)
		}
	}

	if c.command == nameDecrypt && byteInput {
		raw, err := operations.decryptBytes(doc)
		if err != nil {
			return err
		}

		return writeOutputContext(ctx, c.output, stdout, raw)
	}

	result, err := c.xmlOperation(doc, operations)
	if err != nil {
		return err
	}

	return documentOutput(ctx, c.output, stdout, result)
}

func (c encryptionCommand) options(ctx context.Context) (encryptionOptions, error) {
	opt := encryptionOptions{
		rsa: xmlenc.RSAOptions{
			DataAlgorithm: c.algorithm, AllowLegacy: c.allowLegacy, MaxPlaintextBytes: c.maximum,
		},
		decryption: xmlenc.DecryptOptions{XMLLimits: execution(ctx).xml},
	}

	if c.scope != scopeBytes && c.scope != scopeEXI && c.scope != scopeDocument && c.scope != scopeElement && c.scope != "content" {
		return opt, usageError("-scope must be bytes, exi, document, element or content")
	}

	if c.scope == scopeEXI {
		opt.rsa.OctetStreamType = xmlenc.EXIType
	}

	if c.maximum < 1 || c.maximum > cliMaxPlaintextBytes {
		return opt, usageError("-max-plaintext-bytes must be 1..33554432")
	}

	if c.key == "" {
		return opt, usageError("-key is required")
	}

	if c.transport != nameRSA && c.transport != "wrap" && c.transport != transportDirect {
		return opt, usageError("-transport must be rsa, wrap or direct")
	}

	if c.transport != transportDirect && c.keyName != "" {
		return opt, usageError("-key-name requires -transport direct")
	}

	if err := c.configureOAEP(ctx, &opt.rsa); err != nil {
		return opt, err
	}

	if c.resources != "" {
		if c.command != nameDecrypt {
			return opt, usageError("-resources is for decryption only")
		}

		entries, resolver, err := loadResourcesContext(ctx, c.resources)
		if err != nil {
			return opt, err
		}

		if err := validateResourceAllowlist(entries); err != nil {
			return opt, err
		}

		if len(entries) != 1 {
			return opt, usageError("cipher manifest must contain exactly one URI/path entry")
		}

		opt.decryption.External = &xmlenc.ExternalCipherReference{
			URI:      entries[0].URI,
			Resolver: resolver,
			MaxBytes: execution(ctx).xml.MaxBytes,
		}
	}

	return opt, nil
}

func (c encryptionCommand) configureOAEP(ctx context.Context, options *xmlenc.RSAOptions) error {
	if c.transport != nameRSA {
		if c.labelFile != "" || c.oaepHash != cliDefaultHashName {
			return usageError("OAEP options require -transport rsa")
		}
	} else {
		h, err := parseHash(c.oaepHash)
		if err != nil {
			return err
		}

		options.OAEP = &xmlenc.OAEPParameters{Hash: h}
		if c.labelFile != "" {
			options.OAEP.Label, err = readInputContext(ctx, c.labelFile, nil, cliMaxOAEPLabelBytes)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

func (c encryptionCommand) selection(doc *document.Document) (document.Element, error) {
	if c.command == nameEncrypt {
		if c.id == "" {
			return doc.Root(), nil
		}

		return selectElement(doc, c.idName, c.id, -1, document.Name{})
	}

	return selectElement(doc, c.idName, c.id, c.index, document.Name{Space: xmlenc.Namespace, Local: "EncryptedData"})
}

func (c encryptionCommand) operations(ctx context.Context, opt encryptionOptions) (encryptionOperations, func(), error) {
	closeKey := func() {}

	if c.transport == nameRSA {
		var (
			public  *rsa.PublicKey
			private crypto.Decrypter
		)

		if c.command == nameEncrypt {
			key, err := loadPublicContext(ctx, c.key)
			if err != nil {
				return encryptionOperations{}, closeKey, err
			}

			var ok bool

			public, ok = key.(*rsa.PublicKey)
			if !ok {
				return encryptionOperations{}, closeKey, usageError("RSA encryption requires an RSA public key")
			}
		} else {
			key, err := loadPrivateConfigured(ctx, c.key, c.keyFlags)
			if err != nil {
				return encryptionOperations{}, closeKey, err
			}

			var ok bool

			private, ok = key.(crypto.Decrypter)
			if !ok {
				return encryptionOperations{}, closeKey, usageError("RSA decryption requires an RSA private key")
			}
		}

		return rsaOperations(ctx, public, private, opt.rsa, opt.decryption), closeKey, nil
	}

	if c.keyFlags.format != namePlain || c.keyFlags.passwordFile != "" {
		return encryptionOperations{}, closeKey, usageError("private key format/password flags do not apply to raw AES keys")
	}

	secret, err := readInputContext(ctx, c.key, nil, cliMaxAESKeyBytes)
	if err != nil {
		return encryptionOperations{}, closeKey, err
	}

	closeKey = func() { clear(secret) }

	cipher := xmlenc.CipherOptions{
		DataAlgorithm: c.algorithm, OctetStreamType: opt.rsa.OctetStreamType, AllowLegacy: c.allowLegacy, MaxPlaintextBytes: c.maximum,
	}
	if c.transport == transportDirect {
		return directOperations(ctx, secret, xmlenc.SymmetricOptions{Data: cipher, KeyName: c.keyName}, opt.decryption), closeKey, nil
	}

	return wrapOperations(ctx, secret, xmlenc.KeyWrapOptions{Data: cipher, KeyAlgorithm: c.wrap}, opt.decryption), closeKey, nil
}

func (c encryptionCommand) externalize(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	if c.uri == "" || c.cipherOut == "" || c.cipherOut == stdioPath {
		return usageError("externalize requires -uri and a local -cipher-out")
	}

	if c.output != stdioPath && samePath(c.cipherOut, c.output) {
		return usageError("ciphertext and XML outputs must be distinct")
	}

	if c.input != stdioPath && samePath(c.input, c.cipherOut) {
		return usageError("ciphertext output must not overwrite the input XML")
	}

	doc, err := readDocument(ctx, c.input, stdin)
	if err != nil {
		return err
	}

	selected, err := selectElement(doc, c.idName, c.id, c.index, document.Name{Space: xmlenc.Namespace, Local: "EncryptedData"})
	if err != nil {
		return err
	}

	result, _, cipher, err := xmlenc.ExternalizeCiphertext(ctx, doc, selected, c.uri)
	if err != nil {
		return err
	}

	raw, err := result.XML(ctx)
	if err != nil {
		return err
	}

	if len(raw) > execution(ctx).output || len(cipher) > execution(ctx).output {
		return errors.New("externalized output exceeds byte limit")
	}

	if err := writeOutputContext(ctx, c.cipherOut, stdout, cipher); err != nil {
		return err
	}

	// A new ciphertext file exposes case aliases that had no file identity
	// during the initial check. Never replace it with the XML output.
	if c.output != stdioPath && samePath(c.cipherOut, c.output) {
		return usageError("ciphertext and XML outputs must be distinct")
	}

	return writeOutputContext(ctx, c.output, stdout, raw)
}

func (c encryptionCommand) xmlOperation(doc *document.Document, operations encryptionOperations) (*document.Document, error) {
	if c.scope == scopeDocument {
		if c.command == nameEncrypt {
			return operations.encryptDocument(doc)
		}

		return operations.decryptDocument(doc)
	}

	selected, err := c.selection(doc)
	if err != nil {
		return nil, err
	}

	operation := operations.decryptContent
	if c.command == nameEncrypt {
		operation = operations.encryptContent
		if c.scope == scopeElement {
			operation = operations.encryptElement
		}
	} else if c.scope == scopeElement {
		operation = operations.decryptElement
	}

	result, _, err := operation(doc, selected)

	return result, err
}

//nolint:dupl // These adapters bind distinct statically typed key and options APIs.
func rsaOperations(ctx context.Context, public *rsa.PublicKey, private crypto.Decrypter, opt xmlenc.RSAOptions, decryption xmlenc.DecryptOptions) encryptionOperations {
	return encryptionOperations{
		encryptBytes: func(b []byte) (*document.Document, error) { return xmlenc.EncryptBytes(ctx, b, public, opt) }, decryptBytes: func(d *document.Document) ([]byte, error) {
			return xmlenc.DecryptBytes(ctx, d, private, opt, decryption)
		}, encryptDocument: func(d *document.Document) (*document.Document, error) {
			return xmlenc.EncryptDocument(ctx, d, public, opt)
		}, decryptDocument: func(d *document.Document) (*document.Document, error) {
			return xmlenc.DecryptDocument(ctx, d, private, opt, decryption)
		},
		encryptElement: func(d *document.Document, e document.Element) (*document.Document, document.Element, error) {
			return xmlenc.EncryptElement(ctx, d, e, public, opt)
		}, decryptElement: func(d *document.Document, e document.Element) (*document.Document, document.Element, error) {
			return xmlenc.DecryptElement(ctx, d, e, private, opt, decryption)
		}, encryptContent: func(d *document.Document, e document.Element) (*document.Document, document.Element, error) {
			return xmlenc.EncryptContent(ctx, d, e, public, opt)
		}, decryptContent: func(d *document.Document, e document.Element) (*document.Document, document.Element, error) {
			return xmlenc.DecryptContent(ctx, d, e, private, opt, decryption)
		},
	}
}

//nolint:dupl // These adapters bind distinct statically typed key and options APIs.
func directOperations(ctx context.Context, key []byte, opt xmlenc.SymmetricOptions, decryption xmlenc.DecryptOptions) encryptionOperations {
	return encryptionOperations{
		encryptBytes: func(b []byte) (*document.Document, error) { return xmlenc.EncryptBytesWithKey(ctx, b, key, opt) }, decryptBytes: func(d *document.Document) ([]byte, error) {
			return xmlenc.DecryptBytesWithKey(ctx, d, key, opt, decryption)
		}, encryptDocument: func(d *document.Document) (*document.Document, error) {
			return xmlenc.EncryptDocumentWithKey(ctx, d, key, opt)
		}, decryptDocument: func(d *document.Document) (*document.Document, error) {
			return xmlenc.DecryptDocumentWithKey(ctx, d, key, opt, decryption)
		},
		encryptElement: func(d *document.Document, e document.Element) (*document.Document, document.Element, error) {
			return xmlenc.EncryptElementWithKey(ctx, d, e, key, opt)
		}, decryptElement: func(d *document.Document, e document.Element) (*document.Document, document.Element, error) {
			return xmlenc.DecryptElementWithKey(ctx, d, e, key, opt, decryption)
		}, encryptContent: func(d *document.Document, e document.Element) (*document.Document, document.Element, error) {
			return xmlenc.EncryptContentWithKey(ctx, d, e, key, opt)
		}, decryptContent: func(d *document.Document, e document.Element) (*document.Document, document.Element, error) {
			return xmlenc.DecryptContentWithKey(ctx, d, e, key, opt, decryption)
		},
	}
}

//nolint:dupl // These adapters bind distinct statically typed key and options APIs.
func wrapOperations(ctx context.Context, key []byte, opt xmlenc.KeyWrapOptions, decryption xmlenc.DecryptOptions) encryptionOperations {
	return encryptionOperations{
		encryptBytes: func(b []byte) (*document.Document, error) {
			return xmlenc.EncryptBytesWithKeyWrap(ctx, b, key, opt)
		}, decryptBytes: func(d *document.Document) ([]byte, error) {
			return xmlenc.DecryptBytesWithKeyWrap(ctx, d, key, opt, decryption)
		}, encryptDocument: func(d *document.Document) (*document.Document, error) {
			return xmlenc.EncryptDocumentWithKeyWrap(ctx, d, key, opt)
		}, decryptDocument: func(d *document.Document) (*document.Document, error) {
			return xmlenc.DecryptDocumentWithKeyWrap(ctx, d, key, opt, decryption)
		},
		encryptElement: func(d *document.Document, e document.Element) (*document.Document, document.Element, error) {
			return xmlenc.EncryptElementWithKeyWrap(ctx, d, e, key, opt)
		}, decryptElement: func(d *document.Document, e document.Element) (*document.Document, document.Element, error) {
			return xmlenc.DecryptElementWithKeyWrap(ctx, d, e, key, opt, decryption)
		}, encryptContent: func(d *document.Document, e document.Element) (*document.Document, document.Element, error) {
			return xmlenc.EncryptContentWithKeyWrap(ctx, d, e, key, opt)
		}, decryptContent: func(d *document.Document, e document.Element) (*document.Document, document.Element, error) {
			return xmlenc.DecryptContentWithKeyWrap(ctx, d, e, key, opt, decryption)
		},
	}
}

func samePath(a, b string) bool {
	x, e := filepath.Abs(a)
	if e != nil {
		return false
	}

	y, e := filepath.Abs(b)
	if e != nil {
		return false
	}

	if x == y {
		return true
	}

	xInfo, xErr := os.Stat(a)
	yInfo, yErr := os.Stat(b)

	if xErr == nil && yErr == nil {
		return os.SameFile(xInfo, yInfo)
	}

	// Missing targets can still name the same entry through directory aliases.
	xParent, xName := filepath.Split(a)
	yParent, yName := filepath.Split(b)

	if xName != yName {
		return false
	}

	if xParent == "" {
		xParent = "."
	}

	if yParent == "" {
		yParent = "."
	}

	xInfo, xErr = os.Stat(xParent)
	yInfo, yErr = os.Stat(yParent)

	return xErr == nil && yErr == nil && os.SameFile(xInfo, yInfo)
}
