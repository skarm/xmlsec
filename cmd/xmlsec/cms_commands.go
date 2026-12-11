package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"path/filepath"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/pki"
)

// The default content OID describes CMS data; signer-vector admission is counted before reading signer files.
const (
	cliDefaultCMSContentType = "1.2.840.113549.1.7.1"
	cliMaxCMSSigners         = 16
)

func runCMS(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	cmd := args[0]
	fs := flag.NewFlagSet(groupCMS+" "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	exec := registerExecutionFlags(fs)
	input := fs.String(flagNameIn, stdioPath, "content input for sign, CMS DER for inspect/verify")
	out := fs.String(flagNameOut, stdioPath, "output DER or report JSON")
	keyFile := fs.String(flagNameKey, "", "single signer private key")
	certFile := fs.String(flagNameCertificate, "", "single signer certificate")
	config := fs.String(flagNameSigners, "", "trusted JSON signer array for multiple signers; paths relative to JSON")
	hashName := fs.String(flagNameHash, cliDefaultHashName, "signer digest hash")
	pss := fs.Bool(flagNamePSS, false, "use fixed RSA-PSS for signing")
	ski := fs.Bool(flagNameSubjectKeyIdentifier, false, "identify signer by certificate SKI")
	detached := fs.Bool(flagNameDetached, false, "create detached SignedData")
	contentFile := fs.String(flagNameContent, "", "exact detached content file for verification")
	contentType := fs.String(flagNameContentType, cliDefaultCMSContentType, "expected/created content type OID")
	extract := fs.String(flagNameExtract, "", "write authenticated content to this local file after verification")
	omitCerts := fs.Bool(flagNameOmitCertificates, false, "omit embedded certificates when signing")
	legacyESS := fs.Bool(flagNameAllowLegacyESS, false, "allow legacy ESS certificate binding when verifying")
	trustFile := fs.String(flagNameTrust, "", "optional PKIX trust/evidence JSON for every pinned signer")
	atValue := fs.String(flagNameAt, "", "explicit PKIX verification time, RFC3339")

	var certs, extra repeatedFlag
	fs.Var(&certs, flagNameExpectCertificate, "required signer certificate pin; repeat for every signer")
	fs.Var(&extra, flagNameExtraCertificate, "extra embedded certificate when signing; repeatable")
	flags := registerPrivateKeyFlags(fs)

	specific := []string{flagNameIn, flagNameOut}

	switch cmd {
	case nameSign:
		specific = append(specific,
			flagNameKey, flagNameCertificate, flagNameSigners, flagNameHash, flagNamePSS, flagNameSubjectKeyIdentifier,
			flagNameDetached, flagNameContentType, flagNameOmitCertificates, flagNameExtraCertificate,
		)
		specific = append(specific, privateKeyFlagNames()...)
	case nameVerify:
		specific = append(specific,
			flagNameExpectCertificate, flagNameContent, flagNameContentType, flagNameExtract, flagNameAllowLegacyESS,
			flagNameTrust, flagNameAt,
		)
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

	options := cmsCommand{
		command:          cmd,
		input:            *input,
		output:           *out,
		key:              *keyFile,
		certificate:      *certFile,
		signersFile:      *config,
		hash:             *hashName,
		pss:              *pss,
		ski:              *ski,
		detached:         *detached,
		content:          *contentFile,
		contentType:      *contentType,
		extract:          *extract,
		omitCertificates: *omitCerts,
		legacyESS:        *legacyESS,
		trust:            *trustFile,
		at:               *atValue,
		certificates:     certs,
		extra:            extra,
		flags:            flags,
	}

	return options.run(ctx, stdin, stdout)
}

type cmsSignerFile struct {
	Key                  string          `json:"key"`
	Certificate          string          `json:"certificate"`
	KeyFormat            string          `json:"key_format,omitempty"`
	PasswordFile         string          `json:"password_file,omitempty"`
	Hash                 string          `json:"hash,omitempty"`
	PSS                  bool            `json:"pss,omitempty"`
	SubjectKeyIdentifier bool            `json:"subject_key_identifier,omitempty"`
	Attributes           []cms.Attribute `json:"attributes,omitempty"`
}

type cmsCommand struct {
	command          string
	input            string
	output           string
	key              string
	certificate      string
	signersFile      string
	hash             string
	content          string
	contentType      string
	extract          string
	trust            string
	at               string
	pss              bool
	ski              bool
	detached         bool
	omitCertificates bool
	legacyESS        bool
	certificates     []string
	extra            []string
	flags            *privateKeyFlags
}

func (c cmsCommand) run(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	if c.command == nameVerify && len(c.certificates) == 0 {
		return usageError("-expect-certificate is required for every signer")
	}

	oid, err := parseOID(c.contentType)
	if err != nil {
		return err
	}

	policy := execution(ctx)
	limits := cms.Limits{MaxBytes: policy.xml.MaxBytes, MaxContentBytes: policy.xml.MaxBytes}

	if c.command == nameSign {
		if !c.detached {
			// Embedded content must itself fit within the output budget.
			limits.MaxContentBytes = min(limits.MaxContentBytes, policy.output)
		}

		return c.sign(ctx, stdin, stdout, cms.SignOptions{ContentType: oid, Detached: c.detached, OmitCertificates: c.omitCertificates, Limits: limits})
	}

	var container *cms.SignedData

	err = consumeInput(ctx, c.input, stdin, policy.xml.MaxBytes, func(r io.Reader) error {
		var parseErr error

		container, parseErr = cms.ParseReader(ctx, r, limits)

		return parseErr
	})
	if err != nil {
		return err
	}

	if c.command == nameInspect {
		return jsonOutput(ctx, c.output, stdout, map[string]any{
			fieldStatus:         statusUnverified,
			"content_type":      container.ContentType().String(),
			"detached":          container.Detached(),
			"signer_count":      container.SignerCount(),
			"certificate_count": len(container.Certificates()),
			"content_bytes":     len(container.UnverifiedContent()),
		})
	}

	return c.verify(ctx, container, cms.VerifyOptions{ExpectedContentType: oid, RequireCertificateBinding: true, AllowLegacyESSCertID: c.legacyESS}, stdout)
}

func (c cmsCommand) sign(ctx context.Context, stdin io.Reader, stdout io.Writer, opt cms.SignOptions) error {
	signers, err := c.signers(ctx)
	if err != nil {
		return err
	}

	opt.ExtraCertificates, err = readCertificates(ctx, "", c.extra)
	if err != nil {
		return err
	}

	return produceOutput(ctx, c.output, stdout, func(w io.Writer) error {
		return consumeInput(ctx, c.input, stdin, execution(ctx).xml.MaxBytes, func(r io.Reader) error {
			_, err := cms.SignReader(ctx, w, r, signers, opt)
			return err
		})
	})
}

func (c cmsCommand) signers(ctx context.Context) ([]cms.Signer, error) {
	if c.signersFile == "" {
		signer, err := c.signer(ctx, "", cmsSignerFile{
			Key:                  c.key,
			Certificate:          c.certificate,
			Hash:                 c.hash,
			PSS:                  c.pss,
			SubjectKeyIdentifier: c.ski,
			KeyFormat:            c.flags.format,
			PasswordFile:         c.flags.passwordFile,
		})
		if err != nil {
			return nil, err
		}

		return []cms.Signer{signer}, nil
	}

	if c.key != "" || c.certificate != "" {
		return nil, usageError("choose -signers or -key/-certificate")
	}

	var specs []cmsSignerFile
	if err := readJSONFile(ctx, c.signersFile, &specs); err != nil {
		return nil, err
	}

	if len(specs) < 1 || len(specs) > cliMaxCMSSigners {
		return nil, usageError("require 1..16 signers")
	}

	signers := make([]cms.Signer, 0, len(specs))
	for _, spec := range specs {
		signer, err := c.signer(ctx, filepath.Dir(c.signersFile), spec)
		if err != nil {
			return nil, err
		}

		signers = append(signers, signer)
	}

	return signers, nil
}

func (c cmsCommand) signer(ctx context.Context, base string, spec cmsSignerFile) (cms.Signer, error) {
	keyFlags := *c.flags

	keyFlags.format = spec.KeyFormat
	if keyFlags.format == "" {
		keyFlags.format = namePlain
	}

	keyFlags.passwordFile = ""
	if spec.PasswordFile != "" {
		keyFlags.passwordFile = localPath(base, spec.PasswordFile)
	}

	key, err := loadPrivateConfigured(ctx, localPath(base, spec.Key), &keyFlags)
	if err != nil {
		return cms.Signer{}, err
	}

	cert, err := readCertificate(ctx, localPath(base, spec.Certificate))
	if err != nil {
		return cms.Signer{}, err
	}

	hash := spec.Hash
	if hash == "" {
		hash = c.hash
	}

	h, err := parseHash(hash)
	if err != nil {
		return cms.Signer{}, err
	}

	return cms.Signer{
		Key:                  key,
		CertificateDER:       cert.Raw,
		Hash:                 h,
		RSAPSS:               spec.PSS,
		SubjectKeyIdentifier: spec.SubjectKeyIdentifier,
		Attributes:           spec.Attributes,
	}, nil
}

func (c cmsCommand) verify(ctx context.Context, container *cms.SignedData, opt cms.VerifyOptions, stdout io.Writer) error {
	expected, err := readCertificates(ctx, "", c.certificates)
	if err != nil {
		return err
	}

	if c.content != "" {
		raw, err := readInputContext(ctx, c.content, nil, execution(ctx).xml.MaxBytes)
		if err != nil {
			return err
		}

		opt.DetachedContent = &raw
	}

	result, verifyErr := container.Verify(ctx, expected, opt)

	trust := "explicit-certificate-pins"
	if verifyErr == nil && c.trust != "" {
		trust = "explicit-pkix-roots"
		verifyErr = c.verifyTrust(ctx, expected)
	}

	var details any
	if verifyErr == nil {
		details = map[string]any{"content_type": result.ContentType().String(), "content_bytes": len(result.Content()), "signers": len(result.Signers())}

		if c.extract != "" {
			if err := separateOutput(c.extract, c.output, flagNameExtract); err != nil {
				return err
			}

			if err := writeOutputContext(ctx, c.extract, stdout, result.Content()); err != nil {
				return err
			}

			if err := separateOutput(c.extract, c.output, flagNameExtract); err != nil {
				return err
			}
		}
	}

	return errors.Join(verifyErr, jsonOutput(ctx, c.output, stdout, resultReport("cms verify", trust, details, verifyErr)))
}

func (c cmsCommand) verifyTrust(ctx context.Context, certificates [][]byte) error {
	at, err := parseTime(c.at)
	if err != nil {
		return err
	}

	cfg, evidence, err := loadTrust(ctx, c.trust)
	if err != nil {
		return err
	}

	verifier, err := pki.NewVerifier(cfg)
	if err != nil {
		return err
	}

	for _, cert := range certificates {
		if _, _, err := verifier.Verify(ctx, cert, at, evidence); err != nil {
			return err
		}
	}

	return nil
}
