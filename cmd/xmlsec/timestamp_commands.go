package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"math/big"
	"time"

	"github.com/skarm/xmlsec/timestamp"
)

// Zero accuracy omits the optional RFC 3161 issuance accuracy field.
const (
	cliDefaultDeclaredAccuracy = 0
)

func runTimestamp(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	cmd := args[0]
	fs := flag.NewFlagSet(groupTimestamp+" "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	exec := registerExecutionFlags(fs)
	input := fs.String(flagNameIn, stdioPath, "data for request, request DER for issue, response/token DER for verify/inspect")
	out := fs.String(flagNameOut, stdioPath, "output DER or diagnostic JSON")
	kind := fs.String(flagNameKind, nameResponse, "inspect/verify: request (inspect only), response or token")
	hashName := fs.String(flagNameHash, cliDefaultHashName, "imprint/signature hash; an explicit hash also constrains a verified response")
	policy := fs.String(flagNameTSAPolicy, "", "TSA policy OID for request/issue or expected token policy")
	nonceFile := fs.String(flagNameNonceFile, "", "exact nonce bytes; omitted requests generate a random nonce")
	omitNonce := fs.Bool(flagNameOmitNonce, false, "explicitly omit request nonce")
	omitCerts := fs.Bool(flagNameOmitCertificates, false, "do not request TSA certificate inclusion")
	requestFile := fs.String(flagNameRequest, "", "original request DER required to verify a response")
	dataFile := fs.String(flagNameData, "", "original timestamped data required to verify a standalone token")
	config := fs.String(flagNameTrust, "", "trusted TSA JSON configuration")
	atValue := fs.String(flagNameAt, "", "explicit verification/issuance time, RFC3339")
	serialValue := fs.String(flagNameSerial, "", "positive unique decimal serial for issuance")
	accuracy := fs.Duration(flagNameAccuracy, cliDefaultDeclaredAccuracy, "declared issuance accuracy (0 omits accuracy)")
	ordering := fs.Bool(flagNameOrdering, false, "assert TSA ordering; issuer must guarantee it")
	pss := fs.Bool(flagNamePSS, false, "RSA-PSS signature for issuance")
	keyFile := fs.String(flagNameKey, "", "TSA private key")
	certificate := fs.String(flagNameCertificate, "", "TSA certificate PEM/DER")
	tokenOut := fs.String(flagNameTokenOut, "", "optional local token DER output after verification")
	flags := registerPrivateKeyFlags(fs)

	specific := []string{flagNameIn, flagNameOut}

	switch cmd {
	case nameRequest:
		specific = append(specific,
			flagNameHash, flagNameTSAPolicy, flagNameNonceFile, flagNameOmitNonce, flagNameOmitCertificates,
		)
	case nameInspect:
		specific = append(specific, flagNameKind)
	case nameIssue:
		specific = append(specific,
			flagNameHash, flagNameTSAPolicy, flagNameAt, flagNameSerial, flagNameAccuracy, flagNameOrdering,
			flagNamePSS, flagNameKey, flagNameCertificate,
		)
		specific = append(specific, privateKeyFlagNames()...)
	case nameVerify:
		specific = append(specific,
			flagNameKind, flagNameHash, flagNameTSAPolicy, flagNameNonceFile, flagNameRequest, flagNameData,
			flagNameTrust, flagNameAt, flagNameTokenOut,
		)
	}

	fs = commandFlags(fs, false, specific...)

	done, err := parseFlags(fs, args[1:])
	if done || err != nil {
		return err
	}

	hashSet := false

	fs.Visit(func(f *flag.Flag) {
		if f.Name == flagNameHash {
			hashSet = true
		}
	})

	ctx, cancel, err := exec.start(ctx)
	if err != nil {
		return err
	}
	defer cancel()

	options := timestampCommand{
		command:          cmd,
		input:            *input,
		output:           *out,
		kind:             *kind,
		hash:             *hashName,
		hashSet:          hashSet,
		policy:           *policy,
		nonceFile:        *nonceFile,
		omitNonce:        *omitNonce,
		omitCertificates: *omitCerts,
		requestFile:      *requestFile,
		dataFile:         *dataFile,
		trust:            *config,
		at:               *atValue,
		serial:           *serialValue,
		accuracy:         *accuracy,
		ordering:         *ordering,
		pss:              *pss,
		key:              *keyFile,
		certificate:      *certificate,
		tokenOut:         *tokenOut,
		flags:            flags,
	}

	return options.run(ctx, stdin, stdout)
}

type timestampCommand struct {
	command          string
	input            string
	output           string
	kind             string
	hash             string
	policy           string
	nonceFile        string
	requestFile      string
	dataFile         string
	trust            string
	at               string
	serial           string
	key              string
	certificate      string
	tokenOut         string
	omitNonce        bool
	hashSet          bool
	omitCertificates bool
	ordering         bool
	pss              bool
	accuracy         time.Duration
	flags            *privateKeyFlags
}

func (c timestampCommand) run(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	if err := c.validate(); err != nil {
		return err
	}

	opt, err := c.requestOptions(ctx)
	if err != nil {
		return err
	}

	if c.command == nameRequest {
		var q *timestamp.Request

		err := consumeInput(ctx, c.input, stdin, execution(ctx).xml.MaxBytes, func(src io.Reader) error {
			var err error

			q, err = timestamp.CreateRequestReader(ctx, src, opt)

			return err
		})
		if err != nil {
			return err
		}

		return writeOutputContext(ctx, c.output, stdout, q.DER())
	}

	raw, err := readInputContext(ctx, c.input, stdin, execution(ctx).xml.MaxBytes)
	if err != nil {
		return err
	}

	switch c.command {
	case nameInspect:
		value, err := inspectTimestamp(ctx, raw, c.kind)
		if err != nil {
			return err
		}

		return jsonOutput(ctx, c.output, stdout, value)
	case nameIssue:
		return produceOutput(ctx, c.output, stdout, func(dst io.Writer) error {
			return c.issue(ctx, dst, raw, opt)
		})
	default:
		return c.verify(ctx, raw, opt, stdout)
	}
}

func (c timestampCommand) validate() error {
	switch c.command {
	case nameIssue:
		if _, err := parseTime(c.at); err != nil {
			return err
		}

		n, ok := new(big.Int).SetString(c.serial, 10)
		if !ok || n.Sign() <= 0 {
			return usageError("-serial must be a positive unique decimal integer")
		}

		if c.policy == "" || c.key == "" || c.certificate == "" {
			return usageError("issuance requires -tsa-policy, -key and -certificate")
		}

		if c.accuracy < 0 {
			return usageError("-accuracy must not be negative")
		}
	case nameVerify:
		if _, err := parseTime(c.at); err != nil {
			return err
		}

		if c.trust == "" {
			return usageError("-trust is required")
		}

		switch c.kind {
		case nameResponse:
			if c.requestFile == "" {
				return usageError("-request is required for response verification")
			}

			if c.dataFile != "" {
				return usageError("-data requires -kind token")
			}
		case nameToken:
			if c.dataFile == "" {
				return usageError("-data is required for token verification")
			}

			if c.requestFile != "" {
				return usageError("-request requires -kind response")
			}
		default:
			return usageError("verification -kind must be response or token")
		}
	}

	return nil
}

func (c timestampCommand) requestOptions(ctx context.Context) (timestamp.RequestOptions, error) {
	h, err := parseHash(c.hash)
	if err != nil {
		return timestamp.RequestOptions{}, err
	}

	opt := timestamp.RequestOptions{Hash: h, OmitNonce: c.omitNonce, OmitCertificates: c.omitCertificates}
	if c.policy != "" {
		opt.Policy, err = parseOID(c.policy)
		if err != nil {
			return opt, err
		}
	}

	if c.nonceFile != "" {
		if c.omitNonce {
			return opt, usageError("choose -nonce-file or -omit-nonce")
		}

		opt.Nonce, err = readNonceFile(ctx, c.nonceFile)
	}

	return opt, err
}

func (c timestampCommand) issue(ctx context.Context, dst io.Writer, request []byte, opt timestamp.RequestOptions) error {
	at, err := parseTime(c.at)
	if err != nil {
		return err
	}

	serial, _ := new(big.Int).SetString(c.serial, 10)

	key, err := loadPrivateConfigured(ctx, c.key, c.flags)
	if err != nil {
		return err
	}

	cert, err := readCertificate(ctx, c.certificate)
	if err != nil {
		return err
	}

	spec := timestamp.IssueOptions{
		GenTime:      at,
		SerialNumber: serial,
		Policy:       opt.Policy,
		Hash:         opt.Hash,
		Ordering:     c.ordering,
		RSAPSS:       c.pss,
	}

	if c.accuracy > 0 {
		spec.Accuracy = &c.accuracy
	}

	_, err = timestamp.WriteResponse(ctx, dst, request, key, cert.Raw, spec)

	return err
}

func (c timestampCommand) verify(ctx context.Context, raw []byte, opt timestamp.RequestOptions, stdout io.Writer) error {
	at, err := parseTime(c.at)
	if err != nil {
		return err
	}

	verifier, evidence, err := loadTSA(ctx, c.trust)
	if err != nil {
		return err
	}

	var (
		result    *timestamp.Result
		verifyErr error
	)

	if c.kind == nameResponse {
		b, err := readInputContext(ctx, c.requestFile, nil, execution(ctx).xml.MaxBytes)
		if err != nil {
			return err
		}

		q, err := timestamp.ParseRequest(b)
		if err != nil {
			return err
		}

		result, verifyErr = verifier.VerifyResponse(ctx, raw, q, at, evidence)
		if verifyErr == nil {
			verifyErr = checkResponseExpectations(result.Info(), opt, c.hashSet)
		}
	} else {
		var imprint timestamp.Imprint

		err := consumeInput(ctx, c.dataFile, nil, execution(ctx).xml.MaxBytes, func(src io.Reader) error {
			var err error

			imprint, err = timestamp.ImprintReader(ctx, src, opt.Hash)

			return err
		})
		if err != nil {
			return err
		}

		want := timestamp.Expectation{Imprint: imprint, Policy: opt.Policy}
		if len(opt.Nonce) > 0 {
			want.Nonce = new(big.Int).SetBytes(opt.Nonce)
		}

		result, verifyErr = verifier.VerifyToken(ctx, raw, want, at, evidence)
	}

	var details any
	if verifyErr == nil {
		details = timestampInfo(result.Info())

		if c.tokenOut != "" {
			if err := separateOutput(c.tokenOut, c.output, flagNameTokenOut); err != nil {
				return err
			}

			if err := writeOutputContext(ctx, c.tokenOut, stdout, result.TokenDER()); err != nil {
				return err
			}

			if err := separateOutput(c.tokenOut, c.output, flagNameTokenOut); err != nil {
				return err
			}
		}
	}

	return errors.Join(verifyErr, jsonOutput(ctx, c.output, stdout, resultReport("timestamp verify", "explicit-tsa-pkix-policy", details, verifyErr)))
}

func checkResponseExpectations(info timestamp.Info, opt timestamp.RequestOptions, hashSet bool) error {
	if hashSet && info.Imprint().Hash != opt.Hash || len(opt.Policy) != 0 && !info.Policy().Equal(opt.Policy) {
		return timestamp.ErrBinding
	}

	if len(opt.Nonce) != 0 {
		nonce := info.Nonce()
		if nonce == nil || nonce.Cmp(new(big.Int).SetBytes(opt.Nonce)) != 0 {
			return timestamp.ErrBinding
		}
	}

	return nil
}

func inspectTimestamp(ctx context.Context, raw []byte, kind string) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	switch kind {
	case nameRequest:
		q, err := timestamp.ParseRequest(raw)
		if err != nil {
			return nil, err
		}

		return map[string]any{
			fieldStatus:              statusUnverified,
			"imprint":                q.Imprint(),
			"nonce":                  q.Nonce(),
			"policy":                 q.Policy().String(),
			"certificates_requested": q.CertificatesRequested(),
		}, nil
	case nameResponse:
		r, err := timestamp.ParseResponse(ctx, raw)
		if err != nil {
			return nil, err
		}

		info, err := timestamp.InspectToken(ctx, r.TokenDER())
		if err != nil {
			return nil, err
		}

		return map[string]any{
			fieldStatus:       statusUnverified,
			"response_status": r.Status(),
			nameToken:         timestampInfo(info),
		}, nil
	case nameToken:
		info, err := timestamp.InspectToken(ctx, raw)
		if err != nil {
			return nil, err
		}

		return map[string]any{fieldStatus: statusUnverified, nameToken: timestampInfo(info)}, nil
	default:
		return nil, usageError("-kind must be request, response or token")
	}
}

func timestampInfo(info timestamp.Info) map[string]any {
	accuracy, present := info.Accuracy()

	return map[string]any{
		"policy":           info.Policy().String(),
		"imprint":          info.Imprint(),
		"serial":           info.SerialNumber(),
		"nonce":            info.Nonce(),
		"gen_time":         info.GenTime(),
		"accuracy":         accuracy.String(),
		"accuracy_present": present,
		"ordering":         info.Ordering(),
	}
}
