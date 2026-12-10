package main

import (
	"context"
	"crypto"
	"errors"
	"flag"
	"slices"
	"strings"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/transform"
	"github.com/skarm/xmlsec/xmldsig"
)

// Execution defaults and validation ceilings are distinct: callers select bounded work/output and signature policy. A zero command timeout leaves the outer context untimed; language engines retain their own invocation timeout.
const (
	cliDefaultMinimumPSSSaltBytes = 0
	cliDefaultOperationTimeout    = 0
	cliDefaultOutputBytes         = 32 << 20
	cliDefaultReferences          = 16
	cliMaxReferences              = 64
	cliDefaultCanonicalBytes      = 32 << 20
	cliDefaultNodeVisits          = 2_000_000
	cliDefaultTransforms          = 8
	cliMaxTransforms              = 64
	cliDefaultMaxRSABits          = 8192
	cliMaxRSABits                 = 16384
	cliMaxPSSSaltBytes            = 2048
	cliDefaultMaxPSSSaltBytes     = 1024
	cliMinHMACKeyBytes            = 32
	cliDefaultMaxHMACKeyBytes     = 4096
	cliMinHMACOutputBits          = 128
	cliMaxHMACOutputBits          = 512
)

type executionFlags struct {
	xml                 document.Limits
	output              int
	references          int
	canonical           int
	nodeVisits          int
	transforms          int
	timeout             time.Duration
	policy              string
	methods             []string
	digests             []string
	ed25519Context      string
	programs            string
	minRSABits          int
	maxRSABits          int
	minPSSSalt          int
	maxPSSSalt          int
	minHMACKey          int
	maxHMACKey          int
	minHMACBits         int
	allowHMACTruncation bool
}

func (e *executionFlags) start(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if err := e.xml.Validate(); err != nil {
		return ctx, func() {}, usageError("%v", err)
	}

	if e.output < 1 || e.output > cliMaxBytes || e.xml.MaxBytes > cliMaxBytes || e.timeout < 0 || e.references < 1 || e.references > cliMaxReferences || e.canonical < 1 || e.canonical > cliMaxBytes || e.nodeVisits < 1 || e.transforms < 1 || e.transforms > cliMaxTransforms {
		return ctx, func() {}, usageError("invalid execution limits (byte limits cannot exceed 64 MiB)")
	}

	if err := e.validateCryptoLimits(); err != nil {
		return ctx, func() {}, err
	}

	if _, err := e.signaturePolicy(false); err != nil {
		return ctx, func() {}, err
	}

	ctx = context.WithValue(ctx, executionKey{}, e)
	if e.timeout > 0 {
		c, cancel := context.WithTimeout(ctx, e.timeout)
		return c, cancel, nil
	}

	return ctx, func() {}, ctx.Err()
}

func (e *executionFlags) signaturePolicy(modern bool) (xmldsig.Policy, error) {
	var p xmldsig.Policy

	switch e.policy {
	case nameDefault:
		p = xmldsig.DefaultPolicy()
		if modern {
			p = xmldsig.ModernPolicy()
		}
	case cliPolicyModern:
		p = xmldsig.ModernPolicy()
	case cliPolicyPSS:
		p = xmldsig.ParameterizedPolicy()
	case nameHMAC:
		p = xmldsig.HMACPolicy()
	default:
		return p, usageError("-policy must be default, modern, pss or hmac")
	}

	if slices.Contains(e.methods, "") || slices.Contains(e.digests, "") {
		return p, usageError("-allowed-methods and -allowed-digests require nonempty algorithm URIs")
	}

	if e.methods != nil {
		p.AllowedSignatureMethods = e.methods
	}

	if e.digests != nil {
		p.AllowedDigestMethods = e.digests
	}

	p.MinRSABits = e.minRSABits
	p.MaxRSABits = e.maxRSABits
	p.MinPSSSaltBytes = e.minPSSSalt
	p.MaxPSSSaltBytes = e.maxPSSSalt
	p.MinHMACKeyBytes = e.minHMACKey
	p.MaxHMACKeyBytes = e.maxHMACKey
	p.MinHMACOutputBits = e.minHMACBits
	p.AllowHMACTruncation = e.allowHMACTruncation
	p.Ed25519Context = e.ed25519Context
	p.MaxReferences = e.references
	p.MaxCanonicalBytes = e.canonical

	return p, nil
}

func (e *executionFlags) processing(ctx context.Context, maxResource int, allowed string) (reference.Options, error) {
	opt := reference.Options{MaxInputBytes: max(e.xml.MaxBytes, maxResource), MaxOutputBytes: e.output, MaxProducedBytes: e.output, MaxNodeVisits: e.nodeVisits, MaxTransforms: e.transforms, XMLLimits: e.xml}

	opt.XMLLimits.MaxBytes = opt.MaxInputBytes
	if allowed != "" {
		opt.AllowedTransforms = splitList(allowed)
	}

	if e.programs != "" {
		var programs []reference.Transform
		if err := readJSONFile(ctx, e.programs, &programs); err != nil {
			return opt, err
		}

		if len(programs) == 0 {
			return opt, usageError("-allowed-programs requires 1..64 explicit programs")
		}

		engine, err := transform.NewEngine(transform.Config{AllowedPrograms: programs, Limits: transform.Limits{
			MaxInputBytes: opt.MaxInputBytes, MaxOutputBytes: e.output,
			MaxNodes: e.xml.MaxNodes, MaxDepth: e.xml.MaxDepth, MaxOperations: e.nodeVisits,
			MaxAttributesPerElement: e.xml.MaxAttributesPerElement,
			MaxInScopeNamespaces:    e.xml.MaxInScopeNamespaces,
		}})
		if err != nil {
			return opt, err
		}

		opt.Extension = engine
		if allowed == "" {
			opt.AllowedTransforms = reference.DefaultOptions().AllowedTransforms
			for _, p := range programs {
				opt.AllowedTransforms = append(opt.AllowedTransforms, p.Algorithm)
			}
		}
	}

	return opt, reference.ValidateTransforms(nil, opt)
}

func (e *executionFlags) validateCryptoLimits() error {
	if e.minRSABits < cliMinRSABits || e.maxRSABits < e.minRSABits || e.maxRSABits > cliMaxRSABits {
		return usageError("RSA bounds require 2048 <= min <= max <= 16384")
	}

	if e.minPSSSalt < 0 || e.maxPSSSalt < e.minPSSSalt || e.maxPSSSalt > cliMaxPSSSaltBytes {
		return usageError("invalid PSS salt limits")
	}

	if e.minHMACKey < cliMinHMACKeyBytes || e.maxHMACKey < e.minHMACKey || e.maxHMACKey > cliMaxHMACKeyBytes {
		return usageError("invalid HMAC key bounds")
	}

	if e.minHMACBits < cliMinHMACOutputBits || e.minHMACBits > cliMaxHMACOutputBits || e.minHMACBits%8 != 0 {
		return usageError("HMAC output floor must be 128..512 bits in multiples of 8")
	}

	return nil
}

func splitList(s string) []string {
	parts := strings.Split(s, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}

	return parts
}

type executionKey struct{}

func registerExecutionFlags(fs *flag.FlagSet) *executionFlags {
	e := &executionFlags{xml: document.DefaultLimits()}
	fs.IntVar(&e.xml.MaxBytes, flagNameMaxInputBytes, e.xml.MaxBytes, "maximum main input and transform input bytes")
	fs.IntVar(&e.xml.MaxDepth, flagNameMaxDepth, e.xml.MaxDepth, "maximum XML nesting depth (1..512)")
	fs.IntVar(&e.xml.MaxNodes, flagNameMaxNodes, e.xml.MaxNodes, "maximum parsed XML nodes")
	fs.IntVar(&e.xml.MaxAttributesPerElement, flagNameMaxAttributes, e.xml.MaxAttributesPerElement, "maximum attributes/namespaces per XML element")
	fs.IntVar(&e.xml.MaxNodeSetNodes, flagNameMaxNodeSetNodes, e.xml.MaxNodeSetNodes, "maximum expanded node-set nodes")
	fs.IntVar(&e.xml.MaxInScopeNamespaces, flagNameMaxNamespaces, e.xml.MaxInScopeNamespaces, "maximum in-scope namespaces")
	fs.IntVar(&e.output, flagNameMaxOutputBytes, cliDefaultOutputBytes, "maximum output and transform output bytes")
	fs.IntVar(&e.references, flagNameMaxReferences, cliDefaultReferences, "maximum direct signature references (1..64)")
	fs.IntVar(&e.canonical, flagNameMaxCanonicalBytes, cliDefaultCanonicalBytes, "aggregate signature digest/canonical byte budget")
	fs.IntVar(&e.nodeVisits, flagNameMaxNodeVisits, cliDefaultNodeVisits, "aggregate signature transform node visits")
	fs.IntVar(&e.transforms, flagNameMaxTransforms, cliDefaultTransforms, "maximum transforms per reference (1..64)")
	fs.DurationVar(&e.timeout, flagNameTimeout, cliDefaultOperationTimeout, "operation deadline, e.g. 30s; 0 has no deadline")
	fs.StringVar(&e.policy, flagNamePolicy, nameDefault, "signature policy: default, modern, pss or hmac (explicit shared secret)")
	fs.Func(flagNameAllowedMethods, "comma-separated signature method allowlist; overrides selected policy", func(value string) error {
		e.methods = splitList(value)
		return nil
	})
	fs.Func(flagNameAllowedDigests, "comma-separated digest method allowlist", func(value string) error {
		e.digests = splitList(value)
		return nil
	})
	fs.StringVar(&e.ed25519Context, flagNameEd25519Context, "", "pre-agreed context for explicitly allowed Ed25519ctx signatures")
	fs.StringVar(&e.programs, flagNameAllowedPrograms, "", "trusted local JSON array of exact approved XPath/Filter2/XSLT transforms")
	fs.IntVar(&e.minRSABits, flagNameMinRSABits, cliMinRSABits, "minimum RSA modulus size")
	fs.IntVar(&e.maxRSABits, flagNameMaxRSABits, cliDefaultMaxRSABits, "maximum RSA modulus size (up to 16384)")
	fs.IntVar(&e.minPSSSalt, flagNameMinPSSSaltBytes, cliDefaultMinimumPSSSaltBytes, "minimum generic RSA-PSS salt length")
	fs.IntVar(&e.maxPSSSalt, flagNameMaxPSSSaltBytes, cliDefaultMaxPSSSaltBytes, "maximum generic RSA-PSS salt length")
	fs.IntVar(&e.minHMACKey, flagNameMinHMACKeyBytes, cliMinHMACKeyBytes, "minimum HMAC key bytes")
	fs.IntVar(&e.maxHMACKey, flagNameMaxHMACKeyBytes, cliDefaultMaxHMACKeyBytes, "maximum HMAC key bytes")
	fs.IntVar(&e.minHMACBits, flagNameMinHMACOutputBits, cliMinHMACOutputBits, "minimum explicitly permitted HMAC tag size")
	fs.BoolVar(&e.allowHMACTruncation, flagNameAllowHMACTruncation, false, "explicitly allow bounded truncated HMAC tags")

	return e
}

func execution(ctx context.Context) *executionFlags {
	if e, ok := ctx.Value(executionKey{}).(*executionFlags); ok {
		return e
	}

	return &executionFlags{xml: document.DefaultLimits(), output: cliDefaultOutputBytes, references: cliDefaultReferences, canonical: cliDefaultCanonicalBytes, nodeVisits: cliDefaultNodeVisits, transforms: cliDefaultTransforms, policy: nameDefault}
}

func parseFlags(fs *flag.FlagSet, args []string) (bool, error) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return true, nil
		}

		return false, usageError("%v", err)
	}

	if fs.NArg() != 0 {
		return false, usageError("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
	}

	return false, nil
}

func parseHash(s string) (crypto.Hash, error) {
	switch strings.ToLower(s) {
	case cliHashSHA256, "sha-256":
		return crypto.SHA256, nil
	case "sha384", "sha-384":
		return crypto.SHA384, nil
	case "sha512", "sha-512":
		return crypto.SHA512, nil
	}

	return 0, usageError("hash must be sha256, sha384 or sha512")
}
