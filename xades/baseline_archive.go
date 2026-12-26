package xades

import (
	"context"
	"crypto"
	"io"
	"slices"
	"time"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xmldsig"
)

// BaselineArchiveOptions binds a direct archive operation to independent
// path decisions at At. Counters are supplied in document order. Attribute
// verification must authenticate the exact signed assertion or certified
// role, its holder binding and authorization, and return its issuer path.
// PreviousRenewals lists the policies used on existing RenewedDigestsV2.
// Renewal selects a new digest replacement before contacting the TSA.
type BaselineArchiveOptions struct {
	Verification     BaselineVerifyOptions
	Signer           ValidationPath
	Counters         []CounterPath
	Attribute        func(context.Context, document.Element) (ValidationPath, error)
	At               time.Time
	TSA              *timestamp.Verifier
	Evidence         pki.Evidence
	Request          timestamp.RequestOptions
	PreviousRenewals []DigestRenewal
	Renewal          *DigestRenewal
	Limits           DataTimestampLimits
}

type archivePreparation struct {
	opt        *BaselineArchiveOptions
	services   BaselineServices
	latest     time.Time
	group      document.Element
	groupStart time.Time
	groupCerts [][]byte
}

// RenewBaselineArchive incorporates missing path and status evidence and
// optional digest renewal before requesting an RFC 3161 archive timestamp.
// The caller selects the algorithm expiry policy before renewal. All prior
// timestamps must still authenticate at At. Expired or compromised evidence
// requires separate historical recovery. The input snapshot is unchanged.
// A completed TSA request cannot be undone.
func RenewBaselineArchive(ctx context.Context, base *BaselineResult, transport timestamp.Transport, opt BaselineArchiveOptions) (*document.Document, *BaselineResult, error) {
	if ctx == nil || base.Basic() == nil || base.indirect != nil || base.Basic().Signature() == nil || opt.At.IsZero() || opt.TSA == nil || opt.TSA.RevocationMode() == pki.NoRevocation {
		return nil, nil, ErrProfile
	}

	if err := opt.checkAlgorithms(); err != nil {
		return nil, nil, err
	}

	p := archivePreparation{opt: &opt}

	prepared, err := p.prepare(ctx, base)
	if err != nil {
		return nil, nil, err
	}

	if opt.Renewal != nil {
		_, prepared, err = AddRenewedDigests(ctx, prepared, opt.Verification, *opt.Renewal)
		if err != nil {
			return nil, nil, err
		}

		p.services.Renewals = append(slices.Clone(opt.PreviousRenewals), *opt.Renewal)
	}

	if _, err := CheckBaselineRequirements(ctx, prepared, LevelLT, p.services); err != nil {
		return nil, nil, err
	}

	if err := p.counters(ctx, prepared); err != nil {
		return nil, nil, err
	}

	request, err := p.request(ctx, prepared)
	if err != nil {
		return nil, nil, err
	}

	result, err := opt.TSA.Fetch(ctx, transport, request, opt.At, opt.Evidence)
	if err != nil {
		return nil, nil, err
	}

	if result.Info().GenTime().Before(p.latest) || result.Token().Size() > p.services.Limits.MaxTokenBytes {
		return nil, nil, ErrTimestamp
	}

	if err := p.record(ctx, result); err != nil {
		return nil, nil, err
	}

	doc, final, err := p.append(ctx, prepared, result.Token())
	if err != nil {
		return nil, nil, err
	}

	if _, err := CheckBaselineRequirements(ctx, final, LevelLTA, p.services); err != nil {
		return nil, nil, err
	}

	if err := p.counters(ctx, final); err != nil {
		return nil, nil, err
	}

	return doc, final, nil
}

func (p *archivePreparation) prepare(ctx context.Context, base *BaselineResult) (*BaselineResult, error) {
	o := p.opt
	if !o.Signer.Result.VerificationTime().Equal(o.At) || len(base.CounterSignatures()) != len(o.Counters) {
		return nil, ErrLevel
	}

	for i, child := range base.CounterSignatures() {
		c := o.Counters[i]
		if c.Signature.Basic() == nil || c.Signature.Basic().Signature() == nil || !child.Same(c.Signature.Basic().Signature().Signature()) || !c.Path.Result.VerificationTime().Equal(o.At) {
			return nil, ErrProfile
		}

		if len(c.Signature.CertifiedRoles())+len(c.Signature.SignedAssertions())+len(c.Signature.DataTimestamps())+len(c.Signature.UnsignedSignatureProperties()) > 0 {
			return nil, ErrProfile
		}
	}

	signer, err := SignerValues(ctx, base, o.Signer, o.Counters)
	if err != nil {
		return nil, err
	}

	p.services.Signer, err = o.Signer.Material(ctx, base.Basic().CertificateDER())
	if err != nil {
		return nil, err
	}

	p.services.Limits, err = normalizeDataTimestampLimits(o.Limits)
	if err != nil {
		return nil, err
	}

	p.services.Renewals = o.PreviousRenewals
	if err := p.authorities(ctx, base); err != nil {
		return nil, err
	}

	column := baselineColumn{level: LevelLT, base: base, limits: p.services.Limits, counts: make(map[document.Name]int), renewals: o.PreviousRenewals, authorize: p.authenticate}
	if err := column.collect(ctx); err != nil {
		return nil, err
	}

	if column.tokens >= column.limits.MaxTimestamps || column.counts[name(nameSignatureTimeStamp)] == 0 {
		return nil, ErrLevel
	}

	need := ValidationMaterial{}

	for _, pair := range [][2]ValidationMaterial{{signer, base.SignerValidation()}, {p.services.Attribute, base.AttributeValidation()}, {p.services.Timestamps, column.tsa}} {
		missing := missingArchiveData(pair[0], pair[1])
		if err := mergeBaselineData(&need, missing); err != nil {
			return nil, err
		}
	}

	need = missingArchiveData(need, column.any)
	if len(need.Certificates)+len(need.CRLs)+len(need.OCSPResponses) == 0 {
		return base, nil
	}

	data, err := BuildValidationData(ctx, need, false, "")
	if err != nil {
		return nil, err
	}

	_, prepared, err := augmentBaseline(ctx, base, o.Verification, func(parent *tree.Node) error {
		add(parent, tree.ImportSubtree(tree.Root(data)))
		return nil
	})

	return prepared, err
}

func missingArchiveData(want, have ValidationMaterial) ValidationMaterial {
	return ValidationMaterial{Certificates: subtractDER(want.Certificates, have.Certificates...), CRLs: subtractDER(want.CRLs, have.CRLs...), OCSPResponses: subtractDER(want.OCSPResponses, have.OCSPResponses...)}
}

// Called only after the actual timestamp input matched all token imprints.
func (p *archivePreparation) authenticate(ctx context.Context, prop document.Element, token *timestamp.Token) error {
	want := timestamp.Expectation{Imprint: token.UnverifiedInfo().Imprint()}

	result, err := p.opt.TSA.Verify(ctx, token, want, p.opt.At, p.opt.Evidence)
	if err != nil {
		return err
	}

	if prop.Name() == name(nameSignatureTimeStamp) {
		checked := &ValidationResult{trust: p.opt.Signer.Result, at: p.opt.At, timestamps: []*timestamp.Result{result}}
		if err := checkSignerWindow(checked, p.services.Signer.Certificates[0]); err != nil {
			return err
		}
	}

	issued := result.Info().GenTime()

	if !p.group.Same(prop) {
		p.group = prop
		p.groupStart = p.latest
		p.groupCerts = nil
	}

	if prop.Name() == name141(nameArchiveTimeStamp) {
		if issued.Before(p.groupStart) || containsDER(p.groupCerts, result.TSACertificateDER()) {
			return ErrTimestamp
		}

		p.groupCerts = append(p.groupCerts, result.TSACertificateDER())
	}

	if issued.After(p.latest) {
		p.latest = issued
	}

	return p.record(ctx, result)
}

func (p *archivePreparation) record(ctx context.Context, result *timestamp.Result) error {
	material, err := (ValidationPath{Result: result.Trust()}).Material(ctx, result.TSACertificateDER())
	if err != nil {
		return err
	}

	return mergeBaselineData(&p.services.Timestamps, material)
}

func (p *archivePreparation) counters(ctx context.Context, base *BaselineResult) error {
	doc, _ := tree.Unwrap(base.Basic().Signature().Signature())

	entries := base.CounterSignatures()
	if len(entries) != len(p.opt.Counters) {
		return ErrProfile
	}

	for i, child := range entries {
		expected := p.opt.Counters[i].Signature.Basic()

		checked, err := VerifyBaseline(ctx, doc, child, expected.CertificateDER(), BaselineVerifyOptions{})
		if err != nil {
			return err
		}

		if err := VerifyCounterSignature(ctx, base.Basic(), checked.Basic().Signature()); err != nil {
			return err
		}
	}

	return nil
}

func (p *archivePreparation) request(ctx context.Context, base *BaselineResult) (*timestamp.Request, error) {
	_, draft, err := p.append(ctx, base, nil)
	if err != nil {
		return nil, err
	}

	entries := draft.UnsignedSignatureProperties()
	if len(entries) == 0 {
		return nil, ErrProfile
	}

	imprint, err := timestampImprint(p.opt.Request.Hash, func(w io.Writer) error {
		_, err := WriteValidationTimestampInput(ctx, w, entries[len(entries)-1], IncludeOptions{Signature: draft.Basic().Signature(), MaxInputBytes: p.services.Limits.MaxInputBytes})
		return err
	})
	if err != nil {
		return nil, err
	}

	return timestamp.CreateImprintRequest(imprint, p.opt.Request)
}

func (p *archivePreparation) append(ctx context.Context, base *BaselineResult, token *timestamp.Token) (*document.Document, *BaselineResult, error) {
	return augmentBaseline(ctx, base, p.opt.Verification, func(parent *tree.Node) error {
		archive := node141(nameArchiveTimeStamp)
		archive.NS = append(archive.NS, tree.Namespace{Prefix: lexicon.PrefixDSig, URI: xmldsig.Namespace}, tree.Namespace{Prefix: prefixXAdES, URI: Namespace})
		method := dsnode(lexicon.DSigElementCanonicalizationMethod)
		attr(method, lexicon.SecurityAttrAlgorithm, c14n.Exclusive)
		add(archive, method)

		if token != nil {
			encoded, err := encodeBase64(ctx, token.Size(), token.WriterTo(ctx))
			if err != nil {
				return err
			}

			leaf(archive, nameEncapsulatedTimeStamp, encoded)
		} else {
			// The private request draft needs the XSD-required base64 slot.
			// The entire prospective stamp is excluded from its own input.
			add(archive, xnode(nameEncapsulatedTimeStamp))
		}

		add(parent, archive)

		return nil
	})
}

func (p *archivePreparation) authorities(ctx context.Context, base *BaselineResult) error {
	o := p.opt
	for _, item := range append(base.CertifiedRoles(), base.SignedAssertions()...) {
		if o.Attribute == nil {
			return ErrProfile
		}

		authority, err := o.Attribute(ctx, item)
		if err != nil {
			return err
		}

		path := authority.Result.ChainDER()
		if len(path) == 0 || !authority.Result.VerificationTime().Equal(o.At) {
			return ErrProfile
		}

		material, err := authority.Material(ctx, path[0])
		if err != nil {
			return err
		}

		if err := mergeBaselineData(&p.services.Attribute, material); err != nil {
			return err
		}
	}

	return nil
}

// The operation clock governs the new archive and replacement digest.
// An older historical proof cannot authorize use of an expired method today.
func (o *BaselineArchiveOptions) checkAlgorithms() error {
	check := o.Verification.Algorithms
	if check == nil {
		return nil
	}

	if check.Schedule == nil || !check.At.Equal(o.At) {
		return ErrProfile
	}

	digest := map[crypto.Hash]string{0: xmldsig.SHA256, crypto.SHA256: xmldsig.SHA256, crypto.SHA384: xmldsig.SHA384, crypto.SHA512: xmldsig.SHA512}

	methods := []string{digest[o.Request.Hash]}
	if o.Renewal != nil {
		methods = append(methods, o.Renewal.DigestMethod)
	}

	for _, method := range methods {
		rule, ok := check.Schedule.rules[method]
		if !ok || rule.KeyBits != 0 || !rule.Until.IsZero() && !o.At.Before(rule.Until) {
			return ErrProfile
		}
	}

	return nil
}
