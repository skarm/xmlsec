package xmldsig

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/transformxml"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/keyinfo"
	"github.com/skarm/xmlsec/reference"
)

// SignedInfo begins with CanonicalizationMethod and SignatureMethod, followed
// by at least one Reference. All signature entry points use this same shape.
const (
	signedInfoHeaderChildren  = 2
	signedInfoMinimumChildren = 3
)

const (
	stageKey                 = "key"
	stageManifests           = "manifests"
	stageReferences          = "references"
	stageSignatureValue      = "signature-value"
	stageSignedInfo          = "signed-info"
	defaultMaxSignatures     = 16
	initialIDElementCapacity = 9
	// Caps transforms parsed from one reference independently of execution policy defaults.
	maximumReferenceTransforms = 64
	maximumSignatures          = 64
)

const (
	nameSignatureProperties = "SignatureProperties"
	nameSignatureProperty   = "SignatureProperty"
)

// SignatureOptions configures verification of a selected signature. Same-document
// references are enabled by default. External resources and recursive Manifest
// checks require opt-in.
type SignatureOptions struct {
	// VerifyLocalDigestsFirst selects the EN 319 102-1 cryptographic check
	// order for local public-key signatures. It forces recursive local
	// Manifest checks and excludes external resources, extension processors,
	// DTDs and transforms outside the default list. The default verifies
	// SignatureValue before processing references.
	VerifyLocalDigestsFirst bool
	// AllowRFC6931Aliases accepts the two incorrect index spellings only
	// for verification of SignedInfo. The correct methods must independently
	// pass policy. The authenticated bytes and reported wire URI are preserved.
	AllowRFC6931Aliases bool
	// External enables external references with a mandatory allowlist. Nil disables them.
	External *ExternalReferences
	// OmittedURI binds one Reference lacking a URI attribute per SignedInfo
	// or validated Manifest to the same application-known resource. The binding
	// is an exact External.AllowedURIs entry, independent of base resolution.
	// It is not signed. Empty disables omission. An omitted direct URI cannot
	// satisfy ExpectedURIs, including an explicit empty URI.
	OmittedURI string
	// MapAnyURI enables XML Schema anyURI whitespace collapse and UTF-8
	// escaping before dereferencing, and XML Base resolution of external
	// references. ExpectedURIs and verification reports retain signed spelling.
	// External resources still require exact authorization after resolution.
	MapAnyURI bool
	// Manifests selects recursive Manifest validation. Zero retains core XMLDSig behavior
	// without checking Manifest contents.
	Manifests ManifestPolicy
	// IDAttribute selects the application ID attribute; zero uses unqualified ID.
	// Unqualified Id is also indexed on supported XMLDSig elements.
	IDAttribute document.Name
	// AdditionalIDRules adds explicit same-document ID attributes to the application rule.
	AdditionalIDRules []reference.IDAttributeRule
	// AllowXPointerSchemes enables the bounded scheme-based pointer forms in
	// [reference.SameDocumentOptions] for same-document Reference URIs.
	AllowXPointerSchemes bool
	// Policy sets permitted signature and digest algorithms and key and processing limits.
	Policy Policy
	// AllowedCanonicalizationMethods is independent of Reference transforms.
	// Nil selects Exclusive C14N. A non-nil empty list is rejected.
	AllowedCanonicalizationMethods []string
	// Processing sets reference transform permissions, extensions and execution budgets.
	Processing reference.Options
	// MaxSignatures bounds Signature elements in the document; default 16, maximum 64.
	MaxSignatures int
	// RequiredElements requires conservative coverage of exact snapshot handles. Coverage
	// does not establish the meaning of comments, unused namespaces, QName-valued text or
	// application protocols.
	RequiredElements []document.Element
	// ExpectedURIs requires an exact multiset of direct reference URI spellings,
	// independent of order. Nil disables this check. Repeated URIs with different
	// transforms are permitted. Use RequiredElements to check element coverage
	// after those transforms.
	ExpectedURIs []string
	// AllowUnspecifiedCoverage permits verification without application coverage
	// requirements. SignatureValue and all direct Reference digests are still
	// checked, along with any explicitly supplied requirements. Use CoversElement
	// before consuming XML that has no RequiredElements check.
	AllowUnspecifiedCoverage bool
}

// SignatureResult records acceptance after SignatureValue, every direct Reference
// and requested coverage and Manifest checks pass. Manifest contents are checked
// only in recursive mode. Other signatures, unreferenced Objects and PKIX, SAML
// and XAdES requirements remain separate. The result has no Root convenience
// method because core verification does not imply root coverage.
type SignatureResult struct {
	// doc retains the exact immutable document snapshot that was checked.
	doc *document.Document
	// signature identifies the accepted Signature element in doc.
	signature document.Element
	// algorithm is the authenticated SignatureMethod URI.
	algorithm string
	// fingerprint identifies the verified key's SubjectPublicKeyInfo by SHA-256.
	fingerprint string
	// parameters retains authenticated signature algorithm parameters.
	parameters SignatureParameters
	// references contains verified direct SignedInfo references.
	references []ReferenceResult
	// manifests contains results from explicitly requested Manifest traversal.
	manifests []ManifestResult
}

// CheckStatus records a diagnostic outcome. It grants no partial trust in returned
// data.
type CheckStatus string

const (
	// NotChecked indicates that a check was not performed.
	NotChecked CheckStatus = "not-checked"
	// Valid indicates a successful check.
	Valid CheckStatus = "valid"
	// Invalid indicates invalid data or a failed check.
	Invalid CheckStatus = "invalid"
	// Unsupported indicates an unsupported feature.
	Unsupported CheckStatus = "unsupported"
	// Disallowed indicates a policy rejection.
	Disallowed CheckStatus = "disallowed"
	// Indeterminate indicates that validation cannot establish the required result.
	Indeterminate CheckStatus = "indeterminate"
)

// ReferenceReport records one reference digest outcome and its completed transform
// steps.
type ReferenceReport struct {
	// Index is the zero-based reference position within its SignedInfo or Manifest.
	Index int `json:"index"`
	// URI preserves the signed reference URI spelling.
	URI string `json:"uri"`
	// ResourceURI is the authorized resolver URI; URI preserves signed spelling.
	ResourceURI string `json:"resource_uri,omitempty"`
	// Status records the reference digest check outcome.
	Status CheckStatus `json:"status"`
	// Stage identifies the failed reference processing stage, when present.
	Stage string `json:"stage,omitempty"`
	// Error describes the reference failure, or is empty on success.
	Error string `json:"error,omitempty"`
	// Steps records completed transforms and implicit conversions.
	Steps []reference.Step `json:"steps,omitempty"`
}

// VerificationReport contains signature, reference and Manifest diagnostics. Check the
// returned error before accepting any result.
type VerificationReport struct {
	// ManifestValidation records the requested Manifest validation outcome.
	ManifestValidation CheckStatus `json:"manifest_validation"`
	// Manifests contains diagnostics for traversed Manifests in recursive mode.
	Manifests []ManifestReport `json:"manifests,omitempty"`
	// Status records the overall signature verification outcome.
	Status CheckStatus `json:"status"`
	// SignatureValue records the cryptographic signature check outcome.
	SignatureValue CheckStatus `json:"signature_value"`
	// SignatureMethod is the declared XMLDSig signature algorithm URI.
	SignatureMethod string `json:"signature_method,omitempty"`
	// References contains direct SignedInfo reference diagnostics in document order.
	References []ReferenceReport `json:"references,omitempty"`
	// FailureStage identifies the stage at which verification failed, when present.
	FailureStage string `json:"failure_stage,omitempty"`
	// Error describes the verification failure, or is empty on success.
	Error string `json:"error,omitempty"`
}

// VerifySignature verifies the selected signature with the caller's trusted key.
// Set RequiredElements, ExpectedURIs, or AllowUnspecifiedCoverage in
// [SignatureOptions]. Use RequiredElements to require coverage of XML elements.
// Key selection remains the caller's responsibility.
func VerifySignature(ctx context.Context, doc *document.Document, selected document.Element, key crypto.PublicKey, opt SignatureOptions) (*SignatureResult, error) {
	result, _, err := VerifySignatureDetailed(ctx, doc, selected, key, opt)
	return result, err
}

// VerifySignatureDetailed applies the same checks as [VerifySignature]. It stops
// at the first error and marks unprocessed references [NotChecked]. On failure
// it returns diagnostics without a result.
func VerifySignatureDetailed(ctx context.Context, doc *document.Document, selected document.Element, key crypto.PublicKey, opt SignatureOptions) (*SignatureResult, *VerificationReport, error) {
	return verifySignatureDetailed(ctx, doc, selected, signatureCredential{public: key}, opt)
}

// Signature returns the validated Signature element in the verified snapshot.
func (r *SignatureResult) Signature() document.Element {
	if r == nil {
		return document.Element{}
	}

	return r.signature
}

// SignatureMethod returns the authenticated signature algorithm URI.
func (r *SignatureResult) SignatureMethod() string {
	if r == nil {
		return ""
	}

	return r.algorithm
}

// Parameters returns a copy of the effective SignatureMethod parameters.
func (r *SignatureResult) Parameters() SignatureParameters {
	if r == nil {
		return SignatureParameters{}
	}

	return copySignatureParameters(r.parameters)
}

// KeyFingerprintSHA256 returns the hexadecimal SHA-256 fingerprint of the externally
// trusted verification key.
func (r *SignatureResult) KeyFingerprintSHA256() string {
	if r == nil {
		return ""
	}

	return r.fingerprint
}

// References returns an owned slice of immutable validated reference results.
func (r *SignatureResult) References() []ReferenceResult {
	if r == nil {
		return nil
	}

	return append([]ReferenceResult(nil), r.references...)
}

// CoversElement reports whether a validated reference authenticates the complete element
// under its coverage rules.
func (r *SignatureResult) CoversElement(e document.Element) bool {
	if r == nil {
		return false
	}

	d, n := tree.Unwrap(e)
	if d != r.doc || n == nil {
		return false
	}

	for _, m := range r.manifests {
		for _, ref := range m.references {
			if ref.CoversElement(e) {
				return true
			}
		}
	}

	for _, ref := range r.references {
		if ref.CoversElement(e) {
			return true
		}
	}

	return false
}

// Signatures lists UNTRUSTED handles in document order, including nested ones.
// Neither this enumeration nor selecting a handle establishes trust.
func Signatures(doc *document.Document) []document.Element {
	if doc == nil || !doc.Root().Valid() {
		return nil
	}

	found := findSignatures(doc)

	out := make([]document.Element, len(found))
	for i, n := range found {
		out[i] = tree.Wrap(doc, n)
	}

	return out
}

func failureStatus(err error) CheckStatus {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return Indeterminate
	case errors.Is(err, ErrPolicy), errors.Is(err, reference.ErrPolicy), errors.Is(err, reference.ErrLimit), errors.Is(err, document.ErrLimit):
		return Disallowed
	case errors.Is(err, ErrAlgorithm), errors.Is(err, reference.ErrUnsupported), errors.Is(err, document.ErrUnsupported):
		return Unsupported
	default:
		return Invalid
	}
}

func coreOptions(doc *document.Document, opt SignatureOptions) (SignatureOptions, Policy, error) {
	p, err := normalizePolicy(opt.Policy)
	if err != nil {
		return opt, p, err
	}

	opt.IDAttribute, err = normalizeID(opt.IDAttribute)
	if err != nil {
		return opt, p, err
	}

	if opt.MaxSignatures == 0 {
		opt.MaxSignatures = defaultMaxSignatures
	}

	if opt.MaxSignatures < 1 || opt.MaxSignatures > maximumSignatures {
		return opt, p, fmt.Errorf("%w: signature count limit", ErrPolicy)
	}

	opt.AllowedCanonicalizationMethods, err = normalizeCanonicalizationMethods(opt.AllowedCanonicalizationMethods)
	if err != nil {
		return opt, p, err
	}

	if err := reference.ValidateTransforms(nil, opt.Processing); err != nil {
		return opt, p, processingError(err)
	}

	for _, e := range opt.RequiredElements {
		d, n := tree.Unwrap(e)
		if d != doc || n == nil {
			return opt, p, fmt.Errorf("%w: RequiredElements must belong to the input snapshot", ErrPolicy)
		}
	}

	if opt.ExpectedURIs != nil && (len(opt.ExpectedURIs) == 0 || len(opt.ExpectedURIs) > p.MaxReferences) {
		return opt, p, fmt.Errorf("%w: ExpectedURIs count", ErrPolicy)
	}

	return opt, p, nil
}

func coreIDRules(opt SignatureOptions) []reference.IDAttributeRule {
	names := make([]document.Name, 0, initialIDElementCapacity)
	for _, local := range []string{lexicon.DSigElementSignature, lexicon.DSigElementSignedInfo, lexicon.DSigElementSignatureValue, lexicon.DSigElementReference, lexicon.DSigElementKeyInfo, lexicon.DSigElementObject, nameManifest, nameSignatureProperties, nameSignatureProperty} {
		names = append(names, document.Name{Space: Namespace, Local: local})
	}

	rules := []reference.IDAttributeRule{{Attribute: opt.IDAttribute}, {Attribute: document.Name{Local: lexicon.SecurityAttrID}, Elements: names}}
	rules = append(rules, keyinfo.DefaultIDRules()...)

	return append(rules, opt.AdditionalIDRules...)
}

func signatureParts(sig *tree.Node) (si, sv *tree.Node, err error) {
	children, err := structure(sig, lexicon.DSigElementSignature, lexicon.SecurityAttrID)
	if err != nil {
		return nil, nil, err
	}

	if len(children) < 2 || !isDS(children[0], lexicon.DSigElementSignedInfo) || !isDS(children[1], lexicon.DSigElementSignatureValue) {
		return nil, nil, fmt.Errorf("%w: Signature children", ErrStructure)
	}

	rest := children[2:]
	if len(rest) > 0 && isDS(rest[0], lexicon.DSigElementKeyInfo) {
		if err := attributes(rest[0], lexicon.SecurityAttrID); err != nil {
			return nil, nil, err
		}

		rest = rest[1:]
	}

	for _, object := range rest {
		if !isDS(object, lexicon.DSigElementObject) {
			return nil, nil, fmt.Errorf("%w: expected Object after SignatureValue/KeyInfo", ErrStructure)
		}

		if err := attributes(object, lexicon.SecurityAttrID, lexicon.SecurityAttrMimeType, lexicon.SecurityAttrEncoding); err != nil {
			return nil, nil, err
		}
		// Object content is arbitrary XML. No XAdES/Manifest interpretation here.
	}

	return children[0], children[1], nil
}

func prepareCore(ctx context.Context, doc *document.Document, selected document.Element, opt SignatureOptions, template bool, report *VerificationReport) (*corePlan, error) {
	return prepareCoreWithKey(ctx, doc, selected, opt, template, report, nil)
}

func prepareCoreWithKey(ctx context.Context, doc *document.Document, selected document.Element, opt SignatureOptions, template bool, report *VerificationReport, xmss *xmssKey) (*corePlan, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: nil context", ErrPolicy)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if tree.Root(doc) == nil {
		return nil, ErrStructure
	}

	sd, sig := tree.Unwrap(selected)
	if sd != doc || sig == nil || !isDS(sig, lexicon.DSigElementSignature) {
		return nil, fmt.Errorf("%w: explicit Signature handle from this snapshot required", ErrPolicy)
	}

	opt, p, err := coreOptions(doc, opt)
	if err != nil {
		return nil, err
	}

	if !template && !opt.AllowUnspecifiedCoverage && len(opt.RequiredElements) == 0 && len(opt.ExpectedURIs) == 0 {
		return nil, fmt.Errorf("%w: set RequiredElements, ExpectedURIs, or AllowUnspecifiedCoverage", ErrPolicy)
	}

	if len(findSignatures(doc)) > opt.MaxSignatures {
		return nil, fmt.Errorf("%w: too many Signature elements", ErrPolicy)
	}

	si, sv, err := signatureParts(sig)
	if err != nil {
		return nil, err
	}

	signed, err := structure(si, lexicon.DSigElementSignedInfo, lexicon.SecurityAttrID)
	if err != nil {
		return nil, err
	}

	if len(signed) < signedInfoMinimumChildren || len(signed)-signedInfoHeaderChildren > p.MaxReferences || !isDS(signed[0], lexicon.DSigElementCanonicalizationMethod) || !isDS(signed[1], lexicon.DSigElementSignatureMethod) {
		return nil, fmt.Errorf("%w: SignedInfo children/reference count", ErrStructure)
	}

	plan := &corePlan{sig: sig, si: si, sv: sv, policy: p, processing: opt.Processing, allowXPointerSchemes: opt.AllowXPointerSchemes, omittedURI: opt.OmittedURI}
	plan.processing.Signature = selected // caller cannot override the containing Signature
	plan.mapAnyURI = opt.MapAnyURI
	plan.processing.IDRules = coreIDRules(opt)

	cm, sm := methodNodes(signed, opt, template)

	plan.cm, err = parseCanonicalTransform(cm, lexicon.DSigElementCanonicalizationMethod)
	if err != nil {
		return nil, err
	}

	if !permits(opt.AllowedCanonicalizationMethods, plan.cm.Algorithm) {
		return nil, fmt.Errorf("%w: SignedInfo canonicalization", ErrPolicy)
	}

	plan.spec, err = xmss.parseMethod(sm, p)
	if err != nil {
		return nil, err
	}

	plan.method, _ = requiredAttribute(signed[1], lexicon.SecurityAttrAlgorithm)
	report.SignatureMethod = plan.method

	if template {
		err = emptyValue(sv, lexicon.DSigElementSignatureValue, lexicon.SecurityAttrID)
	} else {
		plan.value, err = base64Value(ctx, sv, lexicon.DSigElementSignatureValue, xmss.signatureLimit(), lexicon.SecurityAttrID)
	}

	if err != nil {
		return nil, err
	}

	if err := plan.prepareReferences(ctx, doc, signed[signedInfoHeaderChildren:], opt, template, report); err != nil {
		return nil, err
	}

	plan.resolver, err = plan.sameDocumentResolver(ctx, doc)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReference, err)
	}

	// Reference results retain these settings for replay after verification.
	plan.processing.AllowedTransforms = slices.Clone(plan.processing.AllowedTransforms)
	plan.processing.IDRules = cloneIDRules(plan.processing.IDRules)

	plan.external, err = newResourceSession(opt.External, opt.MapAnyURI)
	if err != nil {
		return nil, err
	}

	plan.graph, err = prepareManifestGraph(ctx, doc, plan, opt.Manifests, template, report, nil)
	if err != nil {
		return nil, err
	}

	if err := prepareProgramReferences(ctx, plan); err != nil {
		return nil, err
	}

	return plan, nil
}

func verifySignatureDetailed(ctx context.Context, doc *document.Document, selected document.Element, credential signatureCredential, opt SignatureOptions) (result *SignatureResult, report *VerificationReport, resultErr error) {
	report = &VerificationReport{Status: NotChecked, SignatureValue: NotChecked, ManifestValidation: NotChecked}
	stage := stageStructure

	defer func() {
		if resultErr != nil {
			result = nil
		}

		finalizeVerificationReport(report, stage, resultErr)
	}()

	if opt.VerifyLocalDigestsFirst {
		if err := opt.localDigestOrder(credential.mac); err != nil {
			return nil, report, err
		}
	}

	xmss, _ := credential.public.(*xmssKey)

	plan, err := prepareCoreWithKey(ctx, doc, selected, opt, false, report, xmss)
	if err != nil {
		return nil, report, err
	}

	stage = stageKey

	if err := credential.validate(plan.spec, plan.policy); err != nil {
		return nil, report, err
	}

	budget := newCoreBudget(plan)
	result = &SignatureResult{doc: doc, signature: selected, algorithm: plan.method, parameters: plan.spec.parameters()}

	verifyReferences := func() error {
		stage = stageReferences

		err := plan.graph.verify(ctx, doc, plan, budget, result, report)
		if _, ok := errors.AsType[*ManifestReferenceError](err); ok {
			stage = stageManifests
		}

		return err
	}

	if opt.VerifyLocalDigestsFirst {
		if err := verifyReferences(); err != nil {
			return nil, report, err
		}
	}

	stage = stageSignedInfo

	canonical, err := credential.prepareInput(ctx, plan.spec, func(dst io.Writer) error { return budget.signedInfo(ctx, dst, doc, plan) })
	if err != nil {
		return nil, report, err
	}

	stage = stageSignatureValue

	if err := ctx.Err(); err != nil {
		return nil, report, err
	}

	if err := credential.verifyPrepared(plan.spec, canonical, plan.value, plan.policy); err != nil {
		return nil, report, err
	}

	report.SignatureValue = Valid

	if !opt.VerifyLocalDigestsFirst {
		if err := verifyReferences(); err != nil {
			return nil, report, err
		}
	}

	stage = stageCoverage

	for _, e := range opt.RequiredElements {
		if !result.CoversElement(e) {
			return nil, report, fmt.Errorf("%w: required element is not covered", ErrPolicy)
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, report, err
	}

	if credential.mac {
		return result, report, nil
	} // no fingerprint of a shared secret

	if xmss != nil {
		result.fingerprint = xmss.fingerprint()

		return result, report, nil
	}

	spki, err := signature.MarshalPublicKey(credential.public)
	if err != nil {
		return nil, report, fmt.Errorf("%w: %w", ErrKey, err)
	}

	fp := sha256.Sum256(spki)
	result.fingerprint = hex.EncodeToString(fp[:])

	return result, report, nil
}

func finalizeVerificationReport(report *VerificationReport, stage string, err error) {
	if err == nil {
		report.Status = Valid
		return
	}

	status := failureStatus(err)
	report.Status = status
	report.FailureStage = stage
	report.Error = err.Error()

	if stage == stageSignatureValue {
		report.SignatureValue = status
	}

	if me, ok := errors.AsType[*ManifestReferenceError](err); ok {
		report.ManifestValidation = status
		recordManifestReferenceFailure(report, me, status)

		return
	}

	if re, ok := errors.AsType[*ReferenceError](err); ok {
		recordReferenceFailure(report.References, re, status)
	}
}

func recordManifestReferenceFailure(report *VerificationReport, me *ManifestReferenceError, status CheckStatus) {
	if me.Manifest < 0 || me.Manifest >= len(report.Manifests) {
		return
	}

	m := &report.Manifests[me.Manifest]
	m.Status = status

	if me.Reference != nil {
		recordReferenceFailure(m.References, me.Reference, status)
	}
}

func recordReferenceFailure(references []ReferenceReport, re *ReferenceError, status CheckStatus) {
	if re.Index < 0 || re.Index >= len(references) {
		return
	}

	r := &references[re.Index]
	r.Status = status
	r.Stage = re.Stage
	r.Error = re.Err.Error()
}

type coreReference struct {
	binding    string
	uri        string
	typeURI    string
	method     string
	digest     []byte
	digestNode *tree.Node
	transforms []reference.Transform
}

type corePlan struct {
	mapAnyURI            bool
	omittedURI           string
	sig                  *tree.Node
	si                   *tree.Node
	sv                   *tree.Node
	method               string
	spec                 signatureSpec
	cm                   reference.Transform
	value                []byte
	refs                 []coreReference
	resolver             *reference.SameDocumentResolver
	policy               Policy
	processing           reference.Options
	allowXPointerSchemes bool
	external             *resourceSession
	graph                *manifestGraph
}

func (plan *corePlan) sameDocumentResolver(ctx context.Context, doc *document.Document) (*reference.SameDocumentResolver, error) {
	return reference.NewSameDocumentResolverWithOptions(ctx, doc, reference.SameDocumentOptions{
		IDRules: plan.processing.IDRules, AllowXPointerSchemes: plan.allowXPointerSchemes,
	})
}

func (plan *corePlan) prepareReferences(ctx context.Context, doc *document.Document, nodes []*tree.Node, opt SignatureOptions, template bool, report *VerificationReport) error {
	report.References = make([]ReferenceReport, len(nodes))
	for i, n := range nodes {
		uri, _ := getAttr(n, document.Name{Local: lexicon.SecurityAttrURI})
		report.References[i] = ReferenceReport{Index: i, URI: uri, Status: NotChecked}
	}

	expected := map[string]int{}
	for _, uri := range opt.ExpectedURIs {
		expected[uri]++
	}

	binding := plan.omittedURI
	for i, n := range nodes {
		ref, err := plan.parseCoreReference(ctx, doc, n, template, &binding)
		if err != nil {
			return &ReferenceError{i, report.References[i].URI, stageStructure, err}
		}

		if opt.ExpectedURIs != nil {
			if ref.binding != "" || expected[ref.uri] == 0 {
				return fmt.Errorf("%w: unexpected reference URI/multiplicity", ErrPolicy)
			}

			expected[ref.uri]--
		}

		plan.refs = append(plan.refs, ref)
	}

	if opt.ExpectedURIs != nil && len(opt.ExpectedURIs) != len(plan.refs) {
		return fmt.Errorf("%w: expected reference multiset differs", ErrPolicy)
	}

	return nil
}

func (plan *corePlan) parseCoreReference(ctx context.Context, doc *document.Document, n *tree.Node, template bool, binding *string) (coreReference, error) {
	var ref coreReference

	children, err := structure(n, lexicon.DSigElementReference, lexicon.SecurityAttrURI, lexicon.SecurityAttrID, lexicon.SecurityAttrType)
	if err != nil {
		return ref, err
	}

	ref.uri, err = requiredAttribute(n, lexicon.SecurityAttrURI)
	if err != nil {
		if *binding == "" {
			return ref, err
		}

		ref.binding, *binding = *binding, ""
	}

	ref.typeURI, _ = getAttr(n, document.Name{Local: lexicon.SecurityAttrType})

	if len(children) > 0 && isDS(children[0], lexicon.DSigElementTransforms) {
		ref.transforms, err = parseCoreTransforms(ctx, doc, children[0])
		if err != nil {
			return ref, err
		}

		children = children[1:]
	}

	if len(children) != 2 || !isDS(children[0], lexicon.DSigElementDigestMethod) || !isDS(children[1], lexicon.DSigElementDigestValue) {
		return ref, fmt.Errorf("%w: Reference children", ErrStructure)
	}

	if err := reference.ValidateTransforms(ref.transforms, plan.processing); err != nil {
		return ref, processingError(err)
	}

	ref.method, err = simpleAlgorithm(children[0], lexicon.DSigElementDigestMethod)
	if err != nil {
		return ref, err
	}

	h, err := hashForDigest(ref.method)
	if err != nil {
		return ref, err
	}

	if !permits(plan.policy.AllowedDigestMethods, ref.method) {
		return ref, fmt.Errorf("%w: digest method", ErrPolicy)
	}

	ref.digestNode = children[1]
	if template {
		return ref, emptyValue(ref.digestNode, lexicon.DSigElementDigestValue)
	}

	ref.digest, err = base64Value(ctx, ref.digestNode, lexicon.DSigElementDigestValue, h.Size())
	if err == nil && len(ref.digest) != h.Size() {
		err = fmt.Errorf("%w: digest size", ErrStructure)
	}

	return ref, err
}

func parseCoreTransforms(ctx context.Context, doc *document.Document, n *tree.Node) ([]reference.Transform, error) {
	ts, err := structure(n, lexicon.DSigElementTransforms)
	if err != nil {
		return nil, err
	}

	if len(ts) == 0 || len(ts) > maximumReferenceTransforms {
		return nil, fmt.Errorf("%w: Transforms count", ErrStructure)
	}

	var transforms []reference.Transform

	for _, tr := range ts {
		method, err := parseTransform(ctx, tr, doc)
		if err != nil {
			return transforms, err
		}

		transforms = append(transforms, method)
	}

	return transforms, nil
}

func parseTransform(ctx context.Context, tr *tree.Node, doc *document.Document) (reference.Transform, error) {
	algorithm, err := requiredAttribute(tr, lexicon.SecurityAttrAlgorithm)
	if err != nil {
		return reference.Transform{}, err
	}

	if algorithm == reference.XPointerTransform || algorithm == reference.RelationshipTransform {
		method, err := transformxml.Parse(ctx, doc, tr)
		return method, transformXMLError(err)
	}

	if reference.IsExtension(algorithm) {
		return parseProgramTransform(ctx, tr, doc)
	}

	if reference.IsDecryptionTransform(algorithm) {
		return parseDecryptionTransform(tr, algorithm)
	}

	if canonicalAlgorithm(algorithm) {
		return parseCanonicalTransform(tr, lexicon.DSigElementTransform)
	}

	var method reference.Transform

	method.Algorithm, err = simpleAlgorithm(tr, lexicon.DSigElementTransform)

	return method, err
}

// emptyValue accepts whitespace only, without comments or element placeholders.
func emptyValue(n *tree.Node, local string, allowed ...string) error {
	if !isDS(n, local) {
		return fmt.Errorf("%w: expected %s", ErrStructure, local)
	}

	if err := attributes(n, allowed...); err != nil {
		return err
	}

	for _, child := range n.Children {
		if child.Kind != tree.TextNode || !tree.IsXMLSpace(child.Data) {
			return fmt.Errorf("%w: %s must be an empty template placeholder", ErrStructure, local)
		}
	}

	return nil
}

type coreBudget struct {
	bytes  int
	visits int
}

func coreVisitLimit(p *corePlan) int {
	if p.processing.MaxNodeVisits == 0 {
		return reference.DefaultOptions().MaxNodeVisits
	}

	return p.processing.MaxNodeVisits
}

func newCoreBudget(p *corePlan) *coreBudget {
	return &coreBudget{p.policy.MaxCanonicalBytes, coreVisitLimit(p) - p.graph.pointerVisits}
}

func (b *coreBudget) write(ctx context.Context, dst io.Writer, data reference.Data, ts []reference.Transform, opt reference.Options) (*reference.Report, error) {
	if b.visits <= 0 {
		return nil, fmt.Errorf("%w: aggregate node visit budget", ErrPolicy)
	}

	opt.MaxNodeVisits = b.visits

	out, err := processTo(ctx, dst, data, ts, opt, &b.bytes)
	if err == nil {
		b.visits -= out.NodeVisits()
	}

	return out, err
}

func (b *coreBudget) signedInfo(ctx context.Context, dst io.Writer, doc *document.Document, p *corePlan) error {
	set, err := tree.Wrap(doc, p.si).Subtree(ctx)
	if err != nil {
		return err
	}

	data, _ := reference.Nodes(set)
	opt := p.processing
	opt.AllowedTransforms = []string{p.cm.Algorithm}

	_, err = b.write(ctx, dst, data, []reference.Transform{p.cm}, opt)
	if err != nil {
		return err
	}

	return nil
}

// Preserve original-node provenance only for one final canonicalization with
// optional enveloped exclusions before it. Base64/reparse/sparse transforms do
// not establish coverage of the original application nodes.
func coreCoverage(doc *document.Document, sig *tree.Node, resolved reference.Resolved, out *reference.Report) (*document.Document, *tree.Node, *tree.Node) {
	_, target := tree.Unwrap(resolved.Target())
	if resolved.WholeDocument() {
		target = tree.Root(doc)
	}

	var exclude *tree.Node

	canonical := false
	for _, step := range out.Steps() {
		if canonical {
			return nil, nil, nil
		}

		if step.Algorithm == EnvelopedSignature {
			exclude = sig
			continue
		}

		if canonicalAlgorithm(step.Algorithm) {
			canonical = true
			continue
		}

		return nil, nil, nil
	}

	if !canonical {
		return nil, nil, nil
	}

	return doc, target, exclude
}

// Only method parsing sees the corrected attribute. Canonicalization always
// operates on the original SignedInfo, including the original URI spelling.
func methodAlias(n *tree.Node, oldURI, uri string) *tree.Node {
	for i, a := range n.Attrs {
		if a.Name.Space == "" && a.Name.Local == lexicon.SecurityAttrAlgorithm && a.Value == oldURI {
			copyNode := *n
			copyNode.Attrs = slices.Clone(n.Attrs)
			copyNode.Attrs[i].Value = uri

			return &copyNode
		}
	}

	return n
}

func methodNodes(signed []*tree.Node, opt SignatureOptions, template bool) (*tree.Node, *tree.Node) {
	cm, sm := signed[0], signed[1]
	if opt.AllowRFC6931Aliases && !template {
		cm = methodAlias(cm, "http://www.w3.org/2006/12/xmlc12n11#", tree.AlgorithmCanonical11)
		sm = methodAlias(sm, "http://www.w3.org/2007/05/xmldsig-more#rsa-sha224", RSASHA224)
	}

	return cm, sm
}
