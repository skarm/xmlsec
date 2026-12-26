package xades

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/evidence"
	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/historical"
	"github.com/skarm/xmlsec/internal/historicalproof"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/xmldsig"
)

const (
	// SealingEvidenceNamespace identifies ETSI TS 119 132-3 V1.1.1 evidence properties.
	SealingEvidenceNamespace = "http://uri.etsi.org/19132/v1.1.1#"
	sealingProperty          = "SealingEvidenceRecords"
	sealingDERElement        = "ASN1EvidenceRecord"
	sealingXMLElement        = "EvidenceRecord"
	sealingManifestElement   = "Manifest"
	clauseSealingEvidence    = "TS119132-3:5.2"
	maximumSealingBytes      = 16 << 20
)

// ErrEvidenceRecord indicates an unsupported, invalid or missing sealing record.
var ErrEvidenceRecord = errors.New("XAdES sealing evidence record")

// SealingEvidenceRecordFormat identifies the wire syntax used by each record.
type SealingEvidenceRecordFormat string

const (
	// SealingEvidenceDER denotes ASN.1 DER evidence records from RFC 4998.
	SealingEvidenceDER SealingEvidenceRecordFormat = "RFC4998"
	// SealingEvidenceXML denotes XML evidence records from RFC 6283.
	SealingEvidenceXML SealingEvidenceRecordFormat = "RFC6283"
)

// HistoricalEvidenceRecordPolicy enables ETSI TS
// 119 132-3 sealing records in the direct or pinned property document. Supported
// unsigned properties and the caller's offline PKI material remain available.
type HistoricalEvidenceRecordPolicy struct {
	// Require requires a sealing record on the selected signature.
	Require bool
	// RequireEmbeddedValidation implies Require. It requires the signer
	// certificate in KeyInfo, signed SigningTime and SigningCertificateV2,
	// and at least one authenticated signature timestamp. No detached
	// intermediates or status objects may be supplied. Trust anchors and
	// verification policy always come from the caller.
	RequireEmbeddedValidation bool
	// UseSignedDataRevocation admits untrusted CRLs and RFC 5940 OCSP
	// responses in archive timestamp tokens. It also enables adding
	// validation material to SignedData during issuance and renewal.
	UseSignedDataRevocation bool
	// DERHashRenewalOrder selects the RFC 4998 digest pair order.
	DERHashRenewalOrder ers.DERHashRenewalOrder
}

func snapshotHistoricalEvidenceRecordPolicy(policy *HistoricalEvidenceRecordPolicy) (*HistoricalEvidenceRecordPolicy, error) {
	if policy == nil {
		return nil, nil
	}

	if policy.DERHashRenewalOrder > ers.DERSortedHashRenewal {
		return nil, errors.Join(ErrEvidenceRecord, ers.ErrPolicy)
	}

	owned := *policy
	owned.Require = owned.Require || owned.RequireEmbeddedValidation

	return &owned, nil
}

// EvidenceRecords returns the authenticated records in signature property and
// XML child order. Their exact token identities and proof times are immutable.
func (r *HistoricalResult) EvidenceRecords() []*ers.Result {
	if r == nil {
		return nil
	}

	return slices.Clone(r.evidenceRecords)
}

type historicalSealingRun struct {
	policy  HistoricalEvidenceRecordPolicy
	at      time.Time
	results []*ers.Result
}

type historicalSealingProperty struct {
	children []document.Element
	group    [][]byte
	covered  [][sha256.Size]byte
	results  []*ers.Result
}

func sealingName(local string) document.Name {
	return document.Name{Space: SealingEvidenceNamespace, Local: local}
}

func sealingFormat(element document.Element) SealingEvidenceRecordFormat {
	switch element.Name() {
	case sealingName(sealingDERElement):
		return SealingEvidenceDER
	case document.Name{Space: ers.XMLNamespace, Local: sealingXMLElement}:
		return SealingEvidenceXML
	default:
		return ""
	}
}

func sealingOptions(config historical.Config, policy HistoricalEvidenceRecordPolicy, at time.Time, tsa pki.Evidence, remaining int) ers.VerifyOptions {
	// The completed XAdES workflow checks every timestamp observation against
	// the exact identities of all verified records and ordinary timestamp
	// candidates. Provenance cannot contribute to an ERS trust decision.
	tsa.Sources = slices.DeleteFunc(slices.Clone(tsa.Sources), func(source *evidence.Observation) bool {
		return source != nil && source.Kind() == evidence.Timestamp
	})

	return ers.VerifyOptions{
		Verifier: config.TSA, Now: at, Evidence: tsa, History: config.TSAHistory, MissingAccuracy: config.MissingAccuracy,
		UseSignedDataRevocation: policy.UseSignedDataRevocation, DERHashRenewalOrder: policy.DERHashRenewalOrder, MaxTimestamps: remaining,
	}
}

func (b *historicalInputBuilder) recordSealingEvidence() error {
	remaining := b.config.MaxTimestamps - len(b.result.Timestamps)

	properties, format, err := b.sealingProperties(remaining)
	if err != nil {
		return errors.Join(ErrEvidenceRecord, err)
	}

	if b.sealing.policy.Require && len(properties) == 0 {
		return fmt.Errorf("%w: required record missing", ErrEvidenceRecord)
	}

	var protection *historical.ArchiveProtection

	var firstSuccessor time.Time

	for i := range slices.Backward(properties) {
		property := &properties[i]

		options := sealingOptions(b.config, b.sealing.policy, b.sealing.at, b.evidence.TSA, remaining)
		if protection != nil {
			options = options.WithArchiveProtection(*protection)
		}

		earliest, first, left, err := b.verifySealingProperty(property, format, options, firstSuccessor)
		if err != nil {
			return errors.Join(ErrEvidenceRecord, err)
		}

		firstSuccessor, remaining = first, left
		next := historical.NewArchiveProtection(historical.Stamp{
			Token: earliest.InitialTokenSHA256(), Generation: earliest.FirstTime(), Upper: earliest.ProofTime(),
		}, b.sealingProtectedMaterial(property.covered))
		protection = &next
	}

	for _, property := range properties {
		for _, record := range property.results {
			b.sealing.results = append(b.sealing.results, record)
			b.result.ArchiveProofs = append(b.result.ArchiveProofs, historical.ArchiveProof{
				Tokens: record.TokensSHA256(), Covered: property.covered, Upper: record.ProofTime(),
			})
		}
	}

	return nil
}

func (b *historicalInputBuilder) sealingProperties(remaining int) ([]historicalSealingProperty, SealingEvidenceRecordFormat, error) {
	var properties []historicalSealingProperty

	var format SealingEvidenceRecordFormat

	for _, entry := range b.entries {
		if entry.Name() != sealingName(sealingProperty) {
			if format != "" {
				return nil, "", fmt.Errorf("%w: property %s follows sealing evidence", ErrEvidenceRecord, entry.Name().Local)
			}

			continue
		}

		children, err := baselineContent(entry)
		if err != nil || len(entry.Attributes()) != 0 || len(children) == 0 {
			return nil, "", ers.ErrFormat
		}

		if len(children) > remaining {
			return nil, "", historical.ErrLimit
		}

		remaining -= len(children)
		for _, child := range children {
			childFormat := sealingFormat(child)
			if childFormat == "" || format != "" && format != childFormat {
				return nil, "", fmt.Errorf("%w: inconsistent evidence record encoding", ers.ErrFormat)
			}

			format = childFormat
		}

		group, covered, err := sealingGroup(b.ctx, b.baseline, b.objects, b.unsigned, entry)
		if err != nil {
			return nil, "", err
		}

		properties = append(properties, historicalSealingProperty{children: children, group: group, covered: covered})
	}

	return properties, format, nil
}

func (b *historicalInputBuilder) verifySealingProperty(property *historicalSealingProperty, format SealingEvidenceRecordFormat, options ers.VerifyOptions, successor time.Time) (*ers.Result, time.Time, int, error) {
	var earliest *ers.Result

	var first time.Time

	for _, child := range property.children {
		if options.MaxTimestamps == 0 {
			return nil, time.Time{}, 0, historical.ErrLimit
		}

		verified, err := verifySealingRecord(b.ctx, child, format, property.group, options, b.config.MaxBytes)
		if err != nil {
			return nil, time.Time{}, 0, err
		}

		if !successor.IsZero() && verified.LastTime().After(successor) {
			return nil, time.Time{}, 0, fmt.Errorf("%w: serial record predates a preceding renewal", ers.ErrTrust)
		}

		if earliest == nil || verified.ProofTime().Before(earliest.ProofTime()) {
			earliest = verified
		}

		if first.IsZero() || verified.FirstTime().Before(first) {
			first = verified.FirstTime()
		}

		options.MaxTimestamps -= len(verified.TokensSHA256())
		property.results = append(property.results, verified)
	}

	return earliest, first, options.MaxTimestamps, nil
}

// Only exact cryptographic material known to be contained in the protected
// group may receive an existence bound. Hash references need their own proof.
func (b *historicalInputBuilder) sealingProtectedMaterial(covered [][sha256.Size]byte) pki.Evidence {
	pending := slices.Clone(covered)
	seen := make(map[[sha256.Size]byte]bool)

	var material pki.Evidence

	for len(pending) > 0 {
		key := pending[len(pending)-1]
		pending = pending[:len(pending)-1]

		if seen[key] {
			continue
		}

		seen[key] = true
		object := b.objects.objects[b.objects.index[key]]

		switch object.Kind {
		case historicalproof.Certificate:
			material.Intermediates = append(material.Intermediates, object.Bytes)
		case historicalproof.CRL:
			material.CRLs = append(material.CRLs, object.Bytes)
		case historicalproof.OCSP:
			material.OCSPResponses = append(material.OCSPResponses, object.Bytes)
		}

		pending = append(pending, object.Contains...)
	}

	return material
}

func verifySealingRecord(ctx context.Context, element document.Element, format SealingEvidenceRecordFormat, group [][]byte, options ers.VerifyOptions, maximum int) (*ers.Result, error) {
	if format == SealingEvidenceXML {
		return ers.VerifyXMLElement(ctx, element, sealingXMLObjects(group), options)
	}

	if len(element.Attributes()) != 0 || len(element.Children()) != 0 {
		return nil, ers.ErrFormat
	}

	decodedLimit := min(maximum, maximumSealingBytes)

	raw, err := decodeElementBase64(ctx, element, base64.StdEncoding.EncodedLen(decodedLimit), decodedLimit)
	if err != nil {
		return nil, errors.Join(ers.ErrFormat, err)
	}

	return ers.VerifyDER(ctx, raw, group, options)
}

func sealingXMLObjects(group [][]byte) []ers.XMLObject {
	objects := make([]ers.XMLObject, 0, len(group))
	for _, raw := range group {
		objects = append(objects, ers.XMLObject{Data: raw})
	}

	return objects
}

func sealingGroup(ctx context.Context, baseline *BaselineResult, objects *historicalObjects, unsigned, before document.Element) ([][]byte, [][sha256.Size]byte, error) {
	si, err := childNamed(baseline.Basic().Signature().Signature(), ds(historicalSignedInfoElement))
	if err != nil {
		return nil, nil, err
	}

	canonical, err := historicalSignedInfoOptions(si, objects.outputLimit())
	if err != nil {
		return nil, nil, err
	}

	archive := historicalArchiveBuilder{ctx: ctx, objects: objects, baseline: baseline, method: canonical.Algorithm, prefixes: canonical.InclusivePrefixes, state: io.Discard}
	if err := archive.references(); err != nil {
		return nil, nil, err
	}

	if err := archive.signatureElements(); err != nil {
		return nil, nil, err
	}

	if err := archive.unsignedProperties(unsigned, before); err != nil {
		return nil, nil, err
	}

	if err := archive.otherObjects(); err != nil {
		return nil, nil, err
	}

	if err := sealingManifestObjects(&archive); err != nil {
		return nil, nil, err
	}

	group := make([][]byte, 0, len(archive.covered))
	for _, key := range archive.covered {
		group = append(group, objects.objects[objects.index[key]].Bytes)
	}

	if before.Valid() {
		// Charge the property itself to the graph's aggregate byte and object
		// budget. Its canonical bytes are only covered by a later serial seal.
		if _, _, err := objects.canonical(before, canonical); err != nil {
			return nil, nil, err
		}
	}

	return group, archive.covered, nil
}

func sealingManifestObjects(archive *historicalArchiveBuilder) error {
	signature := archive.baseline.Basic().Signature()
	manifests := signature.Manifests()
	direct := signature.References()

	for _, ref := range direct {
		if _, err := sealingManifestReference(ref, manifests); err != nil {
			return err
		}
	}

	index := len(direct)

	for _, manifest := range manifests {
		if manifest.ResourceURI() != "" || manifest.Transformed() {
			return fmt.Errorf("%w: external or transformed Manifest", ErrEvidenceRecord)
		}

		for _, ref := range manifest.References() {
			nested, err := sealingManifestReference(ref, manifests)
			if err != nil {
				return err
			}

			if !nested {
				// ETSI §5.2.2.1(6)(b) uses the XMLDSig reference
				// result as-is, including its implicit node-set conversion.
				if err := archive.recordReference(ref, index, true); err != nil {
					return err
				}
			}

			index++
		}
	}

	return nil
}

func sealingManifestReference(ref xmldsig.ReferenceResult, manifests []xmldsig.ManifestResult) (bool, error) {
	if ref.Type() != xmldsig.ManifestType && ref.Target().Name() != ds(sealingManifestElement) {
		return false, nil
	}

	for _, manifest := range manifests {
		if ref.Target().Same(manifest.Target()) && ref.CoversElement(manifest.Target()) && !manifest.Transformed() {
			return true, nil
		}
	}

	return false, fmt.Errorf("%w: Manifest must be fully authenticated and recursively verified", ErrEvidenceRecord)
}
