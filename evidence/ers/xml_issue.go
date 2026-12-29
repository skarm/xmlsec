package ers

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"fmt"
	"slices"
	"strconv"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

// XMLIssueOptions selects explicit RFC 6283 issuance and renewal operations.
// Tokens returned by Issuer are verified under Verification before publication.
type XMLIssueOptions struct {
	// Hash defaults to SHA-256 for issuance and to the preceding chain's hash
	// for renewal. Changing it starts a hash-tree renewal and requires a
	// stronger supported hash. SHA-256, SHA-384 and SHA-512 are supported.
	Hash crypto.Hash
	// Canonicalization defaults to Canonical XML 1.0 at issuance and inherits
	// the preceding chain's method on renewal. It may change on hash renewal.
	Canonicalization string
	// Issuer supplies a timestamp token for the exact prepared imprint.
	Issuer TokenIssuer
	// Verification pins trust, the current observation time and constraints.
	Verification VerifyOptions
	// TimestampEvidence optionally attaches untrusted CERT, CRL and OCSP DER
	// to the new timestamp. Sources are not serialized into the record.
	TimestampEvidence pki.Evidence
	// PreviousEvidence optionally appends newly collected DER to the newest
	// timestamp before renewing it. It is unavailable for initial issuance.
	PreviousEvidence pki.Evidence
	// PreviousSignedData adds objects inside the preceding RFC 3161
	// token during renewal. Requires UseSignedDataRevocation.
	PreviousSignedData *SignedDataUpdate
}

// IssueXML issues a new RFC 6283 EvidenceRecord for one data object or exact
// data object group. A single object needs no hash tree. A multi-object group
// retains the sorted leaf hashes and is attested with one timestamp.
func IssueXML(ctx context.Context, objects []XMLObject, options XMLIssueOptions) ([]byte, error) {
	if options.PreviousSignedData != nil || xmlEvidenceCount(options.PreviousEvidence) != 0 || len(options.PreviousEvidence.Sources) != 0 {
		return nil, ErrPolicy
	}

	options, err := xmlIssuePolicy(ctx, options, nil)
	if err != nil {
		return nil, err
	}

	parameter, err := options.Verification.Encryption.xmlParameter(ctx)
	if err != nil {
		return nil, err
	}

	var metadata *tree.Node

	if parameter.Valid() {
		if _, err := canonicalXMLValue(ctx, parameter, maximumXMLProofBytes); err != nil {
			return nil, err
		}

		_, node := tree.Unwrap(parameter)
		metadata = tree.ImportSubtree(node)
	}

	objects, err = options.Verification.prepareXML(ctx, objects)
	if err != nil {
		return nil, err
	}

	options.Verification.ciphertext = true
	budget := xmlHashBudget{remaining: maximumXMLHashedBytes}

	values, err := budget.objects(ctx, objects, options.Hash, options.Canonicalization)
	if err != nil {
		return nil, err
	}

	stamp, err := issueXMLStamp(ctx, "", 1, values, options)
	if err != nil {
		return nil, err
	}

	return publishXMLRecord(ctx, stamp, metadata, objects, options)
}

func publishXMLRecord(ctx context.Context, stamp, metadata *tree.Node, objects []XMLObject, options XMLIssueOptions) ([]byte, error) {
	root := newXMLArchiveNode("", xmlRecordName, xmlArchiveAttribute(xmlVersionAttr, xmlVersion))
	root.NS = []tree.Namespace{{URI: XMLNamespace}}
	sequence := newXMLArchiveNode("", xmlSequenceName)
	chain := newXMLArchiveChain("", 1, options)
	xmlArchiveAppend(chain, stamp)
	xmlArchiveAppend(sequence, chain)
	options.Verification.Encryption.appendXML(root, metadata)
	xmlArchiveAppend(root, sequence)

	return serializeVerifiedXMLArchive(ctx, tree.FromNodes([]*tree.Node{root}, xmlArchiveLimits()), objects, options.Verification)
}

// RenewXML verifies and extends an existing, currently valid EvidenceRecord.
// With the same digest, it timestamps the complete preceding TimeStamp
// element. With a stronger digest, it hashes all input objects and the complete
// preceding ArchiveTimeStampSequence and creates a new chain. The original XML
// is left untouched, and an error returns no partial record.
func RenewXML(ctx context.Context, raw []byte, objects []XMLObject, options XMLIssueOptions) ([]byte, error) {
	doc, record, err := parseXMLArchiveBytes(ctx, raw)
	if err != nil {
		return nil, err
	}

	last := &record.chains[len(record.chains)-1]

	options, err = xmlIssuePolicy(ctx, options, last)
	if err != nil {
		return nil, err
	}

	if err := options.Verification.Encryption.checkXML(ctx, record.encryption); err != nil {
		return nil, err
	}

	if err := validateXMLRenewal(record, options.Hash); err != nil {
		return nil, err
	}

	objects, err = options.Verification.prepareXML(ctx, objects)
	if err != nil {
		return nil, err
	}

	options.Verification.ciphertext = true

	return renewXMLArchive(ctx, doc, objects, options)
}

func renewXMLArchive(ctx context.Context, doc *document.Document, objects []XMLObject, options XMLIssueOptions) ([]byte, error) {
	draft, err := tree.Clone(ctx, doc)
	if err != nil {
		return nil, err
	}

	record, err := parseXMLArchiveElement(ctx, draft.Root())
	if err != nil {
		return nil, err
	}

	if update := options.PreviousSignedData; update != nil {
		if !options.Verification.UseSignedDataRevocation {
			return nil, ErrPolicy
		}

		if _, err := verifyXMLArchive(ctx, record, objects, options.Verification); err != nil {
			return nil, err
		}

		if err := update.editXML(ctx, record); err != nil {
			return nil, err
		}
	}

	if options.PreviousSignedData != nil || xmlEvidenceCount(options.PreviousEvidence) != 0 {
		if err := appendPreviousXMLTimestampEvidence(record, options.PreviousEvidence); err != nil {
			return nil, err
		}

		record, err = parseXMLArchiveElement(ctx, draft.Root())
		if err != nil {
			return nil, err
		}
	}

	if _, err := verifyXMLArchive(ctx, record, objects, options.Verification); err != nil {
		return nil, err
	}

	if err := appendXMLRenewal(ctx, record, objects, options); err != nil {
		return nil, err
	}

	return serializeVerifiedXMLArchive(ctx, draft, objects, options.Verification)
}

func validateXMLRenewal(record *xmlArchiveRecord, algorithm crypto.Hash) error {
	if len(record.chains) >= maximumXMLChains && record.chains[len(record.chains)-1].hash != algorithm {
		return ErrLimit
	}

	count := 0
	for _, chain := range record.chains {
		count += len(chain.stamps)
	}

	if count >= maximumXMLStamps {
		return ErrLimit
	}

	return nil
}

func xmlIssuePolicy(ctx context.Context, options XMLIssueOptions, previous *xmlArchiveChain) (XMLIssueOptions, error) {
	if ctx == nil || nilcheck.IsNil(options.Issuer) || options.Verification.checkTimestampPolicy(true) != nil || options.Verification.Now.IsZero() {
		return XMLIssueOptions{}, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return XMLIssueOptions{}, err
	}

	defaultHash, defaultCanonical := crypto.SHA256, c14n.Canonical10
	if previous != nil {
		defaultHash, defaultCanonical = previous.hash, previous.c14n
	}

	if options.Hash == 0 {
		options.Hash = defaultHash
	}

	if options.Canonicalization == "" {
		options.Canonicalization = defaultCanonical
	}

	if xmlERSHashURI(options.Hash) == "" || !xmlERSCanonicalization(options.Canonicalization) {
		return XMLIssueOptions{}, ErrPolicy
	}

	if previous != nil && (options.Hash.Size() < previous.hash.Size() || options.Hash == previous.hash && options.Canonicalization != previous.c14n) {
		return XMLIssueOptions{}, ErrPolicy
	}

	if options.Verification.Alternative != nil && (xmlEvidenceCount(options.TimestampEvidence) != 0 || xmlEvidenceCount(options.PreviousEvidence) != 0) {
		return XMLIssueOptions{}, ErrPolicy
	}

	if err := validateXMLTimestampEvidence(options.TimestampEvidence); err != nil {
		return XMLIssueOptions{}, err
	}

	if err := validateXMLTimestampEvidence(options.PreviousEvidence); err != nil {
		return XMLIssueOptions{}, err
	}

	return options, nil
}

func appendXMLRenewal(ctx context.Context, record *xmlArchiveRecord, objects []XMLObject, options XMLIssueOptions) error {
	prior := record.chains[len(record.chains)-1]
	_, sequence := tree.Unwrap(record.sequence)
	_, chain := tree.Unwrap(prior.element)
	order := len(prior.stamps) + 1
	parent := chain

	if options.Hash != prior.hash {
		order = 1
		parent = newXMLArchiveChain(sequence.Prefix, len(record.chains)+1, options)
	}

	values, err := xmlRenewalInputs(ctx, record, prior, objects, options)
	if err != nil {
		return err
	}

	stamp, err := issueXMLStamp(ctx, parent.Prefix, order, values, options)
	if err != nil {
		return err
	}

	xmlArchiveAppend(parent, stamp)

	if parent != chain {
		xmlArchiveAppend(sequence, parent)
	}

	return nil
}

func xmlRenewalInputs(ctx context.Context, record *xmlArchiveRecord, prior xmlArchiveChain, objects []XMLObject, options XMLIssueOptions) ([][]byte, error) {
	budget := xmlHashBudget{remaining: maximumXMLHashedBytes}
	if options.Hash == prior.hash {
		digest, err := budget.element(ctx, prior.stamps[len(prior.stamps)-1].timestamp, options.Hash, options.Canonicalization)
		if err != nil {
			return nil, err
		}

		return [][]byte{digest}, nil
	}

	values, err := budget.objects(ctx, objects, options.Hash, options.Canonicalization)
	if err != nil {
		return nil, err
	}

	digest, err := budget.element(ctx, record.sequence, options.Hash, options.Canonicalization)
	if err != nil {
		return nil, err
	}

	return append(values, digest), nil
}

func newXMLArchiveChain(prefix string, position int, options XMLIssueOptions) *tree.Node {
	chain := newXMLArchiveNode(prefix, xmlChainName, xmlArchiveOrder(position))
	xmlArchiveAppend(chain, newXMLArchiveNode(prefix, xmlDigestMethod, xmlArchiveAttribute(xmlAlgorithmAttr, xmlERSHashURI(options.Hash))))
	xmlArchiveAppend(chain, newXMLArchiveNode(prefix, xmlC14NMethod, xmlArchiveAttribute(xmlAlgorithmAttr, options.Canonicalization)))

	return chain
}

func issueXMLStamp(ctx context.Context, prefix string, position int, values [][]byte, options XMLIssueOptions) (*tree.Node, error) {
	slices.SortFunc(values, bytes.Compare)

	root := xmlERSCombine(options.Hash, values)

	token, err := options.Issuer.Issue(ctx, timestamp.Imprint{Hash: options.Hash, Digest: bytes.Clone(root)})
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if len(token) == 0 || len(token) > maximumXMLTokenBytes {
		return nil, ErrLimit
	}

	var levels [][][]byte
	if len(values) > 1 {
		levels = [][][]byte{values}
	}

	return encodeXMLPath(ctx, prefix, position, levels, token, options)
}

func encodeXMLPath(ctx context.Context, prefix string, position int, levels [][][]byte, token []byte, options XMLIssueOptions) (*tree.Node, error) {
	stamp := newXMLArchiveNode(prefix, xmlStampName, xmlArchiveOrder(position))
	if len(levels) > 0 {
		tree := newXMLArchiveNode(prefix, xmlTreeName)

		for i, values := range levels {
			sequence := newXMLArchiveNode(prefix, xmlListName, xmlArchiveOrder(i+1))
			for _, value := range values {
				xmlArchiveAppend(sequence, newXMLArchiveBinary(prefix, xmlDigestName, value))
			}

			xmlArchiveAppend(tree, sequence)
		}

		xmlArchiveAppend(stamp, tree)
	}

	time := newXMLArchiveNode(prefix, xmlTimeName)

	payload, err := options.Verification.xmlToken(ctx, prefix, token)
	if err != nil {
		return nil, err
	}

	xmlArchiveAppend(time, payload)
	xmlArchiveAppend(stamp, time)

	if err := appendXMLTimestampEvidence(time, options.TimestampEvidence); err != nil {
		return nil, err
	}

	return stamp, nil
}

func appendPreviousXMLTimestampEvidence(record *xmlArchiveRecord, evidence pki.Evidence) error {
	chain := record.chains[len(record.chains)-1]
	stamp := chain.stamps[len(chain.stamps)-1]
	_, prior := tree.Unwrap(stamp.timestamp)

	return appendXMLTimestampEvidence(prior, evidence)
}

func appendXMLTimestampEvidence(node *tree.Node, evidence pki.Evidence) error {
	if xmlEvidenceCount(evidence) == 0 {
		return nil
	}

	var list *tree.Node

	for _, child := range node.Children {
		if child.Name == xmlERSName(xmlCryptoListName) {
			list = child

			break
		}
	}

	if list == nil {
		list = newXMLArchiveNode(node.Prefix, xmlCryptoListName)
		xmlArchiveAppend(node, list)
	}

	count := 0

	for _, item := range list.Children {
		if item.Kind == tree.ElementNode {
			count++
		}
	}

	if count+xmlEvidenceCount(evidence) > maximumXMLInformation {
		return ErrLimit
	}

	for _, bucket := range xmlEvidenceBuckets(evidence) {
		for _, object := range bucket.objects {
			count++
			xmlArchiveAppend(list, newXMLArchiveBinary(list.Prefix, xmlCryptoName, object, xmlArchiveOrder(count), xmlArchiveAttribute(xmlTypeAttr, bucket.kind)))
		}
	}

	return nil
}

func validateXMLTimestampEvidence(evidence pki.Evidence) error {
	if len(evidence.Sources) != 0 {
		return ErrPolicy
	}

	if xmlEvidenceCount(evidence) > maximumXMLInformation {
		return ErrLimit
	}

	for _, bucket := range xmlEvidenceBuckets(evidence) {
		for _, object := range bucket.objects {
			if len(object) == 0 || len(object) > maximumXMLProofBytes {
				return ErrLimit
			}
		}
	}

	return nil
}

type xmlEvidenceBucket struct {
	kind    string
	objects [][]byte
}

func xmlEvidenceBuckets(evidence pki.Evidence) [3]xmlEvidenceBucket {
	return [3]xmlEvidenceBucket{{"CERT", evidence.Intermediates}, {"CRL", evidence.CRLs}, {"OCSP", evidence.OCSPResponses}}
}

func xmlEvidenceCount(evidence pki.Evidence) int {
	return len(evidence.Intermediates) + len(evidence.CRLs) + len(evidence.OCSPResponses)
}

func serializeVerifiedXMLArchive(ctx context.Context, doc *document.Document, objects []XMLObject, options VerifyOptions) ([]byte, error) {
	var output bytes.Buffer
	if _, err := doc.WriteXML(ctx, &output, maximumXMLRecordBytes); err != nil {
		return nil, xmlArchiveError(err)
	}

	if _, err := VerifyXML(ctx, output.Bytes(), objects, options); err != nil {
		return nil, fmt.Errorf("XMLERS issuance: %w", err)
	}

	return output.Bytes(), nil
}

func xmlArchiveOrder(value int) tree.Attribute {
	return xmlArchiveAttribute(xmlOrderAttr, strconv.Itoa(value))
}

func xmlArchiveAttribute(name, value string) tree.Attribute {
	return tree.Attribute{Name: document.Name{Local: name}, Value: value}
}

func newXMLArchiveNode(prefix, name string, attrs ...tree.Attribute) *tree.Node {
	return &tree.Node{Kind: tree.ElementNode, Name: xmlERSName(name), Prefix: prefix, Attrs: attrs}
}

func newXMLArchiveBinary(prefix, name string, content []byte, attrs ...tree.Attribute) *tree.Node {
	node := newXMLArchiveNode(prefix, name, attrs...)
	xmlArchiveAppend(node, &tree.Node{Kind: tree.TextNode, Data: base64.StdEncoding.EncodeToString(content)})

	return node
}

func xmlArchiveAppend(parent, child *tree.Node) {
	child.Parent = parent
	parent.Children = append(parent.Children, child)
}
