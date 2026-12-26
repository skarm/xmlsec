package ers

import (
	"bytes"
	"context"
	"crypto"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

const (
	// XMLNamespace is the namespace of an RFC 6283 XML EvidenceRecord.
	XMLNamespace = "urn:ietf:params:xml:ns:ers"

	xmlRecordName      = "EvidenceRecord"
	xmlSequenceName    = "ArchiveTimeStampSequence"
	xmlChainName       = "ArchiveTimeStampChain"
	xmlStampName       = "ArchiveTimeStamp"
	xmlTreeName        = "HashTree"
	xmlListName        = "Sequence"
	xmlDigestName      = "DigestValue"
	xmlTimeName        = "TimeStamp"
	xmlTokenName       = "TimeStampToken"
	xmlCryptoListName  = "CryptographicInformationList"
	xmlCryptoName      = "CryptographicInformation"
	xmlAttributesName  = "Attributes"
	xmlAttributeName   = "Attribute"
	xmlSupportingName  = "SupportingInformation"
	xmlSupportListName = "SupportingInformationList"
	xmlDigestMethod    = "DigestMethod"
	xmlC14NMethod      = "CanonicalizationMethod"
	xmlAlgorithmAttr   = "Algorithm"
	xmlOrderAttr       = "Order"
	xmlVersionAttr     = "Version"
	xmlTypeAttr        = "Type"
	xmlVersion         = "1.0"
	xmlTokenType       = "RFC3161"

	maximumXMLRecordBytes = 16 << 20
	maximumXMLTokenBytes  = 2 << 20
	maximumXMLProofBytes  = 1 << 20
	maximumXMLRecords     = 8192
	maximumXMLRecordDepth = 32
	maximumXMLChains      = 8
	maximumXMLStamps      = 32
	maximumXMLLevels      = 32
	maximumXMLLevelWidth  = 128
	maximumXMLInformation = 32
)

type xmlArchiveRecord struct {
	encryption document.Element
	sequence   document.Element
	chains     []xmlArchiveChain
	supporting pki.Evidence
}

type xmlArchiveChain struct {
	element document.Element
	hash    crypto.Hash
	c14n    string
	stamps  []xmlArchiveStamp
}

type xmlArchiveStamp struct {
	alternative document.Element
	timestamp   document.Element
	token       *timestamp.Token
	tree        [][][]byte
	evidence    pki.Evidence
}

func xmlArchiveLimits() document.Limits {
	limits := document.DefaultLimits()
	limits.MaxBytes = maximumXMLRecordBytes
	limits.MaxNodes = maximumXMLRecords
	limits.MaxDepth = maximumXMLRecordDepth

	return limits
}

func xmlERSName(local string) document.Name { return document.Name{Space: XMLNamespace, Local: local} }

func parseXMLArchiveBytes(ctx context.Context, data []byte) (*document.Document, *xmlArchiveRecord, error) {
	if ctx == nil || len(data) == 0 {
		return nil, nil, ErrFormat
	}

	doc, err := document.Parse(ctx, data, xmlArchiveLimits())
	if err != nil {
		return nil, nil, xmlArchiveError(err)
	}

	record, err := parseXMLArchiveElement(ctx, doc.Root())
	if err != nil {
		return nil, nil, err
	}

	return doc, record, nil
}

func parseXMLArchiveElement(ctx context.Context, element document.Element) (*xmlArchiveRecord, error) {
	if ctx == nil || element.Name() != xmlERSName(xmlRecordName) {
		return nil, ErrFormat
	}

	doc, _ := tree.Unwrap(element)
	if _, hasDTD := doc.DTD(); hasDTD {
		return nil, fmt.Errorf("%w: XMLERS DTD", ErrPolicy)
	}

	scope, err := tree.ScopeDocument(doc, element)
	if err != nil {
		return nil, xmlArchiveError(err)
	}

	if err := tree.CheckSnapshotLimits(ctx, scope, xmlArchiveLimits()); err != nil {
		return nil, xmlArchiveError(err)
	}

	version, err := xmlERSAttribute(element, xmlVersionAttr)
	if err != nil || version != xmlVersion {
		return nil, fmt.Errorf("%w: XMLERS Version", ErrFormat)
	}

	children, err := xmlERSChildren(element)
	if err != nil || len(children) == 0 {
		return nil, ErrFormat
	}

	var encryption document.Element
	if children[0].Name() == xmlERSName(xmlEncryption) {
		encryption = children[0]

		children = children[1:]
		if len(children) == 0 {
			return nil, ErrFormat
		}
	}

	var supporting pki.Evidence
	if children[0].Name() == xmlERSName(xmlSupportListName) {
		supporting, err = parseXMLSupportingInformation(ctx, children[0])
		if err != nil {
			return nil, err
		}

		children = children[1:]
	}

	if len(children) != 1 || children[0].Name() != xmlERSName(xmlSequenceName) {
		return nil, ErrFormat
	}

	record, err := parseXMLSequence(ctx, children[0])
	if err != nil {
		return nil, err
	}

	record.encryption = encryption
	record.supporting = supporting

	return record, nil
}

func parseXMLSequence(ctx context.Context, sequence document.Element) (*xmlArchiveRecord, error) {
	chains, err := xmlERSList(sequence, xmlChainName, maximumXMLChains)
	if err != nil {
		return nil, err
	}

	record := &xmlArchiveRecord{sequence: sequence, chains: make([]xmlArchiveChain, 0, len(chains))}
	remaining := maximumXMLStamps

	for index, element := range chains {
		chain, err := parseXMLChain(ctx, element, index+1, remaining)
		if err != nil {
			return nil, fmt.Errorf("XMLERS chain %d: %w", index+1, err)
		}

		if index > 0 && chain.hash.Size() <= record.chains[index-1].hash.Size() {
			return nil, fmt.Errorf("%w: XMLERS renewal requires a stronger hash", ErrPolicy)
		}

		remaining -= len(chain.stamps)
		record.chains = append(record.chains, chain)
	}

	return record, nil
}

func parseXMLChain(ctx context.Context, element document.Element, index, remaining int) (xmlArchiveChain, error) {
	if !xmlERSExactOrder(element, index) {
		return xmlArchiveChain{}, ErrFormat
	}

	children, err := xmlERSChildren(element)
	if err != nil || len(children) < 3 {
		return xmlArchiveChain{}, ErrFormat
	}

	if len(children)-2 > remaining {
		return xmlArchiveChain{}, ErrLimit
	}

	digest, err := xmlERSMethod(children[0], xmlDigestMethod)
	if err != nil {
		return xmlArchiveChain{}, err
	}

	canonical, err := xmlERSMethod(children[1], xmlC14NMethod)
	if err != nil {
		return xmlArchiveChain{}, err
	}

	hash := xmlERSHash(digest)
	if hash == 0 || !hash.Available() || !xmlERSCanonicalization(canonical) {
		return xmlArchiveChain{}, fmt.Errorf("%w: XMLERS digest or canonicalization method", ErrPolicy)
	}

	chain := xmlArchiveChain{element: element, hash: hash, c14n: canonical, stamps: make([]xmlArchiveStamp, 0, len(children)-2)}
	for stampIndex, entry := range children[2:] {
		stamp, err := parseXMLStamp(ctx, entry, stampIndex+1, hash.Size())
		if err != nil {
			return xmlArchiveChain{}, fmt.Errorf("XMLERS timestamp %d: %w", stampIndex+1, err)
		}

		chain.stamps = append(chain.stamps, stamp)
	}

	return chain, nil
}

func parseXMLStamp(ctx context.Context, element document.Element, index, digestSize int) (xmlArchiveStamp, error) {
	if element.Name() != xmlERSName(xmlStampName) || !xmlERSExactOrder(element, index) {
		return xmlArchiveStamp{}, ErrFormat
	}

	children, err := xmlERSChildren(element)
	if err != nil || len(children) == 0 {
		return xmlArchiveStamp{}, ErrFormat
	}

	var stamp xmlArchiveStamp

	if children[0].Name() == xmlERSName(xmlTreeName) {
		stamp.tree, err = parseXMLHashTree(ctx, children[0], digestSize)
		if err != nil {
			return xmlArchiveStamp{}, err
		}

		children = children[1:]
	}

	if len(children) == 0 || len(children) > 2 || children[0].Name() != xmlERSName(xmlTimeName) {
		return xmlArchiveStamp{}, ErrFormat
	}

	if len(children) == 2 {
		if children[1].Name() != xmlERSName(xmlAttributesName) {
			return xmlArchiveStamp{}, ErrFormat
		}

		if err := xmlERSAttributes(children[1]); err != nil {
			return xmlArchiveStamp{}, err
		}
	}

	stamp.timestamp = children[0]

	stamp.token, stamp.evidence, err = parseXMLTime(ctx, children[0])
	if err == nil && stamp.token == nil {
		stamp.alternative = children[0].Children()[0]
	}

	return stamp, err
}

func parseXMLHashTree(ctx context.Context, element document.Element, digestSize int) ([][][]byte, error) {
	levels, err := xmlERSList(element, xmlListName, maximumXMLLevels)
	if err != nil {
		return nil, err
	}

	merkle := make([][][]byte, 0, len(levels))
	for index, level := range levels {
		if !xmlERSExactOrder(level, index+1) {
			return nil, ErrFormat
		}

		values, err := xmlERSListChildren(level, xmlDigestName, maximumXMLLevelWidth)
		if err != nil {
			return nil, err
		}

		digests, err := parseXMLDigests(ctx, values, digestSize)
		if err != nil {
			return nil, err
		}

		merkle = append(merkle, digests)
	}

	return merkle, nil
}

func parseXMLDigests(ctx context.Context, elements []document.Element, digestSize int) ([][]byte, error) {
	digests := make([][]byte, 0, len(elements))
	for _, element := range elements {
		if len(element.Attributes()) != 0 {
			return nil, ErrFormat
		}

		digest, err := xmlERSBytes(ctx, element, digestSize)
		if err != nil {
			return nil, err
		}

		if len(digest) != digestSize {
			return nil, fmt.Errorf("%w: XMLERS digest size", ErrFormat)
		}

		digests = append(digests, digest)
	}

	if !slices.IsSortedFunc(digests, bytes.Compare) {
		return nil, fmt.Errorf("%w: XMLERS hash tree binary ordering", ErrFormat)
	}

	return digests, nil
}

func parseXMLTime(ctx context.Context, element document.Element) (*timestamp.Token, pki.Evidence, error) {
	var evidence pki.Evidence

	children, err := xmlERSChildren(element)
	if err != nil || len(element.Attributes()) != 0 || len(children) == 0 || len(children) > 2 || children[0].Name() != xmlERSName(xmlTokenName) {
		return nil, evidence, ErrFormat
	}

	kind, err := xmlERSAttribute(children[0], xmlTypeAttr)
	if err != nil {
		return nil, evidence, err
	}

	if kind != xmlTokenType {
		if len(children) != 1 {
			return nil, evidence, ErrPolicy
		}

		return nil, evidence, nil
	}

	raw, err := xmlERSBytes(ctx, children[0], maximumXMLTokenBytes)
	if err != nil {
		return nil, evidence, err
	}

	token, err := timestamp.ParseToken(ctx, raw)
	if err != nil {
		return nil, evidence, fmt.Errorf("%w: XMLERS RFC 3161 token: %w", ErrFormat, err)
	}

	if len(children) == 2 {
		if children[1].Name() != xmlERSName(xmlCryptoListName) {
			return nil, evidence, ErrFormat
		}

		evidence, err = parseXMLCryptoInformation(ctx, children[1])
		if err != nil {
			return nil, pki.Evidence{}, err
		}
	}

	return token, evidence, nil
}

func parseXMLCryptoInformation(ctx context.Context, element document.Element) (pki.Evidence, error) {
	entries, err := xmlERSList(element, xmlCryptoName, maximumXMLInformation)
	if err != nil {
		return pki.Evidence{}, err
	}

	var evidence pki.Evidence

	for index, entry := range entries {
		attrs := entry.Attributes()

		order, haveOrder := entry.Attribute(document.Name{Local: xmlOrderAttr})

		kind, haveKind := entry.Attribute(document.Name{Local: xmlTypeAttr})
		if !haveOrder || !haveKind || len(attrs) != 2 || !xmlERSOrder(order, index+1) {
			return pki.Evidence{}, ErrFormat
		}

		recognized, err := appendXMLCryptoInformation(ctx, entry, kind, &evidence)
		if err != nil {
			return pki.Evidence{}, err
		}

		if !recognized {
			return pki.Evidence{}, fmt.Errorf("%w: XMLERS cryptographic information type %q", ErrPolicy, kind)
		}
	}

	return evidence, nil
}

func parseXMLSupportingInformation(ctx context.Context, element document.Element) (pki.Evidence, error) {
	entries, err := xmlERSList(element, xmlSupportingName, maximumXMLInformation)
	if err != nil {
		return pki.Evidence{}, err
	}

	var evidence pki.Evidence

	for _, entry := range entries {
		kind, err := xmlERSAttribute(entry, xmlTypeAttr)
		if err != nil {
			return pki.Evidence{}, err
		}

		// Unknown supporting types may be preserved as inert policy metadata.
		if _, err := appendXMLCryptoInformation(ctx, entry, kind, &evidence); err != nil {
			return pki.Evidence{}, err
		}
	}

	return evidence, nil
}

func appendXMLCryptoInformation(ctx context.Context, entry document.Element, kind string, evidence *pki.Evidence) (bool, error) {
	var destination *[][]byte

	switch kind {
	case "CERT":
		destination = &evidence.Intermediates
	case "CRL":
		destination = &evidence.CRLs
	case "OCSP":
		destination = &evidence.OCSPResponses
	default:
		return false, nil
	}

	decoded, err := xmlERSBytes(ctx, entry, maximumXMLProofBytes)
	if err != nil {
		return true, err
	}

	*destination = append(*destination, decoded)

	return true, nil
}

func xmlERSChildren(e document.Element) ([]document.Element, error) {
	doc, node := tree.Unwrap(e)
	if doc == nil || node == nil {
		return nil, ErrFormat
	}

	var children []document.Element

	for _, child := range node.Children {
		switch child.Kind {
		case tree.ElementNode:
			children = append(children, tree.Wrap(doc, child))
		case tree.CommentNode, tree.PINode:
		case tree.TextNode:
			if !tree.IsXMLSpace(child.Data) {
				return nil, ErrFormat
			}
		default:
			return nil, ErrFormat
		}
	}

	return children, nil
}

func xmlERSList(e document.Element, name string, maximum int) ([]document.Element, error) {
	if len(e.Attributes()) != 0 {
		return nil, ErrFormat
	}

	return xmlERSListChildren(e, name, maximum)
}

func xmlERSListChildren(e document.Element, name string, maximum int) ([]document.Element, error) {
	children, err := xmlERSChildren(e)
	if err != nil || len(children) == 0 {
		return nil, ErrFormat
	}

	if len(children) > maximum {
		return nil, ErrLimit
	}

	for _, child := range children {
		if child.Name() != xmlERSName(name) {
			return nil, ErrFormat
		}
	}

	return children, nil
}

// Metadata may contain arbitrary schema extensions. The archived bytes are
// preserved for renewal, but metadata conveys no policy or trust to this API.
func xmlERSAttributes(parent document.Element) error {
	children, err := xmlERSList(parent, xmlAttributeName, maximumXMLInformation)
	if err != nil {
		return err
	}

	for index, element := range children {
		order, haveOrder := element.Attribute(document.Name{Local: xmlOrderAttr})

		_, haveType := element.Attribute(document.Name{Local: xmlTypeAttr})
		if !haveOrder || !xmlERSOrder(order, index+1) || len(element.Attributes()) != 1+boolCount(haveType) {
			return ErrFormat
		}
	}

	return nil
}

func xmlERSAttribute(element document.Element, name string) (string, error) {
	value, exists := element.Attribute(document.Name{Local: name})
	if !exists || len(element.Attributes()) != 1 {
		return "", ErrFormat
	}

	return value, nil
}

func xmlERSMethod(element document.Element, name string) (string, error) {
	children, err := xmlERSChildren(element)
	if err != nil || len(children) != 0 || element.Name() != xmlERSName(name) {
		return "", ErrFormat
	}

	return xmlERSAttribute(element, xmlAlgorithmAttr)
}

func xmlERSExactOrder(element document.Element, expected int) bool {
	order, err := xmlERSAttribute(element, xmlOrderAttr)

	return err == nil && xmlERSOrder(order, expected)
}

func xmlERSOrder(value string, expected int) bool {
	n, err := strconv.ParseInt(strings.Trim(value, " \r\n\t"), 10, 32)

	return err == nil && int(n) == expected
}

func xmlERSBytes(ctx context.Context, element document.Element, limit int) ([]byte, error) {
	_, node := tree.Unwrap(element)

	decoded, err := tree.DecodeBase64(ctx, node, 0, limit)
	if err != nil {
		return nil, xmlArchiveError(err)
	}

	if len(decoded) == 0 {
		return nil, ErrFormat
	}

	return decoded, nil
}

func xmlERSCanonicalization(uri string) bool {
	switch uri {
	case c14n.Canonical10, c14n.Canonical10WithComments, c14n.Canonical11, c14n.Canonical11WithComments, c14n.Exclusive, c14n.ExclusiveWithComments:
		return true
	default:
		return false
	}
}

func xmlERSHash(uri string) crypto.Hash {
	switch uri {
	case lexicon.DigestSHA256:
		return crypto.SHA256
	case lexicon.DigestSHA384:
		return crypto.SHA384
	case lexicon.DigestSHA512:
		return crypto.SHA512
	default:
		return 0
	}
}

func xmlERSHashURI(hash crypto.Hash) string {
	switch hash {
	case crypto.SHA256:
		return lexicon.DigestSHA256
	case crypto.SHA384:
		return lexicon.DigestSHA384
	case crypto.SHA512:
		return lexicon.DigestSHA512
	default:
		return ""
	}
}

func boolCount(value bool) int {
	if value {
		return 1
	}

	return 0
}
