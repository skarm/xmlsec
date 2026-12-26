package ers

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"slices"

	"github.com/skarm/xmlsec/c14n"
	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/timestamp"
)

const (
	maximumXMLObjects     = 32
	maximumXMLHashedBytes = 256 << 20
	maximumXMLObjectBytes = 32 << 20
	xmlHashChunkBytes     = 32 << 10
)

// XMLObject selects one archive data object for RFC 6283. Set Element for
// XML canonicalization in the element's original document context. Otherwise
// Data supplies exact binary octets, including an empty byte slice.
// A populated Element and a non-nil Data slice are mutually exclusive.
// Inputs must remain unchanged for the duration of the call.
type XMLObject struct {
	Data    []byte
	Element document.Element
}

// VerifyXML verifies an RFC 6283 EvidenceRecord against the exact group of
// supplied data objects. It returns evidence only after every timestamp and
// renewal relationship has passed the explicit verification policy.
func VerifyXML(ctx context.Context, record []byte, objects []XMLObject, options VerifyOptions) (*Result, error) {
	_, parsed, err := parseXMLArchiveBytes(ctx, record)
	if err != nil {
		return nil, err
	}

	return verifyXMLArchive(ctx, parsed, objects, options)
}

// VerifyXMLElement is VerifyXML for a selected EvidenceRecord element. It
// retains original ancestor namespaces and XML attributes for canonicalization
// of timestamp and renewal inputs. It does not follow any references or fetch
// external data.
func VerifyXMLElement(ctx context.Context, record document.Element, objects []XMLObject, options VerifyOptions) (*Result, error) {
	parsed, err := parseXMLArchiveElement(ctx, record)
	if err != nil {
		return nil, err
	}

	return verifyXMLArchive(ctx, parsed, objects, options)
}

func verifyXMLArchive(ctx context.Context, record *xmlArchiveRecord, objects []XMLObject, options VerifyOptions) (*Result, error) {
	if err := options.Encryption.checkXML(ctx, record.encryption); err != nil {
		return nil, err
	}

	objects, err := options.prepareXML(ctx, objects)
	if err != nil {
		return nil, err
	}

	if err := options.checkTimestampPolicy(true); err != nil {
		return nil, err
	}

	bindings, err := record.bindings(ctx, objects, options)
	if err != nil {
		return nil, err
	}

	for i := range len(bindings) - 1 {
		// Each successor protects the previous TimeStamp element or its whole
		// chain. Only that successor can establish PoE for attached evidence.
		bindings[i].protectEvidence = true
	}

	if xmlEvidenceCount(record.supporting) != 0 {
		// SupportingInformation is outside the protected archive sequence.
		// Feed its signed PKI candidates into the ordinary current observation
		// set. Unlike CryptographicInformation on a protected timestamp, none
		// of these bytes gains an earlier proof-of-existence time.
		if options.Verifier == nil || options.Alternative != nil {
			return nil, ErrPolicy
		}

		if err := options.Verifier.CheckEvidenceLimits(ctx, options.Evidence); err != nil {
			return nil, err
		}

		options.Evidence.Intermediates = addXMLSupporting(options.Evidence.Intermediates, record.supporting.Intermediates)
		options.Evidence.CRLs = addXMLSupporting(options.Evidence.CRLs, record.supporting.CRLs)
		options.Evidence.OCSPResponses = addXMLSupporting(options.Evidence.OCSPResponses, record.supporting.OCSPResponses)
	}

	return verifyArchiveTimestamps(ctx, bindings, options)
}

func addXMLSupporting(candidates, supporting [][]byte) [][]byte {
	if len(supporting) == 0 {
		return candidates
	}

	out := slices.Clone(candidates)
	for _, value := range supporting {
		if !slices.ContainsFunc(out, func(candidate []byte) bool { return bytes.Equal(candidate, value) }) {
			out = append(out, value)
		}
	}

	return out
}

func validateXMLObjects(ctx context.Context, objects []XMLObject) error {
	if ctx == nil || len(objects) == 0 {
		return ErrPolicy
	}

	if len(objects) > maximumXMLObjects {
		return ErrLimit
	}

	limits := document.DefaultLimits()
	limits.MaxBytes = maximumXMLObjectBytes

	for _, object := range objects {
		if len(object.Data) > maximumXMLObjectBytes {
			return ErrLimit
		}

		if object.Element.Valid() {
			if object.Data != nil {
				return ErrPolicy
			}

			doc, _ := tree.Unwrap(object.Element)
			if err := tree.CheckSnapshotLimits(ctx, doc, limits); err != nil {
				return xmlArchiveError(err)
			}
		}
	}

	return ctx.Err()
}

func (r *xmlArchiveRecord) bindings(ctx context.Context, objects []XMLObject, options VerifyOptions) ([]archiveBinding, error) {
	var bindings []archiveBinding

	budget := xmlHashBudget{remaining: maximumXMLHashedBytes}
	for chainIndex, chain := range r.chains {
		first, err := r.firstDigestValues(ctx, &budget, objects, chain, chainIndex)
		if err != nil {
			return nil, fmt.Errorf("XMLERS chain %d: %w", chainIndex+1, err)
		}

		for stampIndex, stamp := range chain.stamps {
			if options.MaxTimestamps > 0 && len(bindings) >= options.MaxTimestamps {
				return nil, ErrLimit
			}

			values := first

			if stampIndex != 0 {
				previous := chain.stamps[stampIndex-1].timestamp

				digest, err := budget.element(ctx, previous, chain.hash, chain.c14n)
				if err != nil {
					return nil, err
				}

				values = [][]byte{digest}
			}

			root, err := xmlERSRoot(chain.hash, stamp.tree, values)
			if err != nil {
				return nil, fmt.Errorf("XMLERS chain %d timestamp %d: %w", chainIndex+1, stampIndex+1, err)
			}

			imprint, proof, err := stamp.imprint(ctx, options)
			if err != nil {
				return nil, err
			}

			if imprint.Hash != chain.hash || !bytes.Equal(imprint.Digest, root) {
				return nil, fmt.Errorf("XMLERS chain %d timestamp %d: %w", chainIndex+1, stampIndex+1, ErrBinding)
			}

			bindings = append(bindings, archiveBinding{
				token: stamp.token, alternative: proof, imprint: timestamp.Imprint{Hash: chain.hash, Digest: root},
				chainStart: stampIndex == 0, evidence: stamp.evidence,
			})
		}
	}

	return bindings, nil
}

func (r *xmlArchiveRecord) firstDigestValues(ctx context.Context, budget *xmlHashBudget, objects []XMLObject, chain xmlArchiveChain, index int) ([][]byte, error) {
	values, err := budget.objects(ctx, objects, chain.hash, chain.c14n)
	if err != nil || index == 0 {
		return values, err
	}

	digest, err := budget.sequencePrefix(ctx, r.sequence, chain.element, chain.hash, chain.c14n)
	if err != nil {
		return nil, err
	}

	return append(values, digest), nil
}

func xmlERSRoot(algorithm crypto.Hash, levels [][][]byte, expected [][]byte) ([]byte, error) {
	if len(levels) == 0 {
		if len(expected) != 1 {
			return nil, fmt.Errorf("%w: XMLERS omits group hash tree", ErrBinding)
		}

		return expected[0], nil
	}

	slices.SortFunc(expected, bytes.Compare)

	if !slices.EqualFunc(levels[0], expected, bytes.Equal) {
		return nil, fmt.Errorf("%w: XMLERS first sequence differs from the exact object group", ErrBinding)
	}

	root := xmlERSCombine(algorithm, levels[0])
	for _, siblings := range levels[1:] {
		digests := append(slices.Clone(siblings), root)

		slices.SortFunc(digests, bytes.Compare)
		root = xmlERSCombine(algorithm, digests)
	}

	return root, nil
}

func xmlERSCombine(algorithm crypto.Hash, digests [][]byte) []byte {
	if len(digests) == 1 {
		return digests[0]
	}

	state := newXMLHasher(algorithm)
	for _, digest := range digests {
		_, _ = state.Write(digest)
	}

	return state.Sum(nil)
}

func newXMLHasher(algorithm crypto.Hash) hash.Hash {
	switch algorithm {
	case crypto.SHA384:
		return sha512.New384()
	case crypto.SHA512:
		return sha512.New()
	default:
		return sha256.New()
	}
}

type xmlHashBudget struct {
	remaining int
}

func (b *xmlHashBudget) objects(ctx context.Context, objects []XMLObject, algorithm crypto.Hash, canonical string) ([][]byte, error) {
	values := make([][]byte, 0, len(objects)+1)
	for _, object := range objects {
		var digest []byte

		var err error
		if object.Element.Valid() {
			digest, err = b.element(ctx, object.Element, algorithm, canonical)
		} else {
			digest, err = b.octets(ctx, object.Data, algorithm)
		}

		if err != nil {
			return nil, err
		}

		values = append(values, digest)
	}

	return values, nil
}

func (b *xmlHashBudget) octets(ctx context.Context, data []byte, algorithm crypto.Hash) ([]byte, error) {
	if len(data) > b.remaining {
		return nil, ErrLimit
	}

	state := newXMLHasher(algorithm)

	for data := data; len(data) != 0; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		n := min(len(data), xmlHashChunkBytes)

		_, _ = state.Write(data[:n])
		data = data[n:]
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	b.remaining -= len(data)

	return state.Sum(nil), nil
}

func (b *xmlHashBudget) element(ctx context.Context, element document.Element, algorithm crypto.Hash, canonical string) ([]byte, error) {
	state, writer := b.canonicalWriter(ctx, algorithm)
	if err := c14n.WriteElement(ctx, writer, element, c14n.Options{Algorithm: canonical}); err != nil {
		return nil, xmlArchiveError(err)
	}

	b.remaining -= int(writer.Written)

	return state.Sum(nil), nil
}

// sequencePrefix implements the projection in RFC 6283 Appendix A. The
// earliest omitted chain and all following children are outside the original
// sequence. Nodes preceding that chain retain their data and ancestor context.
func (b *xmlHashBudget) sequencePrefix(ctx context.Context, sequence, firstOmitted document.Element, algorithm crypto.Hash, canonical string) ([]byte, error) {
	_, root := tree.Unwrap(sequence)
	_, boundary := tree.Unwrap(firstOmitted)

	index := slices.Index(root.Children, boundary)
	if index < 0 {
		return nil, ErrFormat
	}

	remaining := root.Children[index:]

	omitted := make(map[*tree.Node]struct{}, len(remaining))
	for _, child := range remaining {
		omitted[child] = struct{}{}
	}

	set, err := sequence.Subtree(ctx)
	if err != nil {
		return nil, xmlArchiveError(err)
	}

	prefix, err := tree.FilterNodeSet(ctx, set, func(member document.Node) bool {
		_, owner := tree.UnwrapNode(member)
		for node := owner; node != nil && node != root; node = node.Parent {
			if _, excluded := omitted[node]; excluded {
				return false
			}
		}

		return true
	})
	if err != nil {
		return nil, xmlArchiveError(err)
	}

	state, writer := b.canonicalWriter(ctx, algorithm)
	if err := c14n.WriteNodeSet(ctx, writer, prefix, c14n.Options{Algorithm: canonical}); err != nil {
		return nil, xmlArchiveError(err)
	}

	b.remaining -= int(writer.Written)

	return state.Sum(nil), nil
}

func (b *xmlHashBudget) canonicalWriter(ctx context.Context, algorithm crypto.Hash) (hash.Hash, *streamio.Writer) {
	state := newXMLHasher(algorithm)

	return state, &streamio.Writer{Context: ctx, Target: state, Limit: int64(b.remaining), LimitError: ErrLimit}
}

func xmlArchiveError(err error) error {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded), errors.Is(err, ErrLimit):
		return err
	case errors.Is(err, document.ErrLimit):
		return fmt.Errorf("%w: %w", ErrLimit, err)
	default:
		return fmt.Errorf("%w: %w", ErrFormat, err)
	}
}

func (s xmlArchiveStamp) imprint(ctx context.Context, o VerifyOptions) (timestamp.Imprint, *alternativeProof, error) {
	if !s.alternative.Valid() {
		if o.Alternative != nil {
			return timestamp.Imprint{}, nil, ErrPolicy
		}

		return s.token.UnverifiedInfo().Imprint(), nil, nil
	}

	proof, err := o.alternativeXML(ctx, s.alternative)
	if err != nil {
		return timestamp.Imprint{}, nil, err
	}

	return proof.imprint, proof, nil
}
