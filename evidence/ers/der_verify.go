package ers

import (
	"bytes"
	"context"
	"crypto"
	"encoding/asn1"
	"fmt"
	"slices"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/timestamp"
)

const (
	maximumDERObjects     = 64
	maximumDERObjectBytes = 64 << 20
)

// DERHashRenewalOrder selects the order in which the data digest and the
// previous ArchiveTimeStampSequence digest are combined during hash renewal.
type DERHashRenewalOrder uint8

const (
	// DERDataThenSequence uses RFC 4998 §5.2 step 4 and is the default.
	DERDataThenSequence DERHashRenewalOrder = iota
	// DERSortedHashRenewal uses the lexicographic digest pair in RFC 4998
	// Figure 4 and reported erratum 7411. Select it for the complete record.
	DERSortedHashRenewal
)

// VerifyDER verifies a DER RFC 4998 record and its complete renewal history
// against the supplied, exact archived octets. One object can be proven by
// membership. To verify a data group, supply all members of its first hash list.
// Evidence records can be up to 16 MiB and contain up to 64 archive timestamps.
// At most 64 objects and 64 MiB total object octets may be supplied. The profile
// defaults to RFC 3161 SHA-2 tokens and sibling lists above the first hash-tree level.
// cryptoInfos and archive attributes confer no trust. Encryption requires a pinned profile.
func VerifyDER(ctx context.Context, data []byte, objects [][]byte, options VerifyOptions) (*Result, error) {
	if err := validateDEROptions(ctx, options); err != nil {
		return nil, err
	}

	record, err := parseDERRecord(ctx, data, options)
	if err != nil {
		return nil, err
	}

	targets, err := options.prepareDER(ctx, objects)
	if err != nil {
		return nil, err
	}

	return verifyDERRecord(ctx, record, targets, options)
}

func validateDEROptions(ctx context.Context, options VerifyOptions) error {
	if ctx == nil || options.checkTimestampPolicy(false) != nil || options.Now.IsZero() || options.DERHashRenewalOrder > DERSortedHashRenewal || options.MaxTimestamps < 0 || options.MaxTimestamps > maximumDERStamps {
		return ErrPolicy
	}

	if options.Encryption != nil && options.Encryption.ParameterXML != nil {
		return ErrPolicy
	}

	if err := options.Encryption.validate(); err != nil {
		return err
	}

	return ctx.Err()
}

type derObjectDigests struct {
	objects [][]byte
	digests map[crypto.Hash][][]byte
}

func newDERObjects(objects [][]byte) (*derObjectDigests, error) {
	if len(objects) == 0 {
		return nil, fmt.Errorf("%w: at least one archived object is required", ErrPolicy)
	}

	if len(objects) > maximumDERObjects {
		return nil, ErrLimit
	}

	remaining := maximumDERObjectBytes
	for _, object := range objects {
		if len(object) > remaining {
			return nil, ErrLimit
		}

		remaining -= len(object)
	}

	return &derObjectDigests{objects: slices.Clone(objects), digests: make(map[crypto.Hash][][]byte)}, nil
}

func (o *derObjectDigests) hash(ctx context.Context, algorithm crypto.Hash) ([][]byte, error) {
	if cached := o.digests[algorithm]; cached != nil {
		return cached, ctx.Err()
	}

	digests := make([][]byte, 0, len(o.objects))
	for _, object := range o.objects {
		value, err := timestamp.ImprintFor(ctx, object, algorithm)
		if err != nil {
			return nil, err
		}

		digests = append(digests, value.Digest)
	}

	slices.SortFunc(digests, bytes.Compare)

	if duplicateDERDigests(digests) {
		return nil, fmt.Errorf("%w: duplicate archived object digest", ErrBinding)
	}

	o.digests[algorithm] = digests

	return digests, nil
}

func verifyDERRecord(ctx context.Context, record *derArchiveRecord, objects *derObjectDigests, options VerifyOptions) (*Result, error) {
	bindings := make([]archiveBinding, 0, record.stamps)
	for i, chain := range record.chains {
		first, err := derChainInputs(ctx, chain.stamps[0].hash, record.chains[:i], objects, options.DERHashRenewalOrder)
		if err != nil {
			return nil, err
		}

		levels := chain.stamps[0].levels
		if options.cmsSelection && len(levels) == 0 {
			return nil, ErrBinding
		}

		if (options.cmsSelection || options.Encryption != nil) && len(levels) > 0 && len(levels[0]) != len(first) {
			return nil, ErrBinding
		}

		bindings, err = bindDERChain(ctx, bindings, chain, first)
		if err != nil {
			return nil, fmt.Errorf("archive chain %d: %w", i+1, err)
		}
	}

	return verifyArchiveTimestamps(ctx, bindings, options)
}

func bindDERChain(ctx context.Context, bindings []archiveBinding, chain derArchiveChain, initial [][]byte) ([]archiveBinding, error) {
	for i, stamp := range chain.stamps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		leaves := initial

		if i != 0 {
			previous, err := timestamp.ImprintFor(ctx, chain.stamps[i-1].tokenRaw, stamp.hash)
			if err != nil {
				return nil, err
			}

			leaves = [][]byte{previous.Digest}
		}

		imprint, err := bindDERStamp(stamp, leaves)
		if err != nil {
			return nil, fmt.Errorf("archive timestamp %d: %w", i+1, err)
		}

		bindings = append(bindings, archiveBinding{token: stamp.token, alternative: stamp.alternative, imprint: imprint, chainStart: i == 0})
	}

	return bindings, nil
}

func bindDERStamp(stamp derArchiveStamp, leaves [][]byte) (timestamp.Imprint, error) {
	actual := stamp.imprint
	if len(stamp.levels) == 0 {
		if len(leaves) == 0 || len(leaves) == 1 && bytes.Equal(leaves[0], actual.Digest) {
			return actual, nil
		}

		return timestamp.Imprint{}, fmt.Errorf("%w: missing or mismatched digest", ErrBinding)
	}

	first := stamp.levels[0]
	if !matchDERLeaves(first, leaves) {
		return timestamp.Imprint{}, fmt.Errorf("%w: data absent from the first hash list", ErrBinding)
	}

	root := hashDERNode(stamp.hash, first)
	for _, siblings := range stamp.levels[1:] {
		if _, present := slices.BinarySearchFunc(siblings, root, bytes.Compare); present {
			return timestamp.Imprint{}, fmt.Errorf("%w: reduced hash tree repeats the current branch", ErrBinding)
		}

		level := make([][]byte, len(siblings)+1)
		level[0] = root
		copy(level[1:], siblings)
		slices.SortFunc(level, bytes.Compare)
		root = hashDERNode(stamp.hash, level)
	}

	if !bytes.Equal(root, actual.Digest) {
		return timestamp.Imprint{}, fmt.Errorf("%w: timestamp root mismatch", ErrBinding)
	}

	return timestamp.Imprint{Hash: stamp.hash, Digest: root}, nil
}

func matchDERLeaves(first, leaves [][]byte) bool {
	switch len(leaves) {
	case 0:
		// Timestamp-only renewal need not read archived data. It still checks
		// each existing path to its authenticated imprint and time linkage.
		return true
	case 1:
		_, found := slices.BinarySearchFunc(first, leaves[0], bytes.Compare)
		return found
	default:
		return slices.EqualFunc(first, leaves, bytes.Equal)
	}
}

func derChainInputs(ctx context.Context, algorithm crypto.Hash, prefix []derArchiveChain, objects *derObjectDigests, order DERHashRenewalOrder) ([][]byte, error) {
	if objects == nil {
		return nil, nil
	}

	leaves, err := objects.hash(ctx, algorithm)
	if err != nil || len(prefix) == 0 {
		return leaves, err
	}

	previous, err := hashDERChainSequence(ctx, algorithm, prefix)
	if err != nil {
		return nil, err
	}

	renewed := make([][]byte, 0, len(leaves))
	for _, leaf := range leaves {
		pair := [][]byte{leaf, previous}
		if order == DERSortedHashRenewal && bytes.Compare(leaf, previous) > 0 {
			pair[0], pair[1] = pair[1], pair[0]
		}

		renewed = append(renewed, hashDERNode(algorithm, pair))
	}

	slices.SortFunc(renewed, bytes.Compare)

	if duplicateDERDigests(renewed) {
		return nil, fmt.Errorf("%w: duplicate renewed digest", ErrBinding)
	}

	return renewed, nil
}

func hashDERChainSequence(ctx context.Context, algorithm crypto.Hash, chains []derArchiveChain) ([]byte, error) {
	const constructedSequence = 0x20 | asn1.TagSequence

	const chunkSize = 32 << 10

	length := 0
	for _, chain := range chains {
		length += len(chain.raw)
	}

	digest := algorithm.New()
	_, _ = digest.Write(der.Header(constructedSequence, length))

	for _, chain := range chains {
		for input := chain.raw; len(input) > 0; {
			if err := ctx.Err(); err != nil {
				return nil, err
			}

			size := min(chunkSize, len(input))
			_, _ = digest.Write(input[:size])
			input = input[size:]
		}
	}

	return digest.Sum(nil), ctx.Err()
}

func hashDERNode(algorithm crypto.Hash, children [][]byte) []byte {
	if len(children) == 1 {
		return children[0]
	}

	digest := algorithm.New()
	for _, child := range children {
		_, _ = digest.Write(child)
	}

	return digest.Sum(nil)
}
