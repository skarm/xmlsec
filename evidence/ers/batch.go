package ers

import (
	"bytes"
	"context"
	"crypto"
	"slices"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/timestamp"
)

// IssueDERBatch issues a separate RFC 4998 record per group in input order.
// Two or more distinct groups share one timestamp. The normal object and
// byte limits apply to all inputs together. No partial records are returned.
// Verify and renew each output independently with its own archived group.
// ArchiveCipher indices restart at zero per group. See ArchiveCipher for
// requirements when sharing an encryption profile.
func IssueDERBatch(ctx context.Context, groups [][][]byte, algorithm crypto.Hash, issuer TokenIssuer, options VerifyOptions) ([][]byte, error) {
	algorithm, err := validateDERIssuer(ctx, algorithm, issuer, options)
	if err != nil {
		return nil, err
	}

	flat, err := flattenBatch(groups, maximumDERObjects, options.MaxTimestamps)
	if err != nil {
		return nil, err
	}

	targets, err := batchPreparation(options, groups).prepareDER(ctx, flat)
	if err != nil {
		return nil, err
	}

	inputs := make([]*derObjectDigests, len(groups))
	hashes := make([][][]byte, len(groups))

	remaining := targets.objects
	for i, g := range groups {
		inputs[i], err = newDERObjects(remaining[:len(g)])
		if err != nil {
			return nil, err
		}

		remaining = remaining[len(g):]

		hashes[i], err = inputs[i].hash(ctx, algorithm)
		if err != nil {
			return nil, err
		}
	}

	record := &derArchiveRecord{encryption: options.Encryption.encodeDER(), algorithms: []crypto.Hash{algorithm}}

	return issueBatch(ctx, algorithm, issuer, hashes, func(i int, levels [][][]byte, token []byte) ([]byte, error) {
		stamp := encodeDERPath(levels, token)
		return publishDERRecord(ctx, record, [][]byte{der.Seq(stamp)}, inputs[i], options)
	})
}

// IssueXMLBatch issues one RFC 6283 record per group with a single timestamp.
// Supply at least two distinct groups. Aggregate input limits apply. Each
// record discloses its own leaf digests and sibling hashes along its path.
// Output order follows the groups. No partial results are returned.
// ArchiveCipher indices restart at zero per group, as for IssueDERBatch.
func IssueXMLBatch(ctx context.Context, groups [][]XMLObject, options XMLIssueOptions) ([][]byte, error) {
	if options.PreviousSignedData != nil || xmlEvidenceCount(options.PreviousEvidence) != 0 || len(options.PreviousEvidence.Sources) != 0 {
		return nil, ErrPolicy
	}

	options, err := xmlIssuePolicy(ctx, options, nil)
	if err != nil {
		return nil, err
	}

	flat, err := flattenBatch(groups, maximumXMLObjects, options.Verification.MaxTimestamps)
	if err != nil {
		return nil, err
	}

	parameter, err := options.Verification.Encryption.xmlParameter(ctx)
	if err != nil {
		return nil, err
	}

	if parameter.Valid() {
		if _, err := canonicalXMLValue(ctx, parameter, maximumXMLProofBytes); err != nil {
			return nil, err
		}
	}

	remaining, err := batchPreparation(options.Verification, groups).prepareXML(ctx, flat)
	if err != nil {
		return nil, err
	}

	options.Verification.ciphertext = true
	budget := xmlHashBudget{remaining: maximumXMLHashedBytes}
	inputs := make([][]XMLObject, len(groups))

	hashes := make([][][]byte, len(groups))
	for i, g := range groups {
		inputs[i], remaining = remaining[:len(g)], remaining[len(g):]

		hashes[i], err = budget.objects(ctx, inputs[i], options.Hash, options.Canonicalization)
		if err != nil {
			return nil, err
		}
	}

	return issueBatch(ctx, options.Hash, options.Issuer, hashes, func(i int, levels [][][]byte, token []byte) ([]byte, error) {
		stamp, err := encodeXMLPath(ctx, "", 1, levels, token, options)
		if err != nil {
			return nil, err
		}

		var metadata *tree.Node

		if parameter.Valid() {
			_, node := tree.Unwrap(parameter)
			metadata = tree.ImportSubtree(node)
		}

		return publishXMLRecord(ctx, stamp, metadata, inputs[i], options)
	})
}

// Prepare the flat input once to enforce aggregate byte limits. The cipher
// must see the same member indices as verification of each separate record.
// Only wrap the provider for preparation, leaving the caller's policy intact.
func batchPreparation[T any](o VerifyOptions, groups [][]T) VerifyOptions {
	if o.Encryption == nil || nilcheck.IsNil(o.Encryption.Provider) {
		return o
	}

	profile := *o.Encryption
	provider := &batchCipher{ArchiveCipher: profile.Provider}

	for _, group := range groups {
		for i := range group {
			provider.member = append(provider.member, i)
		}
	}

	profile.Provider = provider
	o.Encryption = &profile

	return o
}

type batchCipher struct {
	ArchiveCipher
	member []int
}

func (c *batchCipher) Reencrypt(ctx context.Context, i int, plain []byte) ([]byte, error) {
	return c.ArchiveCipher.Reencrypt(ctx, c.member[i], plain)
}

func flattenBatch[T any](groups [][]T, maximum, limit int) ([]T, error) {
	if len(groups) < 2 || limit < 0 || limit > maximumDERStamps {
		return nil, ErrPolicy
	}

	if len(groups) > maximum || limit > 0 && len(groups) > limit {
		return nil, ErrLimit
	}

	flat := make([]T, 0, maximum)

	for _, group := range groups {
		if len(group) == 0 {
			return nil, ErrPolicy
		}

		if len(group) > maximum-len(flat) {
			return nil, ErrLimit
		}

		flat = append(flat, group...)
	}

	return flat, nil
}

type batchBranch struct {
	digest  []byte
	members []int
}

// The first level holds exactly the group's leaves. Higher levels omit
// the current branch. Promote an unpaired branch unchanged.
func batchTree(algorithm crypto.Hash, groups [][][]byte) ([]byte, [][][][]byte, error) {
	paths := make([][][][]byte, len(groups))

	branches := make([]batchBranch, len(groups))
	for i, g := range groups {
		slices.SortFunc(g, bytes.Compare)

		if duplicateDERDigests(g) {
			return nil, nil, ErrBinding
		}

		paths[i] = [][][]byte{g}
		branches[i] = batchBranch{xmlERSCombine(algorithm, g), []int{i}}
	}

	for len(branches) > 1 {
		slices.SortFunc(branches, func(a, b batchBranch) int { return bytes.Compare(a.digest, b.digest) })

		for i := 1; i < len(branches); i++ {
			if bytes.Equal(branches[i-1].digest, branches[i].digest) {
				return nil, nil, ErrBinding
			}
		}

		next := make([]batchBranch, 0, (len(branches)+1)/2)
		for len(branches) >= 2 {
			a, b := branches[0], branches[1]
			for _, j := range a.members {
				paths[j] = append(paths[j], [][]byte{b.digest})
			}

			for _, j := range b.members {
				paths[j] = append(paths[j], [][]byte{a.digest})
			}

			next = append(next, batchBranch{xmlERSCombine(algorithm, [][]byte{a.digest, b.digest}), slices.Concat(a.members, b.members)})
			branches = branches[2:]
		}

		branches = append(next, branches...)
	}

	return branches[0].digest, paths, nil
}

func issueBatch(ctx context.Context, algorithm crypto.Hash, issuer TokenIssuer, hashes [][][]byte, publish func(int, [][][]byte, []byte) ([]byte, error)) ([][]byte, error) {
	root, paths, err := batchTree(algorithm, hashes)
	if err != nil {
		return nil, err
	}

	if err = ctx.Err(); err != nil {
		return nil, err
	}

	token, err := issuer.Issue(ctx, timestamp.Imprint{Hash: algorithm, Digest: bytes.Clone(root)})
	if err != nil {
		return nil, err
	}

	if len(token) == 0 || len(token) > min(maximumDERTokenBytes, maximumXMLTokenBytes) {
		return nil, ErrLimit
	}

	token = bytes.Clone(token)
	outputs := make([][]byte, len(hashes))
	remaining := min(maximumDERRecordBytes, maximumXMLRecordBytes)

	for i, path := range paths {
		if err = ctx.Err(); err != nil {
			return nil, err
		}

		output, err := publish(i, path, token)
		if err != nil {
			return nil, err
		}

		if len(output) > remaining {
			return nil, ErrLimit
		}

		remaining -= len(output)
		outputs[i] = output
	}

	return outputs, nil
}
