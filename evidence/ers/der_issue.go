package ers

import (
	"bytes"
	"context"
	"crypto"
	"fmt"
	"slices"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/nilcheck"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/timestamp"
)

// IssueDER creates and verifies a RFC 4998 record for one archived object or one
// group of archived objects. The issuer receives the computed SHA-2 imprint.
// A zero algorithm selects SHA-256. No record is returned on a failed check.
func IssueDER(ctx context.Context, objects [][]byte, algorithm crypto.Hash, issuer TokenIssuer, options VerifyOptions) ([]byte, error) {
	algorithm, err := validateDERIssuer(ctx, algorithm, issuer, options)
	if err != nil {
		return nil, err
	}

	targets, err := options.prepareDER(ctx, objects)
	if err != nil {
		return nil, err
	}

	leaves, err := targets.hash(ctx, algorithm)
	if err != nil {
		return nil, err
	}

	stamp, err := issueDERArchiveStamp(ctx, issuer, algorithm, leaves, options.cmsSelection)
	if err != nil {
		return nil, err
	}

	record := &derArchiveRecord{encryption: options.Encryption.encodeDER(), algorithms: []crypto.Hash{algorithm}}

	return publishDERRecord(ctx, record, [][]byte{der.Seq(stamp)}, targets, options)
}

// RenewTimestampDER authenticates a single chain and appends a timestamp
// on the last token's complete DER ContentInfo using the same chain digest. It
// does not need the archived object bytes. For encrypted records or records with
// hash-tree renewals, use RenewTimestampDERWithObjects to verify every chain link.
func RenewTimestampDER(ctx context.Context, data []byte, issuer TokenIssuer, options VerifyOptions) ([]byte, error) {
	return renewTimestampDER(ctx, data, nil, issuer, options, nil)
}

// RenewTimestampDERWithObjects authenticates the entire record with the exact
// archived objects, then appends a same-chain timestamp. The archived objects
// are required to verify the links across any earlier hash-tree renewals.
func RenewTimestampDERWithObjects(ctx context.Context, data []byte, objects [][]byte, issuer TokenIssuer, options VerifyOptions) ([]byte, error) {
	if objects == nil {
		return nil, ErrPolicy
	}

	return renewTimestampDER(ctx, data, objects, issuer, options, nil)
}

func renewTimestampDER(ctx context.Context, data []byte, objects [][]byte, issuer TokenIssuer, options VerifyOptions, update *SignedDataUpdate) ([]byte, error) {
	record, err := openDERRenewal(ctx, data, issuer, options)
	if err != nil {
		return nil, err
	}

	var targets *derObjectDigests
	if objects != nil {
		targets, err = options.prepareDER(ctx, objects)
		if err != nil {
			return nil, err
		}
	}

	if (len(record.chains) > 1 || options.Encryption != nil) && targets == nil {
		return nil, fmt.Errorf("%w: archived objects are required for encrypted records and hash-tree renewals", ErrPolicy)
	}

	record, err = prepareDERRenewal(ctx, record, targets, options, update)
	if err != nil {
		return nil, err
	}

	last := record.chains[len(record.chains)-1]
	previous := last.stamps[len(last.stamps)-1]

	imprint, err := timestamp.ImprintFor(ctx, previous.tokenRaw, previous.hash)
	if err != nil {
		return nil, err
	}

	stamp, err := issueDERArchiveStamp(ctx, issuer, previous.hash, [][]byte{imprint.Digest}, false)
	if err != nil {
		return nil, err
	}

	stamps := make([][]byte, 0, len(last.stamps)+1)
	for _, old := range last.stamps {
		stamps = append(stamps, old.raw)
	}

	stamps = append(stamps, stamp)

	chains := record.chainBytes()
	chains[len(chains)-1] = der.Seq(stamps...)

	return publishDERRecord(ctx, record, chains, targets, options)
}

// RenewHashTreeDER verifies the existing record and starts a new chain whose
// imprint covers the exact original object bytes and the complete prior DER
// ArchiveTimeStampSequence. The caller selects the digest and renewal order.
// The result is published only after verification, including all older links.
func RenewHashTreeDER(ctx context.Context, data []byte, objects [][]byte, algorithm crypto.Hash, issuer TokenIssuer, options VerifyOptions) ([]byte, error) {
	return renewHashTreeDER(ctx, data, objects, algorithm, issuer, options, nil)
}

func renewHashTreeDER(ctx context.Context, data []byte, objects [][]byte, algorithm crypto.Hash, issuer TokenIssuer, options VerifyOptions, update *SignedDataUpdate) ([]byte, error) {
	algorithm, err := validateDERIssuer(ctx, algorithm, issuer, options)
	if err != nil {
		return nil, err
	}

	record, err := openDERRenewal(ctx, data, issuer, options)
	if err != nil {
		return nil, err
	}

	if len(record.chains) >= maximumDERChains {
		return nil, ErrLimit
	}

	targets, err := options.prepareDER(ctx, objects)
	if err != nil {
		return nil, err
	}

	record, err = prepareDERRenewal(ctx, record, targets, options, update)
	if err != nil {
		return nil, err
	}

	leaves, err := derChainInputs(ctx, algorithm, record.chains, targets, options.DERHashRenewalOrder)
	if err != nil {
		return nil, err
	}

	stamp, err := issueDERArchiveStamp(ctx, issuer, algorithm, leaves, options.cmsSelection)
	if err != nil {
		return nil, err
	}

	if !slices.Contains(record.algorithms, algorithm) {
		record.algorithms = append(record.algorithms, algorithm)
	}

	chains := append(record.chainBytes(), der.Seq(stamp))

	return publishDERRecord(ctx, record, chains, targets, options)
}

func validateDERIssuer(ctx context.Context, algorithm crypto.Hash, issuer TokenIssuer, options VerifyOptions) (crypto.Hash, error) {
	if err := validateDEROptions(ctx, options); err != nil {
		return 0, err
	}

	if algorithm == 0 {
		algorithm = crypto.SHA256
	}

	if algorithm != crypto.SHA256 && algorithm != crypto.SHA384 && algorithm != crypto.SHA512 || !algorithm.Available() || nilcheck.IsNil(issuer) {
		return 0, ErrPolicy
	}

	return algorithm, nil
}

func openDERRenewal(ctx context.Context, data []byte, issuer TokenIssuer, options VerifyOptions) (*derArchiveRecord, error) {
	if _, err := validateDERIssuer(ctx, 0, issuer, options); err != nil {
		return nil, err
	}

	if len(data) > maximumDERRecordBytes {
		return nil, ErrLimit
	}

	// The callback may own the source slice. Preserve one stable record snapshot
	// to avoid mixing protected bytes from before and after the callback.
	record, err := parseDERRecord(ctx, bytes.Clone(data), options)
	if err != nil {
		return nil, err
	}

	if record.stamps >= maximumDERStamps || (options.MaxTimestamps > 0 && record.stamps >= options.MaxTimestamps) {
		return nil, ErrLimit
	}

	return record, nil
}

func issueDERArchiveStamp(ctx context.Context, issuer TokenIssuer, algorithm crypto.Hash, leaves [][]byte, requireList bool) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	root := hashDERNode(algorithm, leaves)

	data, err := issuer.Issue(ctx, timestamp.Imprint{Hash: algorithm, Digest: bytes.Clone(root)})
	if cancelled := ctx.Err(); cancelled != nil {
		return nil, cancelled
	}

	if err != nil {
		return nil, err
	}

	if len(data) == 0 || len(data) > maximumDERTokenBytes {
		return nil, fmt.Errorf("%w: timestamp token size", ErrLimit)
	}

	if len(leaves) == 1 && !requireList {
		return der.Seq(data), nil
	}

	return encodeDERPath([][][]byte{leaves}, data), nil
}

func encodeDERPath(levels [][][]byte, token []byte) []byte {
	lists := make([][]byte, len(levels))
	for i, level := range levels {
		values := make([][]byte, len(level))
		for j, digest := range level {
			values[j] = der.Octets(digest)
		}

		lists[i] = der.Seq(values...)
	}

	return der.Seq(der.Ctx(derReducedTreeTag, lists...), token)
}

func (r *derArchiveRecord) chainBytes() [][]byte {
	chains := make([][]byte, 0, len(r.chains)+1)
	for _, chain := range r.chains {
		chains = append(chains, chain.raw)
	}

	return chains
}

func publishDERRecord(ctx context.Context, source *derArchiveRecord, chains [][]byte, objects *derObjectDigests, options VerifyOptions) ([]byte, error) {
	data := encodeDERRecord(source, chains)

	parsed, err := parseDERRecord(ctx, data, options)
	if err != nil {
		return nil, err
	}

	if _, err := verifyDERRecord(ctx, parsed, objects, options); err != nil {
		return nil, err
	}

	return data, nil
}

func encodeDERRecord(record *derArchiveRecord, chains [][]byte) []byte {
	algorithms := make([][]byte, 0, len(record.algorithms))
	for _, algorithm := range record.algorithms {
		oid, _ := signature.HashOID(algorithm)
		algorithms = append(algorithms, der.Seq(der.OID(oid)))
	}

	return der.Seq(der.Int(derVersion), der.Seq(algorithms...), record.cryptoInfos, record.encryption, der.Seq(chains...))
}
