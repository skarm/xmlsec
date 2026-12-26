package ers

import (
	"bytes"
	"context"
	"crypto"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/timestamp"
)

const (
	derVersion           = 1
	derCryptoInfosTag    = 0
	derEncryptionInfoTag = 1
	derDigestTag         = 0
	derAttributesTag     = 1
	derReducedTreeTag    = 2

	maximumDERRecordBytes = 16 << 20
	maximumDERTokenBytes  = 2 << 20
	maximumDERNodes       = 160000
	maximumDERDepth       = 42
	maximumDERChains      = 16
	maximumDERStamps      = 64
	maximumDERLevels      = 32
	maximumDERValues      = 128
	maximumDERAttributes  = 32
	maximumDERAlgorithms  = 3
)

type derArchiveRecord struct {
	algorithms  []crypto.Hash
	cryptoInfos []byte
	encryption  []byte
	chains      []derArchiveChain
	stamps      int
}

type derArchiveChain struct {
	raw    []byte
	stamps []derArchiveStamp
}

type derArchiveStamp struct {
	raw         []byte
	tokenRaw    []byte
	token       *timestamp.Token
	imprint     timestamp.Imprint
	alternative *alternativeProof
	hash        crypto.Hash
	levels      [][][]byte
}

func parseDERRecord(ctx context.Context, data []byte, options VerifyOptions) (*derArchiveRecord, error) {
	if ctx == nil {
		return nil, ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	value, err := der.ReadLimits(data, maximumDERRecordBytes, maximumDERDepth, maximumDERNodes)
	if err != nil {
		return nil, archiveDERError(err)
	}

	root, err := der.Sequence(value, 3, 5)
	if err != nil {
		return nil, archiveDERError(err)
	}

	var version int
	if der.Decode(root[0], &version) != nil || version != derVersion {
		return nil, ErrFormat
	}

	algorithms, err := parseDERAlgorithms(root[1])
	if err != nil {
		return nil, err
	}

	record := &derArchiveRecord{algorithms: algorithms}

	fields := root[2:]
	if der.Is(fields[0], asn1.ClassContextSpecific, derCryptoInfosTag, true) {
		attributes, err := der.ChildrenLimit(fields[0], maximumDERAttributes)
		if err != nil {
			return nil, archiveDERError(err)
		}

		if err := checkDERAttributes(attributes); err != nil {
			return nil, err
		}

		record.cryptoInfos = fields[0].FullBytes
		fields = fields[1:]
	}

	if len(fields) > 0 && fields[0].Class == asn1.ClassContextSpecific && fields[0].Tag == derEncryptionInfoTag {
		record.encryption = fields[0].FullBytes
		fields = fields[1:]
	}

	if !bytes.Equal(record.encryption, options.Encryption.encodeDER()) {
		return nil, fmt.Errorf("%w: encryptionInfo", ErrPolicy)
	}

	if len(fields) != 1 {
		return nil, ErrFormat
	}

	if err := record.parseChains(ctx, fields[0], options); err != nil {
		return nil, err
	}

	return record, nil
}

func parseDERAlgorithms(value asn1.RawValue) ([]crypto.Hash, error) {
	fields, err := der.Sequence(value, 1, maximumDERAlgorithms)
	if err != nil {
		return nil, archiveDERError(err)
	}

	algorithms := make([]crypto.Hash, 0, len(fields))
	for _, field := range fields {
		algorithm, err := parseDERHash(field)
		if err != nil {
			return nil, err
		}

		if slices.Contains(algorithms, algorithm) {
			return nil, fmt.Errorf("%w: duplicate digest algorithm", ErrFormat)
		}

		algorithms = append(algorithms, algorithm)
	}

	return algorithms, nil
}

func parseDERHash(value asn1.RawValue) (crypto.Hash, error) {
	identifier, err := signature.Algorithm(value)
	if err != nil {
		return 0, archiveDERError(err)
	}

	algorithm, err := signature.Hash(identifier, false)
	if err != nil || !algorithm.Available() {
		return 0, fmt.Errorf("%w: archive digest algorithm", ErrPolicy)
	}

	return algorithm, nil
}

func (r *derArchiveRecord) parseChains(ctx context.Context, value asn1.RawValue, options VerifyOptions) error {
	chains, err := der.Sequence(value, 1, maximumDERChains)
	if err != nil {
		return archiveDERError(err)
	}

	seen := make(map[crypto.Hash]bool, len(r.algorithms))

	limit := maximumDERStamps
	if options.MaxTimestamps != 0 {
		limit = options.MaxTimestamps
	}

	r.chains = make([]derArchiveChain, 0, len(chains))
	for _, item := range chains {
		chain, err := parseDERChain(ctx, item, limit-r.stamps, options)
		if err != nil {
			return err
		}

		algorithm := chain.stamps[0].hash
		if !slices.Contains(r.algorithms, algorithm) {
			return fmt.Errorf("%w: chain digest missing from digestAlgorithms", ErrFormat)
		}

		seen[algorithm] = true
		r.stamps += len(chain.stamps)
		r.chains = append(r.chains, chain)
	}

	if len(seen) != len(r.algorithms) {
		return fmt.Errorf("%w: unused digest algorithm", ErrFormat)
	}

	return nil
}

func parseDERChain(ctx context.Context, value asn1.RawValue, remaining int, options VerifyOptions) (derArchiveChain, error) {
	if remaining == 0 {
		return derArchiveChain{}, ErrLimit
	}

	children, err := der.Sequence(value, 1, remaining)
	if err != nil {
		return derArchiveChain{}, archiveDERError(err)
	}

	chain := derArchiveChain{raw: value.FullBytes, stamps: make([]derArchiveStamp, 0, len(children))}
	for _, child := range children {
		if err := ctx.Err(); err != nil {
			return derArchiveChain{}, err
		}

		stamp, err := parseDERStamp(ctx, child, options)
		if err != nil {
			return derArchiveChain{}, err
		}

		if len(chain.stamps) != 0 && chain.stamps[0].hash != stamp.hash {
			return derArchiveChain{}, fmt.Errorf("%w: digest changed within a timestamp chain", ErrBinding)
		}

		chain.stamps = append(chain.stamps, stamp)
	}

	return chain, nil
}

func parseDERStamp(ctx context.Context, value asn1.RawValue, options VerifyOptions) (derArchiveStamp, error) {
	fields, err := der.Sequence(value, 1, 4)
	if err != nil {
		return derArchiveStamp{}, archiveDERError(err)
	}

	wireToken := fields[len(fields)-1]
	if !der.Is(wireToken, asn1.ClassUniversal, asn1.TagSequence, true) {
		return derArchiveStamp{}, ErrFormat
	}

	if len(wireToken.FullBytes) > maximumDERTokenBytes {
		return derArchiveStamp{}, ErrLimit
	}

	stamp := derArchiveStamp{raw: value.FullBytes, tokenRaw: wireToken.FullBytes}
	if options.Alternative != nil {
		stamp.alternative, err = options.alternativeDER(ctx, wireToken)
		if err != nil {
			return derArchiveStamp{}, err
		}

		stamp.imprint = stamp.alternative.imprint
	} else {
		stamp.token, err = timestamp.ParseToken(ctx, wireToken.FullBytes)
		if err != nil {
			return derArchiveStamp{}, errors.Join(ErrFormat, err)
		}

		stamp.imprint = stamp.token.UnverifiedInfo().Imprint()
	}

	stamp.hash = stamp.imprint.Hash
	if err := stamp.parseOptional(fields[:len(fields)-1]); err != nil {
		return derArchiveStamp{}, err
	}

	return stamp, nil
}

func (s *derArchiveStamp) parseOptional(fields []asn1.RawValue) error {
	previous := -1
	for _, field := range fields {
		if field.Class != asn1.ClassContextSpecific || !field.IsCompound || field.Tag <= previous {
			return ErrFormat
		}

		if err := s.parseStampField(field); err != nil {
			return err
		}

		previous = field.Tag
	}

	return nil
}

func (s *derArchiveStamp) parseStampField(field asn1.RawValue) error {
	switch field.Tag {
	case derDigestTag:
		// RFC 4998 defines the field's context tag as IMPLICIT.
		field.Class = asn1.ClassUniversal
		field.Tag = asn1.TagSequence

		algorithm, err := parseDERHash(field)
		if err != nil {
			return err
		}

		if algorithm != s.hash {
			// With RFC 3161, §4.3(4) binds the tree digest algorithm and
			// computed root to the exact MessageImprint fields. This profile
			// has no cross-algorithm conversion for a timestamp imprint.
			return fmt.Errorf("%w: timestamp and archive digest algorithms differ", ErrPolicy)
		}
	case derAttributesTag:
		attributes, err := der.SetFields(field, asn1.ClassContextSpecific, derAttributesTag, maximumDERAttributes)
		if err != nil {
			return archiveDERError(err)
		}

		return checkDERAttributes(attributes)
	case derReducedTreeTag:
		levels, err := parseDERReducedTree(field, s.hash.Size())
		if err != nil {
			return err
		}

		s.levels = levels
	default:
		return ErrFormat
	}

	return nil
}

func parseDERReducedTree(value asn1.RawValue, size int) ([][][]byte, error) {
	lists, err := der.ChildrenLimit(value, maximumDERLevels)
	if err != nil {
		return nil, archiveDERError(err)
	}

	if len(lists) == 0 {
		return nil, ErrFormat
	}

	levels := make([][][]byte, 0, len(lists))
	for _, list := range lists {
		fields, err := der.Sequence(list, 1, maximumDERValues)
		if err != nil {
			return nil, archiveDERError(err)
		}

		digests := make([][]byte, 0, len(fields))
		for _, value := range fields {
			if !der.Is(value, asn1.ClassUniversal, asn1.TagOctetString, false) || len(value.Bytes) != size {
				return nil, ErrFormat
			}

			digests = append(digests, value.Bytes)
		}

		slices.SortFunc(digests, bytes.Compare)

		if duplicateDERDigests(digests) {
			return nil, fmt.Errorf("%w: duplicate digest in reduced hash tree", ErrFormat)
		}

		levels = append(levels, digests)
	}

	return levels, nil
}

func checkDERAttributes(attributes []asn1.RawValue) error {
	if len(attributes) == 0 {
		return ErrFormat
	}

	for _, attribute := range attributes {
		parts, err := der.Sequence(attribute, 2, 2)
		if err != nil {
			return archiveDERError(err)
		}

		var typ asn1.ObjectIdentifier
		if der.Decode(parts[0], &typ) != nil {
			return ErrFormat
		}

		values, err := der.SetFields(parts[1], asn1.ClassUniversal, asn1.TagSet, maximumDERAttributes)
		if err != nil {
			return archiveDERError(err)
		}

		if len(values) == 0 {
			return ErrFormat
		}
	}

	return nil
}

func duplicateDERDigests(sorted [][]byte) bool {
	for i := 1; i < len(sorted); i++ {
		if bytes.Equal(sorted[i-1], sorted[i]) {
			return true
		}
	}

	return false
}

func archiveDERError(err error) error {
	if errors.Is(err, der.ErrLimit) {
		return errors.Join(ErrLimit, err)
	}

	return errors.Join(ErrFormat, err)
}
