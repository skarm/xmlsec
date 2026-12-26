package ers

import (
	"context"
	"crypto"
	"encoding/asn1"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/internal/der"
)

// IssueCMSRecord returns a separate DER EvidenceRecord over the exact DER
// ContentInfo. It accepts SignedData (including multiple signers), EnvelopedData
// (including version 0) and, as a separate-record extension, EncryptedData.
// Nil content archives the container alone. Non-nil content also archives the
// signed bytes or ciphertext as a second group member. The container must
// have no top-level ER attributes. Encryption and CMSFirstSignerID must be nil.
func IssueCMSRecord(ctx context.Context, data, content []byte, hash crypto.Hash, issuer TokenIssuer, options VerifyOptions) ([]byte, error) {
	objects, err := separateCMSObjects(ctx, data, content, options)
	if err != nil {
		return nil, err
	}

	options.cmsSelection = true

	return IssueDER(ctx, objects, hash, issuer, options)
}

// VerifyCMSRecord checks a separate record using the selection rules of
// IssueCMSRecord. It proves existence only. Independently validate the CMS
// signatures or authenticate ciphertext and its relationship to the container.
func VerifyCMSRecord(ctx context.Context, record, data, content []byte, options VerifyOptions) (*Result, error) {
	objects, err := separateCMSObjects(ctx, data, content, options)
	if err != nil {
		return nil, err
	}

	options.cmsSelection = true

	return VerifyDER(ctx, record, objects, options)
}

// RenewCMSRecord verifies a separate record against the original CMS objects
// and returns the extended DER record. Zero hash renews the timestamp, while
// a nonzero hash starts a new hash-tree chain.
func RenewCMSRecord(ctx context.Context, record, data, content []byte, hash crypto.Hash, issuer TokenIssuer, options VerifyOptions) ([]byte, error) {
	objects, err := separateCMSObjects(ctx, data, content, options)
	if err != nil {
		return nil, err
	}

	options.cmsSelection = true

	return renewCMSRecord(ctx, record, objects, hash, issuer, options)
}

func renewCMSRecord(ctx context.Context, record []byte, objects [][]byte, hash crypto.Hash, issuer TokenIssuer, options VerifyOptions) ([]byte, error) {
	if hash == 0 {
		return RenewTimestampDERWithObjects(ctx, record, objects, issuer, options)
	}

	return RenewHashTreeDER(ctx, record, objects, hash, issuer, options)
}

func separateCMSObjects(ctx context.Context, data, content []byte, o VerifyOptions) ([][]byte, error) {
	if o.CMSFirstSignerID != nil {
		return nil, ErrPolicy
	}

	wire, err := readCMS(ctx, data, content, o)
	if err != nil {
		return nil, err
	}

	body := wire.body

	encrypted := der.OIDEqual(wire.oid, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6})
	switch {
	case wire.signed():
		if err := rejectSignedRecords(body[len(body)-1]); err != nil {
			return nil, err
		}

		err = validateCMSSigned(ctx, wire.raw, content)
	case encrypted || wire.enveloped():
		last := len(body) - 1
		if der.Is(body[last], asn1.ClassContextSpecific, 1, true) {
			if err := rejectCMSRecords(body[last], 1); err != nil {
				return nil, err
			}

			last--
		}

		err = validateCMSCiphertext(ctx, wire.raw, content, body[last].FullBytes, encrypted)
	default:
		return nil, ErrPolicy
	}

	if err != nil {
		return nil, err
	}

	return cmsObjects(wire.raw, content), nil
}

func rejectSignedRecords(field asn1.RawValue) error {
	signers, err := der.SetFields(field, asn1.ClassUniversal, asn1.TagSet, cms.DefaultLimits().MaxSigners)
	if err != nil || len(signers) == 0 {
		return ErrFormat
	}

	for _, signer := range signers {
		fields, err := der.Sequence(signer, 5, 7)
		if err != nil {
			return ErrFormat
		}

		if err := rejectCMSRecords(fields[3], 0); err != nil {
			return err
		}

		if err := rejectCMSRecords(fields[len(fields)-1], 1); err != nil {
			return err
		}
	}

	return nil
}
