package ers

import (
	"bytes"
	"context"
)

// EmbedCMSRecord inserts a separate DER EvidenceRecord into its original
// SignedData or eligible EnvelopedData container without calling an issuer.
// Verify the CMS signatures or authenticate its ciphertext independently.
// Supply the same content selection used for IssueCMSRecord. For multiple
// signers, pin the first SignerIdentifier in options.CMSFirstSignerID.
// Existing ER attributes are not accepted.
func EmbedCMSRecord(ctx context.Context, record, data, content []byte, options VerifyOptions) ([]byte, error) {
	box, err := openCMS(ctx, data, content, options)
	if err != nil {
		return nil, err
	}

	if len(box.records) != 0 {
		return nil, ErrPolicy
	}

	if len(record) > maximumDERRecordBytes-len(box.raw) {
		return nil, ErrLimit
	}
	// publish checks the exact projection and verifies the entire record
	// against that projection before returning any bytes.
	return box.publish(ctx, content, record, box.raw, options)
}

// ExtractCMSRecord verifies a single embedded EvidenceRecord and returns
// its exact DER and the restored ContentInfo, in that order. On any failure
// neither output is returned. Multiple ER attributes cannot be split into
// a single standalone record since later ones cover earlier attributes.
// Clear CMSFirstSignerID before using the separate record APIs.
func ExtractCMSRecord(ctx context.Context, data, content []byte, options VerifyOptions) (record, original []byte, err error) {
	box, err := openCMS(ctx, data, content, options)
	if err != nil {
		return nil, nil, err
	}

	if len(box.records) != 1 {
		return nil, nil, ErrPolicy
	}

	if _, err := box.verify(ctx, content, options); err != nil {
		return nil, nil, err
	}

	return bytes.Clone(box.records[0].record), box.encode(nil), nil
}
