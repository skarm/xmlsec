package ers

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"errors"

	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

// SignedDataUpdate pins the last RFC 3161 token by its complete DER digest
// from TokensSHA256. Renewal verifies the record before and after the edit.
type SignedDataUpdate struct {
	TokenSHA256 [sha256.Size]byte
	Evidence    pki.Evidence
}

// RenewDER adds validation objects before timestamp renewal (zero hash)
// or hash-tree renewal. All archived objects are required.
func (u SignedDataUpdate) RenewDER(ctx context.Context, data []byte, objects [][]byte, hash crypto.Hash, issuer TokenIssuer, options VerifyOptions) ([]byte, error) {
	if objects == nil || !options.UseSignedDataRevocation {
		return nil, ErrPolicy
	}

	if hash == 0 {
		return renewTimestampDER(ctx, data, objects, issuer, options, &u)
	}

	return renewHashTreeDER(ctx, data, objects, hash, issuer, options, &u)
}

func (u *SignedDataUpdate) replace(ctx context.Context, token *timestamp.Token) ([]byte, error) {
	if token == nil || sha256.Sum256(token.DER()) != u.TokenSHA256 {
		return nil, ErrBinding
	}

	next, err := token.WithValidationData(ctx, u.Evidence)
	if err != nil {
		return nil, errors.Join(ErrFormat, err)
	}

	return next.DER(), nil
}

func prepareDERRenewal(ctx context.Context, record *derArchiveRecord, targets *derObjectDigests, options VerifyOptions, update *SignedDataUpdate) (*derArchiveRecord, error) {
	if _, err := verifyDERRecord(ctx, record, targets, options); err != nil {
		return nil, err
	}

	if update == nil {
		return record, nil
	}

	edited, err := update.editDER(ctx, record, options)
	if err != nil {
		return nil, err
	}

	if _, err := verifyDERRecord(ctx, edited, targets, options); err != nil {
		return nil, err
	}

	return edited, nil
}

func (u *SignedDataUpdate) editDER(ctx context.Context, record *derArchiveRecord, options VerifyOptions) (*derArchiveRecord, error) {
	last := record.chains[len(record.chains)-1]
	prior := last.stamps[len(last.stamps)-1]

	token, err := u.replace(ctx, prior.token)
	if err != nil {
		return nil, err
	}

	// ContentInfo is the final field of ArchiveTimeStamp. Retain all
	// optional fields, including the exact reduced hash tree.
	value, err := der.Read(prior.raw, maximumDERRecordBytes)
	if err != nil {
		return nil, ErrFormat
	}

	stamps := make([][]byte, len(last.stamps))
	for i, stamp := range last.stamps {
		stamps[i] = stamp.raw
	}

	stamps[len(stamps)-1] = der.Seq(value.Bytes[:len(value.Bytes)-len(prior.tokenRaw)], token)
	chains := record.chainBytes()
	chains[len(chains)-1] = der.Seq(stamps...)

	return parseDERRecord(ctx, encodeDERRecord(record, chains), options)
}

func (u *SignedDataUpdate) editXML(ctx context.Context, record *xmlArchiveRecord) error {
	chain := record.chains[len(record.chains)-1]
	stamp := chain.stamps[len(chain.stamps)-1]

	token, err := u.replace(ctx, stamp.token)
	if err != nil {
		return err
	}

	_, payload := tree.Unwrap(stamp.timestamp.Children()[0])
	payload.Children = nil
	xmlArchiveAppend(payload, &tree.Node{Kind: tree.TextNode, Data: base64.StdEncoding.EncodeToString(token)})

	return nil
}

func (b *archiveBinding) readSignedData(ctx context.Context) error {
	status, err := b.token.EmbeddedRevocation(ctx)
	if err != nil {
		return errors.Join(ErrFormat, err)
	}

	b.evidence.CRLs = addXMLSupporting(b.evidence.CRLs, status.CRLs)

	b.evidence.OCSPResponses = addXMLSupporting(b.evidence.OCSPResponses, status.OCSPResponses)
	if len(status.CRLs)+len(status.OCSPResponses) > 0 {
		b.protectEvidence = true
	}

	return nil
}
