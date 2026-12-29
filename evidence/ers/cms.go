package ers

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"encoding/asn1"
	"errors"
	"slices"
	"time"

	"github.com/skarm/xmlsec/cms"
	"github.com/skarm/xmlsec/internal/der"
)

// IssueCMS appends an RFC 4998 Appendix A record to DER SignedData
// or EnvelopedData. Nil content selects id-aa-er-internal.
// Non-nil content selects id-aa-er-external and supplies the separate signed
// bytes or ciphertext. Existing records must verify in chronological order.
// For multiple signers, pin the first signature via CMSFirstSignerID.
// The DER sort order must preserve the chronology of records.
func IssueCMS(ctx context.Context, data, content []byte, algorithm crypto.Hash, issuer TokenIssuer, options VerifyOptions) ([]byte, error) {
	box, err := openCMS(ctx, data, content, options)
	if err != nil {
		return nil, err
	}

	if err := box.beforeIssue(ctx, content, options); err != nil {
		return nil, err
	}

	if len(box.records) >= maximumCMSRecords {
		return nil, ErrLimit
	}

	options.cmsSelection = true

	record, err := IssueDER(ctx, cmsObjects(box.raw, content), algorithm, issuer, options)
	if err != nil {
		return nil, err
	}

	return box.publish(ctx, content, record, box.raw, options)
}

// VerifyCMS checks every embedded evidence record in DER order. As with
// IssueCMS, nil content selects the internal method. A successful result
// proves existence only. Verify CMS signatures and signer trust separately.
func VerifyCMS(ctx context.Context, data, content []byte, options VerifyOptions) ([]*Result, error) {
	box, err := openCMS(ctx, data, content, options)
	if err != nil {
		return nil, err
	}

	if len(box.records) == 0 {
		return nil, ErrBinding
	}

	return box.verify(ctx, content, options)
}

// RenewCMS extends the last embedded record, preserving earlier attributes.
// Zero hash requests timestamp renewal. A nonzero hash starts a new chain.
func RenewCMS(ctx context.Context, data, content []byte, hash crypto.Hash, issuer TokenIssuer, options VerifyOptions) ([]byte, error) {
	box, err := openCMS(ctx, data, content, options)
	if err != nil {
		return nil, err
	}

	if len(box.records) == 0 {
		return nil, ErrBinding
	}

	if err := box.beforeIssue(ctx, content, options); err != nil {
		return nil, err
	}

	last := len(box.records) - 1
	prior := box.records[last].record
	box.records = box.records[:last]
	objects := cmsObjects(box.encode(box.records), content)

	options.cmsSelection = true

	updated, err := renewCMSRecord(ctx, prior, objects, hash, issuer, options)
	if err != nil {
		return nil, err
	}

	return box.publish(ctx, content, updated, objects[0], options)
}

const maximumCMSRecords = 8

type cmsRecord struct {
	attribute, record []byte
}

type cmsBox struct {
	raw, oid            []byte
	body, signer, other [][]byte
	coSigners           [][]byte
	records             []cmsRecord
}

func cmsObjects(raw, content []byte) [][]byte {
	if content == nil {
		return [][]byte{raw}
	}

	return [][]byte{raw, content}
}

func cmsRecordOID(external bool) asn1.ObjectIdentifier {
	arc := 49
	if external {
		arc = 50
	}

	return asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, arc}
}

// A renewal also consumes one timestamp. Check the combined histories
// before contacting an issuer, even when the last record alone would fit.
func (b *cmsBox) beforeIssue(ctx context.Context, content []byte, o VerifyOptions) error {
	results, err := b.verify(ctx, content, o)
	if err != nil {
		return err
	}

	remaining := cmsTimestampLimit(o)
	for _, r := range results {
		remaining -= len(r.tokens)
	}

	if remaining == 0 {
		return ErrLimit
	}

	return nil
}

func cmsTimestampLimit(o VerifyOptions) int {
	if o.MaxTimestamps != 0 {
		return o.MaxTimestamps
	}

	return maximumDERStamps
}

func (b *cmsBox) verify(ctx context.Context, content []byte, o VerifyOptions) ([]*Result, error) {
	results := make([]*Result, 0, len(b.records))

	var previous time.Time

	o.cmsSelection = true

	remaining := cmsTimestampLimit(o)

	for i, item := range b.records {
		if remaining == 0 {
			return nil, ErrLimit
		}

		o.MaxTimestamps = remaining

		result, err := VerifyDER(ctx, item.record, cmsObjects(b.encode(b.records[:i]), content), o)
		if err != nil {
			return nil, err
		}

		if result.FirstTime().Before(previous) {
			return nil, ErrTrust
		}

		previous = result.LastTime()
		remaining -= len(result.tokens)
		results = append(results, result)
	}

	return results, nil
}

func (b *cmsBox) publish(ctx context.Context, content, record, prior []byte, o VerifyOptions) ([]byte, error) {
	attribute := der.Seq(der.OID(cmsRecordOID(content != nil)), der.Set(record))
	if len(b.records) > 0 && bytes.Compare(b.records[len(b.records)-1].attribute, attribute) >= 0 {
		return nil, ErrPolicy
	}

	encoded := b.encode(append(b.records, cmsRecord{attribute, record}))
	// Inserting the attribute may move the signer in the DER SET. Resolve
	// the pin again and require exact restoration of the archived bytes.
	next, err := openCMS(ctx, encoded, content, o)
	if err != nil {
		return nil, err
	}

	if len(next.records) != len(b.records)+1 || !bytes.Equal(next.encode(next.records[:len(b.records)]), prior) {
		return nil, ErrBinding
	}

	if _, err := next.verify(ctx, content, o); err != nil {
		return nil, err
	}

	return encoded, nil
}

func openCMS(ctx context.Context, data, content []byte, o VerifyOptions) (*cmsBox, error) {
	wire, err := readCMS(ctx, data, content, o)
	if err != nil {
		return nil, err
	}

	box := &cmsBox{raw: wire.raw, oid: wire.oid.FullBytes}
	switch {
	case wire.signed():
		err = box.readSigned(wire.body, content != nil, o.CMSFirstSignerID)
	case wire.enveloped():
		if o.CMSFirstSignerID != nil {
			return nil, ErrPolicy
		}

		err = box.readAttributes(wire.body, content != nil)
	default:
		return nil, ErrPolicy
	}

	if err != nil {
		return nil, err
	}

	if err := box.validate(ctx, content); err != nil {
		return nil, err
	}

	return box, nil
}

type cmsWire struct {
	raw  []byte
	oid  asn1.RawValue
	body []asn1.RawValue
}

func (w *cmsWire) signed() bool {
	return der.OIDEqual(w.oid, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2})
}

func (w *cmsWire) enveloped() bool {
	return der.OIDEqual(w.oid, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3})
}

func readCMS(ctx context.Context, data, content []byte, o VerifyOptions) (*cmsWire, error) {
	if err := validateDEROptions(ctx, o); err != nil {
		return nil, err
	}

	if o.Encryption != nil {
		return nil, ErrPolicy
	}

	if len(data) > maximumDERRecordBytes || len(content) > maximumDERRecordBytes {
		return nil, ErrLimit
	}

	raw := bytes.Clone(data)

	root, err := der.ReadLimits(raw, maximumDERRecordBytes, maximumDERDepth+10, maximumDERNodes)
	if err != nil {
		return nil, archiveDERError(err)
	}

	fields, err := der.Sequence(root, 2, 2)
	if err != nil {
		return nil, ErrFormat
	}

	wrapped, err := der.Explicit(fields[1], 0)
	if err != nil {
		return nil, ErrFormat
	}

	body, err := der.Sequence(wrapped, 2, 6)
	if err != nil {
		return nil, ErrFormat
	}

	return &cmsWire{raw: raw, oid: fields[0], body: body}, nil
}

// Parse the projected CMS as well as checking the complete wire syntax.
// RFC 4998 permits repeated ER attributes, while general CMS parsing
// rejects duplicate OIDs. All non-ER attributes stay in the projection.
func (b *cmsBox) validate(ctx context.Context, content []byte) error {
	if !bytes.Equal(b.raw, b.encode(b.records)) {
		return ErrFormat
	}

	projected := b.encode(nil)
	if len(b.signer) > 0 {
		return validateCMSSigned(ctx, projected, content)
	}

	// EnvelopedData version 0 cannot gain unprotectedAttrs without
	// changing version octets outside the Appendix A length adjustment.
	if bytes.Equal(b.body[0], der.Int(0)) {
		return ErrPolicy
	}

	return validateCMSCiphertext(ctx, projected, content, b.body[len(b.body)-1], false)
}

func validateCMSSigned(ctx context.Context, projected, content []byte) error {
	data, err := cms.Parse(ctx, projected, cms.Limits{})
	if err != nil {
		return errors.Join(ErrFormat, err)
	}

	if content != nil && !data.Detached() && !bytes.Equal(data.UnverifiedContent(), content) {
		return ErrBinding
	}

	return nil
}

func validateCMSCiphertext(ctx context.Context, projected, content, info []byte, encryptedData bool) error {
	var detached bool

	if encryptedData {
		data, err := cms.ParseEncryptedData(ctx, projected, cms.Limits{})
		if err != nil {
			return errors.Join(ErrFormat, err)
		}

		detached = data.Detached()
	} else {
		data, err := cms.ParseEnvelopedData(ctx, projected, cms.Limits{})
		if err != nil {
			return errors.Join(ErrFormat, err)
		}

		detached = data.Detached()
	}

	// Both CMS parsers accept AES-CBC only. The parser cannot check the
	// block framing of externally supplied ciphertext.
	if detached && content != nil && (len(content) == 0 || len(content)%aes.BlockSize != 0) {
		return ErrBinding
	}

	if content != nil && !detached {
		value, err := der.Read(info, maximumDERRecordBytes)
		if err != nil {
			return ErrFormat
		}

		fields, err := der.Sequence(value, 3, 3)
		if err != nil || !bytes.Equal(fields[2].Bytes, content) {
			return ErrBinding
		}
	}

	return nil
}

func cmsParts(fields []asn1.RawValue) [][]byte {
	parts := make([][]byte, len(fields))
	for i, value := range fields {
		parts[i] = value.FullBytes
	}

	return parts
}

func (b *cmsBox) readSigned(body []asn1.RawValue, external bool, firstID []byte) error {
	last := len(body) - 1

	signers, err := der.SetFields(body[last], asn1.ClassUniversal, asn1.TagSet, cms.DefaultLimits().MaxSigners)
	if err != nil || len(signers) == 0 {
		return ErrFormat
	}

	if firstID == nil && len(signers) != 1 {
		return ErrPolicy
	}

	b.body = cmsParts(body[:last])
	b.coSigners = make([][]byte, 0, len(signers)-1)

	for _, signer := range signers {
		if err := b.readSigner(signer, external, firstID); err != nil {
			return err
		}
	}

	if b.signer == nil {
		return ErrPolicy
	}

	return nil
}

func (b *cmsBox) readSigner(signer asn1.RawValue, external bool, firstID []byte) error {
	fields, err := der.Sequence(signer, 5, 7)
	if err != nil {
		return ErrFormat
	}

	if err := rejectCMSRecords(fields[3], 0); err != nil {
		return err
	}

	if firstID != nil && !bytes.Equal(fields[1].FullBytes, firstID) {
		if err := rejectCMSRecords(fields[len(fields)-1], 1); err != nil {
			return err
		}

		b.coSigners = append(b.coSigners, signer.FullBytes)

		return nil
	}

	if b.signer != nil {
		return ErrPolicy
	}

	return b.readAttributes(fields, external)
}

func rejectCMSRecords(field asn1.RawValue, tag int) error {
	if !der.Is(field, asn1.ClassContextSpecific, tag, true) {
		return nil
	}

	attrs, err := der.SetFields(field, asn1.ClassContextSpecific, tag, cms.DefaultLimits().MaxAttributes)
	if err != nil {
		return ErrFormat
	}

	for _, a := range attrs {
		fields, err := der.Sequence(a, 2, 2)
		if err != nil {
			return ErrFormat
		}

		if der.OIDEqual(fields[0], cmsRecordOID(false)) || der.OIDEqual(fields[0], cmsRecordOID(true)) {
			return ErrPolicy
		}
	}

	return nil
}

func (b *cmsBox) readAttributes(fields []asn1.RawValue, external bool) error {
	last := fields[len(fields)-1]
	if der.Is(last, asn1.ClassContextSpecific, 1, true) {
		attrs, err := der.SetFields(last, asn1.ClassContextSpecific, 1, cms.DefaultLimits().MaxAttributes)
		if err != nil || len(attrs) == 0 {
			return ErrFormat
		}

		for _, a := range attrs {
			if err := b.readAttribute(a, external); err != nil {
				return err
			}
		}

		fields = fields[:len(fields)-1]
	}

	if len(b.body) > 0 {
		b.signer = cmsParts(fields)
	} else {
		b.body = cmsParts(fields)
	}

	return nil
}

func (b *cmsBox) readAttribute(a asn1.RawValue, external bool) error {
	fields, err := der.Sequence(a, 2, 2)
	if err != nil {
		return ErrFormat
	}

	if der.OIDEqual(fields[0], cmsRecordOID(!external)) {
		return ErrPolicy
	}

	if !der.OIDEqual(fields[0], cmsRecordOID(external)) {
		b.other = append(b.other, a.FullBytes)
		return nil
	}

	values, err := der.SetFields(fields[1], asn1.ClassUniversal, asn1.TagSet, 1)
	if err != nil || len(values) != 1 {
		return ErrFormat
	}

	if len(b.records) >= maximumCMSRecords {
		return ErrLimit
	}

	b.records = append(b.records, cmsRecord{a.FullBytes, values[0].FullBytes})

	return nil
}

// Preserve every unaffected TLV. Rebuild only enclosing lengths and the
// DER SETs containing the attributes and the selected SignerInfo.
func (b *cmsBox) encode(records []cmsRecord) []byte {
	attrs := slices.Clone(b.other)
	for _, record := range records {
		attrs = append(attrs, record.attribute)
	}

	var field []byte

	if len(attrs) != 0 {
		slices.SortFunc(attrs, bytes.Compare)
		field = der.Ctx(1, attrs...)
	}

	body := slices.Clone(b.body)
	if len(b.signer) > 0 {
		signer := der.Seq(append(slices.Clone(b.signer), field)...)
		field = der.Set(append(slices.Clone(b.coSigners), signer)...)
	}

	return der.Seq(b.oid, der.Ctx(0, der.Seq(append(body, field)...)))
}
