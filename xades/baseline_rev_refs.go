package xades

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/base64"
	"slices"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/internal/x509crl"
	"github.com/skarm/xmlsec/keyinfo"
	"github.com/skarm/xmlsec/pki"
)

const (
	completeRevocationRefs  = "CompleteRevocationRefs"
	attributeRevocationRefs = "AttributeRevocationRefs"
	digestAlgAndValue       = "DigestAlgAndValue"
	ocspIdentifier          = "OCSPIdentifier"
	responderID             = "ResponderID"
	producedAt              = "ProducedAt"
)

// ValidationRevocationReferences selects the exact status sets used by
// Annex A.1.2 and A.1.4. The caller determines applicable paths, excluding
// trust anchor status. Supply full CRL and OCSPResponse DER only. A digest
// match never establishes authorization or revocation status.
type ValidationRevocationReferences struct {
	// Complete contains signer and applicable path evidence.
	Complete ValidationMaterial
	// Attribute contains remaining third-party authority evidence.
	Attribute ValidationMaterial
}

type revGroup struct {
	local string
	data  ValidationMaterial
}

func (refs *ValidationRevocationReferences) groups() [2]revGroup {
	return [2]revGroup{{completeRevocationRefs, refs.Complete}, {attributeRevocationRefs, refs.Attribute}}
}

func (refs *ValidationRevocationReferences) validate(ctx context.Context) error {
	for _, group := range refs.groups() {
		if len(group.data.Certificates) != 0 {
			return ErrProfile
		}

		if err := checkRawMaterial(ctx, group.data); err != nil {
			return err
		}

		if err := checkDeltaBases(ctx, group.data.CRLs); err != nil {
			return err
		}
	}

	for _, raw := range refs.Attribute.CRLs {
		if containsDER(refs.Complete.CRLs, raw) {
			return ErrProfile
		}
	}

	for _, raw := range refs.Attribute.OCSPResponses {
		if containsDER(refs.Complete.OCSPResponses, raw) {
			return ErrProfile
		}
	}

	return nil
}

func (refs *ValidationRevocationReferences) build(ctx context.Context, parent *tree.Node, sign BaselineSignOptions) error {
	if refs == nil {
		return nil
	}

	if err := refs.validate(ctx); err != nil {
		return err
	}

	if len(refs.Attribute.CRLs)+len(refs.Attribute.OCSPResponses) > 0 && len(sign.Properties.CertifiedRoles)+len(sign.Properties.SignedAssertions) == 0 {
		return ErrProfile
	}

	for _, group := range refs.groups() {
		prop := xnode(group.local)
		for index, entries := range [][][]byte{group.data.CRLs, group.data.OCSPResponses} {
			if len(entries) == 0 {
				continue
			}

			kind := []string{"CRLRef", "OCSPRef"}[index]

			list := xnode(kind + "s")
			for _, raw := range entries {
				item := xnode(kind)

				if index == 1 {
					id, err := statusIdentifier(ctx, raw)
					if err != nil {
						return err
					}

					add(item, id.node())
				}

				digest, err := baselineDigestNode(ctx, digestAlgAndValue, "", raw, sign.Validation)
				if err != nil {
					return err
				}

				add(item, digest)
				add(list, item)
			}

			add(prop, list)
		}

		if len(prop.Children) > 0 {
			add(parent, prop)
		}
	}

	return nil
}

type responseID struct {
	kind, value string
	at          time.Time
}

func (id responseID) node() *tree.Node {
	root := xnode(ocspIdentifier)
	who := xnode(responderID)
	leaf(who, id.kind, id.value)
	add(root, who)
	leaf(root, producedAt, id.at.UTC().Format(time.RFC3339Nano))

	return root
}

func statusIdentifier(ctx context.Context, raw []byte) (responseID, error) {
	var id responseID
	if _, err := pki.InspectOCSPCertificates(ctx, raw); err != nil {
		return id, err
	}

	var response struct {
		Status asn1.Enumerated
		Bytes  struct {
			Type     asn1.ObjectIdentifier
			Response []byte
		} `asn1:"explicit,tag:0"`
	}
	if rest, err := asn1.Unmarshal(raw, &response); err != nil || len(rest) != 0 {
		return id, ErrProfile
	}

	basic, err := der.Read(response.Bytes.Response, maximumMaterialValueBytes)
	if err != nil {
		return id, err
	}

	fields, err := der.Sequence(basic, 3, 4)
	if err != nil {
		return id, err
	}

	data, err := der.Sequence(fields[0], 3, 5)
	if err != nil {
		return id, err
	}

	if data[0].Tag == 0 {
		data = data[1:]
	}

	if len(data) < 3 || der.Decode(data[1], &id.at) != nil {
		return id, ErrProfile
	}

	switch data[0].Tag {
	case 1:
		id.kind = "ByName"
		id.value, err = keyinfo.FormatDistinguishedName(data[0].Bytes)
	case 2:
		id.kind = "ByKey"
		id.value = base64.StdEncoding.EncodeToString(data[0].FullBytes)
	default:
		return id, ErrProfile
	}

	return id, err
}

func (refs *ValidationRevocationReferences) check(ctx context.Context, unsigned document.Element, opt BaselineVerifyOptions) error {
	if refs == nil {
		return nil
	}

	if err := refs.validate(ctx); err != nil {
		return err
	}

	props := (&BaselineResult{unsigned: unsigned}).UnsignedSignatureProperties()

	required, available, err := referenceStatuses(ctx, props)
	if err != nil {
		return err
	}

	for _, group := range refs.groups() {
		var element document.Element

		for _, prop := range props {
			if prop.Name() == name(group.local) {
				if element.Valid() {
					return ErrProfile
				}

				element = prop
			}
		}

		if !element.Valid() && len(group.data.CRLs)+len(group.data.OCSPResponses) == 0 {
			continue
		}

		if !element.Valid() || optionalID(element) != nil {
			return ErrProfile
		}

		if required {
			if err := group.present(available); err != nil {
				return err
			}
		}

		if err := group.check(ctx, element, opt); err != nil {
			return err
		}
	}

	return nil
}

func (group revGroup) present(available ValidationMaterial) error {
	for _, raw := range group.data.CRLs {
		if !containsDER(available.CRLs, raw) {
			return ErrProfile
		}
	}

	for _, raw := range group.data.OCSPResponses {
		if !containsDER(available.OCSPResponses, raw) {
			return ErrProfile
		}
	}

	return nil
}

func referenceStatuses(ctx context.Context, props []document.Element) (bool, ValidationMaterial, error) {
	var all ValidationMaterial

	required := false

	for _, prop := range props {
		if err := ctx.Err(); err != nil {
			return false, all, err
		}

		switch prop.Name() {
		case name(nameRevocationValues), name(nameAttributeRevocation):
			required = true
		case name141(nameArchiveTimeStamp):
			required = true
			continue
		case name141(nameAnyValidationData), name141(nameTimeStampValidationData):
			if !slices.ContainsFunc(prop.Children(), func(e document.Element) bool { return e.Name() == name(nameRevocationValues) }) {
				continue
			}

			child, err := childNamed(prop, name(nameRevocationValues))
			if err != nil {
				return false, all, err
			}

			required = required || prop.Name() == name141(nameAnyValidationData)
			prop = child
		default:
			continue
		}

		crls, ocsp, err := parseRevocationValueChildren(ctx, prop)
		if err != nil {
			return false, all, err
		}

		all.CRLs = append(all.CRLs, crls...)

		all.OCSPResponses = append(all.OCSPResponses, ocsp...)
		if len(all.CRLs)+len(all.OCSPResponses) > maximumTimestampObjectReferences {
			return false, all, ErrProfile
		}
	}

	return required, all, nil
}

func (group revGroup) check(ctx context.Context, element document.Element, opt BaselineVerifyOptions) error {
	lists, err := baselineContent(element)
	if err != nil || len(lists) == 0 {
		return ErrProfile
	}

	for index, entries := range [][][]byte{group.data.CRLs, group.data.OCSPResponses} {
		if len(entries) == 0 {
			continue
		}

		kind := []string{"CRLRef", "OCSPRef"}[index]
		if len(lists) == 0 || lists[0].Name() != name(kind+"s") || attrs(lists[0]) != nil {
			return ErrProfile
		}

		items, err := baselineContent(lists[0])
		if err != nil || len(items) != len(entries) {
			return ErrProfile
		}

		remaining := slices.Clone(entries)

		for _, item := range items {
			if item.Name() != name(kind) || attrs(item) != nil {
				return ErrProfile
			}

			i, err := matchStatusRef(ctx, item, remaining, opt, index == 1)
			if err != nil {
				return err
			}

			remaining = slices.Delete(remaining, i, i+1)
		}

		lists = lists[1:]
	}

	if len(lists) != 0 {
		return ErrProfile
	}

	return nil
}

func matchStatusRef(ctx context.Context, item document.Element, pool [][]byte, opt BaselineVerifyOptions, ocsp bool) (int, error) {
	fields, err := baselineContent(item)
	if err != nil || len(fields) < 1 || len(fields) > 2 {
		return 0, ErrProfile
	}

	digest := fields[0]
	if ocsp {
		if len(fields) != 2 {
			return 0, ErrProfile
		}

		digest = fields[1]
	}

	if digest.Name() != name(digestAlgAndValue) {
		return 0, ErrProfile
	}

	method, sum, err := parseBaselineDigest(ctx, digest, opt)
	if err != nil {
		return 0, err
	}

	h, err := baselineHash(method, opt)
	if err != nil {
		return 0, err
	}

	for i, raw := range pool {
		if err := ctx.Err(); err != nil {
			return 0, err
		}

		actual, err := signature.Sum(h, raw)
		if err != nil {
			return 0, err
		}

		if !bytes.Equal(sum, actual) {
			continue
		}

		if ocsp {
			return i, checkOCSPIdentifier(ctx, fields[0], raw)
		}

		if len(fields) == 2 {
			return i, checkCRLIdentifier(fields[1], raw)
		}

		return i, nil
	}

	return 0, ErrProfile
}

func checkOCSPIdentifier(ctx context.Context, element document.Element, raw []byte) error {
	id, err := statusIdentifier(ctx, raw)
	if err != nil {
		return err
	}

	fields, err := children(element, name(responderID), name(producedAt))
	if err != nil || element.Name() != name(ocspIdentifier) || baselineAttrs(element, nil, lexicon.SecurityAttrURI) != nil || attrs(fields[0]) != nil {
		return ErrProfile
	}

	values, err := children(fields[0], name(id.kind))
	if err != nil || !statusField(values[0], id.value) || !statusTime(fields[1], id.at) {
		return ErrProfile
	}

	return nil
}

func checkCRLIdentifier(element document.Element, raw []byte) error {
	view, err := x509crl.ParseEvidence(raw, maximumMaterialValueBytes)
	if err != nil {
		return err
	}

	issuer, err := keyinfo.FormatDistinguishedName(view.CRL.RawIssuer)
	if err != nil {
		return err
	}

	fields, err := baselineContent(element)
	if err != nil || len(fields) < 2 || len(fields) > 3 || element.Name() != name("CRLIdentifier") || baselineAttrs(element, nil, lexicon.SecurityAttrURI) != nil {
		return ErrProfile
	}

	if fields[0].Name() != name("Issuer") || !statusField(fields[0], issuer) || fields[1].Name() != name("IssueTime") || !statusTime(fields[1], view.CRL.ThisUpdate) {
		return ErrProfile
	}

	if len(fields) == 3 && (fields[2].Name() != name("Number") || view.CRL.Number == nil || !statusField(fields[2], view.CRL.Number.String())) {
		return ErrProfile
	}

	return nil
}

func statusField(item document.Element, value string) bool {
	return attrs(item) == nil && len(item.Children()) == 0 && item.Text() == value
}

func statusTime(item document.Element, value time.Time) bool {
	_, parsed, err := parseBaselineTime(item)
	return err == nil && parsed.Equal(value)
}
