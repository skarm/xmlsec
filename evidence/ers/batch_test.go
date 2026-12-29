package ers_test

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/timestamp"
)

func TestArchiveBatch(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fixture := newXMLERSFixture(t)
	first := fixture.verify.Now.Add(-50 * time.Second)
	groups := [][][]byte{{[]byte("archive A"), []byte("attachment")}, {{0, 1, 2}}, {{0, 1, 3}}, {{0, 1, 4}}, {{0, 1, 5}}}
	xmlGroups := make([][]ers.XMLObject, len(groups))
	for i, group := range groups {
		for _, object := range group {
			xmlGroups[i] = append(xmlGroups[i], ers.XMLObject{Data: object})
		}
	}
	xmlGroups[3] = []ers.XMLObject{{Element: xmlERSParse(t, `<group xmlns="urn:batch">xml</group>`).Root()}}
	var calls int
	opts := fixture.options(first, func(timestamp.Imprint) { calls++ })
	records, err := ers.IssueDERBatch(ctx, groups, 0, opts.Issuer, fixture.verify)
	if err != nil || calls != 1 || len(records) != len(groups) {
		t.Fatalf("DER calls=%d records=%d: %v", calls, len(records), err)
	}
	opts.TimestampEvidence = fixture.verify.Evidence
	xmlRecords, err := ers.IssueXMLBatch(ctx, xmlGroups, opts)
	if err != nil || calls != 2 || len(xmlRecords) != len(groups) {
		t.Fatalf("XML calls=%d records=%d: %v", calls, len(xmlRecords), err)
	}
	renew := fixture.options(first.Add(10*time.Second), nil)
	renew.Hash = crypto.SHA384
	renew.TimestampEvidence = fixture.verify.Evidence
	for i, group := range groups {
		other := (i + 1) % len(groups)
		if _, err := ers.VerifyDER(ctx, records[i], groups[other], fixture.verify); !errors.Is(err, ers.ErrBinding) {
			t.Fatalf("DER sibling %d: %v", i, err)
		}
		if _, err := ers.VerifyXML(ctx, xmlRecords[i], xmlGroups[other], fixture.verify); !errors.Is(err, ers.ErrBinding) {
			t.Fatalf("XML sibling %d: %v", i, err)
		}
		if _, err := ers.RenewHashTreeDER(ctx, records[i], group, renew.Hash, renew.Issuer, fixture.verify); err != nil {
			t.Fatalf("renew DER %d: %v", i, err)
		}
		result, err := ers.RenewXML(ctx, xmlRecords[i], xmlGroups[i], renew)
		if err != nil {
			t.Fatalf("renew XML %d: %v", i, err)
		}
		assertXMLERSResult(t, result, xmlGroups[i], fixture.verify, first, first.Add(10*time.Second))
	}
}

func TestArchiveBatchPolicy(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fixture := newXMLERSFixture(t)
	opts := fixture.options(fixture.verify.Now.Add(-time.Minute), func(timestamp.Imprint) { t.Fatal("unexpected issuance") })
	a, b := []byte("one"), []byte("two")
	for _, test := range []struct {
		groups [][][]byte
		want   error
	}{
		{[][][]byte{{a}}, ers.ErrPolicy},
		{[][][]byte{{a}, nil}, ers.ErrPolicy},
		{[][][]byte{{a, b}, {b, a}}, ers.ErrBinding},
		{[][][]byte{{a, a}, {b}}, ers.ErrBinding},
		{[][][]byte{make([][]byte, 64), {b}}, ers.ErrLimit},
	} {
		xml := make([][]ers.XMLObject, len(test.groups))
		for i, g := range test.groups {
			for _, obj := range g {
				xml[i] = append(xml[i], ers.XMLObject{Data: obj})
			}
		}
		if out, err := ers.IssueDERBatch(ctx, test.groups, 0, opts.Issuer, fixture.verify); out != nil || !errors.Is(err, test.want) {
			t.Fatalf("DER got %v want %v", err, test.want)
		}
		if out, err := ers.IssueXMLBatch(ctx, xml, opts); out != nil || !errors.Is(err, test.want) {
			t.Fatalf("XML got %v want %v", err, test.want)
		}
	}
	opts.Verification.MaxTimestamps = 1
	if out, err := ers.IssueDERBatch(ctx, [][][]byte{{a}, {b}}, 0, opts.Issuer, opts.Verification); out != nil || !errors.Is(err, ers.ErrLimit) {
		t.Fatal("DER auth budget", err)
	}
	xml := [][]ers.XMLObject{{{Data: a}}, {{Data: b}}}
	if out, err := ers.IssueXMLBatch(ctx, xml, opts); out != nil || !errors.Is(err, ers.ErrLimit) {
		t.Fatal("XML auth budget", err)
	}
	opts.Verification.MaxTimestamps = 0
	opts.Issuer = ers.TokenIssuerFunc(func(context.Context, timestamp.Imprint) ([]byte, error) { return []byte("malformed"), nil })
	if out, err := ers.IssueXMLBatch(ctx, xml, opts); out != nil || err == nil {
		t.Fatal("invalid token published")
	}
}

// batchArchive maps each original object to a stored ciphertext and its
// position in the independently recoverable group.
type batchArchive struct {
	plain, sealed [][]byte
	member        []int
}

func (a *batchArchive) Reencrypt(_ context.Context, i int, plain []byte) ([]byte, error) {
	for j, p := range a.plain {
		if a.member[j] == i && bytes.Equal(p, plain) {
			return a.sealed[j], nil
		}
	}
	return nil, ers.ErrBinding
}

func (a *batchArchive) Open(_ context.Context, i int, sealed []byte) ([]byte, error) {
	for j, c := range a.sealed {
		if a.member[j] == i && bytes.Equal(c, sealed) {
			return a.plain[j], nil
		}
	}
	return nil, ers.ErrBinding
}

func TestArchiveBatchEncryption(t *testing.T) {
	t.Parallel()
	provider := &batchArchive{
		plain:  [][]byte{[]byte("a"), []byte("b"), []byte("c"), []byte("d")},
		sealed: [][]byte{{11}, {12}, {13}, {14}},
		member: []int{0, 0, 1, 0},
	}
	groups := [][][]byte{provider.plain[:1], provider.plain[1:3], provider.plain[3:]}
	sealed := [][][]byte{provider.sealed[:1], provider.sealed[1:3], provider.sealed[3:]}
	xml := [][]ers.XMLObject{{{Data: groups[0][0]}}, {{Data: groups[1][0]}, {Data: groups[1][1]}}, {{Data: groups[2][0]}}}
	for _, format := range []string{"DER", "XML"} {
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			fixture := newXMLERSFixture(t)
			fixture.verify.Encryption = &ers.Encryption{Type: derERSPolicy(), Parameters: []byte("batch-profile"), Provider: provider}
			at := fixture.verify.Now.Add(-50 * time.Second)
			calls := 0
			opts := fixture.options(at, func(timestamp.Imprint) { calls++ })
			opts.TimestampEvidence = fixture.verify.Evidence
			var records [][]byte
			var err error
			if format == "DER" {
				records, err = ers.IssueDERBatch(ctx, groups, 0, opts.Issuer, fixture.verify)
			} else {
				records, err = ers.IssueXMLBatch(ctx, xml, opts)
			}
			if err != nil || calls != 1 || len(records) != len(groups) {
				t.Fatalf("issue: %v, calls=%d, records=%d", err, calls, len(records))
			}
			renew := fixture.options(at.Add(10*time.Second), nil)
			renew.Hash = crypto.SHA384
			for _, i := range []int{2, 1, 0} {
				record := records[i]
				recoverGroup := ers.RecoverDER
				if format == "DER" {
					if _, err = ers.VerifyDER(ctx, record, groups[i], fixture.verify); err != nil {
						t.Fatalf("verify group %d: %v", i, err)
					}
					record, err = ers.RenewHashTreeDER(ctx, record, groups[i], renew.Hash, renew.Issuer, fixture.verify)
				} else {
					recoverGroup = ers.RecoverXML
					if _, err = ers.VerifyXML(ctx, record, xml[i], fixture.verify); err != nil {
						t.Fatalf("verify group %d: %v", i, err)
					}
					record, err = ers.RenewXML(ctx, record, xml[i], renew)
				}
				if err != nil {
					t.Fatalf("renew group %d: %v", i, err)
				}
				got, err := recoverGroup(ctx, record, sealed[i], fixture.verify)
				if err != nil || !slices.EqualFunc(got, groups[i], bytes.Equal) {
					t.Fatalf("recover group %d: %v", i, err)
				}
			}
		})
	}
}

func TestArchiveBatchRejectsGlobalIndex(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fixture := newXMLERSFixture(t)
	provider := &batchArchive{plain: [][]byte{{1}, {2}}, sealed: [][]byte{{11}, {12}}, member: []int{0, 1}}
	fixture.verify.Encryption = &ers.Encryption{Type: derERSPolicy(), Parameters: []byte("pinned-index"), Provider: provider}
	opts := fixture.options(fixture.verify.Now.Add(-time.Minute), func(timestamp.Imprint) { t.Fatal("unexpected issuance") })
	if got, err := ers.IssueDERBatch(ctx, [][][]byte{{{1}}, {{2}}}, 0, opts.Issuer, fixture.verify); got != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("DER: %v", err)
	}
	if got, err := ers.IssueXMLBatch(ctx, [][]ers.XMLObject{{{Data: []byte{1}}}, {{Data: []byte{2}}}}, opts); got != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("XML: %v", err)
	}
}
