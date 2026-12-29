//go:build interop

package interop_test

import (
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/timestamp"
)

func TestERSBatchBouncyCastle(t *testing.T) {
	selected(t, "opensaml")
	f := newERSFixture(t)
	ctx := t.Context()
	at := strconv.FormatInt(f.verify.Now.Unix(), 10)
	groups := [][][]byte{{[]byte("first group"), {0, 255, 1}}, {[]byte("second group"), {1, 2, 3}}}
	xmlGroups := make([][]ers.XMLObject, len(groups))
	hashes := make([][]byte, len(groups))
	for i, g := range groups {
		write(t, filepath.Join(f.work, strconv.Itoa(i)+"-a"), g[0])
		write(t, filepath.Join(f.work, strconv.Itoa(i)+"-b"), g[1])
		xmlGroups[i] = []ers.XMLObject{{Data: g[0]}, {Data: g[1]}}
		a, b := sha256.Sum256(g[0]), sha256.Sum256(g[1])
		parent := sha256.Sum256(sortedERSInput([][]byte{a[:], b[:]}))
		hashes[i] = parent[:]
	}
	rootInput := sortedERSInput(hashes)
	issuer := ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		req, err := timestamp.CreateImprintRequest(imprint, timestamp.RequestOptions{Policy: f.policy})
		if err != nil {
			return nil, err
		}
		accuracy := time.Millisecond
		raw, err := timestamp.IssueResponse(ctx, req.DER(), f.credentials.TSAKey, f.credentials.TSA.Raw, timestamp.IssueOptions{GenTime: f.verify.Now.Add(-time.Minute), SerialNumber: big.NewInt(1), Policy: f.policy, Accuracy: &accuracy})
		if err != nil {
			return nil, err
		}
		write(t, filepath.Join(f.work, "response.der"), raw)
		resp, err := timestamp.ParseResponse(ctx, raw)
		if err != nil {
			return nil, err
		}
		return resp.TokenDER(), nil
	})
	records, err := ers.IssueDERBatch(ctx, groups, crypto.SHA256, issuer, f.verify)
	if err != nil {
		t.Fatal(err)
	}
	xmlRecords, err := ers.IssueXMLBatch(ctx, xmlGroups, f.options(t, 2, crypto.SHA256))
	if err != nil {
		t.Fatal(err)
	}
	for i, rec := range records {
		write(t, filepath.Join(f.work, strconv.Itoa(i)+".der"), rec)
		write(t, filepath.Join(f.work, strconv.Itoa(i)+".xml"), xmlRecords[i])
		_, token := lastERSStamp(t, rec)
		checkERSBinding(t, f.interopFixture, token, f.root, at, rootInput)
		checkNativeXMLERSImprint(t, f.interopFixture, xmlRecords[i], 0, 0, f.root, at, rootInput)
	}
	write(t, filepath.Join(f.work, "tsa.der"), f.credentials.TSA.Raw)
	cp := f.work + string(os.PathListSeparator) + os.Getenv("OPENSAML_CLASSPATH")
	command(t, f.interopFixture, true, nil, "javac", "-cp", cp, "-d", f.work, filepath.Join(f.interopFixture.root, "tests/interop/testdata/ERSBatch.java"))
	command(t, f.interopFixture, true, nil, "java", "-cp", cp, "ERSBatch", f.work, at)
	for i, g := range groups {
		raw := read(t, filepath.Join(f.work, strconv.Itoa(i)+"-bc.der"))
		if _, err := ers.VerifyDER(ctx, raw, groups[1-i], f.verify); !errors.Is(err, ers.ErrBinding) {
			t.Fatal("sibling", err)
		}
		renewed, err := ers.RenewHashTreeDER(ctx, raw, g, crypto.SHA384, f.options(t, int64(3+i), crypto.SHA384).Issuer, f.verify)
		if err != nil {
			t.Fatal(err)
		}
		if result, err := ers.VerifyDER(ctx, renewed, g, f.verify); err != nil || len(result.TokensSHA256()) != 2 {
			t.Fatal("BC renewal", err)
		}
	}
}
