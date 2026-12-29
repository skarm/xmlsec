//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/skarm/xmlsec/evidence/ers"
)

// Seal each fixture exactly once. The nonce prefix travels with the ciphertext.
// Neither operation accepts a position belonging to another group member.
type batchVault struct {
	plain, sealed [][][]byte
	aead          cipher.AEAD
}

func (v batchVault) Reencrypt(_ context.Context, i int, data []byte) ([]byte, error) {
	for g, group := range v.plain {
		if i >= 0 && i < len(group) && bytes.Equal(data, group[i]) {
			return bytes.Clone(v.sealed[g][i]), nil
		}
	}
	return nil, ers.ErrBinding
}

func (v batchVault) Open(_ context.Context, i int, data []byte) ([]byte, error) {
	for _, group := range v.sealed {
		if i >= 0 && i < len(group) && bytes.Equal(data, group[i]) {
			return v.aead.Open(nil, data[:12], data[12:], nil)
		}
	}
	return nil, ers.ErrBinding
}

func newBatchVault(t *testing.T, dir string) batchVault {
	t.Helper()
	key := make([]byte, 16)
	rand.Read(key)
	write(t, filepath.Join(dir, "fixture.key"), key)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	sizes := []int{2, 3, 2, 4, 2}
	v := batchVault{plain: make([][][]byte, len(sizes)), sealed: make([][][]byte, len(sizes)), aead: aead}
	for g, n := range sizes {
		for j := range n {
			plain := []byte(fmt.Sprintf("archive-%d-%d", g, j))
			nonce := make([]byte, 12)
			nonce[0], nonce[1] = byte(g), byte(j)
			sealed := aead.Seal(nonce, nonce, plain, nil)
			v.plain[g] = append(v.plain[g], plain)
			v.sealed[g] = append(v.sealed[g], sealed)
			write(t, filepath.Join(dir, string(plain)), sealed)
		}
	}
	return v
}

func batchBinaryObjects(data [][]byte) []ers.XMLObject {
	out := make([]ers.XMLObject, len(data))
	for i, b := range data {
		out[i].Data = b
	}
	return out
}

func TestERSEncryptedBatchBouncyCastle(t *testing.T) {
	selected(t, "opensaml")
	f := newERSFixture(t)
	ctx := t.Context()
	v := newBatchVault(t, f.work)
	f.verify.Encryption = &ers.Encryption{Type: asn1.ObjectIdentifier{1, 2, 3, 4, 105}, Parameters: []byte("batch-gcm-v1"), Provider: v}
	xml := make([][]ers.XMLObject, len(v.plain))
	for i, group := range v.plain {
		xml[i] = batchBinaryObjects(group)
	}
	der, err := ers.IssueDERBatch(ctx, v.plain, crypto.SHA256, f.options(t, 1, crypto.SHA256).Issuer, f.verify)
	if err != nil {
		t.Fatal(err)
	}
	records, err := ers.IssueXMLBatch(ctx, xml, f.options(t, 2, crypto.SHA256))
	if err != nil {
		t.Fatal(err)
	}
	for i := len(v.plain) - 1; i >= 0; i-- {
		if _, err = ers.VerifyDER(ctx, der[i], v.plain[i], f.verify); err != nil {
			t.Fatal(i, err)
		}
		if _, err = ers.VerifyXML(ctx, records[i], xml[i], f.verify); err != nil {
			t.Fatal(i, err)
		}
		renewEncryptedGroup(t, f, v, i, der[i], records[i])
	}
	write(t, filepath.Join(f.work, "tsa.der"), f.credentials.TSA.Raw)
	cp := f.work + string(os.PathListSeparator) + os.Getenv("OPENSAML_CLASSPATH")
	command(t, f.interopFixture, true, nil, "javac", "-cp", cp, "-d", f.work, filepath.Join(f.interopFixture.root, "tests/interop/testdata/ERSEncryptedBatch.java"))
	command(t, f.interopFixture, true, nil, "java", "-cp", cp, "ERSEncryptedBatch", f.work, strconv.FormatInt(f.verify.Now.Unix(), 10))
}

// The renewing service only sees the ciphertext. The independent Java peer
// checks both renewal links on the final wire, including XML canonicalization.
func renewEncryptedGroup(t *testing.T, f ersFixture, v batchVault, i int, der, xml []byte) {
	t.Helper()
	ctx := t.Context()
	public := f.verify
	profile := *public.Encryption
	profile.CiphertextOnly, profile.Provider = true, nil
	public.Encryption = &profile
	group := v.sealed[i]
	serial := int64(3 + i*4)
	issue := func(hash crypto.Hash) ers.XMLIssueOptions {
		at := f.verify.Now.Add(time.Duration(serial-32) * time.Second)
		issuer := nativeXMLERSIssuer(t, f.credentials, f.policy, serial, at)
		serial++
		return ers.XMLIssueOptions{Verification: public, Issuer: issuer, TimestampEvidence: public.Evidence, Hash: hash}
	}
	var err error
	der, err = ers.RenewTimestampDERWithObjects(ctx, der, group, issue(crypto.SHA256).Issuer, public)
	if err != nil {
		t.Fatal(i, err)
	}
	der, err = ers.RenewHashTreeDER(ctx, der, group, crypto.SHA384, issue(crypto.SHA384).Issuer, public)
	if err != nil {
		t.Fatal(i, err)
	}
	for _, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA384} {
		xml, err = ers.RenewXML(ctx, xml, batchBinaryObjects(group), issue(hash))
		if err != nil {
			t.Fatal(i, err)
		}
	}
	for ext, record := range map[string][]byte{".der": der, ".xml": xml} {
		recoverGroup := ers.RecoverDER
		if ext == ".xml" {
			recoverGroup = ers.RecoverXML
		}
		got, err := recoverGroup(ctx, record, group, f.verify)
		if err != nil || !slices.EqualFunc(got, v.plain[i], bytes.Equal) {
			t.Fatalf("group %d%s recovery: %v", i, ext, err)
		}
		if got, err = recoverGroup(ctx, record, v.sealed[(i+1)%len(v.sealed)], f.verify); got != nil || !errors.Is(err, ers.ErrBinding) {
			t.Fatalf("sibling %d%s: %v", i, ext, err)
		}
		write(t, filepath.Join(f.work, strconv.Itoa(i)+ext), record)
	}
}
