package ers_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/der"
	"github.com/skarm/xmlsec/internal/signature"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

func derERSPolicy() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 4998}
}

func derERSVerifier(t *testing.T, chain testcert.Chain, now time.Time) ers.VerifyOptions {
	t.Helper()

	verifier, err := timestamp.NewVerifier(timestamp.Config{
		PKI: pki.Config{Roots: [][]byte{chain.Root.Raw}, Revocation: pki.RequireCRL}, AllowedPolicies: []asn1.ObjectIdentifier{derERSPolicy()},
	})
	if err != nil {
		t.Fatal(err)
	}

	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now.Add(-24 * time.Hour), NextUpdate: now.Add(24 * time.Hour),
	}, chain.Root, chain.RootKey)
	if err != nil {
		t.Fatal(err)
	}

	return ers.VerifyOptions{Verifier: verifier, Now: now, Evidence: pki.Evidence{CRLs: [][]byte{crl}}}
}

func derERSIssueToken(ctx context.Context, chain testcert.Chain, imprint timestamp.Imprint, at time.Time, serial int64, accuracy *time.Duration, extra ...[]byte) ([]byte, error) {
	request, err := timestamp.CreateImprintRequest(imprint, timestamp.RequestOptions{})
	if err != nil {
		return nil, err
	}

	response, err := timestamp.IssueResponse(ctx, request.DER(), chain.TSAKey, chain.TSA.Raw, timestamp.IssueOptions{
		GenTime: at, SerialNumber: big.NewInt(serial), Accuracy: accuracy, Policy: derERSPolicy(), ExtraCertificates: extra,
	})
	if err != nil {
		return nil, err
	}

	parsed, err := timestamp.ParseResponse(ctx, response)
	if err != nil {
		return nil, err
	}

	return parsed.TokenDER(), nil
}

func derERSTimestampSigner(chain testcert.Chain, at time.Time) ers.TokenIssuerFunc {
	var serial atomic.Int64
	return func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		accuracy := 5 * time.Millisecond
		next := serial.Add(1)

		return derERSIssueToken(ctx, chain, imprint, at.Add(time.Duration(next)*time.Minute), next, &accuracy)
	}
}

func TestDERRecordIssueVerifyAndRenew(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	now := testcert.Now()
	chain := testcert.New(t)
	issuer := derERSTimestampSigner(chain, now.Add(-time.Hour))
	options := derERSVerifier(t, chain, now)
	objects := [][]byte{[]byte("original\x00document"), []byte("detached signature"), {}}
	initial, err := ers.IssueDER(ctx, objects, crypto.SHA256, issuer, options)
	if err != nil {
		t.Fatal(err)
	}

	renewed, err := ers.RenewTimestampDER(ctx, initial, issuer, options)
	if err != nil {
		t.Fatal(err)
	}

	again, err := ers.RenewTimestampDER(ctx, renewed, issuer, options)
	if err != nil {
		t.Fatal(err)
	}

	rehashed, err := ers.RenewHashTreeDER(ctx, again, objects, crypto.SHA384, issuer, options)
	if err != nil {
		t.Fatal(err)
	}

	last, err := ers.RenewHashTreeDER(ctx, rehashed, objects, crypto.SHA512, issuer, options)
	if err != nil {
		t.Fatal(err)
	}

	// Group members are hashed independently and their application order does not
	// matter. The final result is based on the initial timestamp and its accuracy.
	slices.Reverse(objects)
	verified, err := ers.VerifyDER(ctx, last, objects, options)
	if err != nil {
		t.Fatal(err)
	}

	first := now.Add(-59 * time.Minute)
	if !verified.FirstTime().Equal(first) || !verified.ProofTime().Equal(first.Add(5*time.Millisecond)) || !verified.LastTime().Equal(now.Add(-55*time.Minute)) {
		t.Fatalf("initial/proof/last times: %v, %v, %v", verified.FirstTime(), verified.ProofTime(), verified.LastTime())
	}

	if result, err := ers.VerifyDER(ctx, last, [][]byte{objects[1]}, options); result == nil || err != nil {
		t.Fatalf("single-member verification = %v, %v", result, err)
	}

	for _, wrong := range [][][]byte{objects[:2], {objects[0], objects[1], []byte("different text")}, {objects[1], objects[1]}} {
		if result, err := ers.VerifyDER(ctx, last, wrong, options); result != nil || !errors.Is(err, ers.ErrBinding) {
			t.Fatalf("mismatched group = %v, %v", result, err)
		}
	}

	noIssuance := ers.TokenIssuerFunc(func(context.Context, timestamp.Imprint) ([]byte, error) {
		t.Fatal("an unbound existing record reached the issuer")

		return nil, ers.ErrBinding
	})
	if got, err := ers.RenewTimestampDER(ctx, last, noIssuance, options); got != nil || !errors.Is(err, ers.ErrPolicy) {
		t.Fatalf("multi-chain timestamp renewal without objects = %x, %v", got, err)
	}
	if got, err := ers.RenewTimestampDERWithObjects(ctx, last, [][]byte{[]byte("another object")}, noIssuance, options); got != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("multi-chain timestamp renewal for the wrong objects = %x, %v", got, err)
	}

	final, err := ers.RenewTimestampDERWithObjects(ctx, last, objects, issuer, options)
	if err != nil {
		t.Fatal(err)
	}

	result, err := ers.VerifyDER(ctx, final, objects, options)
	if err != nil || !result.LastTime().Equal(now.Add(-54*time.Minute)) || len(result.TokensSHA256()) != 6 || result.InitialTokenSHA256() != verified.InitialTokenSHA256() {
		t.Fatalf("fully bound multi-chain timestamp renewal = %v, %v", result, err)
	}
}

func TestDERRecordProofPathAndWire(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	chain := testcert.New(t)
	now := testcert.Now()
	options := derERSVerifier(t, chain, now)
	issuer := derERSTimestampSigner(chain, now.Add(-time.Hour))
	object := []byte("passport application\x00v1")
	leaf, companion := sha256.Sum256(object), sha256.Sum256([]byte("companion archival object"))
	uncle := sha256.Sum256([]byte("archived outside this group"))
	parent := independentBranches(leaf[:], companion[:])
	root := independentBranches(parent[:], uncle[:])
	token, err := issuer.Issue(ctx, timestamp.Imprint{Hash: crypto.SHA256, Digest: root[:]})
	if err != nil {
		t.Fatal(err)
	}

	algorithm := der.Seq(der.OID(signature.SHA256()), []byte{5, 0})
	implicit := der.Ctx(0, der.OID(signature.SHA256()))
	first := der.Seq(der.Octets(companion[:]), der.Octets(leaf[:]))
	second := der.Seq(der.Octets(uncle[:]))
	attributes := der.Seq(der.OID(derERSPolicy()), der.Set(der.Octets([]byte("untrusted notes"))))
	attributeSet := der.Ctx(1, attributes)
	tree := der.Ctx(2, first, second)
	stamp := der.Seq(implicit, attributeSet, tree, token)
	record := wireDERRecord(der.Seq(algorithm), der.Ctx(0, attributes), der.Seq(der.Seq(stamp)))
	if r, err := ers.VerifyDER(ctx, record, [][]byte{object}, options); r == nil || err != nil {
		t.Fatalf("reduced tree record = %v, %v", r, err)
	}

	if r, err := ers.VerifyDER(ctx, record, [][]byte{[]byte("archived outside this group")}, options); r != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("higher sibling incorrectly accepted for membership: %v, %v", r, err)
	}

	cases := []struct {
		name   string
		record []byte
		want   error
	}{
		{"trailing", append(bytes.Clone(record), 0), ers.ErrFormat},
		{"wrong-version", der.Seq(der.Int(2), der.Seq(algorithm), der.Seq(der.Seq(stamp))), ers.ErrFormat},
		{"unlisted-hash", wireDERRecord(der.Seq(der.Seq(der.OID(signature.SHA384()))), nil, der.Seq(der.Seq(stamp))), ers.ErrFormat},
		{"duplicate-hash", wireDERRecord(der.Seq(algorithm, algorithm), nil, der.Seq(der.Seq(stamp))), ers.ErrFormat},
		{"implicit-digest-in-list", wireDERRecord(der.Seq(implicit), nil, der.Seq(der.Seq(stamp))), ers.ErrFormat},
		{"explicit-algorithm", oneDERChain(algorithm, der.Seq(der.Ctx(0, algorithm), tree, token)), ers.ErrFormat},
		{"different-tree-and-imprint-algorithms", oneDERChain(algorithm, der.Seq(der.Ctx(0, der.OID(signature.SHA384())), tree, token)), ers.ErrPolicy},
		{"empty-sequence", wireDERRecord(der.Seq(algorithm), nil, der.Seq()), ers.ErrFormat},
		{"empty-chain", wireDERRecord(der.Seq(algorithm), nil, der.Seq(der.Seq())), ers.ErrFormat},
		{"empty-hash-list", oneDERChain(algorithm, der.Seq(der.Ctx(2, der.Seq(), second), token)), ers.ErrFormat},
		{"duplicate-hash-list", oneDERChain(algorithm, der.Seq(der.Ctx(2, der.Seq(der.Octets(leaf[:]), der.Octets(leaf[:]))), token)), ers.ErrFormat},
		{"incorrect-width", oneDERChain(algorithm, der.Seq(der.Ctx(2, der.Seq(der.Octets(leaf[:31]))), token)), ers.ErrFormat},
		{"repeated-current-node", oneDERChain(algorithm, der.Seq(der.Ctx(2, first, der.Seq(der.Octets(parent[:]))), token)), ers.ErrBinding},
		{"wrong-path-order", oneDERChain(algorithm, der.Seq(der.Ctx(2, second, first), token)), ers.ErrBinding},
		{"wrong-signed-root", oneDERChain(algorithm, der.Seq(der.Ctx(2, first), token)), ers.ErrBinding},
		{"out-of-order-fields", oneDERChain(algorithm, der.Seq(tree, attributeSet, token)), ers.ErrFormat},
		{"encryptionInfo", wireDERRecord(der.Seq(algorithm), der.Ctx(1, der.OID(derERSPolicy()), der.Octets([]byte{1})), der.Seq(der.Seq(stamp))), ers.ErrPolicy},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if r, err := ers.VerifyDER(t.Context(), tc.record, [][]byte{object}, options); r != nil || !errors.Is(err, tc.want) {
				t.Fatalf("VerifyDER = %v, %v, want %v", r, err, tc.want)
			}
		})
	}
}

func independentBranches(a, b []byte) [sha256.Size]byte {
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}

	return sha256.Sum256(bytes.Join([][]byte{a, b}, nil))
}

func oneDERChain(algorithm, stamp []byte) []byte {
	return wireDERRecord(der.Seq(algorithm), nil, der.Seq(der.Seq(stamp)))
}

func wireDERRecord(algorithms, optional, sequence []byte) []byte {
	return der.Seq(der.Int(1), algorithms, optional, sequence)
}

func TestDERHashRenewalUsesWholeEncodedSequence(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	chain := testcert.New(t)
	now := testcert.Now()
	options := derERSVerifier(t, chain, now)
	issuer := derERSTimestampSigner(chain, now.Add(-time.Hour))
	objects := [][]byte{[]byte("object A"), []byte("object B")}
	first, err := ers.IssueDER(ctx, objects, crypto.SHA256, issuer, options)
	if err != nil {
		t.Fatal(err)
	}

	first, err = ers.RenewTimestampDER(ctx, first, issuer, options)
	if err != nil {
		t.Fatal(err)
	}

	value, err := der.Read(first, len(first))
	if err != nil {
		t.Fatal(err)
	}

	fields, err := der.Sequence(value, 3, 3)
	if err != nil {
		t.Fatal(err)
	}

	sequenceHash := sha512.Sum384(fields[2].FullBytes)
	for _, order := range []ers.DERHashRenewalOrder{ers.DERDataThenSequence, ers.DERSortedHashRenewal} {
		options.DERHashRenewalOrder = order
		leaves := make([][]byte, 0, len(objects))
		for _, object := range objects {
			document := sha512.Sum384(object)
			parts := [][]byte{document[:], sequenceHash[:]}
			if order == ers.DERSortedHashRenewal {
				slices.SortFunc(parts, bytes.Compare)
			}

			renewed := sha512.Sum384(bytes.Join(parts, nil))
			leaves = append(leaves, renewed[:])
		}

		slices.SortFunc(leaves, bytes.Compare)
		expected := sha512.Sum384(bytes.Join(leaves, nil))
		inspect := ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
			if imprint.Hash != crypto.SHA384 || !bytes.Equal(imprint.Digest, expected[:]) {
				t.Fatalf("requested renewal root = %x, want %x", imprint.Digest, expected)
			}

			return issuer.Issue(ctx, imprint)
		})

		renewed, err := ers.RenewHashTreeDER(ctx, first, objects, crypto.SHA384, inspect, options)
		if err != nil {
			t.Fatal(err)
		}

		if r, err := ers.VerifyDER(ctx, renewed, objects, options); r == nil || err != nil {
			t.Fatalf("renewal order %v = %v, %v", order, r, err)
		}
	}
}

func TestDERRecordRejectsInvalidIssuanceAndChronology(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	chain := testcert.New(t)
	now := testcert.Now()
	options := derERSVerifier(t, chain, now)
	objects := [][]byte{[]byte("exact original bytes")}
	accuracy := time.Millisecond
	issuer := derERSTimestampSigner(chain, now.Add(-time.Hour))
	wrongRoot := ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		imprint.Digest[0] ^= 0x80

		return issuer.Issue(ctx, imprint)
	})
	if record, err := ers.IssueDER(ctx, objects, 0, wrongRoot, options); record != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("mismatched issuer root = %x, %v", record, err)
	}

	initial, err := ers.IssueDER(ctx, objects, 0, issuer, options)
	if err != nil {
		t.Fatal(err)
	}

	backdated := ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		return derERSIssueToken(ctx, chain, imprint, now.Add(-2*time.Hour), 90, &accuracy)
	})
	if record, err := ers.RenewTimestampDER(ctx, initial, backdated, options); record != nil || !errors.Is(err, ers.ErrTrust) {
		t.Fatalf("backdated renewal = %x, %v", record, err)
	}

	noAccuracy := ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		return derERSIssueToken(ctx, chain, imprint, now.Add(-time.Minute), 93, nil)
	})
	if record, err := ers.IssueDER(ctx, objects, 0, noAccuracy, options); record != nil || !errors.Is(err, ers.ErrTrust) {
		t.Fatalf("unbounded accuracy = %x, %v", record, err)
	}

	options.MissingAccuracy = &accuracy
	if record, err := ers.IssueDER(ctx, objects, 0, noAccuracy, options); record == nil || err != nil {
		t.Fatalf("configured missing accuracy policy = %x, %v", record, err)
	}

	never := ers.TokenIssuerFunc(func(context.Context, timestamp.Imprint) ([]byte, error) {
		t.Fatal("issuer called after preflight failure")

		return nil, nil
	})
	tooMany := make([][]byte, 65)
	if record, err := ers.IssueDER(ctx, tooMany, 0, never, options); record != nil || !errors.Is(err, ers.ErrLimit) {
		t.Fatalf("object limit = %x, %v", record, err)
	}

	if record, err := ers.RenewHashTreeDER(ctx, initial, [][]byte{[]byte("wrong")}, crypto.SHA512, never, options); record != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("unbound old record = %x, %v", record, err)
	}

	canceled, stop := context.WithCancel(ctx)
	stop()

	if record, err := ers.IssueDER(canceled, objects, 0, never, options); record != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled issuance = %x, %v", record, err)
	}
}

func TestDERRecordHistoricalTrustNeedsProtectingRenewal(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	now := testcert.Now()
	chain := testcert.New(t)
	expired := chain
	expired.TSAKey = testcert.Key(t)
	template := *chain.TSA
	template.NotAfter = now.Add(-30 * time.Minute)
	template.ExtraExtensions = chain.TSA.Extensions
	template.SerialNumber = big.NewInt(20)
	expired.TSA = testcert.Issue(t, &template, chain.Root, expired.TSAKey.Public(), chain.RootKey)
	options := derERSVerifier(t, chain, now.Add(-40*time.Minute))
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(20), ThisUpdate: now.Add(-2 * time.Hour), NextUpdate: now.Add(time.Hour),
	}, chain.Root, chain.RootKey)
	if err != nil {
		t.Fatal(err)
	}

	options.Evidence.CRLs = [][]byte{crl}
	accuracy := time.Millisecond
	firstIssuer := ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		return derERSIssueToken(ctx, expired, imprint, now.Add(-time.Hour), 20, &accuracy, chain.Root.Raw)
	})
	secondIssuer := ers.TokenIssuerFunc(func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		return derERSIssueToken(ctx, chain, imprint, now.Add(-50*time.Minute), 21, &accuracy)
	})
	objects := [][]byte{[]byte("historical root of trust")}
	initial, err := ers.IssueDER(ctx, objects, crypto.SHA384, firstIssuer, options)
	if err != nil {
		t.Fatal(err)
	}

	renewed, err := ers.RenewHashTreeDER(ctx, initial, objects, crypto.SHA512, secondIssuer, options)
	if err != nil {
		t.Fatal(err)
	}

	options.Now = now
	options.History.CryptoConstraints = []pki.CryptoConstraint{{Hash: crypto.SHA384, ReliableUntil: now.Add(-35 * time.Minute)}}
	if r, err := ers.VerifyDER(ctx, initial, objects, options); r != nil || !errors.Is(err, ers.ErrTrust) {
		t.Fatalf("unrenewed expired TSA = %v, %v", r, err)
	}

	if r, err := ers.VerifyDER(ctx, renewed, objects, options); r == nil || err != nil || !r.FirstTime().Equal(now.Add(-time.Hour)) {
		t.Fatalf("protected historical TSA = %v, %v", r, err)
	}

	options.History.CryptoConstraints[0].ReliableUntil = now.Add(-51 * time.Minute)
	if r, err := ers.VerifyDER(ctx, renewed, objects, options); r != nil || !errors.Is(err, ers.ErrTrust) {
		t.Fatalf("historical hash cutoff before the covering renewal = %v, %v", r, err)
	}
}

func TestDERRecordBouncyCastleFixture(t *testing.T) {
	t.Parallel()

	// Bouncy Castle 1.87 constructed a group reduced from a larger tree, then
	// generated both types of renewal. Its TSA and CRL were also issued by BC.
	read := func(name string) []byte {
		t.Helper()

		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}

		return data
	}

	initial := time.Date(2026, 10, 8, 11, 0, 0, 0, time.UTC)
	verifier, err := timestamp.NewVerifier(timestamp.Config{
		PKI:             pki.Config{Roots: [][]byte{read("bouncycastle-ers-root.der")}, Revocation: pki.RequireCRL},
		AllowedPolicies: []asn1.ObjectIdentifier{derERSPolicy()},
	})
	if err != nil {
		t.Fatal(err)
	}

	options := ers.VerifyOptions{Verifier: verifier, Now: initial.Add(3 * time.Minute), Evidence: pki.Evidence{CRLs: [][]byte{read("bouncycastle-ers-crl.der")}}}
	record := read("bouncycastle-ers.der")
	objects := [][]byte{[]byte("Bouncy Castle archive object B"), []byte("Bouncy Castle archive object A")}
	result, err := ers.VerifyDER(t.Context(), record, objects, options)
	if err != nil || !result.FirstTime().Equal(initial) || !result.ProofTime().Equal(initial.Add(5*time.Millisecond)) || !result.LastTime().Equal(initial.Add(2*time.Minute)) {
		t.Fatalf("Bouncy Castle EvidenceRecord = %v, %v", result, err)
	}

	objects[0][len(objects[0])-1] = 'C'
	if invalid, err := ers.VerifyDER(t.Context(), record, objects, options); invalid != nil || !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("changed Bouncy Castle archive group = %v, %v", invalid, err)
	}
}
