//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"errors"
	"math/big"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

type ersFixture struct {
	*interopFixture
	root        string
	credentials testcert.Chain
	policy      asn1.ObjectIdentifier
	verify      ers.VerifyOptions
}

func nativeERSFixture(t *testing.T) ersFixture {
	t.Helper()
	selected(t, "portable")
	return newERSFixture(t)
}

func newERSFixture(t *testing.T) ersFixture {
	t.Helper()
	fixture := newInteropFixture(t)
	now := testcert.Now()
	rootPEM, credentials := timeStampHTTPCredentials(t, fixture, now)
	policy := asn1.ObjectIdentifier{1, 2, 3, 4, 17}
	verifier, err := timestamp.NewVerifier(timestamp.Config{
		PKI:             pki.Config{Roots: [][]byte{credentials.Root.Raw}, Revocation: pki.RequireCRL},
		AllowedPolicies: []asn1.ObjectIdentifier{policy},
	})
	if err != nil {
		t.Fatal(err)
	}

	verify := ers.VerifyOptions{Verifier: verifier, Now: now, Evidence: pki.Evidence{CRLs: [][]byte{testcert.CRL(t, credentials)}}}
	return ersFixture{fixture, rootPEM, credentials, policy, verify}
}

func (f ersFixture) options(t *testing.T, serial int64, algorithm crypto.Hash) ers.XMLIssueOptions {
	t.Helper()
	at := f.verify.Now.Add(-time.Minute + time.Duration(serial)*10*time.Second)
	return ers.XMLIssueOptions{Hash: algorithm, Verification: f.verify, TimestampEvidence: f.verify.Evidence, Issuer: nativeXMLERSIssuer(t, f.credentials, f.policy, serial, at)}
}

func TestXMLERSNativeRenewals(t *testing.T) {
	f := nativeERSFixture(t)
	fixture, now, rootPEM := f.interopFixture, f.verify.Now, f.root

	object := xmlDoc(t, []byte(`<n:wrapper xmlns:n="urn:native" xmlns:a="urn:a" xml:lang="en"><a:entry code="7">archive</a:entry></n:wrapper>`))
	selected := object.Root().Children()[0]
	_, selectedTree := tree.Unwrap(selected)
	objects := []ers.XMLObject{{Element: selected}}

	initial, err := ers.IssueXML(t.Context(), objects, f.options(t, 1, crypto.SHA256))
	if err != nil {
		t.Fatal(err)
	}

	at := strconv.FormatInt(now.Unix(), 10)
	canonical := externalCanonical(t, fixture, object, selectedTree, c10)
	checkNativeXMLERSImprint(t, fixture, initial, 0, 0, rootPEM, at, canonical)

	renewed, err := ers.RenewXML(t.Context(), initial, objects, f.options(t, 2, crypto.SHA256))
	if err != nil {
		t.Fatal(err)
	}

	initialDocument := xmlDoc(t, initial)
	stampInput := one(t, tree.Root(initialDocument), ers.XMLNamespace, "TimeStamp")
	canonicalTimeStamp := externalCanonical(t, fixture, initialDocument, stampInput, c10)
	checkNativeXMLERSImprint(t, fixture, renewed, 0, 1, rootPEM, at, canonicalTimeStamp)

	stronger, err := ers.RenewXML(t.Context(), renewed, objects, f.options(t, 3, crypto.SHA384))
	if err != nil {
		t.Fatal(err)
	}

	renewedDocument := xmlDoc(t, renewed)
	sequence := one(t, tree.Root(renewedDocument), ers.XMLNamespace, "ArchiveTimeStampSequence")
	canonicalSequence := externalCanonical(t, fixture, renewedDocument, sequence, c10)
	sequenceHash := sha512.Sum384(canonicalSequence)
	objectHash := sha512.Sum384(canonical)
	values := [][]byte{sequenceHash[:], objectHash[:]}

	slices.SortFunc(values, bytes.Compare)
	checkNativeXMLERSImprint(t, fixture, stronger, 1, 0, rootPEM, at, bytes.Join(values, nil))
}

func nativeXMLERSIssuer(t *testing.T, credentials testcert.Chain, policy asn1.ObjectIdentifier, serial int64, at time.Time) ers.TokenIssuerFunc {
	t.Helper()

	return func(ctx context.Context, imprint timestamp.Imprint) ([]byte, error) {
		request, err := timestamp.CreateImprintRequest(imprint, timestamp.RequestOptions{Policy: policy})
		if err != nil {
			return nil, err
		}

		accuracy := time.Millisecond

		raw, err := timestamp.IssueResponse(ctx, request.DER(), credentials.TSAKey, credentials.TSA.Raw, timestamp.IssueOptions{
			GenTime: at, SerialNumber: big.NewInt(serial), Policy: policy, Accuracy: &accuracy,
		})
		if err != nil {
			return nil, err
		}

		response, err := timestamp.ParseResponse(ctx, raw)
		if err != nil {
			return nil, err
		}

		return response.TokenDER(), nil
	}
}

func checkNativeXMLERSImprint(t *testing.T, fixture *interopFixture, raw []byte, chain, stamp int, rootPEM, at string, input []byte) {
	t.Helper()

	doc := xmlDoc(t, raw)
	sequence := one(t, tree.Root(doc), ers.XMLNamespace, "ArchiveTimeStampSequence")
	chains := nodes(sequence, ers.XMLNamespace, "ArchiveTimeStampChain")
	if chain < 0 || chain >= len(chains) {
		t.Fatalf("chain %d outside %d XMLERS chains", chain, len(chains))
	}

	stamps := nodes(chains[chain], ers.XMLNamespace, "ArchiveTimeStamp")
	if stamp < 0 || stamp >= len(stamps) {
		t.Fatalf("stamp %d outside %d XMLERS timestamps", stamp, len(stamps))
	}

	token := one(t, stamps[stamp], ers.XMLNamespace, "TimeStampToken")
	checkERSBinding(t, fixture, decode64(t, text(token)), rootPEM, at, input)
}

func checkERSBinding(t *testing.T, fixture *interopFixture, token []byte, rootPEM, at string, input []byte) {
	t.Helper()
	dataFile := write(t, filepath.Join(fixture.work, "native-ers-input"), input)
	tokenFile := write(t, filepath.Join(fixture.work, "native-ers-timestamp.der"), token)
	command(t, fixture, true, nil, "openssl", "ts", flagVerify, "-token_in", flagIn, tokenFile, flagData, dataFile, "-CAfile", rootPEM, "-attime", at)

	changed := bytes.Clone(input)
	changed[0] ^= 1
	write(t, dataFile, changed)
	command(t, fixture, false, nil, "openssl", "ts", flagVerify, "-token_in", flagIn, tokenFile, flagData, dataFile, "-CAfile", rootPEM, "-attime", at)
}

func TestERSGroupBindings(t *testing.T) {
	f := nativeERSFixture(t)
	fixture, now, rootPEM := f.interopFixture, f.verify.Now, f.root

	at := strconv.FormatInt(now.Unix(), 10)
	objects := [][]byte{[]byte("third"), {0, 255, 1}, []byte("first")}
	xmlObjects := make([]ers.XMLObject, 0, len(objects))
	leaves := make([][]byte, 0, len(objects))
	for _, data := range objects {
		xmlObjects = append(xmlObjects, ers.XMLObject{Data: data})
		h := sha256.Sum256(data)
		leaves = append(leaves, h[:])
	}
	group := sortedERSInput(leaves)
	ctx := t.Context()
	xmlRecord, err := ers.IssueXML(ctx, xmlObjects, f.options(t, 1, crypto.SHA256))
	if err != nil {
		t.Fatal(err)
	}
	checkNativeXMLERSImprint(t, fixture, xmlRecord, 0, 0, rootPEM, at, group)
	renewed, err := ers.RenewXML(ctx, xmlRecord, xmlObjects, f.options(t, 2, crypto.SHA512))
	if err != nil {
		t.Fatal(err)
	}
	doc := xmlDoc(t, xmlRecord)
	seq := one(t, tree.Root(doc), ers.XMLNamespace, "ArchiveTimeStampSequence")
	history := sha512.Sum512(externalCanonical(t, fixture, doc, seq, c10))
	values := make([][]byte, 1, 1+len(objects))
	values[0] = history[:]
	for _, data := range objects {
		h := sha512.Sum512(data)
		values = append(values, h[:])
	}
	checkNativeXMLERSImprint(t, fixture, renewed, 1, 0, rootPEM, at, sortedERSInput(values))
	if _, err := ers.VerifyXML(ctx, renewed, xmlObjects[:2], f.verify); !errors.Is(err, ers.ErrBinding) {
		t.Fatalf("missing XML object: %v", err)
	}

	verify := f.verify
	for i, order := range []ers.DERHashRenewalOrder{ers.DERDataThenSequence, ers.DERSortedHashRenewal} {
		verify.DERHashRenewalOrder = order
		issuer := func(step int64) ers.TokenIssuer {
			serial := step + int64(i)*4 + 2
			return nativeXMLERSIssuer(t, f.credentials, f.policy, serial, now.Add(time.Duration(serial-11)*time.Second))
		}
		initial, err := ers.IssueDER(ctx, objects, crypto.SHA256, issuer(1), verify)
		if err != nil {
			t.Fatal(err)
		}
		_, token := lastERSStamp(t, initial)
		checkERSBinding(t, fixture, token, rootPEM, at, group)
		next, err := ers.RenewTimestampDER(ctx, initial, issuer(2), verify)
		if err != nil {
			t.Fatal(err)
		}
		sequence, nextToken := lastERSStamp(t, next)
		checkERSBinding(t, fixture, nextToken, rootPEM, at, token)
		stronger, err := ers.RenewHashTreeDER(ctx, next, objects, crypto.SHA512, issuer(3), verify)
		if err != nil {
			t.Fatal(err)
		}
		previous := sha512.Sum512(sequence)
		pairs := make([][]byte, 0, len(objects))
		for _, data := range objects {
			leaf := sha512.Sum512(data)
			pair := [][]byte{leaf[:], previous[:]}
			if order == ers.DERSortedHashRenewal {
				slices.SortFunc(pair, bytes.Compare)
			}
			digest := sha512.Sum512(bytes.Join(pair, nil))
			pairs = append(pairs, digest[:])
		}
		_, strongToken := lastERSStamp(t, stronger)
		checkERSBinding(t, fixture, strongToken, rootPEM, at, sortedERSInput(pairs))
		final, err := ers.RenewTimestampDERWithObjects(ctx, stronger, objects, issuer(4), verify)
		if err != nil {
			t.Fatal(err)
		}
		_, finalToken := lastERSStamp(t, final)
		checkERSBinding(t, fixture, finalToken, rootPEM, at, strongToken)
		if _, err := ers.VerifyDER(ctx, final, objects[:2], verify); !errors.Is(err, ers.ErrBinding) {
			t.Fatalf("missing DER object: %v", err)
		}
	}
}

func sortedERSInput(values [][]byte) []byte {
	slices.SortFunc(values, bytes.Compare)
	return bytes.Join(values, nil)
}

// Walk the wire independently of the ERS parser. The last component at
// each level is the sequence, newest chain, newest stamp and ContentInfo.
func lastERSStamp(t *testing.T, record []byte) ([]byte, []byte) {
	t.Helper()
	last := func(raw []byte) []byte {
		var fields []asn1.RawValue
		rest, err := asn1.Unmarshal(raw, &fields)
		if err != nil || len(rest) != 0 || len(fields) == 0 {
			t.Fatalf("invalid ERS sequence: %v", err)
		}
		return fields[len(fields)-1].FullBytes
	}
	sequence := last(record)
	return sequence, last(last(last(sequence)))
}
