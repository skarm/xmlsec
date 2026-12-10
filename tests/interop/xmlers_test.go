//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha512"
	"encoding/asn1"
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

func TestXMLERSNativeRenewals(t *testing.T) {
	selected(t, "portable")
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
	options := func(serial int64, algorithm crypto.Hash) ers.XMLIssueOptions {
		at := now.Add(-time.Minute + time.Duration(serial)*10*time.Second)

		return ers.XMLIssueOptions{Hash: algorithm, Verification: verify, TimestampEvidence: verify.Evidence, Issuer: nativeXMLERSIssuer(t, credentials, policy, serial, at)}
	}

	object := xmlDoc(t, []byte(`<n:wrapper xmlns:n="urn:native" xmlns:a="urn:a" xml:lang="en"><a:entry code="7">archive</a:entry></n:wrapper>`))
	selected := object.Root().Children()[0]
	_, selectedTree := tree.Unwrap(selected)
	objects := []ers.XMLObject{{Element: selected}}

	initial, err := ers.IssueXML(t.Context(), objects, options(1, crypto.SHA256))
	if err != nil {
		t.Fatal(err)
	}

	at := strconv.FormatInt(now.Unix(), 10)
	canonical := externalCanonical(t, fixture, object, selectedTree, c10)
	checkNativeXMLERSImprint(t, fixture, initial, 0, 0, rootPEM, at, canonical)

	renewed, err := ers.RenewXML(t.Context(), initial, objects, options(2, crypto.SHA256))
	if err != nil {
		t.Fatal(err)
	}

	initialDocument := xmlDoc(t, initial)
	stampInput := one(t, tree.Root(initialDocument), ers.XMLNamespace, "TimeStamp")
	canonicalTimeStamp := externalCanonical(t, fixture, initialDocument, stampInput, c10)
	checkNativeXMLERSImprint(t, fixture, renewed, 0, 1, rootPEM, at, canonicalTimeStamp)

	stronger, err := ers.RenewXML(t.Context(), renewed, objects, options(3, crypto.SHA384))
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
	sequence := doc.Root().Children()[0]
	selected := sequence.Children()[chain].Children()[2+stamp]
	_, node := tree.Unwrap(selected)
	token := one(t, node, ers.XMLNamespace, "TimeStampToken")
	dataFile := write(t, filepath.Join(fixture.work, "native-xmlers-input"), input)
	tokenFile := write(t, filepath.Join(fixture.work, "native-xmlers-timestamp.der"), decode64(t, text(token)))
	command(t, fixture, true, nil, "openssl", "ts", flagVerify, "-token_in", flagIn, tokenFile, flagData, dataFile, "-CAfile", rootPEM, "-attime", at)
}
