//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/timestamp"
)

func TestTimestampHTTPOpenSSL(t *testing.T) {
	selected(t, "portable")

	fixture := newInteropFixture(t)
	at := time.Now().UTC().Truncate(time.Second)
	policy := asn1.ObjectIdentifier{1, 2, 3, 4, 17}
	root, tsa := timeStampHTTPCredentials(t, fixture, at)
	var serial atomic.Int64
	handler, err := timestamp.NewTSA(timestamp.TSAConfig{
		Signer: tsa.TSAKey, CertificateDER: tsa.TSA.Raw, DedicatedSigningKey: true, DefaultPolicy: policy,
		Clock: func(context.Context) (time.Time, error) { return at, nil },
		NextSerial: func(context.Context) (*big.Int, error) {
			return big.NewInt(serial.Add(1)), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	server := httptest.NewServer(handler)
	defer server.Close()
	signer := write(t, filepath.Join(fixture.work, "tsa.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tsa.TSA.Raw}))
	payload := write(t, filepath.Join(fixture.work, "tsa-data.txt"), []byte("portable RFC 3161 and RFC 5816 HTTP exchange"))

	for _, name := range []string{"certificates requested", "certificates omitted"} {
		t.Run(name, func(t *testing.T) {
			queryFile, replyFile := filepath.Join(t.TempDir(), "query.tsq"), filepath.Join(t.TempDir(), "response.tsr")
			query := []string{"ts", "-query", "-data", payload, "-sha384", "-tspolicy", policy.String(), "-out", queryFile}
			verify := []string{"ts", "-verify", "-queryfile", queryFile, "-in", replyFile, "-CAfile", root, "-attime", strconv.FormatInt(at.Unix(), 10)}
			if name == "certificates requested" {
				query = append(query, "-cert")
			} else {
				verify = append(verify, "-untrusted", signer)
			}

			command(t, fixture, true, nil, "openssl", query...)
			reply := submitTimestampHTTP(t, server, read(t, queryFile))
			write(t, replyFile, reply)
			out, stderr := command(t, fixture, true, nil, "openssl", verify...)
			if !bytes.Contains(out, []byte("Verification: OK")) {
				t.Fatalf("OpenSSL did not verify TSA token: %s %s", out, stderr)
			}
		})
	}

	t.Run("badAlg reply", func(t *testing.T) {
		queryFile, replyFile := filepath.Join(t.TempDir(), "query.tsq"), filepath.Join(t.TempDir(), "response.tsr")
		command(t, fixture, true, nil, "openssl", "ts", "-query", "-data", payload, "-sha1", "-out", queryFile)
		write(t, replyFile, submitTimestampHTTP(t, server, read(t, queryFile)))
		out, stderr := command(t, fixture, true, nil, "openssl", "ts", "-reply", "-in", replyFile, "-text")
		if !bytes.Contains(out, []byte("Status: Rejected.")) || !bytes.Contains(out, []byte("unrecognized or unsupported algorithm identifier")) {
			t.Fatalf("OpenSSL did not recognize rejected badAlg response: %s %s", out, stderr)
		}
		if serial.Load() != 2 {
			t.Fatal("negative request consumed a serial")
		}
	})
}

func timeStampHTTPCredentials(t *testing.T, fixture *interopFixture, at time.Time) (string, testcert.Chain) {
	t.Helper()

	chain := testcert.New(t)
	rootTemplate := *chain.Root
	rootTemplate.NotBefore, rootTemplate.NotAfter = at.Add(-time.Hour), at.Add(24*time.Hour)
	chain.Root = testcert.Issue(t, &rootTemplate, &rootTemplate, chain.RootKey.Public(), chain.RootKey)
	tsaTemplate := *chain.TSA
	tsaTemplate.NotBefore, tsaTemplate.NotAfter = at.Add(-time.Hour), at.Add(time.Hour)

	for _, extension := range chain.TSA.Extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 37}) {
			tsaTemplate.ExtraExtensions = append(tsaTemplate.ExtraExtensions, extension)
		}
	}

	chain.TSA = testcert.Issue(t, &tsaTemplate, chain.Root, chain.TSAKey.Public(), chain.RootKey)
	root := write(t, filepath.Join(fixture.work, "tsa-issuer.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Root.Raw}))

	return root, chain
}

func submitTimestampHTTP(t *testing.T, server *httptest.Server, query []byte) []byte {
	t.Helper()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, bytes.NewReader(query))
	if err != nil {
		t.Fatal(err)
	}

	request.Header.Set("Content-Type", "application/timestamp-query")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}

	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/timestamp-reply" ||
		response.Header.Get("Cache-Control") != "no-store" || readErr != nil || closeErr != nil {
		t.Fatalf("unexpected TSA HTTP reply: %d %v %v %v", response.StatusCode, response.Header, readErr, closeErr)
	}

	return body
}
