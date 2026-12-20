//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	wirebinary "encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/der"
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
		Clock: func(context.Context) (time.Time, error) { return at.In(time.FixedZone("source", -7*3600)), nil },
		NextSerial: func(context.Context) (*big.Int, error) {
			return new(big.Int).SetBit(big.NewInt(serial.Add(1)), 159, 1), nil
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
			next := serial.Load() + 1
			queryFile, replyFile := filepath.Join(t.TempDir(), "query.tsq"), filepath.Join(t.TempDir(), "response.tsr")
			query := []string{"ts", "-query", "-data", payload, "-sha384", "-tspolicy", policy.String(), "-out", queryFile}
			verify := []string{"ts", "-verify", "-queryfile", queryFile, "-in", replyFile, "-CAfile", root, "-attime", strconv.FormatInt(at.Unix(), 10)}
			if name == "certificates requested" {
				query = append(query, "-cert")
			} else {
				verify = append(verify, "-untrusted", signer)
			}

			command(t, fixture, true, nil, "openssl", query...)
			request := read(t, queryFile)
			checkTimeTransport(t, timestamp.Query, request)
			reply := submitTimestampHTTP(t, server, request)
			checkTimeTransport(t, timestamp.Reply, reply)
			parsed, err := timestamp.ParseResponse(t.Context(), reply)
			if err != nil {
				t.Fatal(err)
			}
			info, err := timestamp.InspectToken(t.Context(), parsed.TokenDER())
			wantSerial := new(big.Int).SetBit(big.NewInt(next), 159, 1)
			if err != nil || info.SerialNumber().Cmp(wantSerial) != 0 || !info.GenTime().Equal(at) {
				t.Fatal("unexpected issuance time or serial", err)
			}
			write(t, replyFile, reply)
			text, _ := command(t, fixture, true, nil, "openssl", "ts", "-reply", "-in", replyFile, "-text")
			wantTime := at.Format("Jan _2 15:04:05 2006 GMT")
			lines := strings.Split(strings.ReplaceAll(string(text), "\r\n", "\n"), "\n")
			if !slices.Contains(lines, "Time stamp: "+wantTime) || !slices.Contains(lines, "Serial number: 0x"+wantSerial.Text(16)) {
				t.Fatalf("unexpected OpenSSL timestamp fields: %s", text)
			}
			out, stderr := command(t, fixture, true, nil, "openssl", verify...)
			if !bytes.Contains(out, []byte("Verification: OK")) {
				t.Fatalf("OpenSSL did not verify TSA token: %s %s", out, stderr)
			}
		})
	}

	t.Run("unaccepted extension", func(t *testing.T) {
		before := serial.Load()
		file := filepath.Join(t.TempDir(), "query.tsq")
		command(t, fixture, true, nil, "openssl", "ts", "-query", "-data", payload, "-sha256", "-out", file)
		q := read(t, file)
		v, e := der.Read(q, len(q))
		if e != nil {
			t.Fatal(e)
		}
		ext := der.Seq(der.OID(asn1.ObjectIdentifier{1, 2, 3, 4, 91}), der.Octets([]byte{5, 0}))
		reply := submitTimestampHTTP(t, server, der.Seq(v.Bytes, der.Ctx(0, ext)))
		path := write(t, filepath.Join(t.TempDir(), "rejected.tsr"), reply)
		out, _ := command(t, fixture, true, nil, "openssl", "ts", "-reply", "-in", path, "-text")
		if serial.Load() != before || !bytes.Contains(out, []byte("Rejected")) || !bytes.Contains(bytes.ToLower(out), []byte("extension")) {
			t.Fatal(string(out))
		}
	})
	t.Run("badAlg reply", func(t *testing.T) {
		before := serial.Load()
		queryFile, replyFile := filepath.Join(t.TempDir(), "query.tsq"), filepath.Join(t.TempDir(), "response.tsr")
		command(t, fixture, true, nil, "openssl", "ts", "-query", "-data", payload, "-sha1", "-out", queryFile)
		write(t, replyFile, submitTimestampHTTP(t, server, read(t, queryFile)))
		out, stderr := command(t, fixture, true, nil, "openssl", "ts", "-reply", "-in", replyFile, "-text")
		if !bytes.Contains(out, []byte("Status: Rejected.")) || !bytes.Contains(out, []byte("unrecognized or unsupported algorithm identifier")) {
			t.Fatalf("OpenSSL did not recognize rejected badAlg response: %s %s", out, stderr)
		}
		if serial.Load() != before {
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

func checkTimeTransport(t *testing.T, k timestamp.MessageKind, raw []byte) {
	t.Helper()
	mime, err := timestamp.EncodeMailMessage(t.Context(), k, raw)
	if err != nil {
		t.Fatal(err)
	}
	part, err := mail.ReadMessage(bytes.NewReader(mime))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, part.Body))
	if err != nil || !bytes.Equal(body, raw) {
		t.Fatal(err)
	}
	typ, flag := "application/timestamp-query", byte(0)
	if k == timestamp.Reply {
		typ, flag = "application/timestamp-reply", 5
	}
	input := []byte("Content-Type: " + typ + "\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(raw))
	der, err := timestamp.DecodeMailMessage(t.Context(), k, input)
	if err != nil || !bytes.Equal(der, raw) {
		t.Fatal(err)
	}
	frame := wirebinary.BigEndian.AppendUint32(nil, uint32(len(raw)+1))
	frame = append(frame, flag)
	frame = append(frame, raw...)
	parsed, err := timestamp.ReadSocketFrame(t.Context(), bytes.NewReader(frame))
	if err != nil || !bytes.Equal(parsed.Data, raw) {
		t.Fatal(err)
	}
	next, err := parsed.NextPoll(t.Context(), timestamp.SocketFrame{Flag: timestamp.SocketPollReply, Reference: 0x01020304, RetryAfter: 1})
	if k == timestamp.Reply {
		if err == nil {
			t.Fatal("reply starts new transaction")
		}
		return
	}
	if err != nil || next == nil {
		t.Fatal(err)
	}
	encoded, err := next.Encode(t.Context())
	if err != nil || !bytes.Equal(encoded, []byte{0, 0, 0, 5, 2, 1, 2, 3, 4}) {
		t.Fatal(err)
	}
}

func TestTimestampFailureOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	// Rejection with systemFailure bit 25. ASN.1 BIT STRING has six unused bits.
	raw := []byte{0x30, 12, 0x30, 10, 2, 1, 2, 3, 5, 6, 0, 0, 0, 0x40}
	file := write(t, filepath.Join(t.TempDir(), "system.tsr"), raw)
	out, _ := command(t, fixture, true, nil, "openssl", "ts", "-reply", "-in", file, "-text")
	if !bytes.Contains(out, []byte("Rejected")) || !bytes.Contains(bytes.ToLower(out), []byte("system failure")) {
		t.Fatal(string(out))
	}
	r, err := timestamp.ParseResponse(t.Context(), raw)
	detail := &timestamp.ResponseError{}
	ok := errors.As(err, &detail)
	if !ok || r.Status() != 2 || len(detail.FailureBits) != 1 || detail.FailureBits[0] != 25 {
		t.Fatal(err)
	}
}

func TestTSAOperationalRejectionsOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	chain := testcert.New(t)
	req, err := timestamp.CreateRequest(t.Context(), []byte("timestamp failure"), timestamp.RequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	backend := errors.New("private operational detail")
	for _, tc := range []struct{ name, reason string }{
		{"clock", "time source is not available"},
		{"allocator", "system failure"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := timestamp.TSAConfig{
				Signer: chain.TSAKey, CertificateDER: chain.TSA.Raw, DedicatedSigningKey: true, DefaultPolicy: asn1.ObjectIdentifier{1, 2, 3, 4, 17},
				Clock:      func(context.Context) (time.Time, error) { return testcert.Now(), nil },
				NextSerial: func(context.Context) (*big.Int, error) { return big.NewInt(1), nil },
			}
			if tc.name == "clock" {
				config.Clock = func(context.Context) (time.Time, error) { return testcert.Now(), backend }
			} else {
				config.NextSerial = func(context.Context) (*big.Int, error) { return big.NewInt(1), backend }
			}
			service, err := timestamp.NewTSA(config)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := service.Respond(t.Context(), req.DER())
			if err != nil || bytes.Contains(raw, []byte(backend.Error())) {
				t.Fatal("unexpected service response", err)
			}
			file := write(t, filepath.Join(t.TempDir(), "rejection.tsr"), raw)
			out, _ := command(t, fixture, true, nil, "openssl", "ts", "-reply", "-in", file, "-text")
			if !bytes.Contains(out, []byte("Status: Rejected.")) || !bytes.Contains(bytes.ToLower(out), []byte(tc.reason)) {
				t.Fatal(string(out))
			}
		})
	}
}

func TestTSASigningPurposeOpenSSL(t *testing.T) {
	selected(t, "portable")
	fixture := newInteropFixture(t)
	root, chain := timeStampHTTPCredentials(t, fixture, time.Now().UTC())
	purpose := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}
	for _, tc := range []struct {
		name            string
		critical, valid bool
		usages          []asn1.ObjectIdentifier
	}{
		{"timestamp only", true, true, []asn1.ObjectIdentifier{purpose}},
		{"noncritical", false, false, []asn1.ObjectIdentifier{purpose}},
		{"mixed", true, false, []asn1.ObjectIdentifier{purpose, {1, 3, 6, 1, 5, 5, 7, 3, 3}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value, err := asn1.Marshal(tc.usages)
			if err != nil {
				t.Fatal(err)
			}
			template := *chain.TSA
			template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: tc.critical, Value: value}}
			cert := testcert.Issue(t, &template, chain.Root, chain.TSAKey.Public(), chain.RootKey)
			file := write(t, filepath.Join(t.TempDir(), "tsa.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
			out, stderr := command(t, fixture, tc.valid, nil, "openssl", "verify", "-purpose", "timestampsign", "-CAfile", root, file)
			if !tc.valid && !bytes.Contains(bytes.ToLower(append(out, stderr...)), []byte("certificate purpose")) {
				t.Fatalf("unexpected verification failure %s %s", out, stderr)
			}
			_, err = timestamp.NewTSA(timestamp.TSAConfig{
				Signer: chain.TSAKey, CertificateDER: cert.Raw, DedicatedSigningKey: true, DefaultPolicy: asn1.ObjectIdentifier{1, 2, 3, 4, 17},
				Clock:      func(context.Context) (time.Time, error) { return time.Now(), nil },
				NextSerial: func(context.Context) (*big.Int, error) { return big.NewInt(1), nil },
			})
			if (tc.valid && err != nil) || (!tc.valid && !errors.Is(err, timestamp.ErrTrust)) {
				t.Fatal("unexpected TSA signing purpose decision", err)
			}
		})
	}
}
