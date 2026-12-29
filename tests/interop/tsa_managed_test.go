//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

func managedJournal(t *testing.T) *os.Root {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

func verifyManagedReply(t *testing.T, f *interopFixture, root, flag, input string, raw []byte, granted bool) []byte {
	t.Helper()
	reply := write(t, filepath.Join(t.TempDir(), "response.tsr"), raw)
	text, _ := command(t, f, true, nil, "openssl", "ts", "-reply", "-in", reply, "-text")
	out, stderr := command(t, f, granted, nil, "openssl", "ts", "-verify", flag, input, "-in", reply, "-CAfile", root, "-attime", strconv.FormatInt(testcert.Now().Unix(), 10))
	if granted {
		if !bytes.Contains(out, []byte("Verification: OK")) {
			t.Fatalf("OpenSSL verification: %s %s", out, stderr)
		}
	} else if !bytes.Contains(text, []byte("Status: Rejected.")) || !bytes.Contains(bytes.ToLower(text), []byte("time source is not available")) {
		t.Fatalf("unexpected refusal: %s", text)
	}
	return text
}

func managedTimeSource(t *testing.T, clock testcert.Chain, policy asn1.ObjectIdentifier) (*timestamp.TSA, *timestamp.Verifier) {
	t.Helper()
	precision := time.Millisecond
	var sequence int64
	upstream, err := timestamp.NewTSA(timestamp.TSAConfig{
		Signer: clock.TSAKey, CertificateDER: clock.TSA.Raw, DedicatedSigningKey: true, DefaultPolicy: policy, Accuracy: &precision,
		Clock:      func(context.Context) (time.Time, error) { return testcert.Now(), nil },
		NextSerial: func(context.Context) (*big.Int, error) { sequence++; return big.NewInt(sequence), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := timestamp.NewVerifier(timestamp.Config{
		PKI:             pki.Config{Roots: [][]byte{clock.Root.Raw}, Revocation: pki.RequireCRL},
		AllowedPolicies: []asn1.ObjectIdentifier{policy}, Certificates: [][]byte{clock.TSA.Raw},
	})
	if err != nil {
		t.Fatal(err)
	}
	return upstream, verifier
}

// OpenSSL creates the client query, verifies the two issuers under separate
// roots, and recomputes the upstream imprint from the request and local serial.
func newRangeStore(t *testing.T, id [32]byte) timestamp.AnchoredSerialStore {
	t.Helper()
	local := timestamp.LocalSerialStore{Root: managedJournal(t)}
	if err := local.Initialize(t.Context(), nil, nil); err != nil {
		t.Fatal(err)
	}
	s := timestamp.AnchoredSerialStore{Root: local.Root, Anchor: managedJournal(t), ID: id}
	if err := s.Bind(t.Context()); err != nil {
		t.Fatal(err)
	}
	return s
}

func managedRemote(t *testing.T, registry timestamp.AnchoredSerialStore, id [32]byte, remote bool) timestamp.SerialRangeClient {
	t.Helper()
	var authority *timestamp.SerialRangeAuthority
	var err error
	if remote {
		dial, pin := testcert.MutualTLS(t, func(conn *tls.Conn, client [32]byte) {
			if err := registry.ServeGeneration(t.Context(), conn, id, client, 5*time.Second); err != nil {
				t.Error(err)
			}
		})
		c := timestamp.GenerationClient{RegistryID: registry.ID, Dial: dial, ServerCertificateSHA256: pin, Timeout: 5 * time.Second}
		authority, err = c.Start(t.Context(), newRangeStore(t, id))
	} else {
		authority, err = timestamp.NewSerialRangeAuthority(t.Context(), registry, newRangeStore(t, id))
	}
	if err != nil {
		t.Fatal(err)
	}
	dial, pin := testcert.MutualTLS(t, func(conn *tls.Conn, client [32]byte) {
		if err := authority.Serve(t.Context(), conn, client, 5*time.Second); err != nil {
			t.Error(err)
		}
	})
	return timestamp.SerialRangeClient{ID: id, Generation: authority.Generation(), ServerCertificateSHA256: pin, Dial: dial, Timeout: 5 * time.Second}
}

func TestManagedTSAOpenSSL(t *testing.T) {
	selected(t, "portable")
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX directory sync and modes")
	}
	f := newInteropFixture(t)
	primary, witness := managedJournal(t), managedJournal(t)
	issuer, clock := testcert.New(t), testcert.New(t)
	ca := func(name string, chain testcert.Chain) string {
		return write(t, filepath.Join(f.work, name), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Root.Raw}))
	}
	root, clockRoot := ca("issuer.pem", issuer), ca("clock.pem", clock)
	policy := asn1.ObjectIdentifier{1, 2, 3, 4, 17}
	payload := write(t, filepath.Join(f.work, "data"), []byte("managed timestamp"))
	query := filepath.Join(f.work, "client.tsq")
	command(t, f, true, nil, "openssl", "ts", "-query", "-data", payload, "-sha256", "-cert", "-tspolicy", policy.String(), "-out", query)
	request := read(t, query)
	upstream, verifier := managedTimeSource(t, clock, policy)
	budget := 5 * time.Second
	var previousKey, sample []byte
	steps := []string{"initial", "replayed sample", "fresh key after restart"}
	var store timestamp.LocalSerialStore
	var anchored, registry timestamp.AnchoredSerialStore
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		store.Root = managedJournal(t)
		steps = append(steps, "migration", "mirror recovery", "anchor", "volume replacement", "remote range", "authority replacement", "remote registry")
		registry = newRangeStore(t, sha256.Sum256(clock.Root.Raw))
	}
	for index, name := range steps {
		t.Log(name)
		var next func(context.Context) (*big.Int, error)
		var err error
		want := big.NewInt(int64(index+1) << 32)
		switch name {
		case "remote range", "authority replacement", "remote registry":
			client := managedRemote(t, registry, anchored.ID, name == "remote registry")
			next, err = client.Reserve(t.Context())
			generation := int64(1)
			switch name {
			case "authority replacement":
				generation = 2
			case "remote registry":
				generation = 3
			}
			want = new(big.Int).Add(new(big.Int).Lsh(big.NewInt(generation), 96), big.NewInt(1<<32))
		case "anchor":
			anchored = timestamp.AnchoredSerialStore{Root: store.Root, Anchor: managedJournal(t), ID: sha256.Sum256(issuer.Root.Raw)}
			if err := anchored.Bind(t.Context()); err != nil {
				t.Fatal(err)
			}
			next, err = anchored.Reserve(t.Context())
		case "volume replacement":
			anchored.Root = managedJournal(t)
			if err := anchored.Reconcile(t.Context()); err != nil {
				t.Fatal(err)
			}
			next, err = anchored.Reserve(t.Context())
		case "migration":
			if err := store.Initialize(t.Context(), primary, witness); err != nil {
				t.Fatal(err)
			}
			next, err = store.Reserve(t.Context())
		case "mirror recovery":
			for _, dir := range []string{"primary", "witness"} {
				if err := store.Root.Rename(dir, dir+"-offline"); err != nil {
					t.Fatal(err)
				}
			}
			next, err = store.Reserve(t.Context())
		default:
			next, err = timestamp.ReserveSerialRange(t.Context(), primary, witness)
		}
		if err != nil {
			t.Fatal(err)
		}
		replay := name == "replayed sample"
		var record *big.Int
		authority := &timestamp.AuthorityClock{
			Verifier: verifier, CertificateSHA256: sha256.Sum256(clock.TSA.Raw),
			Now: func() time.Time { return testcert.Now().Add(time.Second) },
			Evidence: func(context.Context) (pki.Evidence, error) {
				return pki.Evidence{CRLs: [][]byte{testcert.CRL(t, clock)}}, nil
			},
			Transport: timestamp.TransportFunc(func(ctx context.Context, data []byte) (io.ReadCloser, error) {
				if !replay {
					response, e := upstream.Respond(ctx, data)
					if e != nil {
						return nil, e
					}
					sample = bytes.Clone(response)
				}
				return io.NopCloser(bytes.NewReader(sample)), nil
			}),
			Record: func(_ context.Context, id *big.Int, q *timestamp.Request, r *timestamp.Result) error {
				if record != nil || q.Nonce().Cmp(r.Info().Nonce()) != 0 {
					t.Fatal("unexpected clock record")
				}
				record = new(big.Int).Set(id)
				return nil
			},
		}
		cfg := timestamp.TSAConfig{NextSerial: next, AuthorityClock: authority, DefaultPolicy: policy, Accuracy: &budget}
		service, err := timestamp.NewEphemeralTSA(t.Context(), cfg, func(_ context.Context, spki []byte) ([]byte, error) {
			if bytes.Equal(previousKey, spki) {
				t.Fatal("reused key")
			}
			previousKey = bytes.Clone(spki)
			public, e := x509.ParsePKIXPublicKey(spki)
			if e != nil {
				return nil, e
			}
			leaf := *issuer.TSA
			leaf.SerialNumber = big.NewInt(100 + int64(index))
			leaf.ExtraExtensions = issuer.TSA.Extensions
			return testcert.Issue(t, &leaf, issuer.Root, public, issuer.RootKey).Raw, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := service.Respond(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		text := verifyManagedReply(t, f, root, "-queryfile", query, raw, !replay)
		if replay {
			if record != nil {
				t.Fatal("recorded replay")
			}
			continue
		}
		if record == nil || record.Cmp(want) != 0 || !bytes.Contains(text, []byte("Serial number: 0x"+hex.EncodeToString(want.Bytes()))) || !bytes.Contains(text, []byte("Time stamp: "+testcert.Now().Format("Jan _2 15:04:05 2006 GMT"))) {
			t.Fatalf("record=%v, expected=%v: %s", record, want, text)
		}
		digest := sha256.Sum256(request)
		challenge := append([]byte("RFC3161 issuer clock/v1\x00"), digest[:]...)
		data := write(t, filepath.Join(t.TempDir(), "challenge"), append(challenge, record.Bytes()...))
		verifyManagedReply(t, f, clockRoot, "-data", data, sample, true)
	}
}
