package timestamp_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/pki"
	"github.com/skarm/xmlsec/timestamp"
)

func journal(t *testing.T) *os.Root {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

func TestSerialJournals(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX directory sync and modes")
	}
	a, b := journal(t), journal(t)
	if _, err := timestamp.ReserveSerialRange(t.Context(), a, a); err == nil {
		t.Fatal("same journal")
	}
	if _, err := timestamp.ReserveSerialRange(t.Context(), a, b); err != nil {
		t.Fatal(err)
	}
	const replicas = 5
	const count = 16
	var wg sync.WaitGroup
	numbers := make(chan uint64, replicas*count)
	for range replicas {
		wg.Go(func() {
			next, err := timestamp.ReserveSerialRange(t.Context(), a, b)
			if err != nil {
				t.Error(err)
				return
			}
			for range count {
				id, err := next(t.Context())
				if err != nil {
					t.Error(err)
					return
				}
				numbers <- id.Uint64()
				id.SetInt64(0)
			}
		})
	}
	wg.Wait()
	close(numbers)
	seen := map[uint64]bool{}
	for n := range numbers {
		if seen[n] || n>>32 < 2 {
			t.Fatal(n)
		}
		seen[n] = true
	}
	if len(seen) != replicas*count {
		t.Fatal(len(seen))
	}
	for _, pair := range [][2]*os.Root{{journal(t), b}, {a, journal(t)}} {
		next, err := timestamp.ReserveSerialRange(t.Context(), pair[0], pair[1])
		if err != nil {
			t.Fatal(err)
		}
		id, err := next(t.Context())
		if err != nil || seen[id.Uint64()] || id.Uint64()>>32 <= replicas+1 {
			t.Fatal(id, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := timestamp.ReserveSerialRange(ctx, a, b); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestEphemeralTSA(t *testing.T) {
	chain := testcert.New(t)
	c := testTSAConfig(chain)
	c.CertificateDER, c.Signer, c.DedicatedSigningKey = nil, nil, false
	var last []byte
	for i := range 2 {
		service, err := timestamp.NewEphemeralTSA(t.Context(), c, func(_ context.Context, spki []byte) ([]byte, error) {
			if bytes.Equal(last, spki) {
				t.Fatal("key reused")
			}
			last = bytes.Clone(spki)
			pub, err := x509.ParsePKIXPublicKey(spki)
			if err != nil {
				return nil, err
			}
			template := *chain.TSA
			template.SerialNumber = big.NewInt(100 + int64(i))
			template.ExtraExtensions = chain.TSA.Extensions
			chain.TSA = testcert.Issue(t, &template, chain.Root, pub, chain.RootKey)
			return chain.TSA.Raw, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		q, err := timestamp.CreateRequest(t.Context(), []byte("rotation"), timestamp.RequestOptions{})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := service.Respond(t.Context(), q.DER())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verifier(t, chain).VerifyResponse(t.Context(), raw, q, testcert.Now(), pki.Evidence{CRLs: [][]byte{testcert.CRL(t, chain)}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := timestamp.NewEphemeralTSA(t.Context(), c, func(context.Context, []byte) ([]byte, error) { return chain.TSA.Raw, nil }); err == nil {
		t.Fatal("accepted different key")
	}
}

func TestAuthorityClock(t *testing.T) {
	upstream := testcert.New(t)
	downstream := testcert.New(t)
	precision := time.Millisecond
	budget := 5 * time.Second
	q, err := timestamp.CreateRequest(t.Context(), []byte("clock"), timestamp.RequestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	upstreamConfig := testTSAConfig(upstream)
	upstreamConfig.Accuracy = &precision
	var saved []byte
	for _, mode := range []string{"valid", "replay", "lost sync", "missing accuracy", "excess uncertainty", "record failure", "wrong authority", "revoked", "offline"} {
		t.Run(mode, func(t *testing.T) {
			cfg := upstreamConfig
			switch mode {
			case "missing accuracy":
				cfg.Accuracy = nil
			case "excess uncertainty":
				d := budget + time.Microsecond
				cfg.Accuracy = &d
			case "lost sync":
				cfg.Clock = func(context.Context) (time.Time, error) { return testcert.Now().Add(-time.Minute), nil }
			}
			source, err := timestamp.NewTSA(cfg)
			if err != nil {
				t.Fatal(err)
			}
			c := testTSAConfig(downstream)
			c.Clock = nil
			c.Accuracy = &budget
			recorded := false
			c.AuthorityClock = &timestamp.AuthorityClock{
				Verifier: verifier(t, upstream), Now: testcert.Now, CertificateSHA256: sha256.Sum256(upstream.TSA.Raw),
				Evidence: func(context.Context) (pki.Evidence, error) {
					crl := testcert.CRL(t, upstream)
					if mode == "revoked" {
						crl = testcert.CRL(t, upstream, upstream.TSA)
					}
					return pki.Evidence{CRLs: [][]byte{crl}}, nil
				},
				Transport: timestamp.TransportFunc(func(ctx context.Context, data []byte) (io.ReadCloser, error) {
					if mode == "offline" {
						return nil, io.EOF
					}
					if mode == "replay" {
						return io.NopCloser(bytes.NewReader(saved)), nil
					}
					raw, err := source.Respond(ctx, data)
					if mode == "valid" {
						saved = bytes.Clone(raw)
					}
					return io.NopCloser(bytes.NewReader(raw)), err
				}),
				Record: func(_ context.Context, id *big.Int, req *timestamp.Request, result *timestamp.Result) error {
					if mode == "record failure" {
						return io.ErrClosedPipe
					}
					if id.Sign() <= 0 || req.Nonce().Cmp(result.Info().Nonce()) != 0 {
						t.Fatal("wrong audit binding")
					}
					id.SetInt64(0)
					recorded = true
					return nil
				},
			}
			if mode == "wrong authority" {
				c.AuthorityClock.CertificateSHA256 = sha256.Sum256(downstream.TSA.Raw)
				if self, err := timestamp.NewTSA(c); !errors.Is(err, timestamp.ErrPolicy) || self != nil {
					t.Fatal("self-referential clock", err)
				}
				c.AuthorityClock.CertificateSHA256 = sha256.Sum256(upstream.Root.Raw)
			}
			service, err := timestamp.NewTSA(c)
			if err != nil {
				t.Fatal(err)
			}
			c.AuthorityClock.Transport = nil
			raw, err := service.Respond(t.Context(), q.DER())
			if err != nil {
				t.Fatal(err)
			}
			if mode != "valid" {
				checkTSARejection(t, raw, 14)
				if recorded {
					t.Fatal("recorded unusable sample")
				}
				return
			}
			result, err := verifier(t, downstream).VerifyResponse(t.Context(), raw, q, testcert.Now(), pki.Evidence{CRLs: [][]byte{testcert.CRL(t, downstream)}})
			if err != nil || !recorded || !result.Info().GenTime().Equal(testcert.Now()) {
				t.Fatal(err)
			}
			if d, ok := result.Info().Accuracy(); !ok || d != budget {
				t.Fatal(d)
			}
		})
	}
}

// A process that exits immediately after reservation must consume its range.
func TestSerialProcessExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX directory sync and modes")
	}
	const helper = "XMLSEC_TEST_RESERVE_AND_EXIT"
	if os.Getenv(helper) == "1" {
		a, err := os.OpenRoot(os.Getenv("XMLSEC_TEST_PRIMARY"))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.OpenRoot(os.Getenv("XMLSEC_TEST_WITNESS"))
		if err != nil {
			t.Fatal(err)
		}
		next, err := timestamp.ReserveSerialRange(t.Context(), a, b)
		if err != nil {
			t.Fatal(err)
		}
		id, err := next(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stdout.WriteString(id.String()); err != nil {
			t.Fatal(err)
		}
		os.Exit(37)
	}

	a, b := journal(t), journal(t)
	// Model an interrupted reservation after only the first create.
	if err := a.WriteFile("tsa-range-1", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	const replicas = 3
	ids := make(chan string, replicas)
	var wg sync.WaitGroup
	for range replicas {
		wg.Go(func() {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSerialProcessExit$")
			cmd.Env = append(os.Environ(), helper+"=1", "XMLSEC_TEST_PRIMARY="+a.Name(), "XMLSEC_TEST_WITNESS="+b.Name())
			out, err := cmd.Output()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 37 {
				t.Errorf("%v %s", err, out)
				return
			}
			ids <- string(out)
		})
	}
	wg.Wait()
	close(ids)
	seen := map[string]bool{}
	for id := range ids {
		seen[id] = true
	}
	for epoch := int64(2); epoch < 2+replicas; epoch++ {
		if !seen[big.NewInt(epoch<<32).String()] {
			t.Fatalf("missing range %d among %v", epoch, seen)
		}
	}
	next, err := timestamp.ReserveSerialRange(t.Context(), a, b)
	if err != nil {
		t.Fatal(err)
	}
	id, err := next(t.Context())
	if err != nil || id.Uint64() != (2+replicas)<<32 {
		t.Fatal(id, err)
	}
}

func TestReconcileSerialJournals(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX directory sync and modes")
	}
	ctx := t.Context()
	a, b := journal(t), journal(t)
	for _, pair := range [][2]*os.Root{{nil, b}, {a, a}, {a, b}} {
		if err := timestamp.ReconcileSerialJournals(ctx, pair[0], pair[1]); !errors.Is(err, timestamp.ErrPolicy) {
			t.Fatal("invalid recovery", err)
		}
	}
	claim := func(primary, witness *os.Root, epoch uint64) {
		t.Helper()
		next, err := timestamp.ReserveSerialRange(ctx, primary, witness)
		if err != nil {
			t.Fatal(err)
		}
		id, err := next(ctx)
		if err != nil || id.Uint64() != epoch<<32 {
			t.Fatalf("want epoch %d, got %v (%v)", epoch, id, err)
		}
	}
	claim(a, b, 1)
	// Primary is lost. The replacement contains a partial reservation.
	a = journal(t)
	if err := a.WriteFile("tsa-range-2", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if err := timestamp.ReconcileSerialJournals(stopped, a, b); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for range 2 {
		if err := timestamp.ReconcileSerialJournals(ctx, a, b); err != nil {
			t.Fatal(err)
		}
	}
	for _, root := range []*os.Root{a, b} {
		for _, name := range []string{"tsa-range-1", "tsa-range-2"} {
			if _, err := root.Stat(name); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Lose the original witness, then the rebuilt primary.
	b = journal(t)
	if err := timestamp.ReconcileSerialJournals(ctx, a, b); err != nil {
		t.Fatal(err)
	}
	claim(a, b, 3)
	a = journal(t)
	if err := timestamp.ReconcileSerialJournals(ctx, a, b); err != nil {
		t.Fatal(err)
	}
	claim(a, b, 4)
}

func TestSerialJournalRejectsInvalidMarkers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX directory sync and modes")
	}
	for _, name := range []string{"tsa-range-1", "tsa-range-0", "tsa-range-01", "tsa-range-18446744073709551616", "unrelated", "tsa-range-3"} {
		a, b := journal(t), journal(t)
		var err error
		switch name {
		case "tsa-range-1":
			err = a.WriteFile(name, []byte("unexpected"), 0o600)
		case "tsa-range-3":
			err = a.Symlink("missing", name)
		default:
			err = a.WriteFile(name, nil, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := timestamp.ReconcileSerialJournals(t.Context(), a, b); !errors.Is(err, timestamp.ErrPolicy) {
			t.Errorf("accepted %q: %v", name, err)
		}
		if _, err := b.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("copied invalid marker", err)
		}
	}
}
