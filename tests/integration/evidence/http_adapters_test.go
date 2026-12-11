package evidence_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skarm/xmlsec/evidence"
	"github.com/skarm/xmlsec/evidence/collect"
	"github.com/skarm/xmlsec/resource"
)

func TestHTTPAdaptersRejectTypedNilTransport(t *testing.T) {
	var transport *http.Transport
	client := &http.Client{Transport: transport}
	if adapter, err := resource.NewHTTPResolver(resource.HTTPConfig{Client: client, AllowedOrigins: []string{"https://evidence.test"}}); adapter != nil || !errors.Is(err, resource.ErrInput) {
		t.Fatal(adapter, err)
	}
	if collector, err := collect.NewHTTP(collect.Config{Client: client, AllowedURIs: []string{"https://evidence.test/first"}}); collector != nil || !errors.Is(err, evidence.ErrInput) {
		t.Fatal(collector, err)
	}
	client.Transport = nil
	if adapter, err := resource.NewHTTPResolver(resource.HTTPConfig{Client: client, AllowedOrigins: []string{"https://evidence.test"}}); adapter == nil || err != nil {
		t.Fatal("ordinary nil transport lost standard-client semantics", err)
	}
	if collector, err := collect.NewHTTP(collect.Config{Client: client, AllowedURIs: []string{"https://evidence.test/first"}}); collector == nil || err != nil {
		t.Fatal("ordinary nil transport lost standard-client semantics", err)
	}
}

// A legacy transport may use CancelRequest instead of Request.Context or Cancel.
// net/http still supports its timeout contract; adapters must preserve it.
type legacyTimeoutTransport struct {
	canceled chan struct{}
	release  chan struct{}
	once     sync.Once
}

func (t *legacyTimeoutTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	select {
	case <-t.canceled:
		return nil, errors.New("transport canceled")
	case <-t.release:
		return nil, errors.New("test released stuck transport")
	}
}

func (t *legacyTimeoutTransport) CancelRequest(*http.Request) {
	t.once.Do(func() { close(t.canceled) })
}

func TestHTTPAdaptersPreserveClientTimeout(t *testing.T) {
	const uri = "https://resource.test/status"
	for _, mode := range []string{"client", "resolver", "collector"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				transport := &legacyTimeoutTransport{canceled: make(chan struct{}), release: make(chan struct{})}
				defer close(transport.release)
				client := &http.Client{Transport: transport, Timeout: time.Second}
				var run func(context.Context) error
				switch mode {
				case "client":
					run = func(ctx context.Context) error {
						req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
						if err != nil {
							return err
						}
						response, err := client.Do(req)
						if response != nil {
							return errors.Join(err, response.Body.Close())
						}
						return err
					}
				case "resolver":
					resolver, err := resource.NewHTTPResolver(resource.HTTPConfig{Client: client, AllowedOrigins: []string{"https://resource.test"}})
					if err != nil {
						t.Fatal(err)
					}
					run = func(ctx context.Context) error {
						body, err := resolver.Resolve(ctx, uri)
						if body != nil {
							return errors.Join(err, body.Close())
						}
						return err
					}
				case "collector":
					collector, err := collect.NewHTTP(collect.Config{Client: client, AllowedURIs: []string{uri}})
					if err != nil {
						t.Fatal(err)
					}
					run = func(ctx context.Context) error {
						_, err := collector.Collect(ctx, []collect.Request{{Kind: evidence.CRL, URI: uri}})
						return err
					}
				}
				done := make(chan error, 1)
				go func() { done <- run(t.Context()) }()
				time.Sleep(2 * time.Second)
				synctest.Wait()
				select {
				case err := <-done:
					var timeout net.Error
					if !errors.As(err, &timeout) || !timeout.Timeout() {
						t.Fatalf("request returned %v, want a client timeout", err)
					}
				default:
					t.Fatal("request still blocked after the client timeout")
				}
			})
		})
	}
}
