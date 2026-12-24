//go:build interop

package interop_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	wire "encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/saml/metadata"
)

const (
	signedZone    = "metadata.test."
	signedService = "PID2U+https:entity"
	signedRewrite = "!^.*$!https://publisher.test/entity!"
	dnsNAPTR      = 35
	dnsKEY        = 48
	dnsSignature  = 46
)

// TestNAPTRDNSSEC uses an ephemeral, private zone and a separately configured
// dnsjava validator. Neither the system resolver nor public DNS is contacted.
func TestNAPTRDNSSEC(t *testing.T) {
	selected(t, "portable")
	classpath := os.Getenv("SAML_DNSJAVA_CLASSPATH")
	if classpath == "" {
		t.Skip("set SAML_DNSJAVA_CLASSPATH for dnsjava 3.6.3 and slf4j-api")
	}
	f := newInteropFixture(t)
	command(t, f, true, nil, "javac", "-cp", classpath, "-d", f.work, filepath.Join(f.root, "tests", "interop", "testdata", "NAPTRDNSSEC.java"))
	classpath = f.work + string(os.PathListSeparator) + classpath
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	dnskey := append([]byte{1, 1, 3, 8, 3, 1, 0, 1}, key.N.Bytes()...)
	anchor := base64.StdEncoding.EncodeToString(dnskey[4:])
	record := make([]byte, 0, 9+len(signedService)+len(signedRewrite))
	record = append(record, 0, 10, 0, 5, 1, 'U', byte(len(signedService)))
	record = append(record, signedService...)
	record = append(record, byte(len(signedRewrite)))
	record = append(record, signedRewrite...)
	record = append(record, 0)
	for _, test := range []string{"valid", "tampered", "expired"} {
		t.Run(test, func(t *testing.T) {
			zone := map[uint16][]byte{dnsKEY: signedDNSAnswer(t, key, dnskey, dnsKEY, dnskey, false), dnsNAPTR: signedDNSAnswer(t, key, dnskey, dnsNAPTR, record, test == "expired")}
			if test == "tampered" {
				answer := zone[dnsNAPTR]
				answer[len(answer)-1] ^= 1
			}
			port := serveSignedZone(t, zone)
			source := func(ctx context.Context, name string) ([]metadata.NAPTR, bool, error) {
				if name != signedZone {
					return nil, false, metadata.ErrMetadata
				}
				ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
				defer cancel()
				output, err := exec.CommandContext(ctx, "java", "-cp", classpath, "NAPTRDNSSEC", port, name, anchor).Output()
				if err != nil {
					var exit *exec.ExitError
					if errors.As(err, &exit) {
						t.Fatal(err, string(exit.Stderr))
					}
					t.Fatal(err)
				}
				text := string(output)
				if strings.HasPrefix(text, "invalid ") {
					want := map[string]string{"tampered": "invalid SignatureVerificationException", "expired": "invalid SignatureExpiredException"}
					if text != want[test] {
						t.Fatalf("DNSSEC validation: %s", text)
					}
					return nil, false, nil
				}
				var rr metadata.NAPTR
				_, err = fmt.Sscanf(text, "valid %d %d %s %s %s %s", &rr.Order, &rr.Preference, &rr.Flags, &rr.Service, &rr.Regexp, &rr.Replacement)
				if err != nil {
					t.Fatal(text, err)
				}
				return []metadata.NAPTR{rr}, true, nil
			}
			const target = "https://publisher.test/entity"
			resolver := metadata.NAPTRResolver{EntityID: "https://metadata.test/id", Locations: []string{target}, Source: source}
			got, _, err := resolver.Location(t.Context())
			if test == "valid" {
				if err != nil || got != target {
					t.Fatal(got, err)
				}
			} else if err == nil || got != "" {
				t.Fatal("unvalidated record accepted")
			}
		})
	}
}

func signedDNSAnswer(t *testing.T, key *rsa.PrivateKey, dnskey []byte, kind uint16, data []byte, expired bool) []byte {
	t.Helper()
	owner := []byte("\x08metadata\x04test\x00")
	tag := 0
	for i, b := range dnskey {
		if i%2 == 0 {
			tag += int(b) << 8
		} else {
			tag += int(b)
		}
	}
	tag += (tag >> 16) & 65535
	now := time.Now()
	if expired {
		now = now.Add(-time.Hour)
	}
	sig := []byte{0, byte(kind), 8, 2, 0, 0, 0, 60}
	sig = wire.BigEndian.AppendUint32(sig, uint32(now.Add(10*time.Minute).Unix()))
	sig = wire.BigEndian.AppendUint32(sig, uint32(now.Add(-10*time.Minute).Unix()))
	sig = wire.BigEndian.AppendUint16(sig, uint16(tag))
	sig = append(sig, owner...)
	rr := func(typ uint16, rdata []byte) []byte {
		b := append([]byte(nil), owner...)
		b = wire.BigEndian.AppendUint16(b, typ)
		b = append(b, 0, 1, 0, 0, 0, 60)
		b = wire.BigEndian.AppendUint16(b, uint16(len(rdata)))
		return append(b, rdata...)
	}
	answer := rr(kind, data)
	digest := sha256.Sum256(append(append([]byte(nil), sig...), answer...))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return append(answer, rr(dnsSignature, append(sig, signature...))...)
}

func serveSignedZone(t *testing.T, zone map[uint16][]byte) string {
	t.Helper()
	var config net.ListenConfig
	server, err := config.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	_, port, err := net.SplitHostPort(server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			const end = 12 + len("\x08metadata\x04test\x00") + 4
			if n < end || !strings.EqualFold(string(buf[12:end-4]), "\x08metadata\x04test\x00") {
				continue
			}
			kind := wire.BigEndian.Uint16(buf[end-4 : end-2])
			answer := zone[kind]
			if len(answer) == 0 {
				continue
			}
			reply := append([]byte{buf[0], buf[1], 0x85, 0x80, 0, 1, 0, 2, 0, 0, 0, 0}, buf[12:end]...)
			_, _ = server.WriteTo(append(reply, answer...), addr)
		}
	}()
	return port
}
