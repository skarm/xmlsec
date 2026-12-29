package timestamp //nolint:testpackage // Tests the private response framing.

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
)

func TestSerialRangeResponseBinding(t *testing.T) {
	var first [requestSize + 8]byte
	var once sync.Once
	dial, pin := testcert.MutualTLS(t, func(conn *tls.Conn, _ [32]byte) {
		defer func() { _ = conn.Close() }()
		var request [requestSize]byte
		if _, err := io.ReadFull(conn, request[:]); err != nil {
			t.Error(err)
			return
		}
		once.Do(func() { copy(first[:], request[:]); binary.BigEndian.PutUint64(first[requestSize:], 1) })
		if _, err := conn.Write(first[:]); err != nil {
			t.Error(err)
		}
	})
	c := SerialRangeClient{ID: [32]byte{1}, Generation: ^uint64(0), ServerCertificateSHA256: pin, Dial: dial, Timeout: 5 * time.Second}
	next, err := c.Reserve(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	n, err := next(t.Context())
	if err != nil || n.BitLen() != 160 || !validTimestampSerial(n) {
		t.Fatal(n, err)
	}
	if stale, err := c.Reserve(t.Context()); stale != nil || !errors.Is(err, ErrPolicy) {
		t.Fatal("response was not bound to the second request", err)
	}
}
