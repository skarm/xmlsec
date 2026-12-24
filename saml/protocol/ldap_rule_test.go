package protocol_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/saml/protocol"
)

func TestLDAPRules(t *testing.T) {
	t.Parallel()
	text := protocol.LDAPRule{Name: "urn:oid:2.5.4.42", Type: protocol.LDAPString, Equal: func(_ context.Context, a, b []byte) (bool, error) { return bytes.EqualFold(a, b), nil }}
	given, err := text.Encode([]byte("Zoë"))
	if err != nil || given.Values[0] != "Zoë" {
		t.Fatal(err)
	}
	given.Name = "URN:OID:2.5.4.42"
	given.FriendlyName = "display only"
	if ok, err := text.Match(t.Context(), given, 0, []byte("ZOË")); err != nil || !ok {
		t.Fatal(err)
	}
	binary := protocol.LDAPRule{Name: "urn:oid:2.5.4.35", Type: protocol.LDAPBinary, Equal: func(_ context.Context, a, b []byte) (bool, error) { return bytes.Equal(a, b), nil }}
	octets := []byte{0, 1, 255}
	value, err := binary.Encode(octets)
	if err != nil || value.Values[0] != "AAH/" {
		t.Fatal(err)
	}
	for _, v := range [][]byte{octets, {4, 3, 0, 1, 255}} {
		if ok, err := binary.Match(t.Context(), value, 0, v); err != nil || ok != (len(v) == 3) {
			t.Fatal(ok, err)
		}
	}
	if _, err := text.Encode(octets); err == nil {
		t.Fatal("invalid UTF-8")
	}
	if _, err := text.Match(t.Context(), value, 0, octets); err == nil {
		t.Fatal("unrelated syntax")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := binary.Match(ctx, value, 0, octets); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	binary.Limits.MaxValueBytes = 3
	if _, err := binary.Encode(octets); err == nil {
		t.Fatal("encoded limit")
	}
	text.Equal = nil
	if _, err := text.Match(t.Context(), given, 0, []byte("Zoë")); err == nil {
		t.Fatal("implicit matching rule")
	}
}
