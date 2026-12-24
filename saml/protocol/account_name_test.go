package protocol_test

import (
	"testing"

	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/keyinfo"
	"github.com/skarm/xmlsec/saml/protocol"
)

func TestAccountNames(t *testing.T) {
	t.Parallel()
	check := func(value, format string) func(protocol.NameIdentifier, error) {
		return func(got protocol.NameIdentifier, err error) {
			t.Helper()
			if (err == nil) != (value != "") || got != (protocol.NameIdentifier{Value: value, Format: format}) {
				t.Errorf("%q %q: %+v %v", value, format, got, err)
			}
		}
	}
	reject := check("", "")
	check("a.b+tag@example.test", protocol.NameIDEmail)(protocol.NewEmailNameID("a.b+tag", "example.test"))
	for _, bad := range []string{"Alice <alice>", "a..b", "alice(comment)", "a@b", ".alice", "alice."} {
		reject(protocol.NewEmailNameID(bad, "example.test"))
	}
	for _, bad := range []string{"-host", "test.", "a..b", "domain(comment)"} {
		reject(protocol.NewEmailNameID("alice", bad))
	}
	check(`ORG\Alice`, protocol.NameIDWindows)(protocol.NewWindowsNameID("ORG", "Alice"))
	check("Alice", protocol.NameIDWindows)(protocol.NewWindowsNameID("", "Alice"))
	reject(protocol.NewWindowsNameID("ORG", `other\Alice`))
	reject(protocol.NewWindowsNameID("ORG", ""))
	check("alice@REALM", protocol.NameIDKerberos)(protocol.NewKerberosNameID("alice", "", "REALM"))
	check("svc/host@REALM", protocol.NameIDKerberos)(protocol.NewKerberosNameID("svc", "host", "REALM"))
	reject(protocol.NewKerberosNameID("a/b", "", "REALM"))
	reject(protocol.NewKerberosNameID("a", "foo@bar", "REALM"))
	reject(protocol.NewKerberosNameID("a", "", ""))
	raw := testcert.New(t).Leaf.RawSubject
	want, err := keyinfo.FormatDistinguishedName(raw)
	if err != nil {
		t.Fatal(err)
	}
	check(want, protocol.NameIDX509)(protocol.NewX509NameID(raw))
	reject(protocol.NewX509NameID([]byte("CN=Alice")))
}
