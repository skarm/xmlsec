package protocol

import (
	"strings"

	"github.com/skarm/xmlsec/keyinfo"
)

// NewX509NameID formats a DER X.509 Name, such as a trusted certificate's
// RawSubject, using XML Signature escaping. It does not validate a certificate.
func NewX509NameID(rawSubject []byte) (NameIdentifier, error) {
	value, err := keyinfo.FormatDistinguishedName(rawSubject)
	if err != nil {
		return NameIdentifier{}, ErrProfile
	}

	return accountName(value, NameIDX509)
}

// NewWindowsNameID builds a domain-qualified Windows name. The domain can
// be omitted. The account directory establishes the identity and its case.
func NewWindowsNameID(domain, user string) (NameIdentifier, error) {
	if user == "" || strings.ContainsAny(domain+user, "\\/\t\r\n") || strings.TrimSpace(user) != user || strings.TrimSpace(domain) != domain {
		return NameIdentifier{}, ErrProfile
	}

	if domain != "" {
		user = domain + "\\" + user
	}

	return accountName(user, NameIDWindows)
}

// NewKerberosNameID formats name[/instance]@REALM. It accepts components
// without escape sequences, preserves case, and does not infer a realm.
func NewKerberosNameID(name, instance, realm string) (NameIdentifier, error) {
	if name == "" || realm == "" || strings.ContainsAny(name+instance+realm, "@/\\ \t\r\n") {
		return NameIdentifier{}, ErrProfile
	}

	if instance != "" {
		name += "/" + instance
	}

	return accountName(name+"@"+realm, NameIDKerberos)
}

// NewEmailNameID builds an addr-spec from an ASCII dot-atom local part
// and DNS domain. It never interprets display names or mailbox comments.
// Use an application-validated NameIdentifier for other addr-spec forms.
func NewEmailNameID(local, domain string) (NameIdentifier, error) {
	const maxLabel = 63

	if local == "" || local[0] == '.' || local[len(local)-1] == '.' || strings.Contains(local, "..") || len(local)+len(domain) >= maximumNameIdentifierBytes {
		return NameIdentifier{}, ErrProfile
	}

	for _, r := range local {
		if !accountAlnum(r) && !strings.ContainsRune("!#$%&'*+-/=?^_`{|}~.", r) {
			return NameIdentifier{}, ErrProfile
		}
	}

	for _, part := range strings.Split(domain, ".") {
		if part == "" || len(part) > maxLabel || part[0] == '-' || part[len(part)-1] == '-' {
			return NameIdentifier{}, ErrProfile
		}

		for _, r := range part {
			if !accountAlnum(r) && r != '-' {
				return NameIdentifier{}, ErrProfile
			}
		}
	}

	return accountName(local+"@"+domain, NameIDEmail)
}

func accountAlnum(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}

func accountName(value, format string) (NameIdentifier, error) {
	id := NameIdentifier{Value: value, Format: format}
	if err := id.Validate(); err != nil {
		return NameIdentifier{}, err
	}

	return id, nil
}
