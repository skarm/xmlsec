package xmlenc

import "bytes"

func selectPlaintextType(xmlType string, options CipherOptions) (string, error) {
	if options.OctetStreamType == "" {
		return xmlType, nil
	}

	if xmlType != "" {
		return "", ErrPolicy
	}

	return options.OctetStreamType, nil
}

func validSelectedOctets(octets []byte, options CipherOptions) bool {
	if options.OctetStreamType != EXIType {
		return true
	}

	// EXI 1.0 §5.1–5.2: an optional four-byte cookie precedes the
	// distinguishing bits 10. Serialization of the body is application-owned.
	const (
		distinguishingBits = 0xc0
		exiPrefix          = 0x80
	)

	header, _ := bytes.CutPrefix(octets, []byte("$EXI"))

	return len(header) != 0 && header[0]&distinguishingBits == exiPrefix
}
