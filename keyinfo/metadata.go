package keyinfo

import (
	"bytes"
	"crypto/sha1" // #nosec G505 -- RFC 4880 §12.2 V4 key identifier only.
	"encoding/binary"
	"math/bits"
	"strconv"

	"github.com/skarm/xmlsec/internal/tree"
)

const (
	namePGPData  = "PGPData"
	nameSPKIData = "SPKIData"
	nameMgmtData = "MgmtData"
)

// PGPData holds an untrusted key ID and/or a framed public-key packet.
// KeyID contains the optional XML value. PacketKeyID is independently
// derived from a V4 public packet. Neither identifier establishes trust.
// Algorithm is the OpenPGP packet algorithm number, zero without a packet.
type PGPData struct {
	KeyID       []byte
	KeyPacket   []byte
	PacketKeyID []byte
	Algorithm   byte
}

// PGPData copies the opt-in PGP descriptions in document order.
func (r *Result) PGPData() []PGPData {
	if r == nil {
		return nil
	}

	out := make([]PGPData, len(r.pgp))
	for i, v := range r.pgp {
		out[i] = PGPData{KeyID: bytes.Clone(v.KeyID), KeyPacket: bytes.Clone(v.KeyPacket), PacketKeyID: bytes.Clone(v.PacketKeyID), Algorithm: v.Algorithm}
	}

	return out
}

// ManagementData returns deprecated MgmtData strings without interpretation.
func (r *Result) ManagementData() []string {
	if r == nil {
		return nil
	}

	return append([]string(nil), r.management...)
}

// SPKIExpressions returns a copy of the canonical S-expressions in each
// SPKIData element. They carry no authorization or trust.
func (r *Result) SPKIExpressions() [][][]byte {
	if r == nil {
		return nil
	}

	out := make([][][]byte, len(r.expressions))
	for i, v := range r.expressions {
		out[i] = cloneBlobs(v)
	}

	return out
}

func (p *parser) extension(s *scope, n *tree.Node) bool {
	if _, allowed := p.keyData[n.Name]; !allowed || n.Name.Space == Namespace || n.Name.Space == Namespace11 {
		return false
	}

	p.result.extensions = append(p.result.extensions, tree.Wrap(s.doc, n))

	return true
}

func (p *parser) pgpData(s *scope, n *tree.Node) error {
	c, err := structure(n, Namespace, namePGPData)
	if err != nil || len(c) == 0 {
		return ErrInput
	}

	var v PGPData
	if is(c[0], Namespace, "PGPKeyID") {
		v.KeyID, err = p.binary(c[0])
		if err != nil {
			return err
		}

		if len(v.KeyID) != 8 {
			return ErrInput
		}

		c = c[1:]
	}

	if len(c) > 0 && is(c[0], Namespace, "PGPKeyPacket") {
		v.KeyPacket, err = p.binary(c[0])
		if err != nil {
			return err
		}

		if err := v.parsePacket(); err != nil {
			return err
		}

		if v.KeyID != nil && !bytes.Equal(v.KeyID, v.PacketKeyID) {
			return ErrInput
		}

		c = c[1:]
	}

	if v.KeyID == nil && v.KeyPacket == nil {
		return ErrUnsupported
	}

	for _, extra := range c {
		if err := p.tick(); err != nil {
			return err
		}

		if !p.extension(s, extra) {
			return ErrUnsupported
		}
	}

	p.result.pgp = append(p.result.pgp, v)

	return nil
}

// RFC 4880 §§4.2, 5.5. Accept one definite-length public-key or public-subkey
// packet. Do not follow partial lengths or unpack embedded material.
func publicPacket(b []byte) []byte {
	if len(b) < 2 || b[0]&0x80 == 0 {
		return nil
	}

	var size uint64

	tag := b[0] & 63
	if b[0]&64 == 0 {
		tag = (b[0] >> 2) & 15

		width := 1 << (b[0] & 3)
		if width > 4 || len(b) <= width {
			return nil
		}

		for _, v := range b[1 : 1+width] {
			size = size*256 + uint64(v)
		}

		b = b[1+width:]
	} else {
		switch {
		case b[1] < 192:
			size = uint64(b[1])
			b = b[2:]
		case b[1] < 224 && len(b) >= 3:
			size = uint64(b[1]-192)*256 + uint64(b[2]) + 192
			b = b[3:]
		case b[1] == 255 && len(b) >= 6:
			size = uint64(binary.BigEndian.Uint32(b[2:6]))
			b = b[6:]
		default:
			return nil
		}
	}

	if (tag != 6 && tag != 14) || size != uint64(len(b)) || len(b) <= 6 || len(b) > 65535 || b[0] != 4 {
		return nil
	}

	return b
}

func (v *PGPData) parsePacket() error {
	body := publicPacket(v.KeyPacket)
	if body == nil {
		return ErrInput
	}

	v.Algorithm = body[5]

	var count int

	switch v.Algorithm {
	case 1, 2, 3:
		count = 2 // RSA
	case 16:
		count = 3 // Elgamal
	case 17:
		count = 4 // DSA
	default:
		return ErrUnsupported
	}
	// Check the packet's MPI framing without constructing a key.
	values := body[6:]
	for range count {
		if len(values) < 3 {
			return ErrInput
		}

		width := int(binary.BigEndian.Uint16(values))

		n := (width + 7) / 8
		if n == 0 || n > len(values)-2 || bits.Len8(values[2])+8*(n-1) != width {
			return ErrInput
		}

		values = values[2+n:]
	}

	if len(values) != 0 {
		return ErrInput
	}
	// RFC 4880 §12.2 defines the low 64 bits of this legacy fingerprint
	// as a V4 packet identifier. The hash is never used for authorization.
	h := sha1.New() // #nosec G401 -- OpenPGP V4 identifier only.

	prefix := []byte{0x99, byte((len(body) >> 8) & 255), byte(len(body) & 255)}
	if _, err := h.Write(prefix); err != nil {
		return ErrPolicy
	}

	if _, err := h.Write(body); err != nil {
		return ErrPolicy
	}

	v.PacketKeyID = h.Sum(nil)[sha1.Size-8:]

	return nil
}

func (p *parser) spkiData(s *scope, n *tree.Node) error {
	c, err := structure(n, Namespace, nameSPKIData)
	if err != nil || len(c) == 0 {
		return ErrInput
	}

	var group [][]byte

	allowExtension := false

	for _, v := range c {
		if !is(v, Namespace, "SPKISexp") {
			if err := p.tick(); err != nil {
				return err
			}

			if !allowExtension || !p.extension(s, v) {
				return ErrUnsupported
			}

			allowExtension = false

			continue
		}

		raw, err := p.binary(v)
		if err != nil {
			return err
		}

		if !canonicalExpression(raw) {
			return ErrInput
		}

		group = append(group, raw)
		allowExtension = true
	}

	p.result.expressions = append(p.result.expressions, group)

	return nil
}

// Scan a canonical list iteratively. Lengths count octets, including any
// embedded parentheses, and display hints must precede an atom.
func canonicalExpression(b []byte) bool {
	if len(b) == 0 || b[0] != '(' {
		return false
	}

	depth := 0

	for len(b) > 0 {
		switch b[0] {
		case '(':
			depth++
			b = b[1:]
		case ')':
			depth--

			b = b[1:]
			if depth == 0 {
				return len(b) == 0
			}
		default:
			if b[0] == '[' {
				b = afterAtom(b[1:])
				if len(b) == 0 || b[0] != ']' {
					return false
				}

				b = b[1:]
			}

			b = afterAtom(b)
		}
	}

	return false
}

func afterAtom(b []byte) []byte {
	n := bytes.IndexByte(b, ':')
	if n <= 0 || b[0] < '0' || b[0] > '9' || n > 1 && b[0] == '0' {
		return nil
	}

	size, err := strconv.Atoi(string(b[:n]))
	if err != nil || size < 0 || size > len(b)-n-1 {
		return nil
	}

	return b[n+1+size:]
}
