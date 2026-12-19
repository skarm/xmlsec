package xmlenc

import (
	"context"
	"strconv"
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/tree"
)

const (
	keySizeContextCheckInterval = 1024
	// Declared key length in bits, compared with the selected key. Compare the expected XML Encryption
	// namespace when matching it.
	nameKeySize = "KeySize"
)

// KeySize is optional even for fixed-size algorithms, but never changes the
// caller-selected key or parameters. The schema places it before all others.
func checkEncryptionMethod(ctx context.Context, method document.Element, algorithm string, bits int, parameters bool) error {
	if !matchesMethod(method, algorithm, false) {
		return ErrFormat
	}

	_, node := tree.Unwrap(method)
	for _, child := range node.Children {
		if child.Kind == tree.TextNode && !xmlSpace(child.Data) {
			return ErrFormat
		}
	}

	for i, child := range method.Children() {
		if child.Name() == elementName(Namespace, nameKeySize) {
			if i != 0 {
				return ErrFormat
			}

			if err := checkMethodKeySize(ctx, child, bits); err != nil {
				return err
			}
		} else if !parameters {
			return ErrFormat
		}
	}

	return ctx.Err()
}

func checkMethodKeySize(ctx context.Context, element document.Element, bits int) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if !exactAttributes(element) || len(element.Children()) != 0 {
		return ErrFormat
	}

	value := strings.Trim(element.Text(), lexicon.XMLWhitespace)

	value = strings.TrimPrefix(value, "+")
	if value == "" {
		return ErrFormat
	}

	for i := range len(value) {
		c := value[i]
		if c < '0' || c > '9' {
			return ErrFormat
		}

		if i%keySizeContextCheckInterval == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
	}

	if strings.TrimLeft(value, "0") != strconv.Itoa(bits) {
		return ErrFormat
	}

	return nil
}

// CheckStreamKeySize checks a parameter-free EncryptionMethod supplied to an
// application-owned stream cipher. The caller must pin the algorithm and
// actual key size independently. This check does not enable any cipher.
func CheckStreamKeySize(ctx context.Context, method document.Element, algorithm string, bits int) error {
	if ctx == nil || bits <= 0 || strings.TrimSpace(algorithm) == "" {
		return ErrPolicy
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if method.Name() != elementName(Namespace, "EncryptionMethod") {
		return ErrFormat
	}

	return checkEncryptionMethod(ctx, method, algorithm, bits, false)
}
