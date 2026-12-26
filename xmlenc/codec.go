package xmlenc

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"strconv"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/streamio"
	"github.com/skarm/xmlsec/internal/tree"
)

const (
	maxTransportKeyInfoBytes = 64 << 10
	profileMarkupBytes       = 8192
	// Extra lexical byte allowance for whitespace around a bounded Base64 CipherValue.
	cipherValueWhitespaceBytes = 4096
	maximumWrappedRSAKeyBytes  = 2048
	// Container selecting one CipherValue or CipherReference representation. Compare the expected XML
	// Encryption namespace when matching it.
	nameCipherData = "CipherData"
	// Base64 ciphertext whose decoded size is checked against the byte budget. Compare the expected
	// XML Encryption namespace when matching it.
	nameCipherValue = "CipherValue"
	// Encrypted element/content wrapper; Type controls plaintext interpretation. Compare the expected
	// XML Encryption namespace when matching it.
	// On-wire cipher or key-transport declaration matched to configured algorithms. Compare the
	// expected XML Encryption namespace when matching it.
	nameEncryptionMethod = "EncryptionMethod"
	// Suggested prefix for generated XML Encryption 1.0 elements; identity comes from Namespace.
	prefixXEnc = "xenc"
)

func newElement(namespace, prefix, local string) *tree.Node {
	return &tree.Node{Kind: tree.ElementNode, Name: document.Name{Space: namespace, Local: local}, Prefix: prefix}
}

func encryptedElement(local string) *tree.Node {
	return newElement(Namespace, prefixXEnc, local)
}

func appendChild(parent, child *tree.Node) {
	parent.Children = append(parent.Children, child)
	child.Parent = parent
}

func setAttribute(node *tree.Node, local, value string) {
	node.Attrs = append(node.Attrs, tree.Attribute{Name: document.Name{Local: local}, Value: value})
}

func encodeCipherData(ctx context.Context, ciphertext []byte) (*tree.Node, error) {
	encoded, err := tree.EncodeBase64(ctx, ciphertext)
	if err != nil {
		return nil, err
	}

	data := encryptedElement(nameCipherData)
	value := encryptedElement(nameCipherValue)
	appendChild(value, &tree.Node{Kind: tree.TextNode, Data: encoded})
	appendChild(data, value)

	return data, nil
}

func appendKeySize(method *tree.Node, bits int) {
	size := encryptedElement(nameKeySize)
	appendChild(size, &tree.Node{Kind: tree.TextNode, Data: strconv.Itoa(bits)})
	appendChild(method, size)
}

func encodeProfile(ctx context.Context, wrapped, encrypted []byte, p profile, typ string) (*document.Document, error) {
	root := encryptedElement(lexicon.XMLEncElementEncryptedData)

	method := encryptedElement(nameEncryptionMethod)
	setAttribute(method, lexicon.SecurityAttrAlgorithm, p.options.DataAlgorithm)

	if p.options.Serialization.DataKeySize {
		appendKeySize(method, p.keyBytes*keyOctetBits)
	}

	appendChild(root, method)

	if p.transport.directAgreement {
		appendChild(root, p.transport.keyInfo)
	} else if p.direct == nil {
		keyInfo := newElement(SignatureNamespace, lexicon.PrefixDSig, lexicon.DSigElementKeyInfo)
		encryptedKey := encryptedElement(nameEncryptedKey)
		keyMethod := encryptedElement(nameEncryptionMethod)
		setAttribute(keyMethod, lexicon.SecurityAttrAlgorithm, p.transport.algorithm)

		if p.options.Serialization.TransportKeySize {
			appendKeySize(keyMethod, p.transport.keyBits)
		}

		if rsaOAEPAlgorithm(p.transport.algorithm) {
			encodeOAEP(keyMethod, p.transport.oaep)
		}

		appendChild(encryptedKey, keyMethod)

		if p.transport.keyInfo != nil {
			appendChild(encryptedKey, p.transport.keyInfo)
		}

		cipherData, err := encodeCipherData(ctx, wrapped)
		if err != nil {
			return nil, err
		}

		appendChild(encryptedKey, cipherData)
		appendChild(keyInfo, encryptedKey)
		appendChild(root, keyInfo)
	} else if p.keyName != "" {
		keyInfo := newElement(SignatureNamespace, lexicon.PrefixDSig, lexicon.DSigElementKeyInfo)
		name := newElement(SignatureNamespace, lexicon.PrefixDSig, lexicon.DSigElementKeyName)
		appendChild(name, &tree.Node{Kind: tree.TextNode, Data: p.keyName})
		appendChild(keyInfo, name)
		appendChild(root, keyInfo)
	}

	limits := document.DefaultLimits()

	limits.MaxBytes = base64.StdEncoding.EncodedLen(p.options.MaxPlaintextBytes+p.data.overhead()) + profileMarkupBytes
	if p.transport.keyInfo != nil {
		size, err := tree.WriteXMLFragment(ctx, io.Discard, []*tree.Node{p.transport.keyInfo}, maxTransportKeyInfoBytes)
		if err != nil {
			return nil, errors.Join(ErrPolicy, err)
		}

		limits.MaxBytes += int(size)
	}

	return tree.ParseProduced(ctx, func(dst io.Writer) error {
		return writeProfile(ctx, dst, root.Children, encrypted, typ, limits.MaxBytes)
	}, limits)
}

// Only fixed profile names and internally selected Type values enter markup.
// Metadata uses the XML serializer; the large CipherValue goes straight through
// its Base64 encoder into the parser that owns the published XML text.
func writeProfile(ctx context.Context, dst io.Writer, metadata []*tree.Node, encrypted []byte, typ string, maximum int) error {
	writer := &streamio.Writer{Context: ctx, Target: dst, Limit: int64(maximum), LimitError: document.ErrLimit}

	start := `<xenc:EncryptedData xmlns:xenc="` + Namespace + `" xmlns:xenc11="` + Namespace11 + `" xmlns:ds="` + SignatureNamespace + `"`
	if typ != "" {
		start += ` Type="` + typ + `"`
	}

	if _, err := writer.WriteString(start + ">"); err != nil {
		return err
	}

	if _, err := tree.WriteXMLFragment(ctx, writer, metadata, maximum); err != nil {
		return err
	}

	if _, err := writer.WriteString(`<xenc:CipherData><xenc:CipherValue>`); err != nil {
		return err
	}

	encoder := base64.NewEncoder(base64.StdEncoding, writer)
	if _, err := encoder.Write(encrypted); err != nil {
		return err
	}

	if err := encoder.Close(); err != nil {
		return err
	}

	_, err := writer.WriteString(`</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>`)

	return errors.Join(err, ctx.Err())
}

func attributeValue(element document.Element, local string) string {
	value, _ := element.Attribute(document.Name{Local: local})
	return value
}

func exactAttributes(element document.Element, allowed ...string) bool {
	_, node := tree.Unwrap(element)
	if node == nil || len(node.Attrs) != len(allowed) {
		return false
	}

	for _, attribute := range node.Attrs {
		found := false

		for _, local := range allowed {
			if attribute.Name == (document.Name{Local: local}) {
				found = true
				break
			}
		}

		if !found {
			return false
		}
	}

	return true
}

func elementName(namespace, local string) document.Name {
	return document.Name{Space: namespace, Local: local}
}

func childElements(element document.Element, names ...document.Name) ([]document.Element, error) {
	_, node := tree.Unwrap(element)
	if node == nil {
		return nil, ErrFormat
	}

	for _, child := range node.Children {
		if child.Kind == tree.TextNode && !xmlSpace(child.Data) {
			return nil, ErrFormat
		}
	}

	children := element.Children()
	if len(children) != len(names) {
		return nil, ErrFormat
	}

	for i, name := range names {
		if children[i].Name() != name {
			return nil, ErrFormat
		}
	}

	return children, nil
}

func matchesMethod(element document.Element, algorithm string, empty bool) bool {
	return exactAttributes(element, lexicon.SecurityAttrAlgorithm) && attributeValue(element, lexicon.SecurityAttrAlgorithm) == algorithm &&
		(!empty || (len(element.Children()) == 0 && xmlSpace(element.Text())))
}

func decodeCipherValue(ctx context.Context, element document.Element, maxBytes int) ([]byte, error) {
	children, err := childElements(element, elementName(Namespace, nameCipherValue))
	if err != nil || !exactAttributes(element) || !exactAttributes(children[0]) || len(children[0].Children()) != 0 {
		return nil, ErrFormat
	}

	return decodeBase64Text(ctx, children[0], maxBytes)
}

func decodeBase64Text(ctx context.Context, element document.Element, maxBytes int) ([]byte, error) {
	_, node := tree.Unwrap(element)

	value, err := tree.DecodeBase64(ctx, node, base64.StdEncoding.EncodedLen(maxBytes)+cipherValueWhitespaceBytes, maxBytes)
	if errors.Is(err, tree.ErrLimit) {
		return nil, errors.Join(ErrPolicy, err)
	}

	if err != nil {
		return nil, errors.Join(ErrFormat, err)
	}

	return value, nil
}

func decodeProfile(ctx context.Context, doc *document.Document, typ string, p profile) ([]byte, []byte, error) {
	if doc == nil || doc.Root().Name() != elementName(Namespace, lexicon.XMLEncElementEncryptedData) {
		return nil, nil, ErrFormat
	}

	root := doc.Root()
	if typ == "" {
		if !exactAttributes(root) {
			return nil, nil, ErrFormat
		}
	} else if !exactAttributes(root, lexicon.SecurityAttrType) || attributeValue(root, lexicon.SecurityAttrType) != typ {
		return nil, nil, ErrFormat
	}

	if p.direct != nil {
		return decodeDirectProfile(ctx, root, p)
	}

	children, err := childElements(root, elementName(Namespace, nameEncryptionMethod), elementName(SignatureNamespace, lexicon.DSigElementKeyInfo), elementName(Namespace, nameCipherData))
	if err != nil {
		return nil, nil, ErrFormat
	}

	if err := checkEncryptionMethod(ctx, children[0], p.options.DataAlgorithm, p.keyBytes*keyOctetBits, false); err != nil {
		return nil, nil, err
	}

	if p.transport.directAgreement {
		if err := p.transport.checkKeyInfo(ctx, children[1]); err != nil {
			return nil, nil, err
		}

		data, err := decodeCipherData(ctx, children[2], p.options.MaxPlaintextBytes+p.data.overhead(), p.decryption)

		return nil, data, err
	}

	keyInfo, err := childElements(children[1], elementName(Namespace, nameEncryptedKey))
	if err != nil || !exactAttributes(children[1]) {
		return nil, nil, ErrFormat
	}

	keyNames := []document.Name{elementName(Namespace, nameEncryptionMethod)}
	if p.transport.checkKeyInfo != nil {
		keyNames = append(keyNames, elementName(SignatureNamespace, lexicon.DSigElementKeyInfo))
	}

	keyNames = append(keyNames, elementName(Namespace, nameCipherData))

	key, err := childElements(keyInfo[0], keyNames...)
	if err != nil || !exactAttributes(keyInfo[0]) {
		return nil, nil, ErrFormat
	}

	if err := checkEncryptionMethod(ctx, key[0], p.transport.algorithm, p.transport.keyBits, rsaOAEPAlgorithm(p.transport.algorithm)); err != nil {
		return nil, nil, err
	}

	if rsaOAEPAlgorithm(p.transport.algorithm) {
		if err := checkOAEP(ctx, key[0], p.transport.oaep); err != nil {
			return nil, nil, err
		}
	}

	cipherIndex := 1

	if p.transport.checkKeyInfo != nil {
		if err := p.transport.checkKeyInfo(ctx, key[1]); err != nil {
			return nil, nil, err
		}

		cipherIndex = 2
	}
	// At most a 16384-bit RSA ciphertext. Key Wrap additionally requires the
	// exact session-key length plus eight bytes before any unwrap operations.
	wrapped, err := decodeCipherValue(ctx, key[cipherIndex], maximumWrappedRSAKeyBytes)
	if err != nil {
		return nil, nil, err
	}

	if len(wrapped) != p.transport.wrappedBytes {
		return nil, nil, ErrDecrypt
	}

	data, err := decodeCipherData(ctx, children[2], p.options.MaxPlaintextBytes+p.data.overhead(), p.decryption)
	if err != nil {
		return nil, nil, err
	}

	return wrapped, data, nil
}

// XML S is only space, tab, CR and LF.
func xmlSpace(text string) bool {
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case ' ', '\t', '\r', '\n':
		default:
			return false
		}
	}

	return true
}
