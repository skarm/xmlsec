package tree

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/skarm/xmlsec/internal/normalization"
)

// DTDDiagnostic reports a nonfatal processor event. Name is the lexical
// identifier when available. It is untrusted application data.
type DTDDiagnostic struct {
	Code, Name string
	Offset     int
}

func (d *dtdState) report(code, name string) {
	if d.options.DTDReport != nil {
		d.options.DTDReport(DTDDiagnostic{Code: code, Name: name})
	}
}

func (d *dtdState) mention(name string) {
	if d.options.DTDReport == nil {
		return
	}

	if d.mentioned == nil {
		d.mentioned = map[string]bool{}
	}

	d.mentioned[name] = true
}

func (d *dtdState) finishDeclarations() error {
	for name := range d.references {
		if d.entities[name].notation != "" {
			return fmt.Errorf("%w: unparsed reference in entity value", ErrMalformed)
		}
	}

	for _, name := range slices.Sorted(maps.Keys(d.mentioned)) {
		if !d.declared[name] {
			d.report("undeclared-element", name)
		}
	}

	return nil
}

func (d *dtdState) missing(name string) bool {
	if !d.options.AllowUndeclared || d.standalone || (!d.hasPE && d.info.SystemID == "") {
		return false
	}

	d.report("undeclared-entity", name)

	return true
}

func (d *dtdState) checkNormalization(text string) error {
	if d.options.DTDReport == nil {
		return nil
	}

	ok, err := normalization.IsNormal(d.ctx, normalization.NFC, []byte(text))
	if err == nil && !ok {
		d.report("non-nfc", "")
	}

	return err
}

func (p *documentParser) transport(label string) error {
	if label == "" {
		return nil
	}

	p.transportPinned = true
	if p.encoding.accepts(label) {
		return nil
	}

	if p.encoding.name != nameUTF8 || p.encoding.bom || !p.singleByteEncodings || !validEncodingName(label) || strings.HasPrefix(strings.ToUpper(label), "UTF-") {
		return ErrUnsupported
	}

	return p.input.singleByteEncoding(label)
}

// Compare the resolved codecs so that IANA aliases agree without changing
// the decoder already selected for the input.
func (p *documentParser) matchesTransport(label string) bool {
	if !p.input.ascii && p.input.charmap == nil {
		return p.encoding.accepts(label)
	}

	var declared xmlInput

	return declared.singleByteEncoding(label) == nil &&
		declared.ascii == p.input.ascii && declared.charmap == p.input.charmap
}
