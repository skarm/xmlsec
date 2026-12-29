package xslt

import (
	"errors"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/transform/xdm"
)

// A strict parent may already violate its content model before a later
// constructor fails to find a declaration (XSLT 3.0 §25.4.1.1). Check a
// completed first child only. Validating the unfinished parent would report
// spurious errors about missing children.
func (ec *execContext) elementContentError(parent *xdm.Element, validation, typeName string, err error) error {
	if typeName != "" || ec.effectiveValidation(validation) != validationStrict {
		return err
	}

	if detail, ok := errors.AsType[*XSLTError](err); !ok || detail.Code != errCodeXTTE1512 {
		return err
	}

	if _, override := parent.GetAttributeNS(lexicon.AttrType, lexicon.NamespaceXSI); override {
		return err
	}

	var first *xdm.Element

	for child := range xdm.ChildElements(parent) {
		if first == nil {
			first = child
			continue
		}

		// The second child may itself be incomplete.
		name := document.Name{Space: parent.URI(), Local: parent.LocalName()}
		start := document.Name{Space: first.URI(), Local: first.LocalName()}

		schema := ec.effectiveStylesheet().elementValidationSchema(name, "")
		if !schema.CanStartElementContent(name, start) {
			return dynamicError(errCodeXTTE1510, "element %s cannot be the first child of %s", first.Name(), parent.Name())
		}

		break
	}

	return err
}
