package xmlutil

import (
	"strings"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/lexicon"
	"github.com/skarm/xmlsec/internal/xmlchar"
)

// ConsistentAttributeTypes checks the common expanded type required by E49.
// The absence of xsi:type is distinct from an explicit type, even xs:string.
func ConsistentAttributeTypes(values []document.Element) bool {
	var first document.Name

	for i, v := range values {
		var current document.Name

		if lexical, ok := v.Attribute(document.Name{Space: lexicon.NamespaceXSI, Local: lexicon.AttrType}); ok {
			prefix, local, qualified := strings.Cut(strings.Trim(lexical, lexicon.XMLWhitespace), ":")
			if !qualified {
				local, prefix = prefix, ""
			} else if !xmlchar.IsValidNCName(prefix) {
				return false
			}

			if !xmlchar.IsValidNCName(local) {
				return false
			}

			ns, bound := v.Namespace(prefix)
			if qualified && (!bound || ns == "") {
				return false
			}

			current = document.Name{Space: ns, Local: local}
		}

		if i == 0 {
			first = current
		} else if current != first {
			return false
		}
	}

	return true
}
