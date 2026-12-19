package xmldsig_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/xmldsig"
)

const propertiesXML = `<s:SignatureProperties xmlns:s="` + ds4 + `" Id="ps"><?note x?><s:SignatureProperty Target="#s" Id="pr">text<x xmlns="urn:ext"/>tail</s:SignatureProperty><s:SignatureProperty Target=""><y xmlns="urn:y"/></s:SignatureProperty></s:SignatureProperties>`

func badProperties() []string {
	var result []string
	for _, m := range [][2]string{{`Target="#s"`, ""}, {`Id="pr"`, `Id="ps"`}, {`Id="pr"`, `Id="1"`}, {"urn:ext", ds4}, {"urn:ext", ""}, {`<x xmlns="urn:ext"/>`, ""}, {"<?note x?>", "nonspace"}, {`Id="ps"`, `Bad="x"`}, {`Id="pr"`, `Bad="x"`}} {
		result = append(result, strings.Replace(propertiesXML, m[0], m[1], 1))
	}
	return append(result, `<s:SignatureProperties xmlns:s="`+ds4+`"/>`)
}

func TestSignatureProperties(t *testing.T) {
	d := coreParse(t, propertiesXML)
	p, err := xmldsig.ParseSignatureProperties(d.Root())
	if err != nil || p.ID != "ps" || len(p.Properties) != 2 || p.Properties[0].ID != "pr" || p.Properties[0].Target != "#s" || p.Properties[1].Target != "" || !p.Properties[0].Element.Same(d.Root().Children()[0]) {
		t.Fatalf("%+v %v", p, err)
	}
	for _, s := range badProperties() {
		if _, err := xmldsig.ParseSignatureProperties(coreParse(t, s).Root()); !errors.Is(err, xmldsig.ErrStructure) {
			t.Errorf("%s: %v", s, err)
		}
	}
}
