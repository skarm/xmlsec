package xmldsig_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/xmldsig"
)

func nfcInputs() []string {
	return []string{"<é/>", "<e>é</e>", "<e é='v'/>", "<e a='é'/>", "<e xmlns:p='urn:é'/>", "<!--é--><e/>", "<e/><?p é?>"}
}

func TestCheckNFC(t *testing.T) {
	if !errors.Is(xmldsig.CheckNFC(nil), xmldsig.ErrStructure) {
		t.Error("nil document")
	}
	for _, s := range nfcInputs() {
		if err := xmldsig.CheckNFC(coreParse(t, s)); err != nil {
			t.Error(err)
		}
		d := coreParse(t, strings.ReplaceAll(s, "é", "e\u0301"))
		before := coreXML(t, d)
		if !errors.Is(xmldsig.CheckNFC(d), xmldsig.ErrPolicy) || before != coreXML(t, d) {
			t.Error(s)
		}
	}
}
