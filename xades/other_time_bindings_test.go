package xades_test

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/timestamp"
	"github.com/skarm/xmlsec/xades"
)

func timestampIDs() []reference.IDAttributeRule {
	return []reference.IDAttributeRule{{Attribute: document.Name{Local: "Id"}}}
}

func applicationImprint(_ context.Context, token document.Element) (timestamp.Imprint, error) {
	if len(token.Children()) != 1 || token.Children()[0].Name() != (document.Name{Space: "urn:demo:ts", Local: "digest"}) {
		return timestamp.Imprint{}, xades.ErrTimestamp
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(token.Children()[0].Text())
	return timestamp.Imprint{Hash: crypto.SHA256, Digest: raw}, err
}

func explicitXMLTokens(t *testing.T) document.Element {
	t.Helper()
	const header = `<x:Include URI="#local"/>`
	var output bytes.Buffer
	opts := xades.IncludeOptions{IDRules: timestampIDs()}
	if _, err := xades.WriteIncludeInput(t.Context(), &output, includeSource(t, header), opts); err != nil {
		t.Fatal(err)
	}
	imprint, err := timestamp.ImprintFor(t.Context(), output.Bytes(), crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	token := `<x:XMLTimeStamp><digest xmlns="urn:demo:ts">` + base64.StdEncoding.EncodeToString(imprint.Digest) + `</digest></x:XMLTimeStamp>`
	return includeSource(t, header+token+token)
}

func TestExplicitXMLTimestampImprints(t *testing.T) {
	stamp := explicitXMLTokens(t)
	opts := xades.TimestampInputs{Includes: xades.IncludeOptions{IDRules: timestampIDs()}, XMLImprint: applicationImprint}
	if err := xades.CheckTimestampImprints(t.Context(), stamp, opts); err != nil {
		t.Fatal(err)
	}
	wrong := opts
	wrong.XMLImprint = nil
	if err := xades.CheckTimestampImprints(t.Context(), stamp, wrong); err == nil {
		t.Fatal("unconfigured token format")
	}
	wrong = opts
	wrong.Limits.MaxTokenBytes = 8
	if err := xades.CheckTimestampImprints(t.Context(), stamp, wrong); err == nil {
		t.Fatal("ignored XML token size")
	}
	wrong = opts
	calls := 0
	wrong.XMLImprint = func(ctx context.Context, node document.Element) (timestamp.Imprint, error) {
		calls++
		value, err := applicationImprint(ctx, node)
		if calls == 2 {
			value.Digest[0] ^= 1
		}
		return value, err
	}
	if err := xades.CheckTimestampImprints(t.Context(), stamp, wrong); !errors.Is(err, xades.ErrTimestamp) || calls != 2 {
		t.Fatal("wrong second imprint", calls, err)
	}
}
