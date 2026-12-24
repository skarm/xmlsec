package xades_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/reference"
	"github.com/skarm/xmlsec/xmldsig"
	"github.com/skarm/xmlsec/xsd"

	"github.com/skarm/xmlsec/xades"
)

func propertySchemas(t *testing.T) *xades.PropertySchemas {
	t.Helper()
	dir := os.Getenv("XADES_SCHEMA_DIR")
	if dir == "" {
		t.Skip("set XADES_SCHEMA_DIR to ETSI v1.3.1 schemas and their W3C 2008 dependency")
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	schemas, err := xades.CompilePropertySchemas(t.Context(), read("1913201-XAdES01903v132.xsd"), read("1913201-XAdES01903v141.xsd"), read("xmldsig-core-schema-2008.xsd"))
	if err != nil {
		t.Fatal(err)
	}
	return schemas
}

func TestPropertySchemaPins(t *testing.T) {
	if _, err := xades.CompilePropertySchemas(t.Context(), []byte("<schema/>"), nil, nil); err == nil {
		t.Fatal("untrusted schema")
	}
}

type propertyCase struct {
	name  string
	raw   string
	valid bool
}

func schemaCases() []propertyCase {
	const pre = `<x:UnsignedDataObjectProperties xmlns:x="http://uri.etsi.org/01903/v1.3.2#" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xs="http://www.w3.org/2001/XMLSchema"><x:UnsignedDataObjectProperty><value xsi:type="xs:`
	const post = `</value></x:UnsignedDataObjectProperty></x:UnsignedDataObjectProperties>`
	const notice = `<SPUserNotice xmlns="http://uri.etsi.org/01903/v1.3.2#"><NoticeRef><Organization>Example</Organization><NoticeNumbers><int>1</int><int>-9999999999999999999999999999</int></NoticeNumbers></NoticeRef></SPUserNotice>`
	cases := make([]propertyCase, 0, 41)
	cases = append(cases, []propertyCase{
		{"large notice number", notice, true},
		{"non-integer notice number", strings.Replace(notice, "-9", "-9.", 1), false},
		{"empty", `<UnsignedDataObjectProperties xmlns="http://uri.etsi.org/01903/v1.3.2#"/>`, false},
		{"unknown attribute", unsignedExtensions, false},
		{"valid unsigned signature", `<UnsignedSignatureProperties xmlns="http://uri.etsi.org/01903/v1.3.2#"><AnyValidationData xmlns="http://uri.etsi.org/01903/v1.4.1#"/></UnsignedSignatureProperties>`, true},
		{"empty unsigned signature", `<UnsignedSignatureProperties xmlns="http://uri.etsi.org/01903/v1.3.2#"/>`, false},
		{"wrong extension namespace", `<UnsignedSignatureProperties xmlns="http://uri.etsi.org/01903/v1.3.2#"><AnyValidationData/></UnsignedSignatureProperties>`, false},
		{"misplaced unsigned data", `<UnsignedSignatureProperties xmlns="http://uri.etsi.org/01903/v1.3.2#"><UnsignedDataObjectProperty/></UnsignedSignatureProperties>`, false},
		{"archive", `<ArchiveTimeStamp xmlns="http://uri.etsi.org/01903/v1.4.1#" Id="archive"><EncapsulatedTimeStamp xmlns="http://uri.etsi.org/01903/v1.3.2#">TQ==</EncapsulatedTimeStamp></ArchiveTimeStamp>`, true},
		{"archive child namespace", `<ArchiveTimeStamp xmlns="http://uri.etsi.org/01903/v1.4.1#"><EncapsulatedTimeStamp>TQ==</EncapsulatedTimeStamp></ArchiveTimeStamp>`, false},
		{"duplicate ID", `<ArchiveTimeStamp xmlns="http://uri.etsi.org/01903/v1.4.1#" Id="archive"><EncapsulatedTimeStamp Id="archive" xmlns="http://uri.etsi.org/01903/v1.3.2#">TQ==</EncapsulatedTimeStamp></ArchiveTimeStamp>`, false},
		{"wrong ID", `<TimeStampValidationData xmlns="http://uri.etsi.org/01903/v1.4.1#" Id="a:b"/>`, false},
		{"signature URI", `<TimeStampValidationData xmlns="http://uri.etsi.org/01903/v1.4.1#" URI="https://example.invalid/a b#local" Id="ts"/>`, true},
	}...)
	for _, pair := range []struct{ kind, good, bad string }{
		{"duration", "-P2Y3M4DT5H6M7.890S", "P1YT"},
		{"duration", "P12M", "P1.5Y"},
		{"time", "24:00:00+14:00", "24:00:01Z"},
		{"time", "01:02:03.123456789012-14:00", "12:00:00+14:01"},
		{"date", "2000-02-29+14:00", "1900-02-29Z"},
		{"date", "-0012-11-02", "0000-01-01"},
		{"dateTime", "2024-02-29T24:00:00Z", "2024-02-30T00:00:00Z"},
		{"dateTime", "2026-01-01T12:30:45.123456789123-13:45", "2024-01-01T00:00:00+15:00"},
		{"base64Binary", " T Q = = ", "TR=="},
		{"base64Binary", "YWJjZA==", "YQ="},
		{"anyURI", " ../a b#name ", "https://host/%XX"},
		{"NCName", "α-1", "1abc"},
		{"NCName", "name", "bad:prefix"},
		{"ID", "_id", "a:b"},
	} {
		cases = append(cases, propertyCase{pair.kind + "/" + pair.good, pre + pair.kind + `">` + pair.good + post, true}, propertyCase{pair.kind + "/" + pair.bad, pre + pair.kind + `">` + pair.bad + post, false})
	}
	return cases
}

func TestPropertySchemas(t *testing.T) {
	schema := propertySchemas(t)
	for _, tc := range schemaCases() {
		t.Run(tc.name, func(t *testing.T) {
			_, err := schema.Validate(t.Context(), baselineDocument(t, tc.raw))
			if tc.valid && err != nil || !tc.valid && !errors.Is(err, xsd.ErrValidation) {
				t.Fatal(tc.name, err)
			}
		})
	}
}

func TestPropertySchemaBaseline(t *testing.T) {
	schema := propertySchemas(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der := certificate(t, key, 1)
	src := input(t)
	opts := xades.BaselineSignOptions{
		Template:   xmldsig.SignatureTemplate{SignatureMethod: xmldsig.ECDSASHA256, References: []xmldsig.ReferenceTemplate{{URI: "#invoice-1", Transforms: []reference.Transform{{Algorithm: reference.EnvelopedSignature}}}}},
		Properties: xades.BaselineProperties{SigningTime: time.Now().UTC()},
		Validation: xades.BaselineVerifyOptions{Schemas: schema},
	}
	if _, _, err := xades.SignBaseline(t.Context(), src, src.Root(), key, der, opts); err != nil {
		t.Fatal(err)
	}
	opts.UnsignedDataObjectProperties = baselineDocument(t, unsignedExtensions).Root()
	calls := 0
	if doc, _, err := xades.SignBaseline(t.Context(), src, src.Root(), baselineRecordingSigner{Signer: key, calls: &calls}, der, opts); !errors.Is(err, xsd.ErrValidation) || calls != 0 || doc != nil {
		t.Fatal("unexpected validation", err, calls)
	}
}

func TestPropertySchemaUnsignedSignature(t *testing.T) {
	schema := propertySchemas(t)
	path := makeBaselinePath(t)
	src := input(t)
	opts := policyOptions(path, testLocalPolicy)
	opts.Validation.Schemas = schema
	signed, _, err := xades.SignBaseline(t.Context(), src, src.Root(), path.signer, path.leaf.Raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	xml, err := signed.XML(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	const end = "</xades:UnsignedSignatureProperties>"
	for _, tc := range []struct {
		property string
		valid    bool
	}{
		{`<xades141:AnyValidationData/>`, true},
		{`<xades141:SPDocSpecification><xades:Identifier>urn:format</xades:Identifier></xades141:SPDocSpecification>`, false},
		{`<xades:UnsignedDataObjectProperty/>`, false},
	} {
		doc := baselineDocument(t, strings.Replace(string(xml), end, tc.property+end, 1))
		_, err := xades.VerifyBaseline(t.Context(), doc, xmldsig.Signatures(doc)[0], path.leaf.Raw, opts.Validation)
		if (err == nil) != tc.valid {
			t.Fatal(tc.property, err)
		}
	}
}
