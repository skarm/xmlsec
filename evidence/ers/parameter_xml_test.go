package ers_test

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/xmlsec/evidence/ers"
	"github.com/skarm/xmlsec/timestamp"
)

func TestArchiveParameterXML(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	opt, issuer := testAlternative(t, true)
	const pin = `<m:Profile xmlns:m="urn:example:archive" ref="key-1" rev="2"><m:Nonce>AAEC</m:Nonce><!--archive--></m:Profile>`
	opt.Encryption = &ers.Encryption{Type: derERSPolicy(), ParameterXML: []byte(pin), CiphertextOnly: true}
	objects := []ers.XMLObject{{Data: []byte("archived ciphertext")}}
	issue := ers.XMLIssueOptions{Verification: opt, Issuer: issuer}
	wire, err := ers.IssueXML(ctx, objects, issue)
	if err != nil {
		t.Fatal(err)
	}
	for _, hash := range []crypto.Hash{0, crypto.SHA384, 0, crypto.SHA512, 0} {
		issue.Hash = hash
		wire, err = ers.RenewXML(ctx, wire, objects, issue)
		if err != nil {
			t.Fatal(err)
		}
	}
	replace := func(from, to string) []byte {
		t.Helper()
		if bytes.Count(wire, []byte(from)) != 1 {
			t.Fatalf("missing or ambiguous %q in %s", from, wire)
		}
		return bytes.Replace(wire, []byte(from), []byte(to), 1)
	}
	reordered := replace(`ref="key-1" rev="2"`, `rev="2" ref="key-1"`)
	if result, err := ers.VerifyXML(ctx, reordered, objects, opt); err != nil || len(result.TokensSHA256()) != 6 {
		t.Fatal(err)
	}
	issue.Issuer = ers.TokenIssuerFunc(func(context.Context, timestamp.Imprint) ([]byte, error) {
		t.Fatal("metadata mismatch reached issuer")
		return nil, ers.ErrPolicy
	})
	for _, modified := range [][]byte{
		replace("key-1", "key-2"),
		replace("AAEC</m:Nonce>", "AQID</m:Nonce>"),
		replace("<!--archive-->", ""),
		replace("urn:example:archive", "urn:other"),
		replace("</m:Profile>", "</m:Profile>mixed"),
		replace("</m:Profile>", "</m:Profile><Extra/>"),
	} {
		if result, err := ers.VerifyXML(ctx, modified, objects, opt); result != nil || err == nil {
			t.Fatal("modified metadata accepted")
		}
		if result, err := ers.RenewXML(ctx, modified, objects, issue); result != nil || err == nil {
			t.Fatal("modified metadata renewed")
		}
	}
}

func TestArchiveParameterXMLPolicy(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	opts, _ := testAlternative(t, true)
	issuer := ers.TokenIssuerFunc(func(context.Context, timestamp.Imprint) ([]byte, error) {
		t.Fatal("invalid option reached issuer")
		return nil, ers.ErrPolicy
	})
	objects := []ers.XMLObject{{Data: []byte("ciphertext")}}
	valid := []byte(`<Profile xmlns="urn:app"/>`)
	for _, profile := range []ers.Encryption{
		{ParameterXML: []byte{}},
		{ParameterXML: []byte("<Unqualified/>")},
		{ParameterXML: []byte("<!DOCTYPE Profile>" + string(valid))},
		{ParameterXML: []byte("<!--outside-->" + string(valid))},
		{ParameterXML: append(bytes.Clone(valid), valid...)},
		{ParameterXML: make([]byte, 1<<20+1)},
		{ParameterXML: valid, Parameters: []byte("other")},
		{ParameterXML: valid, ParameterSequenceDER: []byte{0x30, 2, 5, 0}},
	} {
		profile.Type = derERSPolicy()
		profile.CiphertextOnly = true
		opts.Encryption = &profile
		if wire, err := ers.IssueXML(ctx, objects, ers.XMLIssueOptions{Issuer: issuer, Verification: opts}); wire != nil || err == nil {
			t.Fatal("invalid XML profile accepted")
		}
	}
	// Escaping the CDATA text expands the canonical form beyond 1 MiB.
	expanded := `<Profile xmlns="urn:app"><![CDATA[` + strings.Repeat("&", 220000) + `]]></Profile>`
	opts.Encryption = &ers.Encryption{Type: derERSPolicy(), ParameterXML: []byte(expanded), CiphertextOnly: true}
	if wire, err := ers.IssueXML(ctx, objects, ers.XMLIssueOptions{Issuer: issuer, Verification: opts}); wire != nil || !errors.Is(err, ers.ErrLimit) {
		t.Fatal("canonical parameter size limit", err)
	}

	derOpts, _ := testAlternative(t, false)
	derOpts.Encryption = &ers.Encryption{Type: derERSPolicy(), ParameterXML: valid, CiphertextOnly: true}
	if wire, err := ers.IssueDER(ctx, [][]byte{objects[0].Data}, crypto.SHA256, issuer, derOpts); wire != nil || !errors.Is(err, ers.ErrPolicy) {
		t.Fatal("XML parameters accepted in DER", err)
	}
}
