//go:build interop

package document_test

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestXMLContractsJAXP(t *testing.T) {
	java, e := exec.LookPath("java")
	if e != nil {
		t.Skip("Java unavailable")
	}
	rows := contracts(t)
	var input bytes.Buffer
	enc := base64.StdEncoding.EncodeToString
	for _, c := range rows {
		d, err := c.parse(t.Context(), true)
		if err != nil {
			t.Fatal(c.ID, err)
		}
		var wire bytes.Buffer
		if _, err = d.WriteXML(t.Context(), &wire, 65536); err != nil {
			t.Fatal(c.ID, err)
		}
		good, ext := c.input(true)
		bad, badExt := c.input(false)
		charset := ""
		if c.ID == "N-XML-TRANSPORT-ENCODING" {
			charset = "ISO-8859-1"
		}
		fmt.Fprintf(&input, "%s\t%s\t%s\t%s\t%s\t%s\n", enc(good), enc([]byte(ext)), enc(wire.Bytes()), enc(bad), enc([]byte(badExt)), charset)
	}
	cmd := exec.CommandContext(t.Context(), java, "testdata/XMLContracts.java")
	cmd.Stdin = &input
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, e := cmd.Output()
	if e != nil {
		t.Fatal(e, stderr.String())
	}
	results := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(results) != len(rows) {
		t.Fatal(len(results), stderr.String())
	}
	for i, c := range rows {
		t.Run(c.ID, func(t *testing.T) {
			// JAXP does not enforce every DTD namespace rule and may handle
			// ordinary errors differently. Check both the agreeing side and
			// the exact discrepancy. Never treat a different tree as agreement.
			switch c.ID {
			case "N-XML-GRAMMAR-VersionNum", "N-XML-VERSION-NUMBER", "N-XML-ORDINARY-ERROR":
				if results[i] != "reject/reject" {
					t.Fatal(results[i])
				}
				checkXMLPeer(t, c, true)
			case "N-XML-WFC-indtd", "N-XML-SYSTEM-FRAGMENT", "N-XML-NONVALIDATING-DECLARATIONS", "N-XML-NONVALIDATING-UNREAD":
				if results[i] != "same/accept" {
					t.Fatal(results[i])
				}
				checkXMLPeer(t, c, false)
			case "N-XML-ENTITY-UNPARSED-VALUE", "N-XML-PREDEFINED-DECLARATIONS", "N-NS-GRAMMAR-doctypedecl", "N-NS-GRAMMAR-elementdecl", "N-NS-GRAMMAR-cp", "N-NS-GRAMMAR-Mixed", "N-NS-GRAMMAR-AttlistDecl", "N-NS-GRAMMAR-AttDef", "N-NS-NAMES":
				if results[i] != "same/accept" {
					t.Fatal(results[i])
				}
			default:
				if results[i] != "same/reject" {
					t.Fatal(results[i])
				}
				return
			}
			t.Log("JAXP difference", results[i])
		})
	}
}

func checkXMLPeer(t *testing.T, c xmlContract, good bool) {
	t.Helper()
	bin, e := exec.LookPath("xmllint")
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	input, _ := c.input(good)
	cmd := exec.CommandContext(t.Context(), bin, "--nonet", "--noent", "--noout", "-")
	cmd.Dir = dir
	cmd.Stdin = bytes.NewReader(input)
	out, e := cmd.CombinedOutput()
	// libxml2 2.15.4 reports an undeclared parameter entity as a parser
	// error but xmllint can still exit zero. Require the exact diagnostic.
	if !good && e == nil {
		entity := ""
		switch c.ID {
		case "N-XML-WFC-indtd":
			entity = "missing"
		case "N-XML-NONVALIDATING-DECLARATIONS", "N-XML-NONVALIDATING-UNREAD":
			entity = "bad"
		}
		if entity != "" && strings.HasPrefix(string(out), "-:1: parser error : Entity '"+entity+"' not defined\n") {
			t.Log("xmllint diagnosed the undeclared entity with exit status zero")
			return
		}
	}
	if (e == nil) != good || cmd.ProcessState == nil || !cmd.ProcessState.Exited() {
		t.Fatal(e, string(out))
	}
}

func TestXMLListTypesLibxml(t *testing.T) {
	bin, e := exec.LookPath("xmllint")
	if e != nil {
		t.Skip(e)
	}
	dir := t.TempDir()
	for _, typ := range []string{"IDREFS", "NMTOKENS"} {
		for _, value := range []string{"a b", "a !", ""} {
			raw := `<!DOCTYPE r [<!ELEMENT r (e,e)><!ELEMENT e EMPTY><!ATTLIST e id ID #REQUIRED><!ATTLIST r v ` + typ + ` #REQUIRED>]><r v="` + value + `"><e id="a"/><e id="b"/></r>`
			path := filepath.Join(dir, "input.xml")
			if e := os.WriteFile(path, []byte(raw), 0o600); e != nil {
				t.Fatal(e)
			}
			cmd := exec.CommandContext(t.Context(), bin, "--nonet", "--valid", "--noout", path)
			out, e := cmd.CombinedOutput()
			if (e == nil) != (value == "a b") || cmd.ProcessState == nil || !cmd.ProcessState.Exited() {
				t.Fatal(typ, value, e, string(out))
			}
		}
	}
}
