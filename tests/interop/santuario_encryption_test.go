//go:build interop

package interop_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/skarm/xmlsec/internal/tree"
)

func TestSantuarioEncryption(t *testing.T) {
	selected(t, "opensaml")
	f := newInteropFixture(t)
	cp := f.work + string(os.PathListSeparator) + os.Getenv("OPENSAML_CLASSPATH")
	command(t, f, true, nil, "javac", "-cp", cp, "-d", f.work, filepath.Join(f.root, "tests/interop/testdata/EncryptionOracle.java"))
	run := func(t *testing.T, mode, kind, key, input, output, foreign string, bits int) {
		t.Helper()
		command(t, f, true, nil, "java", "-cp", cp, "EncryptionOracle", mode, kind, key, input, output, foreign, strconv.Itoa(bits))
	}
	key := generateKey(t, f.work, nameRSASHA256)
	suite := encryptionSuite{fixture: f, dir: f.work, key: key}
	t.Run("KeySize", func(t *testing.T) {
		c := suite.prepare(t, encryptionRecipe{mode: nameRSA, bits: 256}, false)
		raw := probeData(t, f, "nextprobe", c.task)
		raw = insertKeySize(t, raw, enc11+"aes256-gcm", "256")
		raw = insertKeySize(t, raw, enc11+"rsa-oaep", "2048")
		write(t, c.ours, raw)
		run(t, "binary", nameRSA, c.decryptKey, c.ours, c.output, c.theirs, 256)
		comparePlain(t, f, read(t, c.output), c.plain, false)
		methods := nodes(tree.Root(xmlDoc(t, read(t, c.theirs))), enc, "EncryptionMethod")
		if len(methods) != 2 ||
			attr(methods[0], "Algorithm") != enc11+"aes256-gcm" || text(one(t, methods[0], enc, "KeySize")) != "256" ||
			attr(methods[1], "Algorithm") != enc11+"rsa-oaep" || text(one(t, methods[1], enc, "KeySize")) != "2048" {
			t.Fatal("missing explicit GCM or OAEP key size")
		}
		c.task[nameMode] = "decrypt"
		c.task[nameKey] = c.decryptKey
		c.task[nameInput] = c.theirs
		comparePlain(t, f, probeData(t, f, "nextprobe", c.task), c.plain, false)
	})

	content := selectedEncryptionSuite{fixture: f, dir: f.work, key: key, kind: nameContent}
	_, forms := selectedEncryptionForms()
	for _, r := range selectedEncryptionRecipes(nameContent) {
		if r.form != nameEmpty {
			continue
		}
		t.Run(fmt.Sprintf("empty/GCM%d/wrap%d", r.bits, r.wrap), func(t *testing.T) {
			c := content.prepare(t, forms, r)
			kind := nameRSA
			if r.wrap > 0 {
				kind = nameWrap
			}
			run(t, nameContent, kind, c.decryptKey, c.ours, c.output, c.theirs, r.bits)
			equalXML(t, f, c.original, read(t, c.output))
			c.task[nameMode] = "decrypt-content" + c.suffix
			c.task[nameInput] = c.theirs
			c.task["Selection"] = nameEncryptedData
			c.task[nameKey] = c.decryptKey
			equalXML(t, f, c.original, probeData(t, f, "nextprobe", c.task))
		})
	}

	for _, data := range []struct {
		algorithm, kind string
		bits            int
	}{{"aes128-cbc", "aes", 128}, {"aes192-cbc", "aes", 192}, {"aes256-cbc", "aes", 256}, {"tripledes-cbc", "des", 192}} {
		t.Run(data.algorithm, func(t *testing.T) {
			c := suite.prepare(t, encryptionRecipe{mode: nameDirect, bits: data.bits, data: enc + data.algorithm, dataLegacy: true}, false)
			raw := probeData(t, f, "nextprobe", c.task)
			c.task[nameMode] = "decrypt-direct"
			c.task[nameInput] = c.ours
			suite.cbcPaddingCases(t, c, raw, func(length byte, plain, wire []byte) {
				write(t, c.ours, wire)
				if length == 0 {
					probe(t, f, "nextprobe", c.task, false)
					run(t, "invalid", data.kind, c.decryptKey, c.ours, c.output, c.theirs, data.bits)
					noOutput(t, c.output)
					return
				}
				run(t, "binary", data.kind, c.decryptKey, c.ours, c.output, c.theirs, data.bits)
				expected := plain[:len(plain)-1]
				comparePlain(t, f, read(t, c.output), expected, false)
				comparePlain(t, f, probeData(t, f, "nextprobe", c.task), expected, false)
				c.task[nameInput] = c.theirs
				comparePlain(t, f, probeData(t, f, "nextprobe", c.task), expected, false)
			})
		})
	}
}
