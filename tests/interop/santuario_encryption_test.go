//go:build interop

package interop_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/skarm/xmlsec/internal/tree"
	"github.com/skarm/xmlsec/xmlenc"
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
	for _, recipe := range []encryptionRecipe{{mode: nameRSA, bits: 256}, {mode: nameWrap, bits: 256, wrap: 128}} {
		t.Run("KeySize/"+recipe.mode, func(t *testing.T) {
			algorithm, size := enc11+"rsa-oaep", "2048"
			if recipe.mode == nameWrap {
				algorithm, size = enc+"kw-aes128", "128"
			}
			c := suite.prepare(t, recipe, false)
			c.task["Serialization"] = xmlenc.SerializationOptions{DataKeySize: true, TransportKeySize: true}
			raw := probeData(t, f, "nextprobe", c.task)
			write(t, c.ours, raw)
			run(t, "binary", recipe.mode, c.decryptKey, c.ours, c.output, c.theirs, 256)
			comparePlain(t, f, read(t, c.output), c.plain, false)
			methods := nodes(tree.Root(xmlDoc(t, read(t, c.theirs))), enc, "EncryptionMethod")
			if len(methods) != 2 ||
				attr(methods[0], "Algorithm") != enc11+"aes256-gcm" || text(one(t, methods[0], enc, "KeySize")) != "256" ||
				attr(methods[1], "Algorithm") != algorithm || text(one(t, methods[1], enc, "KeySize")) != size {
				t.Fatal("missing explicit GCM or wrapping key size")
			}
			c.task[nameMode] = "decrypt" + c.suffix
			c.task[nameKey] = c.decryptKey
			c.task[nameInput] = c.theirs
			comparePlain(t, f, probeData(t, f, "nextprobe", c.task), c.plain, false)
			suite.keySizeVariants(t, c, raw, func(t *testing.T, input, output, rejected string) {
				if rejected != "" {
					run(t, "number-error", recipe.mode, c.decryptKey, input, output, rejected, 256)
					noOutput(t, output)
					return
				}
				run(t, "read", recipe.mode, c.decryptKey, input, output, c.theirs, 256)
				comparePlain(t, f, read(t, output), c.plain, false)
			})
		})
	}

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
			compat := copyTask(c.task)
			compat["Serialization"] = xmlenc.SerializationOptions{DataKeySize: true, TransportKeySize: r.wrap > 0, EmptyContentCDATA: true}
			wire := probeData(t, f, "nextprobe", compat)
			compatFile := write(t, filepath.Join(t.TempDir(), "empty-cdata.xml"), wire)
			run(t, nameContent, kind, c.decryptKey, compatFile, c.output, c.theirs, r.bits)
			equalXML(t, f, c.original, read(t, c.output))
			run(t, nameContent, kind, c.decryptKey, c.ours, c.output, c.theirs, r.bits)
			equalXML(t, f, c.original, read(t, c.output))
			c.task[nameMode] = "decrypt-content" + c.suffix
			c.task[nameInput] = c.theirs
			c.task["Selection"] = nameEncryptedData
			c.task[nameKey] = c.decryptKey
			equalXML(t, f, c.original, probeData(t, f, "nextprobe", c.task))
			dir := t.TempDir()
			c.task[nameInput] = write(t, filepath.Join(dir, "bad-java.xml"), corruptCipher(t, read(t, c.theirs)))
			probe(t, f, "nextprobe", c.task, false)
			bad := write(t, filepath.Join(dir, "bad-go.xml"), corruptCipher(t, c.raw))
			output := filepath.Join(dir, "restored.xml")
			run(t, "bad-tag", kind, c.decryptKey, bad, output, c.theirs, r.bits)
			noOutput(t, output)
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
			suite.cbcPaddingCases(t, c, raw, func(length, blockBytes int, plain, wire []byte) {
				c.task[nameInput] = c.ours
				c.output = filepath.Join(t.TempDir(), "output")
				write(t, c.ours, wire)
				if length == 0 || length > blockBytes {
					probe(t, f, "nextprobe", c.task, false)
					run(t, "invalid", data.kind, c.decryptKey, c.ours, c.output, c.theirs, data.bits)
					noOutput(t, c.output)
					return
				}
				run(t, "binary", data.kind, c.decryptKey, c.ours, c.output, c.theirs, data.bits)
				expected := plain[:len(plain)-length]
				comparePlain(t, f, read(t, c.output), expected, false)
				comparePlain(t, f, probeData(t, f, "nextprobe", c.task), expected, false)
				c.task[nameInput] = c.theirs
				comparePlain(t, f, probeData(t, f, "nextprobe", c.task), expected, false)
			})
		})
	}
}
