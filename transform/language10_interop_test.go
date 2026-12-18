//go:build interop

package transform_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareLibxmlXPath10Clauses(t *testing.T) {
	binary, err := exec.LookPath("xmllint")
	if err != nil {
		t.Skip("xmllint unavailable")
	}
	checkLanguage10(t, xpath10Cases(), compareLanguage10("libxml2", xpath10Runner(t), func(t *testing.T, id, expr string) string {
		cmd := exec.CommandContext(t.Context(), binary, "--nonet", "--xpath", expr, "-")
		cmd.Stdin = strings.NewReader(language10Input(id, true))
		result, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, result)
		}
		return strings.TrimSuffix(string(result), "\n")
	}))
}

func TestCompareLibxslt10Clauses(t *testing.T) {
	binary, err := exec.LookPath("xsltproc")
	if err != nil {
		t.Skip("xsltproc unavailable")
	}
	dir := t.TempDir()
	for file, content := range module10() {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	checkLanguage10(t, xslt10Cases(), compareLanguage10("libxslt", xslt10Runner(t), func(t *testing.T, id, style string) string {
		// libxslt resolves the fragment as part of the filename. Resolve
		// the embedded module by ID with libxml2 before inclusion.
		if strings.Contains(style, "embed.xml#sheet") {
			xml, err := exec.LookPath("xmllint")
			if err != nil {
				t.Skip("xmllint required for embedded module selection")
			}
			module, err := exec.CommandContext(t.Context(), xml, "--nonet", "--xpath", "id('sheet')", filepath.Join(dir, "embed.xml")).Output()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "embedded.xsl"), module, 0o600); err != nil {
				t.Fatal(err)
			}
			style = strings.Replace(style, "embed.xml#sheet", "embedded.xsl", 1)
		}
		path := filepath.Join(dir, "main.xsl")
		if err := os.WriteFile(path, []byte(style), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), binary, "--nonet", "--novalid", path, "-")
		cmd.Stdin = strings.NewReader(xslt10Input(id, true))
		var diagnostics strings.Builder
		cmd.Stderr = &diagnostics
		result, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v: %s", err, diagnostics.String())
		}
		if id == "13" && diagnostics.Len() != 0 {
			return strings.TrimSpace(diagnostics.String()) + "|" + string(result)
		}
		return normalizeOutput10(style, string(result))
	}))
}

func compareLanguage10(oracle string, local, reference language10Runner) language10Runner {
	return func(t *testing.T, id, source string) string {
		got := local(t, id, source)
		want := reference(t, id, source)
		if got != want {
			t.Fatalf("engine=%q, %s=%q", got, oracle, want)
		}
		t.Log("P3_ORACLE " + oracle)
		return got
	}
}
