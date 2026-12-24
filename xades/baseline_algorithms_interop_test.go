//go:build interop

package xades_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skarm/xmlsec/document"
	"github.com/skarm/xmlsec/internal/testutil/testcert"
	"github.com/skarm/xmlsec/xades"
)

func TestAlgorithmScheduleJDK(t *testing.T) {
	path := makeBaselinePath(t)
	dir := t.TempDir()
	write := func(file string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, file), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("leaf.der", path.leaf.Raw)
	for label, encoding := range map[string]string{"default": "", "BER": xades.PKIBER, "DER": xades.PKIDER} {
		d, err := (xades.EncapsulatedPKI{ID: "Cert", Encoding: encoding, Raw: path.leaf.Raw}).Document(t.Context(), decodeCertificate)
		if err != nil {
			t.Fatal(err)
		}
		write(label+".xml", mustXML(t, d))
	}
	now := testcert.Now()
	src := input(t)
	opts := path.options("")
	opts.Validation.Algorithms = &xades.AlgorithmCheck{Schedule: schedule(t, 256, now), At: now.Add(-time.Nanosecond)}
	d, r, err := xades.SignBaseline(t.Context(), src, src.Root(), path.signer, path.leaf.Raw, opts)
	if err != nil {
		t.Fatal(err)
	}
	write("signed.xml", mustXML(t, d))
	out, err := exec.CommandContext(t.Context(), "java", "testdata/AlgorithmSchedule.java", dir, now.Format(time.RFC3339Nano)).CombinedOutput()
	if err != nil {
		t.Fatal(err, string(out))
	}
	results := make([]string, 0, 4)
	for _, bits := range []int{256, 384} {
		for _, at := range []time.Time{now.Add(-time.Nanosecond), now} {
			opts.Validation.Algorithms = &xades.AlgorithmCheck{Schedule: schedule(t, bits, now), At: at}
			_, err := xades.VerifyBaseline(t.Context(), d, r.Basic().Signature().Signature(), path.leaf.Raw, opts.Validation)
			results = append(results, strconv.FormatBool(err == nil))
		}
	}
	if strings.Join(results, "\n") != strings.TrimSpace(string(out)) {
		t.Fatal(results, string(out))
	}
	raw, err := os.ReadFile(filepath.Join(dir, "jdk.xml"))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := document.Parse(t.Context(), raw, document.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	got, err := xades.DecodeEncapsulatedPKI(t.Context(), peer.Root(), decodeCertificate)
	if err != nil || !bytes.Equal(got.Raw, path.leaf.Raw) {
		t.Fatal(err)
	}
}
