//go:build interop

package interop_test

import (
	"bytes"
	"crypto"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/skarm/xmlsec/evidence/ers"
)

func TestERSCMSTransferBouncyCastle(t *testing.T) {
	selected(t, "opensaml")
	f := newERSFixture(t)
	cp := f.work + string(os.PathListSeparator) + os.Getenv("OPENSAML_CLASSPATH")
	dir := filepath.Join(f.interopFixture.root, "tests", "interop", "testdata")
	command(t, f.interopFixture, true, nil, "javac", "-cp", cp, "-d", f.work, filepath.Join(dir, "ERSSigned.java"))
	raw, content, sid, _ := ersMultiSigner(t, f)
	dotnet := read(t, "../../cms/testdata/countersignature-dotnet.der")
	var files []string
	for _, tc := range []struct {
		name              string
		raw, content, sid []byte
	}{
		{"cosigned", raw, content, sid},
		{"countersigned", dotnet, []byte("Independent .NET countersignature fixture"), nil},
	} {
		for _, method := range []string{"internal", "external"} {
			t.Run(tc.name+"/"+method, func(t *testing.T) {
				// Keep all inputs alive until the .NET pass completes.
				work := filepath.Join(f.work, tc.name+"-"+method)
				if err := os.Mkdir(work, 0o700); err != nil {
					t.Fatal(err)
				}
				selection := tc.content
				if method == "internal" {
					selection = nil
				}
				write(t, filepath.Join(work, "signed.der"), tc.raw)
				write(t, filepath.Join(work, "sid.der"), tc.sid)
				n := 1
				if tc.sid != nil {
					n = 2
				}
				write(t, filepath.Join(work, "signers.txt"), []byte(strconv.Itoa(n)))
				opts := f.verify
				opts.CMSFirstSignerID = tc.sid
				createTransferRecords(t, f, work, tc.raw, selection, opts)
				command(t, f.interopFixture, true, nil, "java", "-cp", cp, "ERSSigned", work, method)
				for i := range 5 {
					path := filepath.Join(work, fmt.Sprintf("bc-%d.der", i))
					files = append(files, path)
					wire := read(t, path)
					got, original, err := ers.ExtractCMSRecord(t.Context(), wire, selection, opts)
					if err != nil || !bytes.Equal(original, tc.raw) || !bytes.Equal(got, read(t, filepath.Join(work, fmt.Sprintf("er-%d.der", i)))) {
						t.Fatal("BC projection", i, err)
					}
					data, _ := command(t, f.interopFixture, true, wire, "openssl", "cms", flagVerify, flagBinary, "-inform", "DER", "-noverify")
					if !bytes.Equal(data, tc.content) {
						t.Fatal("changed signed data", i)
					}
				}
			})
		}
	}
	if os.Getenv("XMLSEC_ERS_DOTNET") == "1" && !t.Failed() {
		project := write(t, filepath.Join(f.work, "ERSSigned.csproj"), read(t, "../../cms/testdata/countersignature-dotnet/CounterFixture.csproj"))
		write(t, filepath.Join(f.work, "ERSSigned.cs"), read(t, filepath.Join(dir, "ERSSigned.cs")))
		command(t, f.interopFixture, true, nil, "dotnet", append([]string{"run", "--project", project, "--"}, files...)...)
		t.Log("verified all 20 containers with .NET SignedCms")
	}
}

func createTransferRecords(t *testing.T, f ersFixture, work string, raw, content []byte, opts ers.VerifyOptions) {
	t.Helper()
	ctx := t.Context()
	at := strconv.FormatInt(f.verify.Now.Unix(), 10)
	var record, wire, previous, sequence []byte
	var err error
	algorithm := crypto.SHA256
	for i, hash := range []crypto.Hash{crypto.SHA256, 0, crypto.SHA384, 0, crypto.SHA512} {
		if hash != 0 {
			algorithm = hash
		}
		issuer := f.options(t, int64(i+1), algorithm).Issuer
		switch {
		case i == 0:
			record, err = ers.IssueCMSRecord(ctx, raw, content, hash, issuer, f.verify)
		case hash == 0:
			wire, err = ers.RenewCMS(ctx, wire, content, 0, issuer, opts)
			if err == nil {
				record, _, err = ers.ExtractCMSRecord(ctx, wire, content, opts)
			}
		default:
			record, err = ers.RenewCMSRecord(ctx, record, raw, content, hash, issuer, f.verify)
		}
		if err != nil {
			t.Fatal(i, err)
		}
		wire, err = ers.EmbedCMSRecord(ctx, record, raw, content, opts)
		if err != nil {
			t.Fatal("embed", i, err)
		}
		input := previous
		if hash != 0 {
			input = transferInput(hash, raw, content, sequence)
		}
		sequence, previous = lastERSStamp(t, record)
		checkERSBinding(t, f.interopFixture, previous, f.root, at, input)
		write(t, filepath.Join(work, fmt.Sprintf("er-%d.der", i)), record)
		write(t, filepath.Join(work, fmt.Sprintf("embedded-%d.der", i)), wire)
	}
}

// Each new chain binds the exact preceding sequence to each archived object.
func transferInput(hash crypto.Hash, raw, content, sequence []byte) []byte {
	digest := func(data []byte) []byte {
		h := hash.New()
		h.Write(data)
		return h.Sum(nil)
	}
	pair := func(data []byte) []byte {
		if sequence == nil {
			return data
		}
		return append(digest(data), digest(sequence)...)
	}
	if content == nil {
		return pair(raw)
	}
	return sortedERSInput([][]byte{digest(pair(raw)), digest(pair(content))})
}
