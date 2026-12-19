//go:build interop

package xmldsig_test

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/fips140"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- Historical cross-check only.
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"testing"

	"github.com/skarm/xmlsec/xmldsig"
)

type archiveBC struct {
	key *rsa.PublicKey
	in  io.Writer
	out *bufio.Scanner
}

func (b archiveBC) PublicRSA() *rsa.PublicKey { return b.key }
func (b archiveBC) SignRSA(_ string, info []byte, p *xmldsig.ArchivePSS) ([]byte, error) {
	if _, err := fmt.Fprintln(b.in, "sign", p.Hash, p.SaltLength, p.Trailer, base64.StdEncoding.EncodeToString(info)); err != nil {
		return nil, err
	}
	if !b.out.Scan() {
		return nil, io.ErrUnexpectedEOF
	}
	return base64.StdEncoding.DecodeString(b.out.Text())
}

func (b archiveBC) VerifyPSS(key *rsa.PublicKey, info, value []byte, p xmldsig.ArchivePSS) error {
	spki, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return err
	}
	enc := base64.StdEncoding.EncodeToString
	if _, err = fmt.Fprintln(b.in, "verify", p.Hash, p.SaltLength, p.Trailer, enc(info), enc(spki), enc(value)); err != nil {
		return err
	}
	if !b.out.Scan() {
		return io.ErrUnexpectedEOF
	}
	if b.out.Text() != "true" {
		return xmldsig.ErrSignature
	}
	return nil
}

func TestArchivePSSBC(t *testing.T) {
	jar := os.Getenv("BCPROV_JAR")
	if jar == "" || fips140.Enabled() {
		t.Skip("requires bcprov outside FIPS mode")
	}
	cmd := exec.CommandContext(t.Context(), "java", "-cp", jar, "testdata/ArchivePSS.java")
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		in.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	}()
	scan := bufio.NewScanner(out)
	if !scan.Scan() {
		t.Fatal("no public key")
	}
	raw, err := base64.StdEncoding.DecodeString(scan.Text())
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.ParsePKIXPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	b := archiveBC{key.(*rsa.PublicKey), in, scan}
	info := []byte("XMLDSig archive")
	for _, m := range []string{xmldsig.RSAPSSMD2, xmldsig.RSAPSSMD5, xmldsig.RSAPSSSHA1, xmldsig.RSAPSSRIPEMD128, xmldsig.RSAPSSRIPEMD160, xmldsig.RSAPSSWhirlpool} {
		t.Run(m, func(t *testing.T) {
			value, err := xmldsig.SignArchiveRSA(info, m, b)
			if err != nil {
				t.Fatal(err)
			}
			if m == xmldsig.RSAPSSSHA1 {
				sum := sha1.Sum(info) // #nosec G401 -- Independent historical check.
				if err = rsa.VerifyPSS(b.key, crypto.SHA1, sum[:], value, &rsa.PSSOptions{SaltLength: 20}); err != nil {
					t.Fatal(err)
				}
			}
			if xmldsig.VerifyArchivePSS([]byte("different"), value, b.key, m, b.VerifyPSS) == nil {
				t.Fatal("accepted changed data")
			}
		})
	}
}

func TestArchiveMD5OpenSSL(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("historical fixtures")
	}
	key := []byte("archive-test-key")
	for _, data := range [][]byte{nil, []byte("abc"), bytes.Repeat([]byte{0xee}, 129)} {
		for _, mac := range []bool{false, true} {
			args := []string{"dgst", "-md5", "-binary"}
			if mac {
				args = append(args, "-hmac", string(key))
			}
			cmd := exec.CommandContext(t.Context(), "openssl", args...)
			cmd.Stdin = bytes.NewReader(data)
			want, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			if mac {
				if err = xmldsig.VerifyArchiveHMACMD5(data, want[:14], key, 112); err != nil {
					t.Fatal(err)
				}
				want[0] ^= 1
				if xmldsig.VerifyArchiveHMACMD5(data, want, key, 128) == nil {
					t.Fatal("modified tag")
				}
			} else {
				got, err := xmldsig.ArchiveMD5(data)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatal(err, got, want)
				}
			}
		}
	}
}

type archiveJDK struct {
	key    crypto.PublicKey
	method string
	in     io.Writer
	out    *bufio.Scanner
}

func (j archiveJDK) Public() crypto.PublicKey { return j.key }
func (j archiveJDK) SignArchivePair(method string, info []byte) ([]byte, error) {
	if method != j.method {
		return nil, xmldsig.ErrAlgorithm
	}
	if _, err := fmt.Fprintln(j.in, base64.StdEncoding.EncodeToString(info)); err != nil {
		return nil, err
	}
	if !j.out.Scan() {
		return nil, io.ErrUnexpectedEOF
	}
	return base64.StdEncoding.DecodeString(j.out.Text())
}

func TestArchivePairsJDK(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("historical fixtures")
	}
	for family, method := range map[string]string{"DSA": xmldsig.DSASHA1, "ECDSA": xmldsig.ECDSASHA1} {
		t.Run(family, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "java", "testdata/ArchivePairs.java", family)
			cmd.Stderr = os.Stderr
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				in.Close()
				if err := cmd.Wait(); err != nil {
					t.Error(err)
				}
			}()
			scan := bufio.NewScanner(out)
			if !scan.Scan() {
				t.Fatal("no public key")
			}
			raw, err := base64.StdEncoding.DecodeString(scan.Text())
			if err != nil {
				t.Fatal(err)
			}
			key, err := x509.ParsePKIXPublicKey(raw)
			if err != nil {
				t.Fatal(err)
			}
			info := []byte("XMLDSig archive " + family)
			value, err := xmldsig.SignArchivePair(info, method, archiveJDK{key, method, in, scan})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = fmt.Fprintln(in, base64.StdEncoding.EncodeToString(value)); err != nil {
				t.Fatal(err)
			}
		})
	}
}
