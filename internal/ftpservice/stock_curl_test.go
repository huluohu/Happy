package ftpservice

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

// This witness uses the production data-channel resumption guard. The stock
// client and the listener both require TLS 1.3; neither may fall back to 1.2.
// TMPDIR must be on a volume supporting the fixture's native ACL custody checks.
func TestStockCurlExplicitAndImplicitOwnedFTPS(t *testing.T) {
	curl := os.Getenv("HAPPY_TEST_STOCK_CURL")
	if curl == "" {
		t.Skip("set HAPPY_TEST_STOCK_CURL to the absolute stock curl path")
	}
	if !filepath.IsAbs(curl) {
		t.Fatal("stock curl path must be absolute")
	}
	t.Chdir(t.TempDir())
	for _, v := range []struct {
		name, scheme string
		implicit     bool
	}{
		{"explicit", "ftp", false},
		{"implicit", "ftps", true},
	} {
		t.Run(v.name, func(t *testing.T) {
			s, _, _ := fixtureMode(t, tls.VersionTLS13, v.implicit)
			trust := filepath.Join(t.TempDir(), "owned.pem")
			cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.tls.Certificates[0].Certificate[0]})
			if err := os.WriteFile(trust, cert, 0600); err != nil {
				t.Fatal(err)
			}
			args := []string{"-q", "--noproxy", "*", "--proto", "=ftp,ftps",
				"--ssl-reqd", "--tlsv1.3", "--tls-max", "1.3",
				"--cacert", trust, "--user", "alice:separate synthetic business secret",
				"--silent", "--show-error", "--fail", "--max-time", "10"}
			url := v.scheme + "://" + s.Address() + "/stock-client.bin"
			body := []byte("owned stock curl FTPS\x00\r\ncheck")
			call := func(input []byte, options ...string) []byte {
				t.Helper()
				cmd := exec.Command(curl, append(append([]string{}, args...), options...)...)
				cmd.Stdin = bytes.NewReader(input)
				var stderr bytes.Buffer
				cmd.Stderr = &stderr
				output, err := cmd.Output()
				if err != nil {
					t.Fatalf("owned stock curl: %v: %s", err, stderr.String())
				}
				return output
			}
			call(body, "--upload-file", "-", url)
			if got := call(nil, url); !bytes.Equal(got, body) {
				t.Fatalf("incorrect file bytes: %q", got)
			}
			const offset = 11
			partial := filepath.Join(t.TempDir(), "partial.bin")
			if err := os.WriteFile(partial, body[:offset], 0600); err != nil {
				t.Fatal(err)
			}
			received := call(nil, "--continue-at", "-", "--output", partial, "--write-out", "%{size_download}", url)
			if want := strconv.Itoa(len(body) - offset); string(received) != want {
				t.Fatalf("resumed download transferred %q bytes, want only remaining %s", received, want)
			}
			if got, err := os.ReadFile(partial); err != nil || !bytes.Equal(got, body) {
				t.Fatalf("resumed binary differs: %q, %v", got, err)
			}
		})
	}
}
