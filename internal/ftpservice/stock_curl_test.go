package ftpservice

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"happy.local/happy/internal/webdavservice"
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

// Close both the service and its filesystem handles before reopening the same
// private store. Each curl invocation is a new independent stock TLS client.
func TestStockCurlFTPSRetainsDistinctFilesAfterReopen(t *testing.T) {
	curl := os.Getenv("HAPPY_TEST_STOCK_CURL")
	if curl == "" {
		t.Skip("set HAPPY_TEST_STOCK_CURL to the absolute stock curl path")
	}
	if !filepath.IsAbs(curl) {
		t.Fatal("stock curl path must be absolute")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	tlsConfig, _ := certFixture(t)
	tlsConfig.MinVersion, tlsConfig.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	trust := filepath.Join(t.TempDir(), "owned.pem")
	if err := os.WriteFile(trust, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsConfig.Certificates[0].Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	passive := freePort(t)
	cfg := Config{ControlListen: "127.0.0.1:0", PassiveFirst: passive, PassiveLast: passive,
		AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, ServiceID: "ftp-fixture",
		IdleTimeout: 2 * time.Second, TransferTimeout: 5 * time.Second}
	open := func(reopen bool) (*Service, func()) {
		t.Helper()
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = root.Close() })
		var store *webdavservice.PrivateResources
		if reopen {
			store, err = webdavservice.OpenPrivate(root, cfg.ServiceID)
		} else {
			store, err = webdavservice.CreatePrivate(root, cfg.ServiceID, webdavservice.Limits{})
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		authority := &testAuthority{issued: map[string][]*testAccess{}}
		service, err := Start(t.Context(), cfg, tlsConfig, authority, store)
		if err != nil {
			t.Fatal(err)
		}
		closed := false
		stop := func() {
			t.Helper()
			if closed {
				return
			}
			closed = true
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := service.Close(ctx); err != nil {
				t.Error(err)
			}
			if err := store.Close(); err != nil {
				t.Error(err)
			}
			if err := root.Close(); err != nil {
				t.Error(err)
			}
		}
		t.Cleanup(stop)
		return service, stop
	}
	service, stop := open(false)
	cfg.ControlListen = service.Address()
	call := func(user string, input []byte, upload bool) []byte {
		t.Helper()
		args := []string{"-q", "--noproxy", "*", "--proto", "=ftp",
			"--ssl-reqd", "--tlsv1.3", "--tls-max", "1.3", "--cacert", trust,
			"--user", user + ":separate synthetic business secret", "--silent", "--show-error", "--fail", "--max-time", "5"}
		if upload {
			args = append(args, "--upload-file", "-")
		}
		cmd := exec.CommandContext(t.Context(), curl, append(args, "ftp://"+cfg.ControlListen+"/shared-name.bin")...)
		cmd.Stdin = bytes.NewReader(input)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("stock curl %s (upload=%t): %v", user, upload, err)
		}
		return out
	}
	alice := []byte("owned alice\x00\r\n\xff")
	bob := []byte("owned bob\x00\r\n\xfe")
	call("alice", alice, true)
	call("bob", bob, true)
	stop()
	if conn, err := net.DialTimeout("tcp4", cfg.ControlListen, 200*time.Millisecond); err == nil {
		conn.Close()
		t.Fatal("original FTPS listener remained open")
	}
	reopened, _ := open(true)
	if reopened == service || reopened.Address() != cfg.ControlListen {
		t.Fatal("did not restart a new service at the original address")
	}
	for _, row := range []struct {
		name string
		want []byte
	}{{"alice", alice}, {"bob", bob}} {
		if got := call(row.name, nil, false); !bytes.Equal(got, row.want) {
			t.Fatalf("%s read wrong bytes after reopen: %q", row.name, got)
		}
	}
}
