package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"happy.local/happy/internal/core"
)

func TestManagedSMBCredentialCustodyDoesNotReplaceAdmittedBinding(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "secrets")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "account.json")
	if err := os.WriteFile(path, []byte(`{"username":"reader-beta","password":"synthetic-fixture-beta-0123456789"}`), 0600); err != nil {
		t.Fatal(err)
	}
	identical := newSMBCredentialWatch()
	identical.remember(path, "reader-beta", "synthetic-fixture-beta-0123456789")
	identical.remember(path, "reader-beta", "synthetic-fixture-beta-0123456789")
	if !identical.current(t.Context()) {
		t.Fatal("the same custody and binding are allowed for multiple shares")
	}
	inconsistent := newSMBCredentialWatch()
	inconsistent.remember(path, "reader-alpha", "synthetic-fixture-alpha-0123456789")
	inconsistent.remember(path, "reader-beta", "synthetic-fixture-beta-0123456789")
	if inconsistent.current(t.Context()) {
		t.Fatal("two different bindings must never be admitted for one custody path")
	}
}

func TestManagedSMBCredentialInvalidationClosesListenerAndConnections(t *testing.T) {
	for _, fault := range []string{"remove-reviewer", "rotate-primary", "unsafe-reviewer-mode"} {
		t.Run(fault, func(t *testing.T) {
			base := t.TempDir()
			source := filepath.Join(base, "share")
			team := filepath.Join(base, "team")
			secrets := filepath.Join(base, "secrets")
			for _, dir := range []string{source, team, secrets} {
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			primary := filepath.Join(secrets, "owner.json")
			reviewer := filepath.Join(secrets, "reviewer.json")
			write := func(path, name, secret string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"username":%q,"password":%q}`, name, secret)), 0600); err != nil {
					t.Fatal(err)
				}
			}
			const previous = "owner-secret-fixture-01234567890123456"
			write(primary, "owner-fixture", previous)
			write(reviewer, "reviewer-fixture", "team-secret-fixture-012345678901234567")
			if err := os.WriteFile(filepath.Join(source, "witness.bin"), []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(team, "witness.bin"), []byte("team"), 0600); err != nil {
				t.Fatal(err)
			}
			address := rawFreeTCP4Address(t)
			_, portText, _ := net.SplitHostPort(address)
			port, _ := strconv.Atoi(portText)
			profile := core.NativeSMBProfile{Version: 1, Directory: source, CredentialFile: primary, Port: port,
				AdditionalShares: []core.NativeSMBShare{{Name: "team-files", Directory: team,
					ReaderCredentialFiles: []string{reviewer}}}}
			rt, err := startManagedCredentialFixture(t, profile)
			if err != nil {
				t.Fatal(err)
			}
			defer rt.Close()
			conn, err := net.DialTimeout("tcp4", address, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			// Rewriting the same parsed credentials under a new inode does
			// not silently change who can authenticate or stop the service.
			swap := filepath.Join(secrets, "incoming.json")
			write(swap, "owner-fixture", previous)
			if err = os.Rename(swap, primary); err != nil {
				t.Fatal(err)
			}
			time.Sleep(650 * time.Millisecond)
			if !rt.Status().Listening {
				t.Fatal("identical atomic credential replacement closed the listener")
			}
			switch fault {
			case "remove-reviewer":
				err = os.Remove(reviewer)
			case "rotate-primary":
				write(swap, "owner-fixture", "new-owner-fixture-012345678901234567")
				err = os.Rename(swap, primary)
			case "unsafe-reviewer-mode":
				err = os.Chmod(reviewer, 0644)
			}
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-rt.done:
			case <-time.After(3 * time.Second):
				t.Fatal("SMB credentials changed but the old listener stayed open")
			}
			if rt.Status().Listening {
				t.Fatal("closed SMB still reported listening")
			}
			if err = conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			var one [1]byte
			if n, err := conn.Read(one[:]); n != 0 || err != io.EOF {
				t.Fatalf("existing client connection was not closed: %d %v", n, err)
			}
			if other, err := net.DialTimeout("tcp4", address, 100*time.Millisecond); err == nil {
				other.Close()
				t.Fatal("new connection still admitted")
			}
			if data, err := os.ReadFile(filepath.Join(source, "witness.bin")); err != nil || string(data) != "original" {
				t.Fatal("source bytes changed", err)
			}
		})
	}
}

func TestManagedSMBDefaultReaderCannotReplaceAnExistingPrincipal(t *testing.T) {
	base := t.TempDir()
	shared, secrets := filepath.Join(base, "shared"), filepath.Join(base, "secrets")
	for _, dir := range []string{shared, secrets} {
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	primary, duplicate := filepath.Join(secrets, "primary.json"), filepath.Join(secrets, "duplicate.json")
	for path, raw := range map[string]string{
		primary:   `{"username":"same-reader","password":"primary-fixture-secret-0123456789"}`,
		duplicate: `{"username":"same-reader","password":"different-fixture-secret-0123456789"}`,
	} {
		if e := os.WriteFile(path, []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.WriteFile(filepath.Join(shared, "witness.bin"), []byte("only owned bytes"), 0600); e != nil {
		t.Fatal(e)
	}
	address := rawFreeTCP4Address(t)
	_, portText, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(portText)
	r, e := startManagedCredentialFixture(t, core.NativeSMBProfile{
		Version: 1, Directory: shared, CredentialFile: primary, Port: port, ReaderCredentialFiles: []string{duplicate},
	})
	if r != nil {
		r.Close()
		t.Fatal("a duplicate username opened the SMB listener")
	}
	if e == nil {
		t.Fatal("duplicate username did not refuse startup")
	}
	if connection, e := net.DialTimeout("tcp4", address, 200*time.Millisecond); e == nil {
		connection.Close()
		t.Fatal("duplicate-identity profile admitted a connection")
	}
}

func startManagedCredentialFixture(t *testing.T, p core.NativeSMBProfile) (*localSMBRuntime, error) {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	data := filepath.Join(dir, "data")
	if e := os.Mkdir(data, 0700); e != nil {
		t.Fatal(e)
	}
	profile := filepath.Join(dir, "profile")
	raw, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(profile, raw, 0600); e != nil {
		t.Fatal(e)
	}
	current, binding, e := core.OpenNativeSMBStartup(profile, data, "")
	if e != nil {
		t.Fatal(e)
	}
	defer binding.Close()
	return startManagedNativeSMB(t.Context(), current, binding)
}
