//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"flag"
	"happy.local/happy/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestSMBSavedStartRequiresExplicitSetupInputs(t *testing.T) {
	const child = "HAPPY_TEST_SMB_SAVED_START_CLI"
	if os.Getenv(child) == "owned-fixture" {
		os.Args = []string{"happy", "--smb-start-saved"}
		flag.CommandLine = flag.NewFlagSet("happy", flag.ExitOnError)
		if err := run(); err == nil || err.Error() != "smb_setup_unavailable" {
			t.Fatal("starting saved SMB without reviewed inputs was not rejected:", err)
		}
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSMBSavedStartRequiresExplicitSetupInputs$")
	cmd.Env = append(os.Environ(), child+"=owned-fixture")
	if raw, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("explicit saved start CLI did not reject incomplete configuration without starting: %v\n%s", err, raw)
	}
}

func TestSMBSavedStartAfterBindUsesOnlyNonIOFreshness(t *testing.T) {
	address := rawFreeTCP4Address(t)
	_, strPort, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(strPort)
	refreshCalls, freshCalls := 0, 0
	gate := &smbLoopbackGate{refresh: func() bool {
		refreshCalls++
		if refreshCalls > 1 {
			t.Fatal("post-bind admission tried filesystem validation")
		}
		return true
	}, current: func() bool { freshCalls++; return false }}
	r, err := startProfileSMBWithGate(t.Context(), newSMBLocalDirectory(savedStartTestRows()), nil, nil, "fixture-owner", "owned-synthetic-client-only", port, nil, nil, nil, false, gate)
	if r != nil || err == nil {
		if r != nil {
			r.Close()
		}
		t.Fatal("an invalid post-bind proof served a listener")
	}
	if refreshCalls != 1 || freshCalls != 1 {
		t.Fatal("pre-bind proof or post-bind freshness was skipped")
	}
	l, err := net.Listen("tcp4", address)
	if err != nil {
		t.Fatal("the rejected listener leaked its socket", err)
	}
	l.Close()
}

func TestSMBSavedStartRejectsStoppedOrdinaryAndManagementPortOverlap(t *testing.T) {
	p, err := savedSMBPortReservations(14445, "127.0.0.1:14444", "127.0.0.1:14446")
	if err != nil || len(p) != 3 || p[0] != 14444 || p[1] != 14445 || p[2] != 14446 {
		t.Fatal("management, saved SMB, or HTTP-01 reservation was lost:", err)
	}
	if _, err := savedSMBPortReservations(14445, "127.0.0.1:14445", ""); err == nil {
		t.Fatal("saved SMB and management were allowed to share a port")
	}
	if _, err := savedSMBPortReservations(14445, "127.0.0.1:14444", "127.0.0.1:14445"); err == nil {
		t.Fatal("saved SMB was allowed to claim an armed HTTP-01 port")
	}
	d := filepath.Join(t.TempDir(), "inputs")
	if err := os.Mkdir(d, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(d, "frp-profile.json")
	for _, ports := range [][3]int{{14445, 14480, 14481}, {14479, 14445, 14481}, {14479, 14480, 14445}, {14444, 14480, 14481}, {14479, 14446, 14481}, {14479, 14480, 14481}} {
		body := fmt.Sprintf(`{"version":1,"namespace":"owner","controlPort":%d,"services":[{"id":"a","relayPort":%d,"targetPort":%d,"credentials":"/synthetic/one"}]}`, ports[0], ports[1], ports[2])
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		conflicts := false
		for _, q := range ports {
			conflicts = conflicts || q == 14444 || q == 14445 || q == 14446
		}
		if err := validateSavedSMBOrdinaryPortReservation(path, p); (err != nil) != conflicts {
			t.Fatal("prepared/stopped FRP reservation was incorrectly evaluated", ports, err)
		}
	}
}

func TestSMBSavedStartClosesOnLostOrStalledProof(t *testing.T) {
	for _, stalled := range []bool{false, true} {
		t.Run(fmt.Sprintf("stalled=%t", stalled), func(t *testing.T) {
			address := rawFreeTCP4Address(t)
			_, strPort, _ := net.SplitHostPort(address)
			port, _ := strconv.Atoi(strPort)
			wait := make(chan struct{})
			defer close(wait)
			entered := make(chan struct{})
			trigger := make(chan struct{})
			lease := &savedStartTestLease{check: func(n int32) bool {
				if n <= 1 {
					return true
				}
				close(entered)
				<-trigger
				if stalled {
					<-wait
					return true
				}
				return false
			}}
			r, err := startNativeSavedSMBRuntime(t.Context(), lease, savedStartTestRows(), "fixture-owner", "owned-synthetic-client-only", port, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			c, err := net.DialTimeout("tcp4", address, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("validator did not recheck runtime custody")
			}
			close(trigger)
			select {
			case <-r.done:
			case <-time.After(4 * time.Second):
				t.Fatal("old socket remained open past normal proof or stale deadline")
			}
			if st := r.Status(); st.Listening || st.RevocationAffectedAccounts != 1 {
				t.Fatal("runtime did not report one revoked account after stop")
			}
			if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			var b [1]byte
			if n, err := c.Read(b[:]); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatal("old local connection was not closed", err)
			}
			if fresh, e := net.DialTimeout("tcp4", address, 100*time.Millisecond); e == nil {
				fresh.Close()
				t.Fatal("revoked listener accepted a new connection")
			}
		})
	}
}

type savedStartTestLease struct {
	calls  atomic.Int32
	closed atomic.Bool
	check  func(int32) bool
}

func (l *savedStartTestLease) Current() bool { return l.check(l.calls.Add(1)) }
func (l *savedStartTestLease) Close()        { l.closed.Store(true) }
func savedStartTestRows() []core.SMBDirectoryMember {
	return []core.SMBDirectoryMember{{Path: "/owned.txt", Data: []byte("owned signed SMB snapshot")}}
}
func TestSMBSavedStartSignedClientRevokesOldSession(t *testing.T) {

	root := os.Getenv("HAPPY_TEST_SMB_WHEEL_ROOT")
	if root == "" {
		t.Skip("requires the two pinned normal-client wheels")
	}
	address := rawFreeTCP4Address(t)
	_, strPort, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(strPort)
	var keep atomic.Bool
	keep.Store(true)
	lease := &savedStartTestLease{check: func(int32) bool { return keep.Load() }}
	r, err := startNativeSavedSMBRuntime(t.Context(), lease, savedStartTestRows(), "fixture-owner", "owned-synthetic-client-only", port, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	jsonStatus, err := json.Marshal(r.Status())
	if err != nil || bytes.Contains(jsonStatus, []byte("savedDedicatedLoopback")) {
		t.Fatal("legacy saved V2 exposed a V3 marker")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-c", savedSMBClientWitness, root, strPort)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	rows := bufio.NewScanner(stdout)
	if !rows.Scan() || rows.Text() != "signed fixture read" {
		cmd.Wait()
		t.Fatalf("normal signed client did not read the fixture: %s", stderr.String())
	}
	keep.Store(false)
	select {
	case <-r.done:
	case <-time.After(4 * time.Second):
		t.Fatal("lost authority did not stop the signed listener")
	}
	if _, err := io.WriteString(stdin, "read after local revoke\n"); err != nil {
		t.Fatal(err)
	}
	stdin.Close()
	if !rows.Scan() || rows.Text() != "old signed connection closed" {
		cmd.Wait()
		t.Fatalf("normal signed client did not observe closure: %s", stderr.String())
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal("normal signed client did not exit cleanly", err)
	}
}

const savedSMBClientWitness = `import hashlib
import sys
import uuid
from pathlib import Path

root = Path(sys.argv[1])
for name, pin in (
    ("smbprotocol-1.17.0-py3-none-any.whl", "bd1abff5417f5af83ca516a64ab8e5acece3dbdcf58d4e5e23e47f5165a77349"),
    ("pyspnego-0.12.1-py3-none-any.whl", "7237cb47985ccf5da512106ddb2731e4f9cefec00991f76c054488eb95fb1a2d"),
):
    p = root / name
    assert not p.is_symlink() and p.is_file() and p.stat().st_size < 2**21
    assert hashlib.sha256(p.read_bytes()).hexdigest() == pin
    sys.path.insert(0, str(p))

from smbprotocol import Dialects
from smbprotocol.connection import Connection
from smbprotocol.exceptions import SMBConnectionClosed
from smbprotocol.open import (
    Open, CreateDisposition, CreateOptions, FileAttributes,
    FilePipePrinterAccessMask, ImpersonationLevel, ShareAccess,
)
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect

conn = Connection(uuid.uuid4(), "127.0.0.1", port=int(sys.argv[2]), require_signing=True)
conn.connect(dialect=Dialects.SMB_3_1_1, timeout=4)
assert conn.dialect == Dialects.SMB_3_1_1
session = Session(conn, username="fixture-owner", password="owned-synthetic-client-only",
                  require_encryption=False, auth_protocol="ntlm")
session.connect()
assert session.signing_required and not session.encrypt_data
tree = TreeConnect(session, r"\\127.0.0.1\happy")
tree.connect()
handle = Open(tree, "owned.txt")
handle.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.FILE_READ_DATA,
              FileAttributes.FILE_ATTRIBUTE_NORMAL, ShareAccess.FILE_SHARE_READ,
              CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
expected = b"owned signed SMB snapshot"
assert handle.read(0, len(expected)) == expected
print("signed fixture read", flush=True)
assert sys.stdin.readline() == "read after local revoke\n"
try:
    handle.read(0, len(expected))
except (SMBConnectionClosed, OSError):
    print("old signed connection closed", flush=True)
else:
    raise SystemExit("old signed connection remained usable")
`
