//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/server"
)

// This is the saved-profile SMB runtime and the production owner control
// registration, not a replacement server. The filesystem enrollment and
// mount custody are exercised separately; this lease is an owned fixture.
func TestSMBSavedTwoAccountsOwnerHardLogout(t *testing.T) {
	// B and C are independently encrypted and remain on their original sockets.
	testSMBOwnerHardLogout(t, false)
}

func TestSMBSavedWorkspaceOwnerHardLogout(t *testing.T) {
	testSMBOwnerHardLogout(t, true)
}

func testSMBOwnerHardLogout(t *testing.T, writable bool) {
	t.Helper()
	wheels := os.Getenv("HAPPY_TEST_SMB_WHEEL_ROOT")
	if wheels == "" {
		t.Skip("requires the two pinned normal-client wheels")
	}
	if !filepath.IsAbs(wheels) {
		t.Fatal("expected the absolute pinned wheel directory")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	addr := rawFreeTCP4Address(t)
	_, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	var r *localSMBRuntime
	var bDisk string
	if writable {
		r, bDisk = startOwnedWritableSavedRuntime(t, ctx, port)
	} else {
		lease := &savedStartTestLease{check: func(int32) bool { return true }}
		r, err = startNativeSavedSMBRuntime(ctx, lease, savedStartTestRows(), "fixture-a", "owned-a-only", port, true,
			[]localSMBReader{{user: "fixture-b", password: "owned-b-only"},
				{user: "fixture-c", password: "owned-c-only"}})
	}
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	g := newOwnedFRPHTTPFixtureGateway(t) // only seeds isolated Happy owner identity; no FRP backend
	ts := httptest.NewUnstartedServer(nil)
	defer ts.Close()
	origin := "https://" + ts.Listener.Addr().String()
	h, err := server.NewWithOrigin(g, "unused", origin, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = configureNativeSavedSMBControls(h, r)
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = h
	ts.StartTLS()
	client := ts.Client()
	client.Jar, err = cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	var authority struct{ SessionStamp, OwnerStamp string }
	call := func(method, path, input string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, origin+path, strings.NewReader(input))
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			req.Header.Set("Origin", origin)
			req.Header.Set("Content-Type", "application/json")
		}
		if authority.SessionStamp != "" {
			req.Header.Set("X-Happy-Session", authority.SessionStamp)
			req.Header.Set("X-Happy-Owner", authority.OwnerStamp)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		out, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, out
	}
	verify := func(method, path, input string, expected int) []byte {
		t.Helper()
		code, raw := call(method, path, input)
		if code != expected {
			t.Fatalf("%s returned HTTP %d, want %d", path, code, expected)
		}
		return raw
	}
	verify(http.MethodGet, "/api/auth/mode", "", 200)
	verify(http.MethodPost, "/api/login",
		`{"username":"fixture-owner","password":"synthetic named relay fixture password"}`, 200)
	if raw := verify(http.MethodGet, "/api/state", "", 200); json.Unmarshal(raw, &authority) != nil ||
		authority.OwnerStamp == "" || authority.SessionStamp == "" {
		t.Fatal("management owner stamps unavailable")
	}
	var status struct {
		Listening, ReadOnly, DedicatedAccountTransports bool
		SavedDedicatedLoopback, EncryptionRequired      bool
		SavedWritableWorkspace                          bool
		Address, WritableWorkspace                      string
	}
	if raw := verify(http.MethodGet, "/api/smb-local/status", "", 200); json.Unmarshal(raw, &status) != nil ||
		!status.Listening || !status.ReadOnly || !status.DedicatedAccountTransports || status.Address != addr {
		t.Fatal("expected the dedicated status and owner controls")
	}
	if writable {
		if !status.SavedDedicatedLoopback || !status.SavedWritableWorkspace || !status.EncryptionRequired || status.WritableWorkspace != "project-files" {
			t.Fatal("expected the saved encrypted listener and its explicit workspace")
		}
	} else if !status.SavedDedicatedLoopback || !status.EncryptionRequired || status.SavedWritableWorkspace || status.WritableWorkspace != "" {
		t.Fatal("expected the encrypted saved-start marker and no workspace")
	}

	cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "-c", savedSMBDedicatedClient, wheels, portText, strconv.FormatBool(writable))
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		in.Close()
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	lines := bufio.NewScanner(out)
	expectClient := func(want string) {
		t.Helper()
		if !lines.Scan() {
			waitErr := cmd.Wait()
			t.Fatalf("client did not report %s: %v / %v: %s", want, lines.Err(), waitErr, stderr.String())
		}
		if lines.Text() != want {
			t.Fatalf("unexpected owned client stage: %q", lines.Text())
		}
	}
	expectClient("two original A sessions and separate original B and C sessions")
	const retire = "/api/smb-local/retire/"
	const target = `{"account":"fixture-a"}`
	var review struct{ Review string }
	if raw := verify(http.MethodPost, retire+"preview", target, 200); json.Unmarshal(raw, &review) != nil || review.Review == "" {
		t.Fatal("owner review unavailable")
	}
	input := fmt.Sprintf(`{"account":"fixture-a","review":%q,"confirmUntilRestart":true}`, review.Review)
	verify(http.MethodPost, retire+"execute", input, 202)
	for {
		code, raw := call(http.MethodPost, retire+"receipt", target)
		var receipt struct {
			State        string
			UntilRestart bool
		}
		if json.Unmarshal(raw, &receipt) != nil || !receipt.UntilRestart ||
			(code != 200 && code != 202) ||
			(code == 200 && receipt.State != "settled") ||
			(code == 202 && receipt.State != "pending") {
			t.Fatalf("owner hard logout not verified: HTTP %d", code)
		}
		if code == 200 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("hard logout receipt did not settle")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if _, err := io.WriteString(in, "settled\n"); err != nil {
		t.Fatal(err)
	}
	in.Close()
	if writable {
		expectClient("A original closed and fresh A denied; original B still writes; original C reads")
	} else {
		expectClient("A original closed and fresh A denied; original B and C still read")
	}
	if lines.Scan() || lines.Err() != nil {
		t.Fatal("unexpected trailing client output", lines.Err())
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("owned standard client did not finish: %v: %s", err, stderr.String())
	}
	if writable {
		// The exact bytes are on the managed directory, not a fake backend.
		got, err := os.ReadFile(bDisk)
		want := bytes.Repeat([]byte("B"), len(savedStartTestRows()[0].Data))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("the original B handle did not persist the approved write", err)
		}
		return
	}
	r.Close()
	var stopped struct {
		SavedDedicatedLoopback, EncryptionRequired, Listening bool
		DedicatedAccountTransports, RevokeDataAccess          *bool
		Address                                               string
	}
	if raw := verify(http.MethodGet, "/api/smb-local/status", "", 200); json.Unmarshal(raw, &stopped) != nil ||
		!stopped.SavedDedicatedLoopback || !stopped.EncryptionRequired || stopped.Listening || stopped.Address != addr ||
		stopped.DedicatedAccountTransports != nil || stopped.RevokeDataAccess != nil {
		t.Fatal("stopped V3 lost the source marker or retained an owner capability")
	}
}

// Mounted approval/activation bind the held root in core. This loopback
// witness starts the same descriptor-backed runtime with an owned lease.
func startOwnedWritableSavedRuntime(t *testing.T, ctx context.Context, port int) (*localSMBRuntime, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "workspace")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a1.txt", "a2.txt", "owned.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), savedStartTestRows()[0].Data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	root, err := openSMBManagedFolderHeld(fd)
	if err != nil {
		t.Fatal(err)
	}
	w := &localSMBWorkspace{name: "project-files", store: root,
		writers: []localSMBReader{{"fixture-a", "owned-a-only-workspace-password"}, {"fixture-b", "owned-b-only-workspace-password"}},
		readers: []localSMBReader{{"fixture-c", "owned-c-only-workspace-password"}},
	}
	lease := &savedStartTestLease{check: func(int32) bool { return true }}
	r, err := startNativeSavedSMBRuntime(ctx, lease, savedStartTestRows(), "fixture-default", "owned-default-synthetic", port, true, nil, w)
	if err != nil {
		w.close()
		t.Fatal(err)
	}
	return r, filepath.Join(dir, "owned.txt")
}

const savedSMBDedicatedClient = `import hashlib
import sys
import time
import uuid
from pathlib import Path

root = Path(sys.argv[1])
for name, digest in (
    ("smbprotocol-1.17.0-py3-none-any.whl", "bd1abff5417f5af83ca516a64ab8e5acece3dbdcf58d4e5e23e47f5165a77349"),
    ("pyspnego-0.12.1-py3-none-any.whl", "7237cb47985ccf5da512106ddb2731e4f9cefec00991f76c054488eb95fb1a2d"),
):
    path = root / name
    assert not path.is_symlink() and path.is_file() and path.stat().st_size < 2**21
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
    sys.path.insert(0, str(path))
from smbprotocol import Dialects
from smbprotocol.connection import Connection
from smbprotocol.exceptions import SMBResponseException
from smbprotocol.open import (
    Open, CreateDisposition, CreateOptions, FileAttributes,
    FilePipePrinterAccessMask, ImpersonationLevel, ShareAccess,
)
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect

expected = b"owned signed SMB snapshot"
writable = sys.argv[3] == "true"


def connect():
    c = Connection(uuid.uuid4(), "127.0.0.1", port=int(sys.argv[2]), require_signing=True)
    c.connect(dialect=Dialects.SMB_3_1_1, timeout=4)
    assert c.dialect == Dialects.SMB_3_1_1
    return c


def session(c, account):
    password = "owned-" + account + "-only"
    if writable:
        password += "-workspace-password"
    return Session(c, username="fixture-" + account, password=password,
                   require_encryption=True, auth_protocol="ntlm")


def opened(c, account, filename="owned.txt"):
    active = session(c, account)
    active.connect()
    assert active.encrypt_data
    share = "project-files" if writable else "happy"
    tree = TreeConnect(active, "\\\\127.0.0.1\\" + share)
    tree.connect()
    handle = Open(tree, filename)
    access = FilePipePrinterAccessMask.FILE_READ_DATA
    if writable and account in ("a", "b"):
        access |= FilePipePrinterAccessMask.FILE_WRITE_DATA
    handle.create(ImpersonationLevel.Impersonation, access,
                  FileAttributes.FILE_ATTRIBUTE_NORMAL, ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE,
                  CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
    assert handle.read(0, len(expected)) == expected
    return active, handle


a, b, c = connect(), connect(), connect()
a_transport, b_transport, c_transport = a.transport, b.transport, c.transport
a_socket, b_socket, c_socket = a.transport._sock, b.transport._sock, c.transport._sock
assert len({a_socket.getsockname(), b_socket.getsockname(), c_socket.getsockname()}) == 3
a1, ah1 = opened(a, "a", "a1.txt" if writable else "owned.txt")
a2, ah2 = opened(a, "a", "a2.txt" if writable else "owned.txt")
b1, bh1 = opened(b, "b")
c1, ch1 = opened(c, "c")
if writable:
    assert ah1.write(expected, 0) == len(expected)
    assert ah2.write(expected, 0) == len(expected)
    assert bh1.write(expected, 0) == len(expected)
    attempted = Open(ch1.tree_connect, "owned.txt")
    try:
        attempted.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.FILE_WRITE_DATA,
                         FileAttributes.FILE_ATTRIBUTE_NORMAL, ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE,
                         CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
    except SMBResponseException as error:
        assert error.status == 0xC0000022
    else:
        raise AssertionError("read-only C was allowed to request a writable handle")
assert a1.session_id != a2.session_id
assert a.session_table[a1.session_id] is a1 and a.session_table[a2.session_id] is a2
assert a1.connection is a and a2.connection is a
assert a.transport is a_transport and a_transport._sock is a_socket
a_handles = (bytes(ah1.file_id), bytes(ah2.file_id))
b_id, b_handle_id = b1.session_id, bytes(bh1.file_id)
c_id, c_handle_id = c1.session_id, bytes(ch1.file_id)


def unchanged_peers():
    assert b.transport is b_transport and b_transport._sock is b_socket
    assert b_transport.connected and b.session_table[b_id] is b1
    assert b1.session_id == b_id and b1.encrypt_data
    assert bytes(bh1.file_id) == b_handle_id
    assert c.transport is c_transport and c_transport._sock is c_socket
    assert c_transport.connected and c.session_table[c_id] is c1
    assert c1.session_id == c_id and c1.encrypt_data
    assert bytes(ch1.file_id) == c_handle_id


unchanged_peers()
print("two original A sessions and separate original B and C sessions", flush=True)
assert sys.stdin.readline() == "settled\n"
deadline = time.monotonic() + 3
while a_transport.connected and time.monotonic() < deadline:
    time.sleep(0.01)
# A's two original sessions/opens were on this now-closed socket.
# Do not send obsolete ciphertext or issue a request through either old handle.
assert a.transport is a_transport and not a_transport.connected
assert a_socket.fileno() == -1
assert (bytes(ah1.file_id), bytes(ah2.file_id)) == a_handles

fresh = connect()
try:
    session(fresh, "a").connect()
except SMBResponseException as error:
    assert error.status == 0xC000006D
else:
    raise AssertionError("fresh A login unexpectedly succeeded")
fresh.disconnect()

unchanged_peers()
assert bh1.read(0, len(expected)) == expected
assert ch1.read(0, len(expected)) == expected
if writable:
    new_bytes = b"B" * len(expected)
    assert bh1.write(new_bytes, 0) == len(expected)
    assert bh1.read(0, len(new_bytes)) == new_bytes
    assert ch1.read(0, len(new_bytes)) == new_bytes
unchanged_peers()
ch1.close()
c1.disconnect()
c.disconnect()
bh1.close()
b1.disconnect()
b.disconnect()
print(("A original closed and fresh A denied; original B still writes; original C reads"
       if writable else "A original closed and fresh A denied; original B and C still read"), flush=True)
`
