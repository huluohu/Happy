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

// C3: the same saved-profile dedicated runtime and production owner control
// as TestSMBSavedTwoAccountsOwnerHardLogout, seen through other dialects and
// other account arrangements. Each row is one real client run: one forced
// logout, observed from every other account and from fresh logins.
var savedSMBWireRows = []struct{ name, options, before, after string }{
	{"b retired on 3.0.0", `{"mode":"isolation","dialect":"3.0.0","target":"b","denied":["3.0.0"]}`,
		"b on 3.0.0: two original b sessions and separate original a and c sessions",
		"b original closed and fresh b denied on 3.0.0; original and fresh a and c still read on 3.0.0"},
	{"a retired on 3.0.2", `{"mode":"isolation","dialect":"3.0.2","target":"a","denied":["3.0.2"]}`,
		"a on 3.0.2: two original a sessions and separate original b and c sessions",
		"a original closed and fresh a denied on 3.0.2; original and fresh b and c still read on 3.0.2"},
	{"c retired on 3.1.1", `{"mode":"isolation","dialect":"3.1.1","target":"c","denied":["3.1.1"]}`,
		"c on 3.1.1: two original c sessions and separate original a and b sessions",
		"c original closed and fresh c denied on 3.1.1; original and fresh a and b still read on 3.1.1"},
	{"mixed dialects, retired account on two connections",
		`{"mode":"isolation","target":"a","targetDialect":"3.0.0","twoConnections":true,"peers":{"b":"3.1.1","c":"3.0.2"},"denied":["3.0.0","3.0.2","3.1.1"]}`,
		"a on two 3.0.0 connections; original b on 3.1.1 and c on 3.0.2 sessions",
		"both original a connections closed and fresh a denied on 3.0.0, 3.0.2 and 3.1.1; original and fresh b and c still read on their own dialects"},
	{"a peer may not join the retired account's connection",
		`{"mode":"isolation","dialect":"3.1.1","target":"a","shared":true,"denied":["3.1.1"]}`,
		"a on 3.1.1: two original a sessions, b and c refused on a's connection, separate original b and c sessions",
		"a original closed and fresh a denied on 3.1.1; original and fresh b and c still read on 3.1.1"},
}

func TestSMBSavedDialectsAndAccountsOwnerHardLogout(t *testing.T) {
	for _, row := range savedSMBWireRows {
		t.Run(row.name, func(t *testing.T) {
			var options struct{ Target string }
			if err := json.Unmarshal([]byte(row.options), &options); err != nil || options.Target == "" {
				t.Fatal("each row retires one named account")
			}
			w := newSavedSMBWireOwner(t)
			w.client(row.options, row.before, row.after, func() { w.retire("fixture-" + options.Target) })
		})
	}
}

func TestSMBSavedEncryptionRefusesDialectsWithoutIt(t *testing.T) {
	// Encryption is required by this runtime. SMB 2.1 cannot encrypt and the
	// server does not speak 2.0.2: no account gets a session on either, while
	// the same accounts still sign in on 3.1.1.
	newSavedSMBWireOwner(t).client(`{"mode":"no-encryption"}`,
		"2.1 sessions refused for a, b and c even when the client does not ask for encryption; 2.0.2 not negotiated; a, b and c still sign in on 3.1.1",
		"", nil)
}

// savedSMBWireOwner is the non-writable saved runtime (a, b, c) behind the
// production owner controls, signed in as its owner, plus one client at a time.
type savedSMBWireOwner struct {
	t      *testing.T
	ctx    context.Context
	port   string
	owner  struct{ SessionStamp, OwnerStamp string }
	call   func(method, path, input string) (int, []byte)
	verify func(method, path, input string, expected int) []byte
}

func newSavedSMBWireOwner(t *testing.T) *savedSMBWireOwner {
	t.Helper()
	wheels := os.Getenv("HAPPY_TEST_SMB_WHEEL_ROOT")
	if wheels == "" {
		t.Skip("requires the two pinned normal-client wheels")
	}
	if !filepath.IsAbs(wheels) {
		t.Fatal("expected the absolute pinned wheel directory")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	addr := rawFreeTCP4Address(t)
	_, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	r, err := startNativeSavedSMBRuntime(ctx, &savedStartTestLease{check: func(int32) bool { return true }},
		savedStartTestRows(), "fixture-a", "owned-a-only", port, true,
		[]localSMBReader{{user: "fixture-b", password: "owned-b-only"}, {user: "fixture-c", password: "owned-c-only"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)

	g := newOwnedFRPHTTPFixtureGateway(t) // only seeds isolated Happy owner identity; no FRP backend
	ts := httptest.NewUnstartedServer(nil)
	t.Cleanup(func() { ts.Close() })
	origin := "https://" + ts.Listener.Addr().String()
	h, err := server.NewWithOrigin(g, "unused", origin, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = configureNativeSavedSMBControls(h, r); err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = h
	ts.StartTLS()
	client := ts.Client()
	client.Jar, err = cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := &savedSMBWireOwner{t: t, ctx: ctx, port: portText}
	w.call = func(method, path, input string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, origin+path, strings.NewReader(input))
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			req.Header.Set("Origin", origin)
			req.Header.Set("Content-Type", "application/json")
		}
		if w.owner.SessionStamp != "" {
			req.Header.Set("X-Happy-Session", w.owner.SessionStamp)
			req.Header.Set("X-Happy-Owner", w.owner.OwnerStamp)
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
	w.verify = func(method, path, input string, expected int) []byte {
		t.Helper()
		code, raw := w.call(method, path, input)
		if code != expected {
			t.Fatalf("%s returned HTTP %d, want %d", path, code, expected)
		}
		return raw
	}
	w.verify(http.MethodGet, "/api/auth/mode", "", 200)
	w.verify(http.MethodPost, "/api/login",
		`{"username":"fixture-owner","password":"synthetic named relay fixture password"}`, 200)
	if raw := w.verify(http.MethodGet, "/api/state", "", 200); json.Unmarshal(raw, &w.owner) != nil ||
		w.owner.OwnerStamp == "" || w.owner.SessionStamp == "" {
		t.Fatal("management owner stamps unavailable")
	}
	var status struct {
		Listening, DedicatedAccountTransports, SavedDedicatedLoopback, EncryptionRequired bool
		Address                                                                       string
	}
	if raw := w.verify(http.MethodGet, "/api/smb-local/status", "", 200); json.Unmarshal(raw, &status) != nil ||
		!status.Listening || !status.DedicatedAccountTransports || !status.SavedDedicatedLoopback ||
		!status.EncryptionRequired || status.Address != addr {
		t.Fatal("expected the dedicated encrypted status and owner controls")
	}
	return w
}

// retire asks the owner control to disconnect one account until restart and
// waits for the settled receipt.
func (w *savedSMBWireOwner) retire(account string) {
	w.t.Helper()
	const retire = "/api/smb-local/retire/"
	target := fmt.Sprintf(`{"account":%q}`, account)
	var review struct{ Review string }
	if raw := w.verify(http.MethodPost, retire+"preview", target, 200); json.Unmarshal(raw, &review) != nil ||
		review.Review == "" {
		w.t.Fatal("owner review unavailable")
	}
	w.verify(http.MethodPost, retire+"execute",
		fmt.Sprintf(`{"account":%q,"review":%q,"confirmUntilRestart":true}`, account, review.Review), 202)
	for {
		code, raw := w.call(http.MethodPost, retire+"receipt", target)
		var receipt struct {
			State        string
			UntilRestart bool
		}
		if json.Unmarshal(raw, &receipt) != nil || !receipt.UntilRestart ||
			(code != 200 && code != 202) ||
			(code == 200 && receipt.State != "settled") ||
			(code == 202 && receipt.State != "pending") {
			w.t.Fatalf("owner hard logout not verified: HTTP %d", code)
		}
		if code == 200 {
			return
		}
		select {
		case <-w.ctx.Done():
			w.t.Fatal("hard logout receipt did not settle")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// client runs the pinned client through its first observation, then runs
// between (the owner's forced logout) and expects the second observation.
func (w *savedSMBWireOwner) client(options, before, after string, between func()) {
	w.t.Helper()
	cmd := exec.CommandContext(w.ctx, "python3", "-I", "-B", "-c", savedSMBWireClient,
		os.Getenv("HAPPY_TEST_SMB_WHEEL_ROOT"), w.port, options, before, after)
	out, err := cmd.StdoutPipe()
	if err != nil {
		w.t.Fatal(err)
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		w.t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	defer func() {
		in.Close()
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	lines := bufio.NewScanner(out)
	expect := func(want string) {
		w.t.Helper()
		if !lines.Scan() {
			waitErr := cmd.Wait()
			w.t.Fatalf("client did not report %s: %v / %v: %s", want, lines.Err(), waitErr, stderr.String())
		}
		if lines.Text() != want {
			w.t.Fatalf("unexpected owned client stage: %q", lines.Text())
		}
	}
	expect(before)
	if after != "" {
		between()
		if _, err := io.WriteString(in, "settled\n"); err != nil {
			w.t.Fatal(err)
		}
		in.Close()
		expect(after)
	}
	if lines.Scan() || lines.Err() != nil {
		w.t.Fatal("unexpected trailing client output", lines.Err())
	}
	if err := cmd.Wait(); err != nil {
		w.t.Fatalf("owned standard client did not finish: %v: %s", err, stderr.String())
	}
}

const savedSMBWireClient = `import hashlib
import json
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

port = int(sys.argv[2])
plan = json.loads(sys.argv[3])
before, after = sys.argv[4], sys.argv[5]
expected = b"owned signed SMB snapshot"
dialects = {"2.0.2": Dialects.SMB_2_0_2, "2.1": Dialects.SMB_2_1_0, "3.0.0": Dialects.SMB_3_0_0,
            "3.0.2": Dialects.SMB_3_0_2, "3.1.1": Dialects.SMB_3_1_1}
STATUS_LOGON_FAILURE = 0xC000006D


def connect(name):
    connection = Connection(uuid.uuid4(), "127.0.0.1", port=port, require_signing=True)
    try:
        connection.connect(dialect=dialects[name], timeout=4)
    except Exception:
        connection.disconnect()
        raise
    assert connection.dialect == dialects[name]
    return connection


def close(connection):
    # This server holds at most four connections without an authenticated
    # session per source and closes a fifth as it is accepted. A closed socket
    # is released when the server sees the end of the stream, so never leave
    # one behind, and give that release a moment before the next connection.
    connection.disconnect()
    time.sleep(0.05)


def session(connection, account, require_encryption=True):
    return Session(connection, username="fixture-" + account, password="owned-" + account + "-only",
                   require_encryption=require_encryption, auth_protocol="ntlm")


def opened(connection, account):
    active = session(connection, account)
    active.connect()
    assert active.encrypt_data
    tree = TreeConnect(active, "\\\\127.0.0.1\\happy")
    tree.connect()
    handle = Open(tree, "owned.txt")
    handle.create(ImpersonationLevel.Impersonation, FilePipePrinterAccessMask.FILE_READ_DATA,
                  FileAttributes.FILE_ATTRIBUTE_NORMAL, ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE,
                  CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
    assert handle.read(0, len(expected)) == expected
    return active, handle


def denied(connection, account):
    try:
        session(connection, account).connect()
    except SMBResponseException as error:
        assert error.status == STATUS_LOGON_FAILURE
    else:
        raise AssertionError("the retired account " + account + " logged in again")


def isolation():
    target = plan["target"]
    others = [account for account in "abc" if account != target]
    peers_dialect = plan.get("peers") or {account: plan["dialect"] for account in others}
    target_dialect = plan.get("targetDialect") or plan["dialect"]
    # Each account arrives on its own connection; the target holds two sessions,
    # on one connection or, when asked, on two.
    owned = [connect(target_dialect) for _ in range(2 if plan.get("twoConnections") else 1)]
    opened(owned[0], target)
    opened(owned[-1], target)
    if plan.get("shared"):
        # One authenticated local account per transport: a peer may not join the
        # target's socket, even with its own valid password.
        for peer in others:
            try:
                session(owned[0], peer).connect()
            except SMBResponseException as error:
                assert error.status == STATUS_LOGON_FAILURE
            else:
                raise AssertionError("a second account joined the target's transport")
    peers = {}
    for peer in others:
        peers[peer] = opened(connect(peers_dialect[peer]), peer)
    sockets = {connection.transport._sock.getsockname() for connection in owned}
    sockets.update(peers[peer][0].connection.transport._sock.getsockname() for peer in others)
    assert len(sockets) == len(owned) + len(others)
    print(before, flush=True)
    assert sys.stdin.readline() == "settled\n"
    deadline = time.monotonic() + 3
    while any(connection.transport.connected for connection in owned) and time.monotonic() < deadline:
        time.sleep(0.01)
    # Every connection the target used is closed; nothing is sent on it again.
    for connection in owned:
        assert not connection.transport.connected and connection.transport._sock.fileno() == -1
    for name in plan["denied"]:
        fresh = connect(name)
        denied(fresh, target)
        close(fresh)
    # The retirement is about one account: every peer may still arrive fresh.
    for peer in others:
        fresh = connect(peers_dialect[peer])
        opened(fresh, peer)
        close(fresh)
    for peer, (active, handle) in peers.items():
        assert active.connection.transport.connected and active.connection.dialect == dialects[peers_dialect[peer]]
        assert active.connection.session_table[active.session_id] is active and active.encrypt_data
        assert handle.read(0, len(expected)) == expected
    print(after, flush=True)


def no_encryption():
    for account in "abc":
        connection = connect("2.1")
        try:
            # The server requires encryption; a client that does not ask for it
            # is still refused, so the refusal is the server's and not the client's.
            session(connection, account, require_encryption=False).connect()
        except SMBResponseException as error:
            assert error.status == 0xC0000022, hex(error.status)
        else:
            raise AssertionError("an unencrypted 2.1 session was accepted for " + account)
        finally:
            close(connection)
    for account in "abc":
        try:
            connect("2.0.2")
        except SMBResponseException as error:
            assert error.status == 0xC00000BB, hex(error.status)
        else:
            raise AssertionError("2.0.2 was negotiated for " + account)
    for account in "abc":
        connection = connect("3.1.1")
        opened(connection, account)
        close(connection)
    print(before, flush=True)


{"isolation": isolation, "no-encryption": no_encryption}[plan["mode"]]()
`
