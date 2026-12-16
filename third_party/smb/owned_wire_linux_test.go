// SPDX-License-Identifier: BSD-3-Clause

package smb

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/json"

	"io"
	"log/slog"
	"net"

	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	filesystem "github.com/go-filesystems/interface"
)

//go:embed testdata/owned_smb_encrypted_client.py
var ownedTCPClient string

type ownedTCPListener struct {
	net.Listener
	n     atomic.Int32
	first atomic.Pointer[net.TCPConn]
}

func (l *ownedTCPListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil && l.n.Add(1) == 1 {
		l.first.Store(c.(*net.TCPConn))
	}
	return c, err
}

type ownedTCPFile struct {
	*memFile
	stats *tcpFileCounts
}
type tcpFileCounts struct{ opens, reads, writes, closes atomic.Int32 }

func (f *ownedTCPFile) ReadAt(p []byte, off int64) (int, error) {
	f.stats.reads.Add(1)
	return f.memFile.ReadAt(p, off)
}
func (f *ownedTCPFile) WriteAt(p []byte, off int64) (int, error) {
	f.stats.writes.Add(1)
	return f.memFile.WriteAt(p, off)
}
func (f *ownedTCPFile) Close() error {
	f.stats.closes.Add(1)
	return f.memFile.Close()
}

type ownedTCPFiles struct {
	*memFS
	counts map[string]*tcpFileCounts
}

func (f *ownedTCPFiles) OpenFile(path string) (filesystem.File, error) {
	handle, err := f.memFS.OpenFile(path)
	stats := f.counts[path]
	if err != nil || stats == nil {
		return handle, err
	}
	stats.opens.Add(1)
	return &ownedTCPFile{handle.(*memFile), stats}, nil
}

func TestSMBDedicatedTwoTCPAfterPause(t *testing.T) {
	testSMBOwnedTCP(t, true)
}

func TestSMBSharedTCPClientLogoff(t *testing.T) {
	testSMBOwnedTCP(t, false)
}

func testSMBOwnedTCP(t *testing.T, dedicated bool) {
	t.Helper()
	wheels := os.Getenv("HAPPY_OWNED_SMB_WHEELS")
	if wheels == "" {
		t.Skip("set HAPPY_OWNED_SMB_WHEELS to the absolute directory of the two pinned offline client wheels")
	}
	if !filepath.IsAbs(wheels) {
		t.Fatal("private owned test requires a pinned wheel directory")
	}
	files := &ownedTCPFiles{newMemFS(true), map[string]*tcpFileCounts{}}
	paths := [3]string{"/a1", "/a2", "/b"}
	for _, path := range paths {
		files.counts[path] = &tcpFileCounts{}
		if err := files.WriteFile(path, []byte("init"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	newServer := New
	if dedicated {
		newServer = NewDedicatedLocalServer
	}
	server := newServer()
	server.RequireSigning, server.EncryptData = true, true
	server.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	server.SetName("OWNED")
	server.AddUser("fixture-a", "owned-a-only")
	server.AddUser("fixture-b", "owned-b-only")
	if err := server.Share("owned", files, AllowUsers("fixture-a", "fixture-b"), WriteUsers("fixture-a", "fixture-b")); err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &ownedTCPListener{Listener: raw}
	exit := make(chan error, 1)
	go func() { exit <- server.Serve(ln) }()
	defer func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
		select {
		case err := <-exit:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(time.Second):
			t.Error("Serve did not exit")
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", ownedTCPClient, wheels, strconv.Itoa(raw.Addr().(*net.TCPAddr).Port), strconv.FormatBool(dedicated))
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		in.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	}()
	scan := bufio.NewScanner(out)
	scan.Buffer(make([]byte, 256), 512)
	var ids [3]uint64
	counts := func(ioCounts, closeCounts [3]int32) {
		t.Helper()
		for i, p := range paths {
			x := files.counts[p]
			if x.opens.Load() != 1 || x.reads.Load() != ioCounts[i] || x.writes.Load() != ioCounts[i] || x.closes.Load() != closeCounts[i] {
				t.Fatalf("handle %d unexpected opens/reads/writes/closes %d/%d/%d/%d", i, x.opens.Load(), x.reads.Load(), x.writes.Load(), x.closes.Load())
			}
		}
	}
	if !dedicated {
		var owner *conn
		var originalB *session
		for stage := range 2 {
			if !scan.Scan() {
				t.Fatalf("client ended before shared stage %d: %v", stage, scan.Err())
			}
			var seen [3]uint64
			if json.Unmarshal(scan.Bytes(), &seen) != nil || seen[0] == 0 || seen[1] == 0 || seen[2] == 0 ||
				seen[0] == seen[1] || seen[0] == seen[2] || seen[1] == seen[2] {
				t.Fatal("invalid shared session handoff")
			}
			server.mu.Lock()
			var active *conn
			for c := range server.conns {
				if c.nc == ln.first.Load() {
					active = c
				}
			}
			var a1, a2, b *session
			if active != nil {
				active.mu.Lock()
				a1, a2, b = active.sessions[seen[0]], active.sessions[seen[1]], active.sessions[seen[2]]
				active.mu.Unlock()
			}
			server.mu.Unlock()
			if ln.n.Load() != 1 || active == nil || b == nil {
				t.Fatal("expected the one original shared transport and live B session")
			}
			if stage == 0 {
				owner, originalB, ids = active, b, seen
				if a1 == nil || a2 == nil {
					t.Fatal("both A sessions must start on B's transport")
				}
				counts([3]int32{1, 1, 1}, [3]int32{})
			} else {
				if active != owner || b != originalB || ids != seen || a1 != nil || a2 != nil {
					t.Fatal("client LOGOFF must remove both A sessions without replacing B")
				}
				counts([3]int32{1, 1, 2}, [3]int32{1, 1, 0})
			}
			if _, err := io.WriteString(in, "continue\n"); err != nil {
				t.Fatal(err)
			}
		}
		if !scan.Scan() || scan.Text() != "finished" || scan.Scan() || scan.Err() != nil {
			t.Fatal("shared client completion missing or invalid")
		}
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
		if ctx.Err() != nil || ln.n.Load() != 1 {
			t.Fatal("unexpected reconnect or deadline")
		}
		counts([3]int32{1, 1, 3}, [3]int32{1, 1, 1})
		t.Log("one encrypted SMB3.1.1 TCP: A's ordinary client LOGOFF released both original sessions and backend files; B read/wrote on its original handle; a fresh A session authenticated independently of the ended sessions")
		return
	}
	expected := [][3]int32{{1, 1, 1}, {1, 1, 2}, {1, 1, 3}, {1, 1, 4}}
	for stage, want := range expected {
		if !scan.Scan() {
			t.Fatalf("client ended before stage %d: %v", stage, scan.Err())
		}
		var seen []uint64
		if json.Unmarshal(scan.Bytes(), &seen) != nil || len(seen) != 3 {
			t.Fatal("invalid client handoff")
		}
		if stage == 0 {
			copy(ids[:], seen)
		}
		var closes [3]int32
		if stage > 0 {
			closes = [3]int32{1, 1, 0}
		}
		counts(want, closes)
		if [3]uint64(seen) != ids || ln.n.Load() != int32(2+min(stage/2, 1)) || ln.first.Load() == nil || ids[0] == 0 || ids[1] == 0 || ids[2] == 0 || ids[0] == ids[1] {
			t.Fatalf("dedicated-transport identity mismatch at %d", stage)
		}
		if stage == 0 {
			if _, err := server.LocalAccountRetirementStatus("fixture-a"); err != ErrLocalRetirementUnavailable {
				t.Fatal("unexpected prior receipt", err)
			}
			paused, e := server.FreezeLocalAccountData("fixture-a")
			if paused != LocalDataFreezePending || e != nil {
				t.Fatal("missing pause submission", paused, e)
			}
			for {
				current, e := server.LocalAccountDataFreezeStatus("fixture-a")
				if e != nil || (current != LocalDataFreezePending && current != LocalDataFreezeSettled) {
					t.Fatal("pause receipt", current, e)
				}
				if current == LocalDataFreezeSettled {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("pause receipt overdue")
				case <-time.After(10 * time.Millisecond):
				}
			}
			counts(want, [3]int32{1, 1, 0})
			if _, e := server.RetireLocalAccount("fixture-a"); e != ErrLocalRetirementUnavailable {
				t.Fatal("ordinary path upgraded an access-only decision", e)
			}
			if _, e := server.LocalAccountRetirementStatus("fixture-a"); e != ErrLocalRetirementUnavailable {
				t.Fatal("access-only decision reported as hard disconnect", e)
			}
			t.Log("pause settled without a hard retirement; A files closed, B file retained")
		}
		if stage == 1 {
			st, err := server.RetireFrozenDedicatedAccount("fixture-a")
			if st != LocalAccountRetirementPending || err != nil {
				t.Fatal("hard retirement", st, err)
			}
			for {
				current, e := server.LocalAccountRetirementStatus("fixture-a")
				if e != nil {
					t.Fatal("receipt", e)
				}
				if current == LocalAccountRetirementSettled {
					break
				}
				if current != LocalAccountRetirementPending {
					t.Fatal(current)
				}
				select {
				case <-ctx.Done():
					t.Fatal("receipt overdue")
				case <-time.After(10 * time.Millisecond):
				}
			}
			if old, e := server.LocalAccountDataFreezeStatus("fixture-a"); old != LocalDataFreezeSettled || e != nil {
				t.Fatal("wrong receipt")
			}
			counts(want, [3]int32{1, 1, 0})
			t.Log("local account hard retirement pending then settled; old A handles released, B handle retained")
		}
		if _, err := io.WriteString(in, "continue\n"); err != nil {
			t.Fatal(err)
		}
	}
	if !scan.Scan() || scan.Text() != "finished" || scan.Scan() || scan.Err() != nil {
		t.Fatal("client completion missing or invalid")
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() != nil || ln.n.Load() != 3 {
		t.Fatal("reconnect or deadline")
	}
	counts([3]int32{1, 1, 5}, [3]int32{1, 1, 1})
	t.Log("two original SMB3.1.1 encrypted TCP: mixed login refused on A; original A1+A2 transport closed, old A handles unusable, fresh A denied on third TCP, original B handle read and wrote on original B TCP; opens 1/1/1 reads and writes 1/1/5 closes 1/1/1")
}
