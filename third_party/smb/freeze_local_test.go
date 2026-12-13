// SPDX-License-Identifier: BSD-3-Clause

package smb

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
)

func TestDataFreezeModeAndRegistration(t *testing.T) {
	s := New()
	for _, u := range []string{"", "Alice", "alice ", "guest", "root", "nobody", "../a"} {
		s.users[u] = credential{}
		if st, err := s.FreezeLocalAccountData(u); st != 0 || err != ErrLocalRetirementUnavailable {
			t.Fatal("accepted non-reviewable account")
		}
	}
	s.users["alice"] = credential{}
	if _, err := s.FreezeLocalAccountData("bob"); err != ErrLocalRetirementNotRegistered {
		t.Fatal("not registered", err)
	}
	if st, err := s.FreezeLocalAccountData("alice"); st != LocalDataFreezePending || err != nil {
		t.Fatal(st, err)
	}
	if st, err := s.LocalAccountDataFreezeStatus("alice"); st != LocalDataFreezeSettled || err != nil {
		t.Fatal(st, err)
	}
	s.AddUser("alice", "fixture-only")
	if _, ok := s.credentialFor("alice"); ok {
		t.Fatal("account registration lifted fence")
	}
	if _, err := s.RetireLocalAccount("alice"); err != ErrLocalRetirementUnavailable {
		t.Fatal("reused data receipt")
	}
	if _, err := s.LocalAccountRetirementStatus("alice"); err != ErrLocalRetirementUnavailable {
		t.Fatal("wrong receipt")
	}
	s.users["bob"] = credential{}
	_, _ = s.RetireLocalAccount("bob")
	if _, err := s.FreezeLocalAccountData("bob"); err != ErrLocalRetirementUnavailable {
		t.Fatal("reused hard retirement")
	}
	if _, err := s.LocalAccountDataFreezeStatus("bob"); err != ErrLocalRetirementUnavailable {
		t.Fatal("wrong status")
	}
}

type dataFreezeWriter struct {
	net.Conn
	n    int
	fail bool
}

func (w *dataFreezeWriter) Write(data []byte) (int, error) {
	w.n++
	if w.fail {
		return 0, io.ErrClosedPipe
	}
	return len(data), nil
}

func TestDataFreezeWaitsAndOriginalOwners(t *testing.T) {
	for _, mode := range []string{"ordinary", "send-failed", "owner-gone", "barrier-failed"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := New()
				s.users["alice"] = credential{}
				w := &dataFreezeWriter{fail: mode == "send-failed"}
				c := newConn(s, w)
				s.conns[c] = struct{}{}
				alice := &session{user: "alice", signingKey: bytes.Repeat([]byte{1}, 16)}
				bob := &session{user: "bob"}
				c.sessions[1], c.sessions[2] = alice, bob
				sh := &share{}
				watch := &watcher{events: make(chan change, 1)}
				sh.watchers.add(watch)
				op, _ := c.beginAsync(header{sessionID: 1, messageID: 1, command: cmdChangeNotify}, [16]byte{1})
				c.runAsync(op, func() { defer sh.watchers.remove(watch); <-op.cancel })
				lock, _ := c.beginAsync(header{sessionID: 1, messageID: 2, command: cmdLock}, [16]byte{2})
				c.runAsync(lock, func() { <-lock.cancel })
				other, _ := c.beginAsync(header{sessionID: 2, messageID: 3, command: cmdLock}, [16]byte{3})
				if st, err := s.FreezeLocalAccountData("alice"); err != nil || st != LocalDataFreezePending {
					t.Fatal(st, err)
				}
				if !c.sessionDataFrozen(header{sessionID: 1, command: cmdRead}) || c.sessionDataFrozen(header{sessionID: 2, command: cmdRead}) {
					t.Fatal("wrong admission cutoff")
				}
				if mode == "owner-gone" {
					delete(s.conns, c)
					op.stop()
					lock.stop()
				} else {
					allow := make(chan struct{})
					go c.drainLocalRetirements(func() { <-allow; c.frameFailed = mode == "barrier-failed" })
					synctest.Wait()
					if st, err := s.LocalAccountDataFreezeStatus("alice"); err != nil || st != LocalDataFreezePending || w.n != 0 {
						t.Fatal("advanced before frame barrier", st, err)
					}
					close(allow)
				}
				synctest.Wait()
				if sh.watchers.count() != 0 || c.sessions[1] != alice || c.sessions[2] != bob || c.waiting[other.asyncID] != other || alice.signingKey[0] != 1 {
					t.Fatal("missing cleanup or unrelated session changed")
				}
				select {
				case <-other.cancel:
					t.Fatal("touched B")
				default:
				}
				if mode != "owner-gone" && (w.n != 2 || len(c.waiting) != 1) {
					t.Fatal("terminal replies", w.n, len(c.waiting))
				}
				st, err := s.LocalAccountDataFreezeStatus("alice")
				if mode == "ordinary" {
					if st != LocalDataFreezeSettled || err != nil {
						t.Fatal(st, err)
					}
				} else if st != 0 || !errors.Is(err, ErrLocalRetirementUnavailable) {
					t.Fatal("false settlement", st, err)
				}
			})
		})
	}
}

func TestDataFreezeFullMailbox(t *testing.T) {
	s := New()
	s.users["alice"] = credential{}
	c := newConn(s, nil)
	s.conns[c] = struct{}{}
	c.sessions[1] = &session{user: "alice"}
	for i := 0; i < cap(c.localRetirements); i++ {
		c.localRetirements <- localRetirement{user: "unrelated"}
	}
	if st, err := s.FreezeLocalAccountData("alice"); err != nil || st != LocalDataFreezeRetryRequired || !c.sessions[1].dataFrozen {
		t.Fatal(st, err)
	}
	c.drainLocalRetirements(func() {})
	if st, err := s.LocalAccountDataFreezeStatus("alice"); err != nil || st != LocalDataFreezeRetryRequired || len(c.localRetirements) != 0 {
		t.Fatal("observation resubmitted")
	}
	if st, err := s.FreezeLocalAccountData("alice"); err != nil || st != LocalDataFreezePending {
		t.Fatal(st, err)
	}
	c.drainLocalRetirements(func() {})
	if st, err := s.LocalAccountDataFreezeStatus("alice"); err != nil || st != LocalDataFreezeSettled {
		t.Fatal(st, err)
	}
}

// A real session can disappear from the table before its backend Close
// has returned. Neither disappearance nor a failed Close certifies a drain.
type dataFreezeSlowFile struct {
	*bytes.Reader
	unblock  chan struct{}
	closeErr error
}

func (f *dataFreezeSlowFile) Close() error {
	<-f.unblock
	return f.closeErr
}

func TestDataFreezeConcurrentLogoffAndBackendClose(t *testing.T) {
	for _, mode := range []string{"logoff", "failed", "ordinary"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := New()
				s.users["alice"] = credential{}
				c := newConn(s, nil)
				s.conns[c] = struct{}{}
				c.sessions[1] = &session{user: "alice"}
				b := &session{user: "bob"}
				c.sessions[2] = b
				file := &dataFreezeSlowFile{Reader: bytes.NewReader(nil), unblock: make(chan struct{})}
				if mode == "failed" {
					file.closeErr = io.ErrClosedPipe
				}
				of := &openFile{id: [16]byte{7}, session: 1, share: &share{}, f: file}
				c.files[of.id] = of
				c.nOpen.Add(1)
				if mode == "logoff" {
					go c.logoff(header{sessionID: 1, command: cmdLogoff})
					synctest.Wait()
					if c.sessions[1] != nil || c.files[of.id] != of {
						t.Fatal("missing closing interleaving")
					}
				}
				st, err := s.FreezeLocalAccountData("alice")
				if st != LocalDataFreezePending || err != nil {
					t.Error(st, err)
				}
				if mode != "logoff" {
					go c.drainLocalRetirements(func() {})
					synctest.Wait()
				}
				if st, err := s.LocalAccountDataFreezeStatus("alice"); st != LocalDataFreezePending || err != nil {
					t.Error("receipt before close", st, err)
				}
				close(file.unblock)
				synctest.Wait()
				if mode == "logoff" {
					c.drainLocalRetirements(func() {})
				}
				if len(c.files) != 0 || c.nOpen.Load() != 0 || c.sessions[2] != b {
					t.Fatal("unexpected cleanup")
				}
				st, err = s.LocalAccountDataFreezeStatus("alice")
				if mode == "ordinary" {
					if st != LocalDataFreezeSettled || err != nil {
						t.Fatal(st, err)
					}
				} else if st != 0 || err != ErrLocalRetirementUnavailable {
					t.Fatal("missing owner or failed close was acknowledged", st, err)
				}
			})
		})
	}
}
