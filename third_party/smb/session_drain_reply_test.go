// SPDX-License-Identifier: BSD-3-Clause

package smb

import (
	"bytes"
	"io"
	"net"
	"testing"
	"testing/synctest"
)

type drainReplyWriter struct {
	net.Conn
	resume chan struct{}
	fail   bool
	writes int
}

func (w *drainReplyWriter) Write(b []byte) (int, error) {
	w.writes++
	<-w.resume
	if w.fail && w.writes == 1 {
		return 0, io.ErrClosedPipe
	}
	return len(b), nil
}

func TestRetirementAsyncWriteOutcome(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "written"
		if fail {
			name = "failed"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := New()
				s.users["a"], s.users["b"] = credential{}, credential{}
				makeSession := func(user string) *session {
					return &session{user: user, signingKey: bytes.Repeat([]byte{1}, 16)}
				}
				a1, a2, b := makeSession("a"), makeSession("a"), makeSession("b")
				w := &drainReplyWriter{resume: make(chan struct{}), fail: fail}
				c := &conn{srv: s, nc: w,
					sessions:         map[uint64]*session{1: a1, 2: a2, 3: b},
					waiting:          make(map[uint64]*pendingOp),
					localRetirements: make(chan localRetirement, 1)}
				s.conns[c] = struct{}{}
				reply := func(sid uint64) {
					h := header{command: cmdLock, sessionID: sid, messageID: sid}
					op, _ := c.beginAsync(h, [16]byte{byte(sid)})
					c.runAsync(op, func() { c.finishAsync(op, asyncResponse(h, statusSuccess, op.asyncID, 4)) })
				}
				reply(1)
				synctest.Wait()
				if w.writes != 1 || len(c.waiting) != 0 {
					t.Fatal("expected detached final write")
				}
				wait, _ := c.beginAsync(header{command: cmdChangeNotify, sessionID: 2, messageID: 22}, [16]byte{22})
				c.runAsync(wait, func() { <-wait.cancel })
				retire := func(user string) {
					if state, err := s.RetireLocalAccount(user); err != nil || state != LocalAccountRetirementPending {
						t.Fatalf("submission: %v %v", state, err)
					}
					go c.drainLocalRetirements(func() {})
					synctest.Wait()
				}
				retire("a")
				if state, err := s.LocalAccountRetirementStatus("a"); err != nil || state != LocalAccountRetirementPending {
					t.Fatal("settled during final write")
				}
				close(w.resume)
				synctest.Wait()
				if len(c.sessions) != 1 || c.sessions[3] != b || !bytes.Equal(a1.signingKey, make([]byte, 16)) || !bytes.Equal(a2.signingKey, make([]byte, 16)) || b.signingKey[0] != 1 {
					t.Fatal("failed write must not suppress cleanup or retire B")
				}
				check := func(state LocalAccountRetirementState, err error) {
					if fail {
						if state != 0 || err != ErrLocalRetirementUnavailable {
							t.Fatalf("unconfirmed write: %v %v", state, err)
						}
					} else if err != nil || state != LocalAccountRetirementSettled {
						t.Fatalf("successful write: %v %v", state, err)
					}
				}
				check(s.LocalAccountRetirementStatus("a"))
				check(s.RetireLocalAccount("a"))
				if len(c.localRetirements) != 0 {
					t.Fatal("replayed already processed ticket")
				}
				reply(3)
				synctest.Wait()
				if w.writes != 2 {
					t.Fatal("B could not complete its own final write")
				}
				retire("b")
				if state, err := s.LocalAccountRetirementStatus("b"); err != nil || state != LocalAccountRetirementSettled {
					t.Fatal("A outcome leaked to B")
				}
			})
		})
	}
}
