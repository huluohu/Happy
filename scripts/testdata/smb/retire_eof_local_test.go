// SPDX-License-Identifier: BSD-3-Clause
package smb

import (
	"net"
	"testing"
)

// The accept loop calls release after serve returns. Pause exactly
// between those calls: a normal peer has closed before it can take a ticket.
func TestOwnedRetirementCleanEOFBeforeRelease(t *testing.T) {
	for _, mode := range []string{"unacknowledged", "acknowledged", "retry"} {
		t.Run(mode, func(t *testing.T) {
			s := New()
			defer s.Close()
			s.AddUser("alice", "fixture-a")
			s.AddUser("bob", "fixture-b")
			peer, socket := net.Pipe()
			defer peer.Close()
			defer socket.Close()
			gone := newConn(s, socket)
			gone.counted.Store(true)
			if !s.admit(gone) {
				t.Fatal("admission")
			}
			if mode != "acknowledged" {
				peer.Close()
				gone.serve()
				if gone.panicked != nil {
					t.Fatal("unexpected panic")
				}
			}
			survivor := newConn(s, nil)
			s.conns[survivor] = struct{}{}
			defer s.release(survivor)
			b := &session{user: "bob"}
			survivor.sessions[1] = &session{user: "alice"}
			survivor.sessions[2] = b
			survivor.sessions[3] = &session{user: "alice"}
			file := &openFile{id: [16]byte{42}, session: 2}
			survivor.files[file.id] = file
			if mode == "retry" {
				for i := 0; i < cap(survivor.localRetirements); i++ {
					if !survivor.enqueueLocalRetirement("unrelated") {
						t.Fatal("fill")
					}
				}
			}
			want := LocalAccountRetirementPending
			if mode == "retry" {
				want = LocalAccountRetirementRetryRequired
			}
			if state, err := s.RetireLocalAccount("alice"); err != nil || state != want {
				t.Fatal(state, err)
			}
			if mode == "acknowledged" {
				gone.drainLocalRetirements(func() {})
				peer.Close()
				gone.serve()
				if gone.panicked != nil {
					t.Fatal("unexpected panic")
				}
			}
			s.release(gone)
			later := newConn(s, nil)
			s.conns[later] = struct{}{}
			defer s.release(later)
			if mode == "retry" {
				if state, err := s.LocalAccountRetirementStatus("alice"); err != nil || state != LocalAccountRetirementRetryRequired {
					t.Fatal(state, err)
				}
				survivor.drainLocalRetirements(func() {})
				if state, err := s.RetireLocalAccount("alice"); err != ErrLocalRetirementUnavailable || state != 0 {
					t.Fatal("lost owner after requeue", state, err)
				}
			}
			if len(survivor.localRetirements) != 1 {
				t.Fatal("original owner did not receive one ticket")
			}
			survivor.drainLocalRetirements(func() {})
			for _, query := range []func(string) (LocalAccountRetirementState, error){s.LocalAccountRetirementStatus, s.RetireLocalAccount, s.LocalAccountRetirementStatus} {
				state, err := query("alice")
				if mode == "acknowledged" {
					if err != nil || state != LocalAccountRetirementSettled {
						t.Fatal("acknowledged owner", state, err)
					}
				} else if err != ErrLocalRetirementUnavailable || state != 0 {
					t.Fatal("lost owner remained pending or was credited", state, err)
				}
			}
			if _, ok := s.credentialFor("alice"); ok {
				t.Fatal("admission reopened")
			}
			if _, ok := s.credentialFor("bob"); !ok {
				t.Fatal("sibling fenced")
			}
			if survivor.sessions[1] != nil || survivor.sessions[3] != nil || survivor.sessions[2] != b || survivor.files[file.id] != file || len(later.localRetirements) != 0 || len(survivor.localRetirements) != 0 {
				t.Fatal("owner cleanup or scope changed")
			}
		})
	}
}
