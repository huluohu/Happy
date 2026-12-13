// SPDX-License-Identifier: BSD-3-Clause

package smb

import (
	"errors"
	"net"
	"testing"
	"time"
)

type dedicatedTestTransport struct {
	net.Conn
	closes int
	fail   bool
}

func (c *dedicatedTestTransport) Close() error {
	c.closes++
	if c.fail {
		return errors.New("owned close failed")
	}
	return nil
}

func TestDedicatedLocalRetirementProof(t *testing.T) {
	for _, mode := range []string{"clean", "other-account", "empty-binding", "lost", "failed-close", "frame-failed", "handle-failed", "owner-panicked", "ticket-changed", "already-logged-off", "freeze"} {
		t.Run(mode, func(t *testing.T) {
			s := NewDedicatedLocalServer()
			s.users["alice"], s.users["bob"] = credential{}, credential{}
			a, b := &dedicatedTestTransport{fail: mode == "failed-close"}, &dedicatedTestTransport{}
			ca, cb := newConn(s, a), newConn(s, b)
			s.conns[ca], s.conns[cb] = struct{}{}, struct{}{}
			ca.localPrincipal, cb.localPrincipal = "alice", "bob"
			ca.sessions[1], ca.sessions[2] = &session{user: "alice", incompleteClose: mode == "handle-failed"}, &session{user: "alice"}
			sibling := &session{user: "bob"}
			cb.sessions[3] = sibling
			defer func() {
				if b.closes != 0 || cb.sessions[3] != sibling || sibling.dataFrozen || len(cb.localRetirements) != 0 {
					t.Fatal("sibling changed")
				}
			}()
			switch mode {
			case "other-account":
				ca.sessions[9] = &session{user: "bob"}
			case "empty-binding":
				ca.localPrincipal = ""
			case "already-logged-off":
				clear(ca.sessions)
			case "freeze":
				if state, e := s.FreezeLocalAccountData("alice"); e != nil || state != LocalDataFreezePending {
					t.Fatal(state, e)
				}
				ca.drainLocalRetirements(func() {})
				if state, e := s.LocalAccountDataFreezeStatus("alice"); e != nil || state != LocalDataFreezeSettled || a.closes != 0 || len(ca.sessions) != 2 {
					t.Fatal(state, e)
				}
				return
			}
			state, e := s.RetireLocalAccount("alice")
			if mode == "other-account" || mode == "empty-binding" {
				if !errors.Is(e, ErrLocalRetirementUnavailable) || len(s.retiredLocal) != 0 || len(ca.localRetirements) != 0 || a.closes != 0 {
					t.Fatal("ambiguous binding used")
				}
				return
			}
			if state != LocalAccountRetirementPending || e != nil {
				t.Fatal(state, e)
			}
			if mode != "lost" {
				ca.drainLocalRetirements(func() { ca.frameFailed = mode == "frame-failed" })
				if a.closes != 1 || len(ca.sessions) != 0 || ca.localPrincipal != "alice" {
					t.Fatal("target transport not retired")
				}
				if st, e := s.LocalAccountRetirementStatus("alice"); st != LocalAccountRetirementPending || e != nil {
					t.Fatal("settled before original release", st, e)
				}
				if mode == "owner-panicked" {
					ca.panicked = "owned"
				}
				if mode == "ticket-changed" {
					delete(ca.retirementTickets, "alice")
				}
			}
			s.release(ca)
			state, e = s.LocalAccountRetirementStatus("alice")
			if mode == "clean" || mode == "already-logged-off" {
				if state != LocalAccountRetirementSettled || e != nil {
					t.Fatal(state, e)
				}
			} else if !errors.Is(e, ErrLocalRetirementUnavailable) {
				t.Fatal("uncertain owner acknowledged", state, e)
			}
		})
	}
}

func TestDedicatedLocalPrincipalSurvivesLogoff(t *testing.T) {
	for _, dedicated := range []bool{false, true} {
		s := New()
		if dedicated {
			s = NewDedicatedLocalServer()
		}
		s.IdleTimeout, s.PreAuthTimeout = -1, -1
		c := newConn(s, &dedicatedTestTransport{})
		s.conns[c] = struct{}{}
		defer c.stopClocks()
		attach := func(id uint64, name string) bool {
			t.Helper()
			if _, err := c.establishSession(header{sessionID: id}, name, make([]byte, 16), nil, nil, time.Time{}, nil); err != nil {
				t.Fatal(err)
			}
			return c.sessions[id] != nil
		}
		if !attach(1, "alice") || !attach(2, "alice") || attach(3, "bob") == dedicated {
			t.Fatal("admission")
		}
		c.endSession(1)
		c.endSession(2)
		if attach(4, "bob") == dedicated || !attach(5, "alice") {
			t.Fatal("rebound after LOGOFF")
		}
		s.users["alice"] = credential{}
		if _, err := s.RetireLocalAccount("alice"); err != nil {
			t.Fatal(err)
		}
		if attach(6, "alice") {
			t.Fatal("late authentication attached after fence")
		}
	}
}

type ownedNonTCP struct{ net.Conn }

func (ownedNonTCP) TransportName() string { return "quic" }

func TestDedicatedLocalTCPOnly(t *testing.T) {
	if !newConn(New(), ownedNonTCP{}).acceptsLocalTransport() {
		t.Fatal("default transport changed")
	}
	s := NewDedicatedLocalServer()
	if newConn(s, ownedNonTCP{}).acceptsLocalTransport() || !newConn(s, &dedicatedTestTransport{}).acceptsLocalTransport() {
		t.Fatal("wrong dedicated transport policy")
	}
}

func TestDedicatedFrozenAccountRequiresSeparateRetirement(t *testing.T) {
	for _, mode := range []string{"clean", "lost", "close-failed", "shared", "mixed", "pending", "retry", "no-prior-pause"} {
		t.Run(mode, func(t *testing.T) {
			s := NewDedicatedLocalServer()
			if mode == "shared" {
				s = New()
			}
			s.users["alice"], s.users["bob"] = credential{}, credential{}
			t1, t2, tb := &dedicatedTestTransport{}, &dedicatedTestTransport{fail: mode == "close-failed"}, &dedicatedTestTransport{}
			a1, a2, b := newConn(s, t1), newConn(s, t2), newConn(s, tb)
			a1.localPrincipal, a2.localPrincipal, b.localPrincipal = "alice", "alice", "bob"
			s.conns[a1], s.conns[a2], s.conns[b] = struct{}{}, struct{}{}, struct{}{}
			a1.sessions[1], a1.sessions[2], a2.sessions[3] = &session{user: "alice"}, &session{user: "alice"}, &session{user: "alice"}
			sibling := &session{user: "bob"}
			b.sessions[4] = sibling
			defer func() {
				if _, ok := s.credentialFor("bob"); !ok || tb.closes != 0 || b.sessions[4] != sibling || sibling.dataFrozen || len(b.localRetirements) != 0 {
					t.Fatal("sibling changed")
				}
			}()
			if mode == "no-prior-pause" {
				if _, err := s.RetireFrozenDedicatedAccount("alice"); err == nil {
					t.Fatal("missing pause accepted")
				}
				if _, ok := s.credentialFor("alice"); !ok {
					t.Fatal("unapproved admission change")
				}
				return
			}
			if st, err := s.FreezeLocalAccountData("alice"); err != nil || st != LocalDataFreezePending {
				t.Fatal(st, err)
			}
			if mode == "pending" {
				if _, err := s.RetireFrozenDedicatedAccount("alice"); err == nil {
					t.Fatal("advanced before freeze settled")
				}
			}
			a1.drainLocalRetirements(func() {})
			a2.drainLocalRetirements(func() {})
			if st, err := s.LocalAccountDataFreezeStatus("alice"); err != nil || st != LocalDataFreezeSettled {
				t.Fatal(st, err)
			}
			if _, err := s.RetireLocalAccount("alice"); err == nil {
				t.Fatal("ordinary approval upgraded pause")
			}
			if t1.closes+t2.closes != 0 || len(a1.sessions) != 2 || len(a2.sessions) != 1 {
				t.Fatal("pause closed an original session")
			}
			if mode == "mixed" {
				a2.sessions[9] = &session{user: "bob"}
			}
			if mode == "retry" {
				for i := 0; i < cap(a1.localRetirements); i++ {
					a1.localRetirements <- localRetirement{user: "unused"}
				}
			}
			st, err := s.RetireFrozenDedicatedAccount("alice")
			if mode == "shared" || mode == "mixed" {
				if err == nil || st != 0 || len(a1.localRetirements)+len(a2.localRetirements) != 0 {
					t.Fatal("unproved binding accepted")
				}
				if state, e := s.LocalAccountDataFreezeStatus("alice"); e != nil || state != LocalDataFreezeSettled {
					t.Fatal("original receipt lost")
				}
				return
			}
			if mode == "retry" {
				if st != LocalAccountRetirementRetryRequired || err != nil {
					t.Fatal(st, err)
				}
				a1.drainLocalRetirements(func() {})
				if _, err := s.RetireLocalAccount("alice"); err == nil {
					t.Fatal("ordinary retry accepted")
				}
				st, err = s.RetireFrozenDedicatedAccount("alice")
			}
			if st != LocalAccountRetirementPending || err != nil {
				t.Fatal(st, err)
			}
			if _, ok := s.credentialFor("alice"); ok {
				t.Fatal("login fence lifted")
			}
			if _, err := s.FreezeLocalAccountData("alice"); err == nil {
				t.Fatal("downgraded to pause")
			}
			a1.drainLocalRetirements(func() {})
			s.release(a1)
			if st, err = s.LocalAccountRetirementStatus("alice"); err != nil || st != LocalAccountRetirementPending {
				t.Fatal("sibling ticket skipped", st, err)
			}
			if mode != "lost" {
				a2.drainLocalRetirements(func() {})
			}
			s.release(a2)
			if state, e := s.LocalAccountDataFreezeStatus("alice"); e != nil || state != LocalDataFreezeSettled {
				t.Fatal("original pause receipt replaced")
			}
			st, err = s.LocalAccountRetirementStatus("alice")
			if mode == "lost" || mode == "close-failed" {
				if err == nil || st != 0 {
					t.Fatal("uncertain release marked settled")
				}
				return
			}
			if err != nil || st != LocalAccountRetirementSettled || len(a1.sessions)+len(a2.sessions) != 0 || t1.closes != 1 || t2.closes != 1 {
				t.Fatal("retirement incomplete", st, err)
			}
			if again, e := s.RetireFrozenDedicatedAccount("alice"); e != nil || again != st || t1.closes != 1 || t2.closes != 1 {
				t.Fatal("repeated approval re-executed")
			}
		})
	}
}
