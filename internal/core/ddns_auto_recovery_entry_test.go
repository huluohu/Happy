package core

import (
	"bytes"
	"os"
	"testing"
)

func TestAutoDNSRecoveryStartupRefusalPrecedesMutation(t *testing.T) {
	g, path := autoFormalGateway(t)
	a, _, _, _ := autoPopulated(t, g, true)
	g.mu.Lock()
	_, e := g.commitAutoReplacementLocked(a)
	g.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	g.Close()
	before, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	called := 0
	denied, e := OpenWithOptions(path, OpenOptions{StartupCheck: func(mode string) error {
		called++
		if mode != "local-account" {
			t.Error("lost formal account mode")
		}
		return fail("owned_startup_reject")
	}})
	if denied != nil {
		denied.Close()
		t.Fatal("rejected startup constructed Gateway")
	}
	if e == nil || e.Error() != "owned_startup_reject" || called != 1 {
		t.Fatal("startup refusal not preserved", e)
	}
	after, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("startup refusal altered auto evidence", e)
	}
	lock, e := lockState(path)
	if e != nil {
		t.Fatal("startup refusal retained state lock", e)
	}
	lock.Close()
}
