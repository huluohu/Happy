package core

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/iconlibrary"
	"testing"
	"time"
)

type iconTestStorage struct {
	raw    []byte
	closed bool
}

func (m *iconTestStorage) Load() ([]byte, error) { return bytes.Clone(m.raw), nil }
func (m *iconTestStorage) Commit(v []byte) error { m.raw = bytes.Clone(v); return nil }
func (m *iconTestStorage) Close() error          { m.closed = true; return nil }

func TestIconLibraryGatewayIdentityLease(t *testing.T) {
	g, p := credentialGateway(t)
	var first iconlibrary.Access
	if e := g.WithIconLibraryAccess(p, func(a iconlibrary.Access) error { first = a; return nil }); e != nil {
		t.Fatal(e)
	}
	if first.Subject != p.Actor || !first.CanRead || !first.CanManage || len(first.Binding) != 64 || first.Binding == p.Session {
		t.Fatal("wrong private authority projection")
	}
	next, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "different-session")
	if e != nil {
		t.Fatal(e)
	}
	if e = g.WithIconLibraryAccess(next, func(a iconlibrary.Access) error {
		if a.Subject != first.Subject || a.Binding == first.Binding {
			t.Fatal("session binding reused")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	held, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		_ = g.WithIconLibraryAccess(p, func(iconlibrary.Access) error { close(held); <-release; return nil })
	}()
	<-held
	acquired := make(chan struct{})
	go func() { g.mu.Lock(); close(acquired); g.mu.Unlock() }()
	select {
	case <-acquired:
		t.Fatal("identity lease released before callback")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	<-finished
	<-acquired
	g.mu.Lock()
	p.authority.retired = true
	g.mu.Unlock()
	if e = g.WithIconLibraryAccess(p, func(iconlibrary.Access) error { t.Fatal("revoked session callback"); return nil }); e == nil {
		t.Fatal("revoked grant accepted")
	}
}
func TestIconLibraryGatewayUnavailableAndClose(t *testing.T) {
	g, p := credentialGateway(t)
	// The platform storage adapter is optional, never a memory fallback.
	if g.iconLibrary == nil && g.CanManageIcons(p) {
		t.Fatal("unavailable store advertised writable")
	}
	storage := &iconTestStorage{}
	s, e := iconlibrary.Open(storage, nil)
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	if g.iconLibrary != nil {
		_ = g.iconLibrary.Close()
	}
	g.iconLibrary = s
	g.mu.Unlock()
	if !g.CanManageIcons(p) {
		t.Fatal("enrolled owner missing capability")
	}
	g.Close()
	if !storage.closed {
		t.Fatal("store survived gateway lifetime lock")
	}
	if e = g.WithIconLibraryAccess(p, func(iconlibrary.Access) error { t.Fatal("closed callback"); return nil }); e == nil {
		t.Fatal("closed grant")
	}
}
func TestIconLibraryOwnedBuiltinsCanonical(t *testing.T) {
	assets, e := ownedIconBuiltins()
	if e != nil || len(assets) == 0 {
		t.Fatal(e)
	}
	s, e := iconlibrary.Open(&iconTestStorage{}, assets)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	v, e := s.List(iconlibrary.Access{Subject: "fixture", Binding: "session", CanRead: true})
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(v)
	if bytes.Contains(raw, []byte(`"tags":null`)) {
		t.Fatal("builtin metadata violates controller contract")
	}
}
