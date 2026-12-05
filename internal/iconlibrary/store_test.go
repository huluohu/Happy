package iconlibrary

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

type memory struct {
	raw     []byte
	fail    bool
	commits int
}

func (m *memory) Load() ([]byte, error) { return bytes.Clone(m.raw), nil }
func (m *memory) Commit(v []byte) error {
	m.commits++
	m.raw = bytes.Clone(v)
	if m.fail {
		return errors.New("uncertain")
	}
	return nil
}
func (m *memory) Close() error { return nil }
func TestRebuiltStoreAuthorityReceiptsAndCopies(t *testing.T) {
	m := &memory{}
	s, e := Open(m, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	a := Access{"owner", "session", true, true}
	draft := Mutation{Operation: "import", Name: "Home", Data: []byte(`<svg viewBox="0 0 24 24"><path d="M1 1 L2 2"/></svg>`)}
	reader := a
	reader.CanManage = false
	if _, e = s.Preview(reader, draft); e != ErrForbidden {
		t.Fatal(e)
	}
	p, e := s.Preview(a, draft)
	if e != nil {
		t.Fatal(e)
	}
	other := a
	other.Binding = "other"
	if _, e = s.Execute(other, p.ID, "0123456789012345"); e != ErrForbidden {
		t.Fatal(e)
	}
	p.After.Name = "mutated"
	r, e := s.Execute(a, p.ID, "0123456789012345")
	if e != nil {
		t.Fatal(e)
	}
	again, e := s.Execute(a, p.ID, "0123456789012345")
	if e != nil || r != again || m.commits != 1 {
		t.Fatal("write replay")
	}
	snap, _ := s.List(a)
	if snap.Items[0].Name != "Home" {
		t.Fatal("plan aliased")
	}
	snap.Items[0].Data[0] = 0
	img, e := s.Image(a, r.ItemID, snap.Items[0].Hash)
	if e != nil || img.Data[0] == 0 {
		t.Fatal("read aliased")
	}
	other.Subject = "other"
	if _, e = s.Receipt(other, p.ID, "0123456789012345"); e != ErrNotFound {
		t.Fatal("receipt leak")
	}
	if _, e = s.Receipt(reader, p.ID, "0123456789012345"); e != nil {
		t.Fatal(e)
	}
}
func TestRebuiltStoreUnknownNeverRetriesAndRestartReceipt(t *testing.T) {
	m := &memory{fail: true}
	s, _ := Open(m, nil)
	a := Access{"owner", "session", true, true}
	p, e := s.Preview(a, Mutation{Operation: "import", Name: "Home", Data: []byte(`<svg/>`)})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Execute(a, p.ID, "0123456789012345"); e != ErrUncertain {
		t.Fatal(e)
	}
	s.Execute(a, p.ID, "0123456789012345")
	if m.commits != 1 {
		t.Fatal("replayed")
	}
	if _, e = s.Receipt(a, p.ID, "0123456789012345"); e != ErrUncertain {
		t.Fatal(e)
	}
	restarted, e := Open(m, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = restarted.Receipt(a, p.ID, "0123456789012345"); e != nil {
		t.Fatal(e)
	}
}
func TestRebuiltStoreCancelExpiry(t *testing.T) {
	s, _ := Open(&memory{}, nil)
	a := Access{"owner", "session", true, true}
	d := Mutation{Operation: "import", Name: "Home", Data: []byte(`<svg/>`)}
	p, _ := s.Preview(a, d)
	if e := s.Cancel(a, p.ID); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Execute(a, p.ID, "0123456789012345"); e != ErrNotFound {
		t.Fatal(e)
	}
	p, _ = s.Preview(a, d)
	s.now = func() time.Time { return time.Now().Add(3 * time.Minute) }
	if _, e := s.Execute(a, p.ID, "0123456789012345"); e != ErrExpired {
		t.Fatal(e)
	}
}
