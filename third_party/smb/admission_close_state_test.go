package smb

import "testing"

func TestAdmissionDoesNotTrackConnectionsAfterClose(t *testing.T) {
	s := New()
	before := &conn{}
	before.counted.Store(true)
	if !s.admit(before) {
		t.Fatal("open server refused ordinary admission")
	}
	s.release(before)
	if s.preAuth != 0 || len(s.conns) != 0 {
		t.Fatal("released admission stayed registered")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s.admit(&conn{}) || len(s.conns) != 0 || s.preAuth != 0 {
		t.Fatal("closed server accepted a new admission")
	}
}
