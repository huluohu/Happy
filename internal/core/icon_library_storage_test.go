package core

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestIconLibraryStorageContinuityAndRestart(t *testing.T) {
	path := filepath.Join(localPrivateDir(t), "icons.json")
	s, e := OpenIconLibraryStorage(path)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := s.Load()
	if e != nil || raw != nil {
		t.Fatal(e)
	}
	if e = s.Commit([]byte("first")); e != nil {
		t.Fatal(e)
	}
	s.Close()
	s, e = OpenIconLibraryStorage(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	raw, e = s.Load()
	if e != nil || !bytes.Equal(raw, []byte("first")) {
		t.Fatal("durable bytes", e)
	}
	raw[0] = 0
	again, _ := s.Load()
	if again[0] == 0 {
		t.Fatal("load alias")
	}
	if e = os.WriteFile(path, []byte("foreign"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = s.Commit([]byte("overwrite")); e == nil {
		t.Fatal("continuity lost")
	}
}
