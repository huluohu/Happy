//go:build windows

package core

import (
	"path/filepath"
	"testing"
)

func TestWindowsExclusiveHandleReleasedOnClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	first, e := lockState(path)
	if e != nil {
		t.Fatal(e)
	}
	if second, e := lockState(path); e == nil {
		second.Close()
		first.Close()
		t.Fatal("second writer acquired exclusive lock")
	}
	if e = first.Close(); e != nil {
		t.Fatal(e)
	}
	third, e := lockState(path)
	if e != nil {
		t.Fatal("lock not released", e)
	}
	third.Close()
}
