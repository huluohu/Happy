//go:build linux || darwin

package core

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestStaticSiteRejectsFIFOAndSymbolicOpen(t *testing.T) {
	g := openTest(t)
	s := staticSpec(t, g, "demo")
	dir := filepath.Join(filepath.Dir(g.path), "sites", "demo")
	if e := syscall.Mkfifo(filepath.Join(dir, "pipe.txt"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := g.Preview(owner, s); e == nil {
		t.Fatal("FIFO accepted")
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	if e = os.Symlink("index.html", filepath.Join(dir, "alias.html")); e != nil {
		t.Fatal(e)
	}
	if f, e := siteOpen(root, "alias.html"); e == nil {
		f.Close()
		t.Fatal("symbolic open accepted")
	}
}

func TestStaticSiteDirectoryToFIFOCannotBlock(t *testing.T) {
	dir := t.TempDir()
	child := filepath.Join(dir, "child")
	os.Mkdir(child, 0700)
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	expected, _ := root.Lstat("child")
	os.Rename(child, filepath.Join(dir, "previous"))
	if e = syscall.Mkfifo(child, 0600); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() {
		r, e := siteChild(root, "child", expected)
		if r != nil {
			r.Close()
		}
		done <- e
	}()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("FIFO accepted as directory")
		}
	case <-time.After(200 * time.Millisecond):
		writer, e := os.OpenFile(child, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if e == nil {
			writer.Close()
		}
		<-done
		t.Fatal("directory-to-FIFO replacement blocked open")
	}
}

func TestStaticSiteTopLevelFIFOCannotBlock(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "sites")
	if e := syscall.Mkfifo(fifo, 0600); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() {
		r, e := siteRoot(fifo)
		if r != nil {
			r.Close()
		}
		done <- e
	}()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("FIFO accepted as top-level root")
		}
	case <-time.After(200 * time.Millisecond):
		w, e := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if e == nil {
			w.Close()
		}
		<-done
		t.Fatal("top-level FIFO open blocked")
	}
}
