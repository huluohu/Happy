//go:build linux || darwin

package core

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/filebrowser/filebrowsertest"
)

func TestPrivateFileCustodyFIFO(t *testing.T) {
	s, p := privateTestCreate(t)
	name := filepath.Join(p, string(privateTestBlob))
	privateTestWrite(t, name, []byte("owned"))
	s.fault = func(point string) error {
		if point == string(filebrowsertest.PointOpenBlob) {
			if e := os.Rename(name, filepath.Join(p, "prior")); e != nil {
				return e
			}
			return syscall.Mkfifo(name, 0600)
		}
		return nil
	}
	done := make(chan error, 1)
	go func() {
		r, e := s.OpenBlob(privateTestBlob)
		if r != nil {
			r.Close()
		}
		done <- e
	}()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("FIFO substitution opened")
		}
	case <-time.After(time.Second):
		t.Fatal("FIFO substitution blocked")
	}
	// Keep both ends nonblocking, seed the owned FIFO, and show rejected access
	// never reads the stream. No device or user data is touched.
	s.Close()
	pipe, e := os.OpenFile(name, os.O_RDWR|syscall.O_NONBLOCK, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer pipe.Close()
	if _, e = pipe.Write([]byte("sentinel")); e != nil {
		t.Fatal(e)
	}
	if r, e := OpenPrivateFileStorage(p); e == nil {
		r.Close()
		t.Fatal("FIFO admitted by factory")
	}
	b := make([]byte, 8)
	n, e := pipe.Read(b)
	if e != nil || n != 8 || !bytes.Equal(b, []byte("sentinel")) {
		t.Fatal("rejected FIFO consumed its bytes", n, e)
	}
}
func TestPrivateFileCustodyInodeWindows(t *testing.T) {
	for _, phase := range []string{"before-open", "after-open", "writer-after-open"} {
		t.Run(phase, func(t *testing.T) {
			s, p := privateTestCreate(t)
			w, e := s.CreateBlob(privateTestBlob)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = w.Write([]byte("old")); e != nil {
				t.Fatal(e)
			}
			if phase != "writer-after-open" {
				if e = w.Sync(); e != nil {
					t.Fatal(e)
				}
				if e = w.Close(); e != nil {
					t.Fatal(e)
				}
			} else {
				defer w.Close()
			}
			name := string(privateTestBlob)
			before, e := s.root.Lstat(name)
			if e != nil {
				t.Fatal(e)
			}
			var f *os.File
			if phase == "after-open" {
				f, _, e = s.openFile(name, filebrowser.MaxFileBytes)
				if e != nil {
					t.Fatal(e)
				}
				defer f.Close()
			}
			privateTestWrite(t, filepath.Join(p, "foreign"), []byte("old"))
			if e = os.Rename(filepath.Join(p, "foreign"), filepath.Join(p, name)); e != nil {
				t.Fatal(e)
			}
			switch phase {
			case "before-open":
				f, e = siteOpen(s.root, name)
				if e != nil {
					t.Fatal(e)
				}
				defer f.Close()
				_, e = s.verifyFile(name, f, before, filebrowser.MaxFileBytes)
			case "after-open":
				_, e = s.verifyFile(name, f, before, filebrowser.MaxFileBytes)
			case "writer-after-open":
				e = w.Verify()
			}
			if e == nil {
				t.Fatal("inode discontinuity accepted")
			}
		})
	}
}

func TestPrivateFileCloseDoesNotJoinPausedOperation(t *testing.T) {
	s, _ := privateTestCreate(t)
	reached := make(chan struct{})
	release := make(chan struct{})
	s.fault = func(point string) error {
		if point == string(filebrowsertest.PointLoad) {
			close(reached)
			<-release
		}
		return nil
	}
	done := make(chan error, 1)
	go func() { _, e := s.Load(); done <- e }()
	<-reached
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case e := <-closed:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		close(release)
		<-done
		t.Fatal("adapter Close joined paused work")
	}
	close(release)
	if e := <-done; !errors.Is(e, os.ErrClosed) {
		t.Fatal("paused operation resumed after close", e)
	}
}

func TestPrivateFileConcurrentWritesAndInventory(t *testing.T) {
	s, _ := privateTestCreate(t)
	privateTestCommit(t, s, filebrowser.ImageIdentity{}, []byte("index"))
	a, e := s.CreateBlob(privateTestBlob)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := s.CreateBlob("b-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	var group sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, 3)
	for _, w := range []filebrowser.BlobWriter{a, b} {
		group.Add(1)
		go func(w filebrowser.BlobWriter) {
			defer group.Done()
			<-start
			for i := 0; i < 40; i++ {
				if _, e := w.Write(bytes.Repeat([]byte{1}, 32768)); e != nil {
					errs <- e
					return
				}
			}
			if e := w.Sync(); e != nil {
				errs <- e
				return
			}
			if e := w.Close(); e != nil {
				errs <- e
			}
		}(w)
	}
	group.Add(1)
	go func() {
		defer group.Done()
		<-start
		for i := 0; i < 40; i++ {
			if _, e := s.Scan(); e != nil {
				errs <- e
				return
			}
		}
	}()
	close(start)
	group.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	if t.Failed() {
		return
	}
	r, e := s.OpenBlob(privateTestBlob)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	n, e := io.Copy(io.Discard, r)
	if e != nil || n != 40*32768 {
		t.Fatal(n, e)
	}
}

// Only owned synthetic bytes receive this ACL. The existing platform helper
// must still reject it; this does not change its filesystem/ACL allowlist.
func TestPrivateFileCustodyACLAfterClose(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Darwin/APFS ACL fixture; Linux runtime not executed here")
	}
	for _, operation := range []string{"index", "blob"} {
		t.Run(operation, func(t *testing.T) {
			s, p := privateTestCreate(t)
			name := "index.json"
			var w filebrowser.BlobWriter
			var e error
			if operation == "blob" {
				name = string(privateTestBlob)
				w, e = s.CreateBlob(privateTestBlob)
				if e != nil {
					t.Fatal(e)
				}
				defer w.Close()
				if _, e = w.Write([]byte("synthetic")); e != nil {
					t.Fatal(e)
				}
				if e = w.Sync(); e != nil {
					t.Fatal(e)
				}
			}
			target := filepath.Join(p, name)
			s.fault = func(point string) error {
				if point == string(filebrowsertest.PointDirectorySync) {
					out, e := exec.Command("/bin/chmod", "+a", "everyone allow read", target).CombinedOutput()
					if e != nil {
						t.Fatalf("synthetic ACL setup: %v %s", e, out)
					}
					t.Cleanup(func() {
						if out, e := exec.Command("/bin/chmod", "-N", target).CombinedOutput(); e != nil {
							t.Errorf("synthetic ACL cleanup: %v %s", e, out)
						}
					})
				}
				return nil
			}
			if operation == "index" {
				result, err := s.Commit(filebrowser.ImageIdentity{}, []byte("synthetic"))
				if err == nil || result.Durable || !result.MayHavePublished {
					t.Fatal("post-close ACL accepted", result, err)
				}
			} else {
				if e = w.Close(); e == nil {
					t.Fatal("post-close ACL accepted")
				}
			}
		})
	}
}
