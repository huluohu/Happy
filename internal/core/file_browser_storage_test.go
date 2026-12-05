package core

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"happy.local/happy/internal/filebrowser"
)

const privateTestBlob filebrowser.BlobID = "b-0123456789abcdef0123456789abcdef"

func privateTestPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(localPrivateDir(t), "private-files-v1")
}
func privateTestCreate(t *testing.T) (*privateFileStorage, string) {
	t.Helper()
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("native custody supports Darwin/APFS and allowlisted Linux only")
	}
	p := privateTestPath(t)
	s, err := CreatePrivateFileStorage(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s.(*privateFileStorage), p
}
func privateTestPresent(raw []byte) filebrowser.ImageIdentity {
	return filebrowser.ImageIdentity{Present: true, SHA256: sha256.Sum256(raw)}
}
func privateTestCommit(t *testing.T, s filebrowser.Storage, previous filebrowser.ImageIdentity, raw []byte) {
	t.Helper()
	result, err := s.Commit(previous, raw)
	if err != nil || !result.Durable || !result.MayHavePublished {
		t.Fatalf("commit: %+v %v", result, err)
	}
}
func privateTestWrite(t *testing.T, p string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(p, raw, 0600); err != nil {
		t.Fatal(err)
	}
}
func privateTestBytes(t *testing.T, p string) []byte {
	t.Helper()
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

// Catches factories creating/adopting a root, broad permissions, and inspection
// accidentally exposing the write-capable concrete value.
func TestPrivateFileCustody(t *testing.T) {
	t.Run("open never creates", func(t *testing.T) {
		p := privateTestPath(t)
		for _, open := range []func(string) (filebrowser.ReadStorage, error){func(p string) (filebrowser.ReadStorage, error) { return OpenPrivateFileStorage(p) }, OpenPrivateFileInspection} {
			if s, e := open(p); e == nil {
				s.Close()
				t.Fatal("missing root opened")
			}
		}
		if _, e := os.Lstat(p); !os.IsNotExist(e) {
			t.Fatal("root created", e)
		}
	})
	t.Run("directory only and permissions", func(t *testing.T) {
		s, p := privateTestCreate(t)
		entries, e := os.ReadDir(p)
		if e != nil || len(entries) != 0 {
			t.Fatal("Create wrote data", entries, e)
		}
		info, e := os.Stat(p)
		if e != nil || info.Mode().Perm() != 0700 {
			t.Fatal("root mode", info, e)
		}
		if other, e := CreatePrivateFileStorage(p); e == nil {
			other.Close()
			t.Fatal("adopted existing root")
		}
		im, e := s.Load()
		if e != nil || im.Identity != (filebrowser.ImageIdentity{}) || im.Raw != nil {
			t.Fatalf("not absent: %+v %v", im, e)
		}
		privateTestCommit(t, s, filebrowser.ImageIdentity{}, []byte{0xff, 0, 1})
		info, e = os.Stat(filepath.Join(p, "index.json"))
		if e != nil || info.Mode().Perm() != 0600 {
			t.Fatal("index mode", info, e)
		}
	})
	t.Run("inspection is narrowed", func(t *testing.T) {
		s, p := privateTestCreate(t)
		privateTestCommit(t, s, filebrowser.ImageIdentity{}, []byte("opaque"))
		s.Close()
		r, e := OpenPrivateFileInspection(p)
		if e != nil {
			t.Fatal(e)
		}
		defer r.Close()
		if _, ok := r.(filebrowser.Storage); ok {
			t.Fatal("inspection exposes write methods")
		}
		im, e := r.Load()
		if e != nil || string(im.Raw) != "opaque" {
			t.Fatal(im, e)
		}
	})
	t.Run("wrong root name", func(t *testing.T) {
		p := filepath.Join(localPrivateDir(t), "wrong-root")
		if s, e := CreatePrivateFileStorage(p); e == nil {
			s.Close()
			t.Fatal("wrong root accepted")
		}
		if _, e := os.Lstat(p); !os.IsNotExist(e) {
			t.Fatal("wrong root created")
		}
	})
	for _, kind := range []string{"mode", "symlink", "hardlink", "directory", "oversize", "root mode", "root symlink"} {
		t.Run(kind, func(t *testing.T) {
			s, p := privateTestCreate(t)
			s.Close()
			index := filepath.Join(p, "index.json")
			switch kind {
			case "mode":
				privateTestWrite(t, index, nil)
				os.Chmod(index, 0644)
			case "symlink":
				privateTestWrite(t, filepath.Join(p, "target"), nil)
				os.Symlink("target", index)
			case "hardlink":
				privateTestWrite(t, index, nil)
				os.Link(index, filepath.Join(p, "link"))
			case "directory":
				os.Mkdir(index, 0700)
			case "oversize":
				privateTestWrite(t, index, make([]byte, filebrowser.MaxIndexBytes+1))
			case "root mode":
				os.Chmod(p, 0755)
			case "root symlink":
				os.Rename(p, p+"-old")
				os.Symlink(p+"-old", p)
			}
			if opened, e := OpenPrivateFileStorage(p); e == nil {
				opened.Close()
				t.Fatal("unsafe entry accepted")
			}
		})
	}
	t.Run("unexpected ordinary visible", func(t *testing.T) {
		s, p := privateTestCreate(t)
		privateTestWrite(t, filepath.Join(p, "unexpected"), []byte("abc"))
		v, e := s.Scan()
		if e != nil || len(v.Entries) != 1 || v.Entries[0] != (filebrowser.Entry{Name: "unexpected", Bytes: 3, Kind: "file"}) || v.PayloadBytes != 3 {
			t.Fatal(v, e)
		}
		if _, e = s.Commit(filebrowser.ImageIdentity{}, []byte("first")); e == nil {
			t.Fatal("unknown entry permits write")
		}
		if string(privateTestBytes(t, filepath.Join(p, "unexpected"))) != "abc" {
			t.Fatal("unknown entry changed")
		}
	})
	t.Run("root replacement fences", func(t *testing.T) {
		s, p := privateTestCreate(t)
		os.Rename(p, p+"-old")
		os.Mkdir(p, 0700)
		if _, e := s.Load(); e == nil {
			t.Fatal("replaced root accepted")
		}
		os.Rename(p, p+"-foreign")
		os.Rename(p+"-old", p)
		if _, e := s.Load(); e == nil {
			t.Fatal("custody fence cleared itself")
		}
	})
}

// Catches conflating absent with empty, retrying first creation, or turning an
// initial partial file into a replace transaction.
func TestPrivateFileFirstCommitAbsentIndex(t *testing.T) {
	t.Run("empty is present and detached", func(t *testing.T) {
		s, _ := privateTestCreate(t)
		privateTestCommit(t, s, filebrowser.ImageIdentity{}, nil)
		im, e := s.Load()
		if e != nil || !im.Identity.Present || im.Raw == nil || im.Identity.SHA256 != sha256.Sum256(nil) {
			t.Fatal(im, e)
		}
		privateTestCommit(t, s, im.Identity, []byte("opaque\x00bytes"))
		im, e = s.Load()
		if e != nil {
			t.Fatal(e)
		}
		im.Raw[0] = 'X'
		again, e := s.Load()
		if e != nil || string(again.Raw) != "opaque\x00bytes" {
			t.Fatal("alias", again, e)
		}
	})
	t.Run("reopen cannot create", func(t *testing.T) {
		s, p := privateTestCreate(t)
		s.Close()
		r, e := OpenPrivateFileStorage(p)
		if e != nil {
			t.Fatal(e)
		}
		defer r.Close()
		result, e := r.Commit(filebrowser.ImageIdentity{}, []byte("no"))
		if e == nil || result.MayHavePublished {
			t.Fatal(result, e)
		}
		if _, e = os.Lstat(filepath.Join(p, "index.json")); !os.IsNotExist(e) {
			t.Fatal("reopen created index")
		}
	})
	for _, kind := range []string{"oversize", "invalid absence", "present expected"} {
		t.Run("consumes "+kind, func(t *testing.T) {
			s, p := privateTestCreate(t)
			previous := filebrowser.ImageIdentity{}
			raw := []byte("new")
			switch kind {
			case "oversize":
				raw = make([]byte, filebrowser.MaxIndexBytes+1)
			case "invalid absence":
				previous.SHA256[0] = 1
			case "present expected":
				previous = privateTestPresent(nil)
			}
			r, e := s.Commit(previous, raw)
			if e == nil || r.MayHavePublished {
				t.Fatal(r, e)
			}
			r, e = s.Commit(filebrowser.ImageIdentity{}, []byte("retry"))
			if e == nil || r.MayHavePublished {
				t.Fatal("retry", r, e)
			}
			if _, e = os.Lstat(filepath.Join(p, "index.json")); !os.IsNotExist(e) {
				t.Fatal("validation created index", e)
			}
		})
	}
	for _, foreign := range [][]byte{nil, []byte("invalid opaque")} {
		t.Run("preexisting "+string(foreign), func(t *testing.T) {
			s, p := privateTestCreate(t)
			privateTestWrite(t, filepath.Join(p, "index.json"), foreign)
			r, e := s.Commit(filebrowser.ImageIdentity{}, []byte("overwrite"))
			if e == nil || r.MayHavePublished {
				t.Fatal(r, e)
			}
			if !bytes.Equal(privateTestBytes(t, filepath.Join(p, "index.json")), foreign) {
				t.Fatal("overwrote foreign index")
			}
		})
	}
	t.Run("exclusive race", func(t *testing.T) {
		s, p := privateTestCreate(t)
		s.fault = func(point string) error {
			if point == "first_create" {
				privateTestWrite(t, filepath.Join(p, "index.json"), []byte("foreign"))
			}
			return nil
		}
		r, e := s.Commit(filebrowser.ImageIdentity{}, []byte("overwrite"))
		if e == nil || r.MayHavePublished {
			t.Fatal(r, e)
		}
		if string(privateTestBytes(t, filepath.Join(p, "index.json"))) != "foreign" {
			t.Fatal("exclusive creation lost")
		}
	})
}

func TestPrivateFileAtomicFailureWindows(t *testing.T) {
	sentinel := errors.New("injected filesystem phase")
	for _, first := range []bool{true, false} {
		points := []string{"index_write", "index_sync", "index_close", "directory_sync"}
		if first {
			points = append([]string{"first_create"}, points...)
		} else {
			points = append(points, "before_rename", "after_rename")
		}
		for _, point := range points {
			t.Run(map[bool]string{true: "first", false: "replace"}[first]+"/"+point, func(t *testing.T) {
				s, p := privateTestCreate(t)
				previous := filebrowser.ImageIdentity{}
				if !first {
					privateTestCommit(t, s, previous, []byte("old"))
					previous = privateTestPresent([]byte("old"))
				}
				s.fault = func(at string) error {
					if at == point {
						return sentinel
					}
					return nil
				}
				result, e := s.Commit(previous, []byte("next"))
				wantVisible := first && point != "first_create" || !first && (point == "after_rename" || point == "directory_sync")
				if !errors.Is(e, sentinel) || result.Durable || result.MayHavePublished != wantVisible {
					t.Fatalf("%+v %v", result, e)
				}
				raw, e := os.ReadFile(filepath.Join(p, "index.json"))
				switch {
				case first && point == "first_create":
					if !os.IsNotExist(e) {
						t.Fatal("unexpected index", e)
					}
				case first && point == "index_write":
					if e != nil || len(raw) != 0 {
						t.Fatal("initial empty lost", raw, e)
					}
				case wantVisible:
					if e != nil || string(raw) != "next" {
						t.Fatal("published bytes lost", raw, e)
					}
				default:
					if e != nil || string(raw) != "old" {
						t.Fatal("old image changed", raw, e)
					}
				}
				entries, _ := os.ReadDir(p)
				temps := 0
				for _, entry := range entries {
					if strings.HasPrefix(entry.Name(), ".index-") {
						temps++
					}
				}
				if !first && !wantVisible && temps != 1 {
					t.Fatal("failed replacement temp not preserved", temps)
				}
				if !first && wantVisible && temps != 0 {
					t.Fatal("unexpected temp after rename", temps)
				}
				s.fault = nil
				if _, e = s.Commit(previous, []byte("retry")); e == nil {
					t.Fatal("failed handle retried")
				}
				s.Close()
				r, e := OpenPrivateFileStorage(p)
				if e != nil {
					t.Fatal("safe retained evidence cannot open", e)
				}
				defer r.Close()
				v, e := r.Scan()
				if e != nil {
					t.Fatal(e)
				}
				if len(v.Entries) != len(entries) {
					t.Fatal("reopen lost retained files")
				}
			})
		}
	}
	t.Run("partial first bytes retained", func(t *testing.T) {
		s, p := privateTestCreate(t)
		s.fault = func(point string) error {
			if point == "index_write" {
				privateTestWrite(t, filepath.Join(p, "index.json"), []byte("par"))
				return sentinel
			}
			return nil
		}
		result, e := s.Commit(filebrowser.ImageIdentity{}, []byte("partial intended"))
		if !errors.Is(e, sentinel) || !result.MayHavePublished {
			t.Fatal(result, e)
		}
		if string(privateTestBytes(t, filepath.Join(p, "index.json"))) != "par" {
			t.Fatal("partial evidence lost")
		}
	})
	t.Run("metadata inode continuity", func(t *testing.T) {
		s, p := privateTestCreate(t)
		privateTestCommit(t, s, filebrowser.ImageIdentity{}, []byte("old"))
		privateTestWrite(t, filepath.Join(p, "foreign"), []byte("old"))
		os.Rename(filepath.Join(p, "foreign"), filepath.Join(p, "index.json"))
		if _, e := s.Load(); e == nil {
			t.Fatal("same bytes replaced inode accepted")
		}
		if _, e := s.CreateBlob(privateTestBlob); e == nil {
			t.Fatal("metadata fence bypassed")
		}
	})
	t.Run("ambiguous rename does not unlink foreign temp", func(t *testing.T) {
		s, p := privateTestCreate(t)
		privateTestCommit(t, s, filebrowser.ImageIdentity{}, []byte("old"))
		var temp string
		s.fault = func(point string) error {
			if point == "before_rename" {
				entries, _ := os.ReadDir(p)
				for _, entry := range entries {
					if strings.HasPrefix(entry.Name(), ".index-") {
						temp = entry.Name()
					}
				}
			}
			if point == "after_rename" {
				privateTestWrite(t, filepath.Join(p, temp), []byte("foreign"))
				return sentinel
			}
			return nil
		}
		r, e := s.Commit(privateTestPresent([]byte("old")), []byte("new"))
		if !errors.Is(e, sentinel) || !r.MayHavePublished {
			t.Fatal(r, e)
		}
		if string(privateTestBytes(t, filepath.Join(p, temp))) != "foreign" {
			t.Fatal("blind temp cleanup")
		}
	})
}

func TestPrivateFileBlobLifecycle(t *testing.T) {
	s, p := privateTestCreate(t)
	w, e := s.CreateBlob(privateTestBlob)
	if e != nil {
		t.Fatal(e)
	}
	if n, e := w.Write([]byte("payload")); e != nil || n != 7 {
		t.Fatal(n, e)
	}
	var calls []string
	s.fault = func(point string) error { calls = append(calls, point); return nil }
	if e = w.Sync(); e != nil {
		t.Fatal(e)
	}
	for _, point := range calls {
		if point == "directory_sync" {
			t.Fatal("Sync syncs directory")
		}
	}
	if e = w.Verify(); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	before := len(calls)
	if e = w.Close(); e != nil || len(calls) != before {
		t.Fatal("Close repeated effects", e)
	}
	if _, e = w.Write(nil); e == nil {
		t.Fatal("closed write")
	}
	if e = w.Sync(); e == nil {
		t.Fatal("closed sync")
	}
	if e = w.Verify(); e == nil {
		t.Fatal("closed verify")
	}
	s.fault = nil
	if _, e = s.CreateBlob(privateTestBlob); e == nil {
		t.Fatal("overwrote blob")
	}
	if string(privateTestBytes(t, filepath.Join(p, string(privateTestBlob)))) != "payload" {
		t.Fatal("blob changed")
	}
	r, e := s.OpenBlob(privateTestBlob)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = r.Seek(2, io.SeekStart); e != nil {
		t.Fatal(e)
	}
	raw, e := io.ReadAll(r)
	if e != nil || string(raw) != "yload" {
		t.Fatal(string(raw), e)
	}
	if e = r.Verify(); e != nil {
		t.Fatal(e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	if e = r.Close(); e != nil {
		t.Fatal(e)
	}
	if e = r.Close(); e != nil {
		t.Fatal(e)
	}
	if e = r.Verify(); e == nil {
		t.Fatal("closed reader verifies")
	}
}

// A retained blob ID may not silently name a different inode between calls,
// even if the replacement has identical content and safe permissions.
func TestPrivateFileBlobIdentityContinuity(t *testing.T) {
	for _, operation := range []string{"open", "remove", "scan"} {
		t.Run(operation, func(t *testing.T) {
			s, p := privateTestCreate(t)
			w, e := s.CreateBlob(privateTestBlob)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = w.Write([]byte("same")); e != nil {
				t.Fatal(e)
			}
			if e = w.Sync(); e != nil {
				t.Fatal(e)
			}
			if e = w.Close(); e != nil {
				t.Fatal(e)
			}
			privateTestWrite(t, filepath.Join(p, "foreign"), []byte("same"))
			if e = os.Rename(filepath.Join(p, "foreign"), filepath.Join(p, string(privateTestBlob))); e != nil {
				t.Fatal(e)
			}
			switch operation {
			case "open":
				r, err := s.OpenBlob(privateTestBlob)
				e = err
				if r != nil {
					r.Close()
				}
			case "remove":
				e = s.RemoveBlob(privateTestBlob)
			case "scan":
				_, e = s.Scan()
			}
			if e == nil {
				t.Fatal("replacement inode accepted")
			}
			if string(privateTestBytes(t, filepath.Join(p, string(privateTestBlob)))) != "same" {
				t.Fatal("foreign inode removed or modified")
			}
		})
	}
}

func TestPrivateFileFaultCheckpoints(t *testing.T) {
	sentinel := errors.New("injected native effect")
	for _, point := range []string{"load", "scan", "open_blob", "verify_blob", "create_blob", "write_blob", "sync_blob", "close_blob", "directory_sync", "remove", "remove_sync"} {
		t.Run(point, func(t *testing.T) {
			s, p := privateTestCreate(t)
			privateTestCommit(t, s, filebrowser.ImageIdentity{}, []byte("opaque reservation"))
			w, e := s.CreateBlob(privateTestBlob)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = w.Write([]byte("payload")); e != nil {
				t.Fatal(e)
			}
			if point == "open_blob" || point == "remove" || point == "remove_sync" {
				if e = w.Sync(); e != nil {
					t.Fatal(e)
				}
				if e = w.Close(); e != nil {
					t.Fatal(e)
				}
			}
			defer w.Close()
			hits := 0
			s.fault = func(at string) error {
				if at == point {
					hits++
					return sentinel
				}
				return nil
			}
			switch point {
			case "load":
				_, e = s.Load()
			case "scan":
				_, e = s.Scan()
			case "open_blob":
				_, e = s.OpenBlob(privateTestBlob)
			case "verify_blob":
				e = w.Verify()
			case "create_blob":
				_, e = s.CreateBlob("b-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
			case "write_blob":
				_, e = w.Write([]byte("extra"))
			case "sync_blob":
				e = w.Sync()
			case "close_blob", "directory_sync":
				e = w.Close()
			case "remove", "remove_sync":
				e = s.RemoveBlob(privateTestBlob)
			}
			if !errors.Is(e, sentinel) || hits != 1 {
				t.Fatal("checkpoint", hits, e)
			}
			if string(privateTestBytes(t, filepath.Join(p, "index.json"))) != "opaque reservation" {
				t.Fatal("adapter changed quota evidence")
			}
			_, statErr := os.Lstat(filepath.Join(p, string(privateTestBlob)))
			if point == "remove_sync" {
				if !os.IsNotExist(statErr) {
					t.Fatal("unlink did not precede remove_sync", statErr)
				}
			} else if statErr != nil {
				t.Fatal("blob evidence lost", statErr)
			}
			if point == "close_blob" || point == "directory_sync" {
				first := e
				s.fault = nil
				if e = w.Close(); e != first {
					t.Fatal("Close replaced its original outcome", first, e)
				}
				if _, e = w.(*privateBlobWriter).file.Stat(); !errors.Is(e, os.ErrClosed) {
					t.Fatal("failed Close leaked descriptor", e)
				}
				if _, e = w.Write(nil); e == nil {
					t.Fatal("failed Close restored writer")
				}
				if e = w.Verify(); e == nil {
					t.Fatal("failed Close verifies")
				}
				if e = w.Sync(); e == nil {
					t.Fatal("failed Close resyncs")
				}
			}
		})
	}
}

func TestPrivateFileReplacementCustody(t *testing.T) {
	for _, kind := range []string{"index", "temp", "root"} {
		t.Run(kind, func(t *testing.T) {
			s, p := privateTestCreate(t)
			privateTestCommit(t, s, filebrowser.ImageIdentity{}, []byte("old"))
			var retained string
			s.fault = func(point string) error {
				if point != "before_rename" {
					return nil
				}
				switch kind {
				case "index":
					privateTestWrite(t, filepath.Join(p, "foreign"), []byte("old"))
					os.Rename(filepath.Join(p, "foreign"), filepath.Join(p, "index.json"))
				case "temp":
					entries, _ := os.ReadDir(p)
					for _, entry := range entries {
						if strings.HasPrefix(entry.Name(), ".index-") {
							retained = entry.Name()
						}
					}
					os.Rename(filepath.Join(p, retained), filepath.Join(p, "retained-temp"))
					privateTestWrite(t, filepath.Join(p, retained), []byte("foreign"))
				case "root":
					os.Rename(p, p+"-old")
					os.Mkdir(p, 0700)
				}
				return nil
			}
			result, e := s.Commit(privateTestPresent([]byte("old")), []byte("new"))
			if e == nil || result.MayHavePublished || result.Durable {
				t.Fatal(result, e)
			}
			if kind == "root" {
				p += "-old"
			}
			if string(privateTestBytes(t, filepath.Join(p, "index.json"))) != "old" {
				t.Fatal("old/foreign index overwritten")
			}
			if kind == "temp" && string(privateTestBytes(t, filepath.Join(p, retained))) != "foreign" {
				t.Fatal("foreign temp changed")
			}
		})
	}
}

func TestPrivateFileBoundsAndNames(t *testing.T) {
	s, p := privateTestCreate(t)
	for _, id := range []filebrowser.BlobID{"", "../outside", "b-ABCDEF0123456789abcdef0123456789ab", "b-0123456789abcdef0123456789abcde/ab", "index.json"} {
		if _, e := s.CreateBlob(id); e == nil {
			t.Fatal("bad CreateBlob ID", id)
		}
		if _, e := s.OpenBlob(id); e == nil {
			t.Fatal("bad OpenBlob ID", id)
		}
		if e := s.RemoveBlob(id); e == nil {
			t.Fatal("bad RemoveBlob ID", id)
		}
	}
	w, e := s.CreateBlob(privateTestBlob)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	if n, e := w.Write(make([]byte, filebrowser.MaxFileBytes+1)); e == nil || n != 0 {
		t.Fatal("oversize written", n, e)
	}
	info, e := os.Stat(filepath.Join(p, string(privateTestBlob)))
	if e != nil || info.Size() != 0 {
		t.Fatal("oversize changed file", info, e)
	}
	if n, e := w.Write(make([]byte, filebrowser.MaxFileBytes)); e != nil || int64(n) != filebrowser.MaxFileBytes {
		t.Fatal(n, e)
	}
	if n, e := w.Write([]byte{1}); e == nil || n != 0 {
		t.Fatal("cumulative bound bypassed", n, e)
	}
	if e = w.Sync(); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
}

func TestPrivateFileUnsupportedPlatform(t *testing.T) {
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		t.Skip("unsupported-platform runtime requires a different OS; cross-compilation is not runtime evidence")
	}
	p := privateTestPath(t)
	if s, e := CreatePrivateFileStorage(p); e == nil {
		s.Close()
		t.Fatal("unsupported platform created storage")
	}
	if _, e := os.Lstat(p); !os.IsNotExist(e) {
		t.Fatal("unsupported platform changed filesystem")
	}
}

type privateModeInfo struct {
	os.FileInfo
	mode os.FileMode
}

func (i privateModeInfo) Mode() os.FileMode { return i.mode }

// Pure type classification against a real owned ordinary descriptor, not a
// claim of opening actual devices. Creating/accessing device nodes is excluded.
func TestPrivateFileCustodySpecialTypes(t *testing.T) {
	s, _ := privateTestCreate(t)
	w, e := s.CreateBlob(privateTestBlob)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	file := w.(*privateBlobWriter).file
	info, e := file.Stat()
	if e != nil {
		t.Fatal(e)
	}
	if !privateFileOrdinary(file, info, filebrowser.MaxFileBytes) {
		t.Fatal("owned ordinary file refused")
	}
	for _, mode := range []os.FileMode{os.ModeDevice, os.ModeDevice | os.ModeCharDevice, os.ModeSocket, os.ModeNamedPipe, os.ModeSymlink, os.ModeDir, os.ModeIrregular, os.ModeSetuid, os.ModeSetgid, os.ModeSticky} {
		if privateFileOrdinary(file, privateModeInfo{info, mode | 0600}, filebrowser.MaxFileBytes) {
			t.Fatalf("unsafe type/mode accepted: %v", mode)
		}
	}
}

func TestPrivateFileRetainedTemporaryCustody(t *testing.T) {
	s, p := privateTestCreate(t)
	privateTestCommit(t, s, filebrowser.ImageIdentity{}, []byte("old"))
	injected := errors.New("sync failed")
	s.fault = func(point string) error {
		if point == "index_sync" {
			return injected
		}
		return nil
	}
	result, e := s.Commit(privateTestPresent([]byte("old")), []byte("next"))
	if !errors.Is(e, injected) || result.MayHavePublished {
		t.Fatal(result, e)
	}
	s.Close()
	entries, e := os.ReadDir(p)
	if e != nil {
		t.Fatal(e)
	}
	var temp string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".index-") {
			temp = entry.Name()
		}
	}
	if temp == "" {
		t.Fatal("lost temp")
	}
	info, e := os.Lstat(filepath.Join(p, temp))
	if e != nil || info.Mode() != 0600 || !singleLink(info) {
		t.Fatal("unsafe temp custody", info, e)
	}
	if string(privateTestBytes(t, filepath.Join(p, temp))) != "next" {
		t.Fatal("temp bytes lost")
	}
	r, e := OpenPrivateFileStorage(p)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	inv, e := r.Scan()
	if e != nil || inv.PayloadBytes != 4 || len(inv.Entries) != 2 {
		t.Fatal(inv, e)
	}
	for _, entry := range inv.Entries {
		if entry.Kind != "file" {
			t.Fatal("non-file inventory", entry)
		}
	}
	if _, e = r.Commit(privateTestPresent([]byte("old")), []byte("retry")); e == nil {
		t.Fatal("retained temp allowed write")
	}
	if string(privateTestBytes(t, filepath.Join(p, temp))) != "next" {
		t.Fatal("temp cleaned or overwritten")
	}
	if string(privateTestBytes(t, filepath.Join(p, "index.json"))) != "old" {
		t.Fatal("old index changed")
	}
}

func TestPrivateFileIndexExactLimit(t *testing.T) {
	s, _ := privateTestCreate(t)
	raw := bytes.Repeat([]byte{0xff}, filebrowser.MaxIndexBytes)
	privateTestCommit(t, s, filebrowser.ImageIdentity{}, raw)
	im, e := s.Load()
	if e != nil || len(im.Raw) != filebrowser.MaxIndexBytes || im.Identity != privateTestPresent(raw) {
		t.Fatal("bounded opaque image changed", e)
	}
	privateTestCommit(t, s, im.Identity, []byte("smaller"))
}

func TestPrivateFileRemoveRecreation(t *testing.T) {
	s, p := privateTestCreate(t)
	privateTestCommit(t, s, filebrowser.ImageIdentity{}, []byte("reservation"))
	w, e := s.CreateBlob(privateTestBlob)
	if e != nil {
		t.Fatal(e)
	}
	if e = w.Sync(); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	s.fault = func(point string) error {
		if point == "remove_sync" {
			privateTestWrite(t, filepath.Join(p, string(privateTestBlob)), []byte("foreign"))
		}
		return nil
	}
	if e = s.RemoveBlob(privateTestBlob); e == nil {
		t.Fatal("recreated name reported removed")
	}
	if string(privateTestBytes(t, filepath.Join(p, string(privateTestBlob)))) != "foreign" {
		t.Fatal("foreign recreation lost")
	}
	if string(privateTestBytes(t, filepath.Join(p, "index.json"))) != "reservation" {
		t.Fatal("reservation evidence changed")
	}
}

func TestPrivateFileUnexpectedTempLikeNameIsVisible(t *testing.T) {
	s, p := privateTestCreate(t)
	name := ".index-not-a-generated-id.tmp"
	privateTestWrite(t, filepath.Join(p, name), make([]byte, filebrowser.MaxIndexBytes+1))
	inv, e := s.Scan()
	if e != nil || len(inv.Entries) != 1 || inv.Entries[0].Name != name || inv.Entries[0].Kind != "file" || inv.PayloadBytes != filebrowser.MaxIndexBytes+1 {
		t.Fatal("unexpected ordinary entry hidden", inv, e)
	}
}
func TestPrivateFileRemoveSuccess(t *testing.T) {
	s, p := privateTestCreate(t)
	privateTestCommit(t, s, filebrowser.ImageIdentity{}, []byte("reservation"))
	w, e := s.CreateBlob(privateTestBlob)
	if e != nil {
		t.Fatal(e)
	}
	if e = w.Sync(); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	if e = s.RemoveBlob(privateTestBlob); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Lstat(filepath.Join(p, string(privateTestBlob))); !os.IsNotExist(e) {
		t.Fatal("removed name remains", e)
	}
	inv, e := s.Scan()
	if e != nil || inv.PayloadBytes != 0 || len(inv.Entries) != 1 {
		t.Fatal(inv, e)
	}
	if string(privateTestBytes(t, filepath.Join(p, "index.json"))) != "reservation" {
		t.Fatal("adapter freed metadata reservation")
	}
}

// A remembered inode disappearing without successful RemoveBlob must not become
// a valid smaller inventory or let a later mutation recreate missing evidence.
func TestPrivateFileMissingPinnedEntryFencesMutations(t *testing.T) {
	for _, operation := range []string{"scan", "same-id-create", "other-id-create", "commit"} {
		t.Run(operation, func(t *testing.T) {
			s, p := privateTestCreate(t)
			privateTestCommit(t, s, filebrowser.ImageIdentity{}, []byte("old index"))
			w, e := s.CreateBlob(privateTestBlob)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = w.Write([]byte("retained payload")); e != nil {
				t.Fatal(e)
			}
			if e = w.Sync(); e != nil {
				t.Fatal(e)
			}
			if e = w.Close(); e != nil {
				t.Fatal(e)
			}
			name := filepath.Join(p, string(privateTestBlob))
			retained := filepath.Join(filepath.Dir(p), "retained-blob")
			if e = os.Rename(name, retained); e != nil {
				t.Fatal(e)
			}
			other := filebrowser.BlobID("b-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
			var result filebrowser.CommitResult
			switch operation {
			case "scan":
				_, e = s.Scan()
			case "same-id-create":
				w, e = s.CreateBlob(privateTestBlob)
				if w != nil {
					w.Close()
				}
			case "other-id-create":
				w, e = s.CreateBlob(other)
				if w != nil {
					w.Close()
				}
			case "commit":
				result, e = s.Commit(privateTestPresent([]byte("old index")), []byte("new index"))
			}
			if e == nil {
				t.Errorf("%s accepted a missing pinned inode", operation)
			}
			if result.Durable || result.MayHavePublished {
				t.Errorf("missing-entry refusal published: %+v", result)
			}
			if _, e = os.Lstat(name); !os.IsNotExist(e) {
				t.Errorf("missing blob name was recreated: %v", e)
			}
			if _, e = os.Lstat(filepath.Join(p, string(other))); !os.IsNotExist(e) {
				t.Errorf("unrelated blob was created: %v", e)
			}
			if string(privateTestBytes(t, filepath.Join(p, "index.json"))) != "old index" {
				t.Error("unrelated metadata commit occurred")
			}
			if string(privateTestBytes(t, retained)) != "retained payload" {
				t.Fatal("retained evidence changed")
			}
			// Restoring the same observed inode cannot clear an already detected fence.
			if _, e = os.Lstat(name); os.IsNotExist(e) {
				if e = os.Rename(retained, name); e != nil {
					t.Fatal(e)
				}
			}
			if _, e = s.Load(); e == nil {
				t.Error("missing-entry custody fence was not retained")
			}
		})
	}
}

func TestPrivateFileMissingObservedOrdinaryEntry(t *testing.T) {
	for _, name := range []string{"unexpected", ".index-0123456789abcdef0123456789abcdef.tmp"} {
		t.Run(name, func(t *testing.T) {
			s, p := privateTestCreate(t)
			privateTestCommit(t, s, filebrowser.ImageIdentity{}, []byte("old index"))
			privateTestWrite(t, filepath.Join(p, name), []byte("unknown evidence"))
			inv, e := s.Scan()
			if e != nil || len(inv.Entries) != 2 {
				t.Fatal(inv, e)
			}
			retained := filepath.Join(filepath.Dir(p), "retained-entry")
			if e = os.Rename(filepath.Join(p, name), retained); e != nil {
				t.Fatal(e)
			}
			result, e := s.Commit(privateTestPresent([]byte("old index")), []byte("new index"))
			if e == nil || result.Durable || result.MayHavePublished {
				t.Fatal("disappearing unknown evidence enabled commit", result, e)
			}
			if string(privateTestBytes(t, filepath.Join(p, "index.json"))) != "old index" {
				t.Fatal("index changed")
			}
			if string(privateTestBytes(t, retained)) != "unknown evidence" {
				t.Fatal("evidence changed")
			}
		})
	}
}

func TestPrivateFileSuccessfulRemovalReleasesOnlyItsPin(t *testing.T) {
	s, p := privateTestCreate(t)
	privateTestCommit(t, s, filebrowser.ImageIdentity{}, []byte("reservation"))
	w, e := s.CreateBlob(privateTestBlob)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = w.Write([]byte("old")); e != nil {
		t.Fatal(e)
	}
	if e = w.Sync(); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	if e = s.RemoveBlob(privateTestBlob); e != nil {
		t.Fatal(e)
	}
	w, e = s.CreateBlob(privateTestBlob)
	if e != nil {
		t.Fatal("successful explicit removal left a stale pin", e)
	}
	if _, e = w.Write([]byte("new")); e != nil {
		t.Fatal(e)
	}
	if e = w.Sync(); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	inv, e := s.Scan()
	if e != nil || len(inv.Entries) != 2 || inv.PayloadBytes != 3 {
		t.Fatal(inv, e)
	}
	if string(privateTestBytes(t, filepath.Join(p, string(privateTestBlob)))) != "new" {
		t.Fatal("new explicit creation failed")
	}
	if string(privateTestBytes(t, filepath.Join(p, "index.json"))) != "reservation" {
		t.Fatal("adapter changed reservation metadata")
	}
}
