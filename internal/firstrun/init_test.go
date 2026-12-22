//go:build linux

package firstrun

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

const initOrigin = "https://localhost:16666"

func initDirectories(t *testing.T) (app, storage string) {
	t.Helper()
	app, storage = filepath.Join(t.TempDir(), "app"), filepath.Join(t.TempDir(), "storage")
	for _, directory := range []string{app, storage} {
		if e := os.Mkdir(directory, 0755); e != nil {
			t.Fatal(e)
		}
	}
	return app, storage
}

func ownIDs() (int, int) { return os.Geteuid(), os.Getegid() }

func initMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, e := os.Lstat(path)
	if e != nil {
		t.Fatal(e)
	}
	return info.Mode()
}

func TestInitFreshThenPreserve(t *testing.T) {
	app, storage := initDirectories(t)
	uid, gid := ownIDs()
	options := InitOptions{App: app, Storage: storage, Origin: initOrigin, UID: uid, GID: gid}
	first, e := Init(options)
	if e != nil || !first.FirstRun || first.Created != 4 {
		t.Fatalf("first = %+v, %v", first, e)
	}
	before := map[string]string{}
	for _, name := range firstRunFiles {
		path := filepath.Join(app, name)
		if mode := initMode(t, path); !mode.IsRegular() || mode.Perm() != 0600 {
			t.Fatalf("%s mode = %v", name, mode)
		}
		raw, e := os.ReadFile(path)
		if e != nil || len(raw) == 0 {
			t.Fatalf("%s content = %v", name, e)
		}
		before[name] = string(raw)
	}
	for _, directory := range []string{app, storage} {
		if mode := initMode(t, directory); mode.Perm() != 0700 {
			t.Fatalf("%s mode = %v", directory, mode)
		}
	}
	if names, e := os.ReadDir(storage); e != nil || len(names) != 0 {
		t.Fatalf("storage touched: %v, %v", names, e)
	}
	second, e := Init(options)
	if e != nil || second.FirstRun || second.Created != 0 {
		t.Fatalf("second = %+v, %v", second, e)
	}
	for name, content := range before {
		raw, e := os.ReadFile(filepath.Join(app, name))
		if e != nil || string(raw) != content {
			t.Fatalf("%s changed on the second init: %v", name, e)
		}
	}
}

func TestInitAssignsRequestedOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing a file owner requires root")
	}
	app, storage := initDirectories(t)
	if _, e := Init(InitOptions{App: app, Storage: storage, Origin: initOrigin, UID: 10001, GID: 10001}); e != nil {
		t.Fatal(e)
	}
	paths := []string{app, storage}
	for _, name := range firstRunFiles {
		paths = append(paths, filepath.Join(app, name))
	}
	for _, path := range paths {
		info, e := os.Lstat(path)
		owner, ok := info.Sys().(*syscall.Stat_t)
		if e != nil || !ok || owner.Uid != 10001 || owner.Gid != 10001 {
			t.Fatalf("%s owner = %d:%d, %v", path, owner.Uid, owner.Gid, e)
		}
	}
}

func TestInitAcceptsLibraryStorage(t *testing.T) {
	app, storage := initDirectories(t)
	if e := os.Mkdir(filepath.Join(storage, privateLibraryName), 0700); e != nil {
		t.Fatal(e)
	}
	uid, gid := ownIDs()
	result, e := Init(InitOptions{App: app, Storage: storage, Origin: initOrigin, UID: uid, GID: gid})
	if e != nil || !result.FirstRun {
		t.Fatalf("result = %+v, %v", result, e)
	}
}

func TestInitRejectsUnusableStorage(t *testing.T) {
	uid, gid := ownIDs()
	for _, test := range []struct {
		name, file, directory string
		want                  error
	}{
		{name: "unrelated file", file: "notes.txt", want: errInitStorageNotEmpty},
		{name: "application state", file: "state.json", want: errInitStorageForeign},
		{name: "certificate", file: "management-tls.json", want: errInitStorageForeign},
		{name: "ticket", file: TicketName, want: errInitStorageForeign},
		{name: "unrelated directory", directory: "media", want: errInitStorageNotEmpty},
		{name: "library plus stray file", directory: privateLibraryName, file: "notes.txt", want: errInitStorageNotEmpty},
	} {
		app, storage := initDirectories(t)
		if test.directory != "" {
			if e := os.Mkdir(filepath.Join(storage, test.directory), 0700); e != nil {
				t.Fatal(e)
			}
		}
		if test.file != "" {
			if e := os.WriteFile(filepath.Join(storage, test.file), []byte("x"), 0600); e != nil {
				t.Fatal(e)
			}
		}
		_, e := Init(InitOptions{App: app, Storage: storage, Origin: initOrigin, UID: uid, GID: gid})
		if !errors.Is(e, test.want) {
			t.Fatalf("%s: %v", test.name, e)
		}
		if names, _ := os.ReadDir(app); len(names) != 0 {
			t.Fatalf("%s wrote into the application directory", test.name)
		}
	}
}

func TestInitRejectsMisplacedApplicationDirectory(t *testing.T) {
	uid, gid := ownIDs()
	app, storage := initDirectories(t)
	if e := os.Mkdir(filepath.Join(app, privateLibraryName), 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := Init(InitOptions{App: app, Storage: storage, Origin: initOrigin, UID: uid, GID: gid}); !errors.Is(e, errInitAppForeign) {
		t.Fatalf("library inside application directory = %v", e)
	}
}

func TestInitRejectsInvalidLayout(t *testing.T) {
	uid, gid := ownIDs()
	root := t.TempDir()
	same := filepath.Join(root, "same")
	if e := os.Mkdir(same, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := Init(InitOptions{App: same, Storage: same, Origin: initOrigin, UID: uid, GID: gid}); !errors.Is(e, errInitSameDirectory) {
		t.Fatalf("same directory = %v", e)
	}
	nested := filepath.Join(root, "nested")
	if e := os.MkdirAll(filepath.Join(nested, "files"), 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := Init(InitOptions{App: nested, Storage: filepath.Join(nested, "files"), Origin: initOrigin, UID: uid, GID: gid}); !errors.Is(e, errInitSameDirectory) {
		t.Fatalf("nested directories = %v", e)
	}
	app, storage := initDirectories(t)
	if e := os.Symlink(storage, filepath.Join(root, "link")); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []InitOptions{
		{App: filepath.Join(root, "missing"), Storage: storage, Origin: initOrigin, UID: uid, GID: gid},
		{App: app, Storage: filepath.Join(root, "missing"), Origin: initOrigin, UID: uid, GID: gid},
		{App: filepath.Join(root, "link"), Storage: storage, Origin: initOrigin, UID: uid, GID: gid},
		{App: app, Storage: filepath.Join(root, "link"), Origin: initOrigin, UID: uid, GID: gid},
		{App: app, Storage: storage, Origin: initOrigin, UID: -1, GID: gid},
		{App: app, Storage: storage, Origin: initOrigin, UID: uid, GID: -1},
	} {
		if _, e := Init(bad); !errors.Is(e, errInitPathsInvalid) {
			t.Fatalf("%+v = %v", bad, e)
		}
	}
	if names, _ := os.ReadDir(app); len(names) != 0 {
		t.Fatal("an invalid layout wrote into the application directory")
	}
	if _, e := Init(InitOptions{App: app, Storage: storage, Origin: "http://localhost:16666", UID: uid, GID: gid}); !errors.Is(e, errOriginInvalid) {
		t.Fatalf("plain origin = %v", e)
	}
}

func TestInitRepairsKnownFilesWithoutRewritingThem(t *testing.T) {
	app, storage := initDirectories(t)
	uid, gid := ownIDs()
	options := InitOptions{App: app, Storage: storage, Origin: initOrigin, UID: uid, GID: gid}
	if _, e := Init(options); e != nil {
		t.Fatal(e)
	}
	policy := filepath.Join(app, "password-policy.json")
	custom := []byte("{\"version\":1}\n")
	if e := os.WriteFile(policy, custom, 0644); e != nil {
		t.Fatal(e)
	}
	for _, directory := range []string{app, storage} {
		if e := os.Chmod(directory, 0755); e != nil {
			t.Fatal(e)
		}
	}
	result, e := Init(options)
	if e != nil || result.FirstRun || result.Created != 0 {
		t.Fatalf("result = %+v, %v", result, e)
	}
	raw, e := os.ReadFile(policy)
	if e != nil || string(raw) != string(custom) {
		t.Fatalf("policy rewritten: %q, %v", raw, e)
	}
	if mode := initMode(t, policy); mode.Perm() != 0600 {
		t.Fatalf("policy mode = %v", mode)
	}
	for _, directory := range []string{app, storage} {
		if mode := initMode(t, directory); mode.Perm() != 0700 {
			t.Fatalf("%s mode = %v", directory, mode)
		}
	}
	if _, e := os.Lstat(filepath.Join(app, TicketName)); e != nil {
		t.Fatalf("ticket lost: %v", e)
	}
}

func TestInitRefusesKnownFileThatIsNotPrivateRegular(t *testing.T) {
	app, storage := initDirectories(t)
	uid, gid := ownIDs()
	if e := os.Mkdir(filepath.Join(app, "management-ca.pem"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := Init(InitOptions{App: app, Storage: storage, Origin: initOrigin, UID: uid, GID: gid}); !errors.Is(e, errInitPathsInvalid) {
		t.Fatalf("directory in place of a file = %v", e)
	}
}
