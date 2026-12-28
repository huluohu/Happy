package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func containerInitDirectories(t *testing.T) (app, storage string) {
	t.Helper()
	root := t.TempDir()
	app, storage = filepath.Join(root, "app"), filepath.Join(root, "storage")
	for _, directory := range []string{app, storage} {
		if e := os.Mkdir(directory, 0755); e != nil {
			t.Fatal(e)
		}
	}
	return app, storage
}

func TestContainerInitWritesOneResultLinePerPass(t *testing.T) {
	app, storage := containerInitDirectories(t)
	args := []string{"-data", app, "-storage", storage, "-management-origin", "https://localhost:16666"}
	for pass, want := range []string{"{\"status\":\"initialized\",\"firstRun\":true}\n", "{\"status\":\"preserved\",\"firstRun\":false}\n"} {
		var stdout, stderr bytes.Buffer
		if e := runContainerInit(args, os.Geteuid(), os.Getegid(), &stdout, &stderr); e != nil {
			t.Fatalf("pass %d: %v", pass, e)
		}
		if stdout.String() != want {
			t.Fatalf("pass %d stdout = %q", pass, stdout.String())
		}
		if strings.Contains(stderr.String(), filepath.Base(app)) && pass != 0 {
			t.Fatalf("pass %d stderr = %q", pass, stderr.String())
		}
	}
	if names, e := os.ReadDir(storage); e != nil || len(names) != 0 {
		t.Fatalf("storage touched: %v, %v", names, e)
	}
}

func TestContainerInitRefusesUnusableStorageWithoutOutput(t *testing.T) {
	app, storage := containerInitDirectories(t)
	if e := os.WriteFile(filepath.Join(storage, "notes.txt"), []byte("keep"), 0600); e != nil {
		t.Fatal(e)
	}
	var stdout, stderr bytes.Buffer
	e := runContainerInit([]string{"-data", app, "-storage", storage, "-management-origin", "https://localhost:16666"}, os.Geteuid(), os.Getegid(), &stdout, &stderr)
	if e == nil || e.Error() != "container_init_storage_not_empty" {
		t.Fatalf("error = %v", e)
	}
	if stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("output = %q / %q", stdout.String(), stderr.String())
	}
	if names, _ := os.ReadDir(app); len(names) != 0 {
		t.Fatal("the application directory was written")
	}
	if raw, e := os.ReadFile(filepath.Join(storage, "notes.txt")); e != nil || string(raw) != "keep" {
		t.Fatalf("stray file changed: %q, %v", raw, e)
	}
}

func TestContainerInitUsage(t *testing.T) {
	app, storage := containerInitDirectories(t)
	full := []string{"-data", app, "-storage", storage, "-management-origin", "https://localhost:16666"}
	for _, args := range [][]string{
		nil,
		{"-data", app},
		{"-data", app, "-storage", storage},
		{"-data", app, "-management-origin", "https://localhost:16666"},
		{"-storage", storage, "-management-origin", "https://localhost:16666"},
		append(append([]string{}, full...), "extra"),
		append(append([]string{}, full...), "-data", app),
		append(append([]string{}, full...), "-unknown=1"),
		{"-data", "app", "-storage", storage, "-management-origin", "https://localhost:16666"},
		{"-data", app, "-storage", "storage", "-management-origin", "https://localhost:16666"},
	} {
		var stdout, stderr bytes.Buffer
		if e := runContainerInit(args, os.Geteuid(), os.Getegid(), &stdout, &stderr); !errors.Is(e, errContainerInitUsage) {
			t.Fatalf("%v = %v", args, e)
		}
		if stdout.Len() != 0 {
			t.Fatalf("%v wrote %q", args, stdout.String())
		}
	}
	if names, _ := os.ReadDir(app); len(names) != 0 {
		t.Fatal("a usage error wrote into the application directory")
	}
}

func TestContainerInitRequestedOnlyForTheReservedCommand(t *testing.T) {
	if !containerInitRequested([]string{containerInitCommand}) || !containerInitRequested([]string{"-data", "x", "--", containerInitCommand}) {
		t.Fatal("reserved command not recognized")
	}
	for _, args := range [][]string{nil, {}, {"-container-init"}, {"container-init-x"}, {"version"}} {
		if containerInitRequested(args) {
			t.Fatalf("%v recognized", args)
		}
	}
}

func TestContainerAutoInitAndDropSkipsNonRootAndPlainStarts(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the drop semantics run only as root; this suite never grants it")
	}
	// A plain start without the container bind never triggers the hook.
	if e := containerAutoInitAndDrop([]string{"-data", "/var/lib/happy"}); e != nil {
		t.Fatalf("plain start: %v", e)
	}
	// The container bind with a non-root start proceeds unchanged.
	if e := containerAutoInitAndDrop([]string{"-container-bind", "0.0.0.0:16666", "-data", "/var/lib/happy",
		"-management-origin", "https://localhost:16666"}); e != nil {
		t.Fatalf("non-root container start: %v", e)
	}
}

func TestFlagValueReadsSingleOccurrence(t *testing.T) {
	args := []string{"-data", "/var/lib/happy", "-listen", "16666"}
	if got := flagValue(args, "-data"); got != "/var/lib/happy" {
		t.Fatalf("flagValue -data = %q", got)
	}
	if got := flagValue(args, "-listen"); got != "16666" {
		t.Fatalf("flagValue -listen = %q", got)
	}
	if got := flagValue(args, "-absent"); got != "" {
		t.Fatalf("flagValue -absent = %q", got)
	}
}
