package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestActualMountCoordinates(t *testing.T) {
	base := [3]root{
		{Path: "/vol/pkg/Happy", ID: 1, FS: "8:1", FSType: "ext4", Basis: "/pkg/Happy", Writable: true},
		{Path: "/vol/app", ID: 2, FS: "8:1", FSType: "ext4", Basis: "/state", Writable: true, Exact: true},
		{Path: "/vol/user", ID: 3, FS: "8:1", FSType: "ext4", Basis: "/users/a", Writable: true, Exact: true},
	}
	if err := separate(base); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*[3]root){
		"visible nesting":         func(r *[3]root) { r[2].Path = "/vol/pkg/Happy/files" },
		"bind alias":              func(r *[3]root) { r[2].Basis = "/state" },
		"hidden backing ancestry": func(r *[3]root) { r[2].Basis = "/pkg/Happy/files" },
		"same kernel mount":       func(r *[3]root) { r[2].ID = 2 },
		"fallback directory":      func(r *[3]root) { r[2].Exact = false },
		"readonly bind":           func(r *[3]root) { r[2].Writable = false },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			r := base
			edit(&r)
			if separate(r) == nil {
				t.Fatal("unqualified roots accepted")
			}
		})
	}
}

func TestReleaseDisallowsVolatileAndNetworkFilesystems(t *testing.T) {
	if supportedFS("nfs") || supportedFS("cifs") || supportedFS("fuse.sshfs") {
		t.Fatal("network-backed alias cannot be qualified by local block identity")
	}
	if supportedFS("tmpfs") != fixtureTmpfs {
		t.Fatal("unexpected volatile root policy")
	}
}

func TestRoleRootRecheckDistinguishesContentChangeFromReplacement(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "userfiles")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	f, err := openDir(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := mounts()
	if err != nil {
		t.Fatal(err)
	}
	want, err := observe(f, path, rows)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := rootOwner(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "owned-fixture"), []byte("ordinary user file"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := recheckRole(path, f, want, owner, rows); err != nil {
		t.Fatal("ordinary user content changed identity", err)
	}

	row := rows[want.ID]
	drift := make(map[uint64]mount, len(rows))
	for k, v := range rows {
		drift[k] = v
	}
	row.Backing = filepath.Join(row.Backing, "fixture-mount-drift")
	drift[want.ID] = row
	if err := recheckRole(path, f, want, owner, drift); err == nil {
		t.Fatal("different mount coordinates accepted")
	}

	if err := os.Chmod(path, 0755); err != nil {
		t.Fatal(err)
	}
	if err := recheckRole(path, f, want, owner, rows); err == nil {
		t.Fatal("changed role ownership mode accepted")
	}
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, filepath.Join(base, "old-files")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := recheckRole(path, f, want, owner, rows); err == nil {
		t.Fatal("different directory accepted at the same spelling")
	}
}
