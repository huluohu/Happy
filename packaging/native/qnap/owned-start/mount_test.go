package main

import "testing"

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
