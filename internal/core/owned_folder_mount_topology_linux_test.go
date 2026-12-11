//go:build linux

package core

import (
	"strings"
	"testing"
)

func TestOwnedFolderWritableMountRejectsPhysicalApplicationAliases(t *testing.T) {
	base := "25 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n"
	app, target := "/srv/happy/app", "/media/user files"
	row := func(dev, root, mount string) string {
		return "31 25 " + dev + " " + root + " " + mount + " rw,relatime - ext4 /dev/storage rw\n"
	}
	media := func(dev, root string) string { return row(dev, root, `/media/user\040files`) }
	bindApp := row("8:1", "/custody/application", app)
	cases := []struct {
		name string
		raw  string
		app  string
		want bool
	}{
		{"same filesystem independent sibling", base + media("8:1", "/srv/happy/files"), app, true},
		{"same filesystem prefix is not ancestry", base + media("8:1", "/srv/happy/app-files"), app, true},
		{"separate filesystem apparent overlap", base + media("8:2", "/srv/happy/app"), app, true},
		{"unrelated mount preserved", base + row("8:3", "/", "/unrelated") + media("8:1", "/files"), app, true},
		{"related backing via nearer app bind", base + bindApp + media("8:1", "/custody/files"), app, true},
		{"same underlying app root", base + media("8:1", app), app, false},
		{"app descendant mounted elsewhere", base + media("8:1", app+"/internal"), app, false},
		{"ancestor exposes app subtree", base + media("8:1", "/srv/happy"), app, false},
		{"root exposes app subtree", base + media("8:1", "/"), app, false},
		{"bind-backed app descendant", base + bindApp + media("8:1", "/custody/application/internal"), app, false},
		{"space in physical root", base + media("8:1", `/srv/happy/app\040area/internal`), "/srv/happy/app area", false},
		{"unknown application anchor", media("8:1", "/files"), app, false},
		{"stacked application anchor", base + bindApp + row("8:2", "/", app) + media("8:1", "/files"), app, false},
		{"stacked application ancestor", base + row("8:2", "/", "/srv") + row("8:3", "/", "/srv") + bindApp + media("8:1", "/files"), app, false},
		{"stacked user mount ancestor", base + row("8:2", "/", "/media") + row("8:3", "/", "/media") + media("8:1", "/files"), app, false},
		{"nested application mount backing alias", base + row("8:2", "/", app+"/internal") + media("8:2", "/"), app, false},
		{"user descendant aliases application", base + media("8:2", "/files") + row("8:1", app, "/media/user\\040files/private-files-v1"), app, false},
		{"user descendant mount also uncertain with separate backing", base + media("8:2", "/files") + row("8:3", "/", "/media/user\\040files/private-files-v1"), app, false},
		{"user target prefix sibling not descendant", base + media("8:2", "/files") + row("8:3", "/", "/media/user\\040files-other"), app, true},
		{"Unicode app mount selects actual device", base + row("8:2", "/real-app", "/srv/app\u00a0state") + media("8:2", "/real-app/internal"), "/srv/app\u00a0state", false},
		{"Unicode app mount admits truly disjoint same device", base + row("8:2", "/real-app", "/srv/app\u00a0state") + media("8:2", "/other"), "/srv/app\u00a0state", true},
		{"Unicode actual root alias", base + row("8:2", "/actual\u00a0app", app) + media("8:2", "/actual\u00a0app/child"), app, false},
		{"invalid exact media mount ID", base + strings.Replace(media("8:2", "/files"), "31 ", "0 ", 1), app, false},
		{"invalid effective app mount ID", strings.Replace(base, "25 ", "not-an-id ", 1) + media("8:2", "/files"), app, false},
		{"invalid referenced device", base + media("disk", "/files"), app, false},
		{"invalid mount escape", base + media("8:1", `/bad\041root`), app, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ownedFolderWritableMount(strings.NewReader(c.raw), c.app, target); got != c.want {
				t.Errorf("qualified=%v, want %v", got, c.want)
			}
		})
	}
}

func TestOwnedFolderWritableMountAcceptsUnicodeUserAndPhysicalSiblings(t *testing.T) {
	const base = "25 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
	const app = "27 25 8:2 /root\u00a0folder /srv/app rw - ext4 /dev/sdb1 rw\n"
	const row = "31 25 8:2 /root\u00a0folder-sibling /media/files\u00a0here rw - ext4 /dev/sdb1 rw\n"
	if !ownedFolderWritableMount(strings.NewReader(base+app+row), "/srv/app", "/media/files\u00a0here") {
		t.Fatal("unescaped Unicode whitespace was mistaken for a mountinfo field separator")
	}
}

func TestOwnedFolderMountReadOnlyRequiresUnambiguousNonAliasedTopology(t *testing.T) {
	const base = "25 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
	const readonly = "31 25 8:1 /original /media/files ro - ext4 /dev/sda1 rw\n"
	for _, c := range []struct {
		name, rows string
		want       ownedFolderMountMode
	}{
		{"read-only bind", readonly, ownedFolderMountReadOnly},
		{"read-only superblock", strings.Replace(readonly, " ro - ext4 /dev/sda1 rw", " rw - ext4 /dev/sda1 ro", 1), ownedFolderMountReadOnly},
		{"ambiguous options", strings.Replace(readonly, " ro -", " ro,rw -", 1), ownedFolderMountUnavailable},
		{"read-only alias", strings.Replace(readonly, " /original ", " /srv ", 1), ownedFolderMountUnavailable},
		{"nested mount after read-only", readonly + "32 31 8:2 / /media/files/child rw - ext4 /dev/sdb1 rw\n", ownedFolderMountUnavailable},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := inspectOwnedFolderMount(strings.NewReader(base+c.rows), "/srv/app", "/media/files"); got != c.want {
				t.Fatalf("mount mode %d, want %d", got, c.want)
			}
		})
	}
}
