//go:build linux

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func leaseRoot(t *testing.T) root {
	t.Helper()
	path := filepath.Join(t.TempDir(), "package")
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
	r, err := observe(f, path, rows)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestQNAPPackageLeaseMutualExclusion(t *testing.T) {
	pkg := leaseRoot(t)
	lease, err := claimPackageLease(pkg)
	if err != nil {
		t.Fatal(err)
	}
	other, err := claimPackageLease(pkg)
	if other != nil || !errors.Is(err, errPackageBusy) {
		t.Fatalf("conflicting lease: %v", err)
	}
	if err := lease.dir.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(pkg.Path)
	if err != nil || len(entries) != 0 {
		t.Fatal("lock modified the package")
	}
}

func TestQNAPPackageLeaseReplacementAndMountDrift(t *testing.T) {
	pkg := leaseRoot(t)
	for _, drift := range []func(*root){func(p *root) { p.ID++ }, func(p *root) { p.Ino++ }, func(p *root) { p.Basis += "/wrong" }} {
		different := pkg
		drift(&different)
		if _, err := claimPackageLease(different); err == nil {
			t.Fatal("accepted stale package identity")
		}
	}
	lease, err := claimPackageLease(pkg)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.dir.Close()
	if err := os.Rename(pkg.Path, pkg.Path+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(pkg.Path, 0700); err != nil {
		t.Fatal(err)
	}
	if lease.check() == nil {
		t.Fatal("accepted replacement during custody")
	}
	if _, err := claimPackageLease(pkg); err == nil {
		t.Fatal("accepted replacement before removal")
	}
}

func TestQNAPPackageLeaseGuardBeforeInspection(t *testing.T) {
	uid, gid := os.Geteuid(), os.Getegid()
	if err := liveCustody(uid, gid); err != nil {
		t.Skip(err)
	}
	pkg := leaseRoot(t)
	if !supportedFS(pkg.FSType) {
		t.Skip("review requires supported filesystem")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("1", 64)
	p := plan{Format: reviewFormat, Identity: review{Format: rootsFormat, UID: uid, GID: gid, Boot: strings.TrimSpace(string(boot))}, ProductSHA: hash, PolicySHA: hash, StateSHA: hash, MarkerSHA: hash}
	// Neither synthetic role exists. A busy lease must be rejected before the first inspection.
	p.Identity.Roots = [3]root{pkg,
		{Path: "/fixture-unmounted-app", ID: pkg.ID + 1, FS: "8:10", FSType: "ext4", Basis: "/app", Writable: true, Exact: true},
		{Path: "/fixture-unmounted-media", ID: pkg.ID + 2, FS: "8:11", FSType: "ext4", Basis: "/media", Writable: true, Exact: true}}
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	actor, approval := filepath.Join(d, "actor.json"), filepath.Join(d, "review.json")
	reviewPin := actorFixture(t, approval, p)
	actorPin := actorFixture(t, actor, approvedPackageActor{Format: packageActorFormat, UID: uid, GID: gid, ReviewSHA: reviewPin})
	args := []string{actor, actorPin, approval, reviewPin}
	preflight := func() error { return run(append([]string{"--check-removal-lease-as"}, args...)) }
	if err := preflight(); !errors.Is(err, errRemovalUnproved) {
		t.Fatalf("idle lock treated as proof: %v", err)
	}
	_, held, err := claimReviewedPackage(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := preflight(); !errors.Is(err, errPackageBusy) {
		t.Fatalf("conflict missing on removal: %v", err)
	}
	if err := runQDKActorLauncher(args, strings.NewReader(""), io.Discard); !errors.Is(err, errPackageBusy) {
		t.Fatalf("QDK foreground launcher bypassed package exclusion: %v", err)
	}
	if err := runQNAPLocalSupervisor(args, strings.NewReader(""), io.Discard); !errors.Is(err, errPackageBusy) {
		t.Fatalf("local supervisor bypassed package exclusion: %v", err)
	}
	if err := withQNAPLocalSupervisor(args, nil); !errors.Is(err, errPackageBusy) {
		t.Fatalf("conflict missing on shared supervisor path: %v", err)
	}
	if err := held.dir.Close(); err != nil {
		t.Fatal(err)
	}
	if err := preflight(); !errors.Is(err, errRemovalUnproved) {
		t.Fatalf("lost custody treated as a stop receipt: %v", err)
	}
	if err := os.Remove(actor); err != nil {
		t.Fatal(err)
	}
	if err := preflight(); err == nil || errors.Is(err, errRemovalUnproved) {
		t.Fatal("missing actor reached lease review")
	}
}
