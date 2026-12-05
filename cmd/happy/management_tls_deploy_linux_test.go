//go:build linux

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"happy.local/happy/internal/core"
)

func TestTLSDeployRejectsUnpairedPrivateInputAndSerializesWriters(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	current, candidate := filepath.Join(dir, "current.json"), filepath.Join(dir, "candidate.json")
	ca := reloadCA(t, 1)
	now := time.Now()
	initial, first := ca.material(t, 2, now.Add(time.Hour))
	next, _ := ca.material(t, 3, now.Add(2*time.Hour))
	write := func(path string, b []byte) {
		t.Helper()
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(current, initial)
	apply := func(p string) error {
		return runTLSDeploy([]string{"--origin=https://localhost:16666", "--input=" + current, "--candidate=" + p,
			"--expect-leaf-sha256=" + hex.EncodeToString(first[:])}, io.Discard)
	}
	check := func(p, code string) {
		t.Helper()
		e := apply(p)
		got, readErr := os.ReadFile(current)
		if e == nil || e.Error() != code || readErr != nil || !bytes.Equal(got, initial) {
			t.Fatalf("wanted %s without write, got %v/%v", code, e, readErr)
		}
	}
	var a, b map[string]string
	if json.Unmarshal(initial, &a) != nil || json.Unmarshal(next, &b) != nil {
		t.Fatal("fixture")
	}
	b["privateKeyPEM"] = a["privateKeyPEM"]
	wrong, e := json.Marshal(b)
	if e != nil {
		t.Fatal(e)
	}
	write(candidate, wrong)
	check(candidate, "tls_deploy_candidate")
	write(candidate, next)
	link := filepath.Join(dir, "alias.json")
	if e := os.Symlink(candidate, link); e != nil {
		t.Fatal(e)
	}
	check(link, "tls_deploy_input")
	d, e := os.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	if e := unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		t.Fatal(e)
	}
	check(candidate, "tls_deploy_locked")
}

func TestScheduledTLSRotationRequiresDueLeafAndExactApprovedReplacement(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ca := reloadCA(t, 1)
	now := time.Now()
	upcoming, earlier := ca.material(t, 2, now.Add(time.Hour))
	due, old := ca.material(t, 3, now.Add(20*time.Second))
	replacement, next := ca.material(t, 4, now.Add(2*time.Hour))
	current, candidate := filepath.Join(dir, "current.json"), filepath.Join(dir, "candidate.json")
	write := func(name string, contents []byte) {
		t.Helper()
		if err := os.WriteFile(name, contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	observes := func(expected []byte) {
		t.Helper()
		b, err := os.ReadFile(current)
		if err != nil || !bytes.Equal(b, expected) {
			t.Fatalf("wrong active input: %v", err)
		}
	}
	digest := func(b [32]byte) string { return hex.EncodeToString(b[:]) }
	const origin = "https://localhost:16666"
	write(current, upcoming)
	write(candidate, replacement)
	if staged, err := core.StageDueManagementTLS(origin, current, candidate, digest(earlier), digest(next)); err != nil || staged {
		t.Fatalf("not-due skip: %v %v", staged, err)
	}
	observes(upcoming)
	write(current, due)
	if _, err := core.StageDueManagementTLS(origin, current, candidate, digest(old), digest(earlier)); err == nil || err.Error() != "tls_deploy_candidate_changed" {
		t.Fatalf("revised candidate: %v", err)
	}
	observes(due)
	if staged, err := core.StageDueManagementTLS(origin, current, candidate, digest(old), digest(next)); err != nil || !staged {
		t.Fatalf("due staging: %v %v", staged, err)
	}
	observes(replacement)
	if err := os.Remove(candidate); err != nil {
		t.Fatal(err)
	}
	if staged, err := core.StageDueManagementTLS(origin, current, candidate, digest(old), digest(next)); err != nil || staged {
		t.Fatalf("already applied after restart: %v %v", staged, err)
	}
	observes(replacement)
}

func TestScheduledTLSRotationFailsClosedOnUnexpectedLiveInput(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ca := reloadCA(t, 1)
	active := filepath.Join(dir, "active.json")
	now := time.Now()
	first, old := ca.material(t, 2, now.Add(time.Hour))
	second, next := ca.material(t, 3, now.Add(2*time.Hour))
	third, _ := ca.material(t, 4, now.Add(3*time.Hour))
	write := func(raw []byte) {
		t.Helper()
		if err := os.WriteFile(active, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	const origin = "https://localhost:16666"
	load := func() (*core.ManagementTLS, error) {
		return core.LoadScheduledManagementTLS(active, origin, hex.EncodeToString(old[:]), hex.EncodeToString(next[:]))
	}
	write(third)
	if m, err := load(); m != nil || err == nil || err.Error() != "management_tls_rotation_leaf" {
		t.Fatalf("unapproved startup leaf: %v %v", m, err)
	}
	write(first)
	m, err := load()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	write(third)
	if changed, err := m.Reload(); changed || err == nil || err.Error() != "management_tls_rotation_leaf" {
		t.Fatalf("unapproved live reload: %v %v", changed, err)
	}
	write(second)
	if changed, err := m.Reload(); changed || err == nil || err.Error() != "management_tls_rotation_not_due" {
		t.Fatalf("approved but early direct replacement: %v %v", changed, err)
	}
}

func TestScheduledPublicChainRejectsPrivateBlocksOrAnotherKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := reloadCA(t, 1)
	active, candidate := filepath.Join(dir, "current.json"), filepath.Join(dir, "next.pem")
	old, oldFP := ca.material(t, 2, now.Add(25*time.Second))
	unrelated, nextFP := ca.material(t, 3, now.Add(time.Hour))
	var material map[string]string
	if err := json.Unmarshal(unrelated, &material); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(active, old, 0600); err != nil {
		t.Fatal(err)
	}
	for _, contents := range []string{material["certificatePEM"], material["certificatePEM"] + material["privateKeyPEM"]} {
		if err := os.WriteFile(candidate, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		if changed, err := core.StageDueManagementTLSChain("https://localhost:16666", active, candidate,
			hex.EncodeToString(oldFP[:]), hex.EncodeToString(nextFP[:])); changed || err == nil || err.Error() != "tls_deploy_candidate_reuse_key" {
			t.Fatalf("rejected source changed active TLS, or unexpected failure: %v %v", changed, err)
		}
		if raw, err := os.ReadFile(active); err != nil || !bytes.Equal(raw, old) {
			t.Fatalf("active certificate changed: %v", err)
		}
	}
}
