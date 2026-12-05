package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	filesystem "github.com/go-filesystems/interface"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSMBWorkbenchCLIAdmitsPrivatePersistentMode(t *testing.T) {
	base := t.TempDir()
	data := filepath.Join(base, "data")
	credentials := filepath.Join(base, "credentials")
	for _, p := range []string{data, credentials} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(credentials, "smb.json")
	if err := os.WriteFile(key, []byte(`{"username":"workbench-owner","password":"local-private-test-password-only-42"}`), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out := &benchOut{cancel: cancel}
	_, port, _ := strings.Cut(rawFreeTCP4Address(t), ":")
	err := runSMBLocal(ctx, []string{"--scratch-store=" + data, "--credentials=" + key, "--port=" + port}, out)
	if err != nil || !bytes.Contains(out.Bytes(), []byte("signed persistent workbench share")) {
		t.Fatalf("persistent workbench did not start: %v %q", err, out.Bytes())
	}
}

type benchOut struct {
	bytes.Buffer
	cancel func()
}

func (b *benchOut) Write(p []byte) (int, error) { defer b.cancel(); return b.Buffer.Write(p) }

var _ io.Writer = (*benchOut)(nil)

func TestSMBWorkbenchRefusesForeignStateAndKeepsLastConfirmedBytes(t *testing.T) {
	base := t.TempDir()
	data := filepath.Join(base, "data")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(data, "existing.txt")
	if err := os.WriteFile(foreign, []byte("leave this alone"), 0600); err != nil {
		t.Fatal(err)
	}
	if s, e := openSMBWorkbench(data); e == nil {
		s.Close()
		t.Fatal("unrelated directory accepted")
	}
	if b, e := os.ReadFile(foreign); e != nil || string(b) != "leave this alone" {
		t.Fatal("foreign file changed", e)
	}
	if e := os.Remove(foreign); e != nil {
		t.Fatal(e)
	}
	s, e := openSMBWorkbench(data)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if other, e := openSMBWorkbench(data); e == nil {
		other.Close()
		t.Fatal("another workspace writer was admitted")
	}
	original := []byte{0, 255, 2, 0, 7}
	if e := s.WriteFile("/Test.bin", original, 0600); e != nil {
		t.Fatal(e)
	}
	w, e := s.OpenFile("/TEST.bin")
	if e != nil {
		t.Fatal(e)
	}
	writer := w.(filesystem.WritableFile)
	pending := filepath.Join(data, smbWorkspaceTemp)
	if e := os.WriteFile(pending, []byte("unexpected entry"), 0600); e != nil {
		t.Fatal(e)
	}
	if n, e := writer.WriteAt([]byte("discard"), 0); e == nil || n != 0 {
		t.Fatalf("uncommitted write reported success: %d %v", n, e)
	}
	if e := writer.Truncate(2); e == nil {
		t.Fatal("uncommitted truncate reported success")
	}
	if e := s.DeleteFile("/Test.bin"); e == nil {
		t.Fatal("uncommitted delete reported success")
	}
	if b, e := s.ReadFile("/Test.bin"); e != nil || !bytes.Equal(b, original) {
		t.Fatal("failed mutation altered live bytes", e, b)
	}
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	if other, e := openSMBWorkbench(data); e == nil {
		other.Close()
		t.Fatal("restart silently ignored unknown staging file")
	}
	if b, e := os.ReadFile(pending); e != nil || string(b) != "unexpected entry" {
		t.Fatal("unrecognized staging file changed", e)
	}
	if e := os.Remove(pending); e != nil {
		t.Fatal(e)
	}
	reopened, e := openSMBWorkbench(data)
	if e != nil {
		t.Fatal(e)
	}
	if b, e := reopened.ReadFile("/test.BIN"); e != nil || !bytes.Equal(b, original) {
		t.Fatal("restart did not retain last confirmed bytes", e, b)
	}
	if e := reopened.Close(); e != nil {
		t.Fatal(e)
	}
	state := filepath.Join(data, smbWorkspaceState)
	link := filepath.Join(base, "other-link")
	if e := os.Link(state, link); e != nil {
		t.Fatal(e)
	}
	if other, e := openSMBWorkbench(data); e == nil {
		other.Close()
		t.Fatal("multi-link state accepted")
	}
	if e := os.Remove(link); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(state, 0640); e != nil {
		t.Fatal(e)
	}
	if other, e := openSMBWorkbench(data); e == nil {
		other.Close()
		t.Fatal("non-private state accepted")
	}
}

func TestSMBWorkbenchColdCopyPreservesBytesAndRefusesOccupiedPaths(t *testing.T) {
	base := t.TempDir()
	source, dest := filepath.Join(base, "source"), filepath.Join(base, "destination")
	for _, path := range []string{source, dest} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	copyWorkspace := func(src, dst string) ([]byte, error) {
		args := []string{"--source=" + src, "--destination=" + dst}
		if bin := os.Getenv("HAPPY_NATIVE_SMB_WITNESS_BINARY"); bin != "" {
			return exec.CommandContext(t.Context(), bin, append([]string{"smb-workbench-copy"}, args...)...).CombinedOutput()
		}
		cmd := exec.CommandContext(t.Context(), os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--", "smb-workbench-copy"}, args...)...)
		cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
		cmd.Dir = t.TempDir()
		return cmd.CombinedOutput()
	}
	payload := []byte{0, 0xff, 9, 1, 8}
	writer, err := openSMBWorkbench(source)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteFile("/Original.bin", payload, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := copyWorkspace(source, dest); err == nil {
		t.Fatal("active source was copied")
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := copyWorkspace(source, source); err == nil {
		t.Fatal("same path was copied")
	}
	initial, err := os.ReadFile(filepath.Join(source, smbWorkspaceState))
	if err != nil {
		t.Fatal(err)
	}
	checksum := sha256.Sum256(initial)
	if raw, err := copyWorkspace(source, dest); err != nil ||
		!bytes.Contains(raw, []byte(fmt.Sprintf(`"sha256":"%x"`, checksum))) ||
		!bytes.Contains(raw, []byte(`"files":1`)) ||
		!bytes.Contains(raw, []byte(`"bytes":5`)) ||
		bytes.Contains(raw, []byte("Original.bin")) {
		t.Fatalf("snapshot output: %s %v", raw, err)
	}
	if _, err := copyWorkspace(source, dest); err == nil {
		t.Fatal("existing destination was overwritten")
	}
	clone, err := openSMBWorkbench(dest)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := clone.ReadFile("/ORIGINAL.bin"); err != nil || !bytes.Equal(data, payload) {
		t.Fatalf("copied read: %x %v", data, err)
	}
	clone.Close()
	for _, path := range []string{source, dest} {
		data, err := os.ReadFile(filepath.Join(path, smbWorkspaceState))
		if err != nil || !bytes.Equal(data, initial) {
			t.Fatalf("serialized confirmed bytes changed: %v", err)
		}
	}
	blockedDestination := filepath.Join(base, "unused")
	if err := os.Mkdir(blockedDestination, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, smbWorkspaceTemp), []byte("uncertain"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := copyWorkspace(source, blockedDestination); err == nil {
		t.Fatal("uncertain source was copied")
	}
	if files, err := os.ReadDir(blockedDestination); err != nil || len(files) != 0 {
		t.Fatalf("refusal populated the fresh destination: %v %v", files, err)
	}
}

func TestSMBWorkbenchReviewRequiresCommittedStateAndRetainsLock(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if review, err := openSMBWorkbenchReview(dir, nil); err == nil {
		review.Close()
		t.Fatal("uncommitted directory accepted")
	}
	writer, err := openSMBWorkbench(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	if err = writer.WriteFile("/Review.bin", []byte("reviewable"), 0600); err != nil {
		t.Fatal(err)
	}
	if review, err := openSMBWorkbenchReview(dir, nil); err == nil {
		review.Close()
		t.Fatal("active writer was not excluded")
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	review, err := openSMBWorkbenchReview(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer review.Close()
	if other, err := openSMBWorkbench(dir); err == nil {
		other.Close()
		t.Fatal("writer admitted during review")
	}
	if info, err := review.Stat("/review.bin"); err != nil || info.Mode()&0222 != 0 {
		t.Fatalf("review advertises write permission: %v", err)
	}
	if err = review.WriteFile("/Review.bin", []byte("different"), 0600); err != os.ErrPermission {
		t.Fatal("review adapter accepted a direct mutation", err)
	}
	if data, err := review.ReadFile("/review.BIN"); err != nil || string(data) != "reviewable" {
		t.Fatal("review returned different bytes", err)
	}
}

func TestSMBWorkbenchReviewPinsAnExactColdCopyReceipt(t *testing.T) {
	base := t.TempDir()
	source, copyDir, keys := filepath.Join(base, "source"), filepath.Join(base, "copy"), filepath.Join(base, "keys")
	for _, p := range []string{source, copyDir, keys} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(keys, "reviewer.json")
	if err := os.WriteFile(key, []byte(`{"username":"review-owner","password":"random-synthetic-reviewer-credential-for-digest-check"}`), 0600); err != nil {
		t.Fatal(err)
	}
	w, err := openSMBWorkbench(source)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err = w.WriteFile("/Original.bin", []byte("previously confirmed data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	receipt, err := copySMBWorkbench(source, copyDir)
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := strings.Cut(rawFreeTCP4Address(t), ":")
	run := func(path, option string) (string, error) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		out := &benchOut{cancel: cancel}
		err := runSMBLocal(ctx, []string{"--workbench-review=" + path, "--credentials=" + key, "--port=" + port, option}, out)
		return out.String(), err
	}
	if got, err := run(copyDir, "--expect-sha256="+receipt.SHA256); err != nil || !strings.Contains(got, "signed read-only workbench review") {
		t.Fatalf("verified copy was refused: %v %q", err, got)
	}
	if got, err := run(copyDir, "--expect-sha256="+strings.Repeat("0", 64)); err == nil || got != "" {
		t.Fatalf("wrong digest admitted: %v %q", err, got)
	}
	if got, err := run(copyDir, "--expect-sha256="+strings.Repeat("G", 64)); err == nil || got != "" {
		t.Fatalf("invalid digest admitted: %v %q", err, got)
	}
	// A new valid commit can differ from the sealed copy. It is not corruption
	// and ordinary reading is possible, but the older approved digest must fail.
	w, err = openSMBWorkbench(source)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err = w.WriteFile("/Original.bin", []byte("newer source bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := run(source, "--expect-sha256="+receipt.SHA256); err == nil || got != "" {
		t.Fatalf("newer source accepted as old snapshot: %v %q", err, got)
	}
}

func TestSMBWorkbenchSalvagesOnlyPinnedCommittedCopyWithoutTouchingPending(t *testing.T) {
	base := t.TempDir()
	from, to := filepath.Join(base, "source"), filepath.Join(base, "target")
	for _, p := range []string{from, to} {
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	ws, e := openSMBWorkbench(from)
	if e != nil {
		t.Fatal(e)
	}
	old := []byte{1, 0xff, 2, 0x00, 0x7f}
	if e = ws.WriteFile("/confirmed.bin", old, 0600); e != nil {
		t.Fatal(e)
	}
	state := filepath.Join(from, smbWorkspaceState)
	committed, e := os.ReadFile(state)
	if e != nil {
		t.Fatal(e)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(committed))
	next := filepath.Join(from, smbWorkspaceTemp)
	partial := []byte(`{"confirmed.bin":"dW5jb25maXJtZWQ="}`)
	if e = os.WriteFile(next, partial, 0600); e != nil {
		t.Fatal(e)
	}
	binary := os.Getenv("HAPPY_SMB_WORKBENCH_SALVAGE_BINARY")
	run := func(flags ...string) ([]byte, error) {
		args := append([]string{"--source=" + from, "--destination=" + to}, flags...)
		if binary != "" {
			return exec.CommandContext(t.Context(), binary, append([]string{smbWorkbenchCopyCommand}, args...)...).Output()
		}
		var b bytes.Buffer
		e := runSMBWorkbenchCopy(args, &b)
		return b.Bytes(), e
	}
	reject := func(flags ...string) {
		t.Helper()
		if raw, e := run(flags...); e == nil || len(raw) != 0 {
			t.Fatalf("expected copy refusal, got %q %v", raw, e)
		}
		if contents, e := os.ReadDir(to); e != nil || len(contents) != 0 {
			t.Fatal("unverified copy created files", contents, e)
		}
	}
	pin := "--expect-sha256=" + sum
	reject("--salvage-confirmed", pin) // source still locked by the running workbench
	ws.Close()
	reject()
	reject("--salvage-confirmed")
	reject(pin)
	reject("--salvage-confirmed", "--expect-sha256="+strings.Repeat("a", 64))
	if e = os.Remove(next); e != nil {
		t.Fatal(e)
	}
	reject("--salvage-confirmed", pin)
	if e = os.Symlink(state, next); e != nil {
		t.Fatal(e)
	}
	reject("--salvage-confirmed", pin)
	if e = os.Remove(next); e != nil {
		t.Fatal(e)
	}
	if e = os.Link(state, next); e != nil {
		t.Fatal(e)
	}
	reject("--salvage-confirmed", pin)
	if e = os.Remove(next); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(next, partial, 0600); e != nil {
		t.Fatal(e)
	}
	foreign := filepath.Join(from, "foreign.bin")
	if e = os.WriteFile(foreign, []byte("leave me"), 0600); e != nil {
		t.Fatal(e)
	}
	reject("--salvage-confirmed", pin)
	if e = os.Remove(foreign); e != nil {
		t.Fatal(e)
	}
	raw, e := run("--salvage-confirmed", pin)
	if e != nil || !bytes.Contains(raw, []byte(sum)) || !bytes.Contains(raw, []byte(`"pendingLeftUntouched":true`)) {
		t.Fatalf("copy did not recover confirmed generation: %s %v", raw, e)
	}
	got, e := os.ReadFile(filepath.Join(to, smbWorkspaceState))
	if e != nil || !bytes.Equal(got, committed) {
		t.Fatal("copied unconfirmed state", e)
	}
	got, e = os.ReadFile(next)
	if e != nil || !bytes.Equal(got, partial) {
		t.Fatal("pending source changed", e)
	}
	got, e = os.ReadFile(state)
	if e != nil || !bytes.Equal(got, committed) {
		t.Fatal("confirmed source changed", e)
	}
	dst, e := openSMBWorkbench(to)
	if e != nil {
		t.Fatal("recovered copy not usable", e)
	}
	defer dst.Close()
	if b, e := dst.ReadFile("/confirmed.bin"); e != nil || !bytes.Equal(b, old) {
		t.Fatal("recovered data mismatch", e)
	}
	if _, e := openSMBWorkbench(from); e == nil {
		t.Fatal("the original still requires operator decision")
	}
}

func TestSMBWorkbenchPinnedReviewersShareSnapshotButExcludeWriter(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "snapshot")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	w, err := openSMBWorkbench(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteFile("/Report.bin", []byte("committed version"), 0600); err != nil {
		w.Close()
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, smbWorkspaceState))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	a, err := openSMBWorkbenchReview(dir, &digest)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := openSMBWorkbenchReview(dir, &digest)
	if err != nil {
		t.Fatal("second pinned reviewer:", err)
	}
	defer b.Close()
	wrong := sha256.Sum256([]byte("a different snapshot"))
	if other, err := openSMBWorkbenchReview(dir, &wrong); err != errSMBWorkbenchReviewDigest {
		if other != nil {
			other.Close()
		}
		t.Fatal("second reviewer did not verify its own digest:", err)
	}
	checkBlockedWriter := func() {
		t.Helper()
		if w, err := openSMBWorkbench(dir); err == nil {
			w.Close()
			t.Fatal("writer admitted while a reviewer was holding the snapshot")
		}
	}
	checkBlockedWriter()
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	checkBlockedWriter()
	if got, err := b.ReadFile("/Report.bin"); err != nil || string(got) != "committed version" {
		t.Fatalf("remaining reviewer lost access: %q %v", got, err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	w, err = openSMBWorkbench(dir)
	if err != nil {
		t.Fatal("writer not admitted after final reviewer stopped:", err)
	}
	defer w.Close()
}
