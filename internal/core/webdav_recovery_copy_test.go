//go:build linux

package core

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/webdavservice"
)

func TestNativeWebDAVRecoveryBindsTheOfflineRegisteredDomain(t *testing.T) {
	ctx := t.Context()
	g, p := fileInitializationGateway(t)
	source := filepath.Dir(g.path)
	plan, e := g.PreviewWebDAVInitialization(p, "restore-dav", g.state.Version, []string{"alice", "bob"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteWebDAVInitialization(p, plan.ID, "k-"+strings.Repeat("7", 32)); e != nil {
		t.Fatal(e)
	}
	r := g.webdavResources[plan.ResourceID]
	tx, e := r.Begin(ctx, plan.Subjects[0].SubjectID, true)
	if e != nil {
		t.Fatal(e)
	}
	f, e := tx.FileSystem().OpenFile(ctx, "/approved.txt", os.O_CREATE|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = io.WriteString(f, "approved committed bytes"); e != nil {
		t.Fatal(e)
	}
	f.Close()
	if e = tx.Prepare(); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if e = tx.Rollback(); e != nil {
		t.Fatal(e)
	}
	out := t.TempDir()
	if e = os.Chmod(out, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = RecoverNativeWebDAVCopy(ctx, source, "", plan.ResourceID, ""); e == nil {
		t.Fatal("copied an active gateway")
	}
	g.Close()
	leaf, e := webdavservice.PrivateDirectoryName(plan.ResourceID)
	if e != nil {
		t.Fatal(e)
	}
	// Kill an independently running Happy gateway after it starts a real
	// private write but before preparation or manifest publication.
	env := os.Environ()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNativeWebDAVCrashRecoveryHelper$")
	child.Env = append(env, "HAPPY_OWNED_DAV_CRASH_SOURCE="+source, "HAPPY_OWNED_DAV_CRASH_RESOURCE="+plan.ResourceID,
		"HAPPY_OWNED_DAV_CRASH_SUBJECT="+plan.Subjects[0].SubjectID)
	pipe, e := child.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	child.Stderr = os.Stderr
	if e = child.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { child.Process.Kill(); child.Wait() })
	line, e := bufio.NewReader(pipe).ReadString('\n')
	if e != nil || line != "draft-staged\n" {
		t.Fatal("owned crash worker did not stage write", line, e)
	}
	if _, e = RecoverNativeWebDAVCopy(ctx, source, "", plan.ResourceID, ""); e == nil {
		t.Fatal("running writer admitted")
	}
	if e = child.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	if e = child.Wait(); e == nil {
		t.Fatal("child was not interrupted")
	}
	generations, e := filepath.Glob(filepath.Join(source, leaf, "g-*"))
	if e != nil || len(generations) != 2 {
		t.Fatal("did not retain interrupted generation", generations, e)
	}
	verified, e := RecoverNativeWebDAVCopy(ctx, source, "", plan.ResourceID, "")
	if e != nil || verified.Entries != 1 || verified.Skipped != 1 {
		t.Fatal("authorized copy could not be inspected", verified, e)
	}
	if _, e = RecoverNativeWebDAVCopy(ctx, source, out, "dav-"+strings.Repeat("0", 32), verified.Digest); e == nil {
		t.Fatal("unknown resource accepted")
	}
	if _, e = RecoverNativeWebDAVCopy(ctx, source, source, plan.ResourceID, verified.Digest); e == nil {
		t.Fatal("source equals target")
	}
	if _, e = RecoverNativeWebDAVCopy(ctx, source, out, plan.ResourceID, verified.Digest); e != nil {
		t.Fatal(e)
	}
	for _, entry := range generations {
		if _, e = os.Stat(entry); e != nil {
			t.Fatal("evidence removed", e)
		}
	}
	dest, e := os.OpenRoot(out)
	if e != nil {
		t.Fatal(e)
	}
	defer dest.Close()
	copy, e := webdavservice.OpenPrivateWithCustody(dest, plan.ResourceID, webdavNativeCustody)
	if e != nil {
		t.Fatal(e)
	}
	defer copy.Close()
	rt, e := copy.Begin(ctx, plan.Subjects[0].SubjectID, false)
	if e != nil {
		t.Fatal(e)
	}
	rf, e := rt.FileSystem().OpenFile(ctx, "/approved.txt", os.O_RDONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := io.ReadAll(rf)
	rf.Close()
	rt.Rollback()
	if e != nil || string(raw) != "approved committed bytes" {
		t.Fatal("content failed", e)
	}
	rt, e = copy.Begin(ctx, plan.Subjects[1].SubjectID, false)
	if e != nil {
		t.Fatal(e)
	}
	if f, e = rt.FileSystem().OpenFile(ctx, "/approved.txt", os.O_RDONLY, 0); e == nil {
		f.Close()
		t.Fatal("other subject inherited file")
	}
	rt.Rollback()
}

func TestNativeWebDAVCrashRecoveryHelper(t *testing.T) {
	source := os.Getenv("HAPPY_OWNED_DAV_CRASH_SOURCE")
	if source == "" {
		return
	}
	g, e := Open(filepath.Join(source, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	r := g.webdavResources[os.Getenv("HAPPY_OWNED_DAV_CRASH_RESOURCE")]
	if r == nil {
		t.Fatal("missing service")
	}
	tx, e := r.Begin(t.Context(), os.Getenv("HAPPY_OWNED_DAV_CRASH_SUBJECT"), true)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	f, e := tx.FileSystem().OpenFile(t.Context(), "/approved.txt", os.O_WRONLY|os.O_TRUNC, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = io.WriteString(f, "uncommitted interrupted value"); e != nil {
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	fmt.Fprintln(os.Stdout, "draft-staged")
	// Intentionally wait without committing, using a timer instead of a
	// select-deadlock so the parent can verify busy refusal and terminate.
	<-time.After(30 * time.Second)
}

func TestNativeWebDAVRecoveryRechecksOperatorDestination(t *testing.T) {
	out := filepath.Join(t.TempDir(), "destination")
	if e := os.Mkdir(out, 0700); e != nil {
		t.Fatal(e)
	}
	dir, e := openLocalPrivateInputRoot(out)
	if e != nil {
		t.Fatal(e)
	}
	defer dir.Close()
	info, e := dir.Stat(".")
	if e != nil || verifyNativeWebDAVRecoveryTarget(out, dir, info) != nil {
		t.Fatalf("original private output not admitted: %v", e)
	}
	earlier := out + "-kept"
	if e = os.Rename(out, earlier); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(out, 0700); e != nil {
		t.Fatal(e)
	}
	if e = verifyNativeWebDAVRecoveryTarget(out, dir, info); e == nil {
		t.Fatal("a different directory inherited the original output approval")
	}
	if e = verifyNativeWebDAVRecoveryTarget(earlier, dir, info); e != nil {
		t.Fatalf("pinned private directory could not be identified: %v", e)
	}
}
