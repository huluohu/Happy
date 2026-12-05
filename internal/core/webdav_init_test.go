package core

import (
	"bytes"
	"context"
	"fmt"
	"happy.local/happy/internal/webdavservice"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestWebDAVInitializationRequiresApprovedPrivateRoot(t *testing.T) {
	g, p := fileInitializationGateway(t)
	plan, e := g.PreviewWebDAVInitialization(p, "private-dav", g.state.Version, []string{"alice", "bob"})
	if e != nil {
		t.Fatal(e)
	}
	parent, e := g.webdavParent()
	if e != nil {
		t.Fatal(e)
	}
	defer parent.Close()
	if _, e = webdavservice.OpenPrivateWithCustody(parent, plan.ResourceID, webdavNativeCustody); !os.IsNotExist(e) {
		t.Fatal("preview created/adopted root", e)
	}
	if len(plan.Subjects) != 2 || plan.Subjects[0].SubjectID == plan.Subjects[1].SubjectID {
		t.Fatal("missing isolated opaque subjects", plan)
	}
	job, e := g.ExecuteWebDAVInitialization(p, plan.ID, "k-"+strings.Repeat("a", 32))
	if e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	again, e := g.ExecuteWebDAVInitialization(p, plan.ID, "k-"+strings.Repeat("a", 32))
	if e != nil || again.ID != job.ID {
		t.Fatal("initializer replay", again, e)
	}
	r := g.webdavResources[plan.ResourceID]
	if r == nil {
		t.Fatal("ready resource not installed")
	}
	tx, e := r.Begin(context.Background(), plan.Subjects[0].SubjectID, false)
	if e != nil {
		t.Fatal(e)
	}
	tx.Rollback()
	inventory, e := g.ListWebDAVResources(p)
	if e != nil || len(inventory) != 1 || inventory[0].ResourceID != plan.ResourceID || inventory[0].Blocked || inventory[0].Limits != plan.Limits {
		t.Fatal("missing path-free owner inventory", inventory, e)
	}
	if g.state.Schema != 22 {
		t.Fatal("missing schema22", g.state.Schema)
	}
	if _, e = load(g.path); e != nil {
		t.Fatal("saved WebDAV state not reloadable", e)
	}
}

func TestWebDAVInitializationGuardAndFinalFailureFence(t *testing.T) {
	for _, at := range []int{1, 2} {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			g, p := fileInitializationGateway(t)
			plan, e := g.PreviewWebDAVInitialization(p, "private-dav", g.state.Version, []string{"alice"})
			if e != nil {
				t.Fatal(e)
			}
			g.writer = &failingWriter{path: g.path, at: at, after: false}
			j, e := g.ExecuteWebDAVInitialization(p, plan.ID, "k-"+strings.Repeat("c", 32))
			if e == nil || j.Status != "unknown" || !g.state.WriteBlocked {
				t.Fatal(j, e)
			}
			parent, e := g.webdavParent()
			if e != nil {
				t.Fatal(e)
			}
			defer parent.Close()
			name, _ := webdavservice.PrivateDirectoryName(plan.ResourceID)
			_, exists := parent.Lstat(name)
			if at == 1 && !os.IsNotExist(exists) {
				t.Fatal("root created before durable guard", exists)
			}
			if at == 2 && exists != nil {
				t.Fatal("post-creation evidence removed", exists)
			}
			if _, e = load(g.path); e != nil {
				t.Fatal("retained guard cannot reload", e)
			}
		})
	}
}

func TestWebDAVReopenBindsApprovedResourceLimits(t *testing.T) {
	g, p := fileInitializationGateway(t)
	plan, e := g.PreviewWebDAVInitialization(p, "private-dav", g.state.Version, []string{"alice"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteWebDAVInitialization(p, plan.ID, "k-"+strings.Repeat("e", 32)); e != nil {
		t.Fatal(e)
	}
	g.Close()
	leaf, _ := webdavservice.PrivateDirectoryName(plan.ResourceID)
	manifest := filepath.Join(filepath.Dir(g.path), leaf, "manifest.json")
	raw, e := os.ReadFile(manifest)
	if e != nil {
		t.Fatal(e)
	}
	raw = bytes.Replace(raw, []byte(`"MaxFileBytes":67108864`), []byte(`"MaxFileBytes":134217728`), 1)
	if e = os.WriteFile(manifest, raw, 0600); e != nil {
		t.Fatal(e)
	}
	reopened, e := Open(g.path)
	if e == nil {
		reopened.Close()
		t.Fatal("different resource limits silently adopted")
	}
}

func TestWebDAVCoexistsWithPrivateFileBrowserSchema(t *testing.T) {
	g, p := fileInitializationGateway(t)
	fileInitRun(t, g, p)
	plan, e := g.PreviewWebDAVInitialization(p, "private-dav", g.state.Version, []string{"alice"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteWebDAVInitialization(p, plan.ID, "k-"+strings.Repeat("f", 32)); e != nil {
		t.Fatal(e)
	}
	if g.state.PrivateFiles == nil || g.state.Schema != 22 {
		t.Fatal("pre-existing private-files feature lost")
	}
	g.Close()
	reopened, e := Open(g.path)
	if e != nil {
		t.Fatal("combined private features cannot reopen", e)
	}
	defer reopened.Close()
	if reopened.fileBrowser == nil || reopened.webdavResources[plan.ResourceID] == nil {
		t.Fatal("combined companions not opened")
	}
}

func TestWebDAVInitializationFinishedCustodyFailureIsUnknownNotRunning(t *testing.T) {
	g, p := fileInitializationGateway(t)
	plan, e := g.PreviewWebDAVInitialization(p, "private-dav", g.state.Version, []string{"alice"})
	if e != nil {
		t.Fatal(e)
	}
	directory := filepath.Dir(g.path)
	writer := g.writer
	calls := 0
	g.writer = fileSaveFunc(func(s diskState) error {
		calls++
		if e := writer.Save(s); e != nil {
			return e
		}
		if calls == 1 {
			return os.Chmod(directory, 0755)
		}
		return nil
	})
	defer os.Chmod(directory, 0700)
	job, e := g.ExecuteWebDAVInitialization(p, plan.ID, "k-"+strings.Repeat("1", 32))
	if e == nil {
		t.Fatal("custody failure disappeared")
	}
	if job.Status != "unknown" {
		t.Fatalf("finished worker left %s receipt", job.Status)
	}
	g.webdavInitializationWorkers.Wait()
	if len(g.webdavInitializationPlans) != 0 {
		t.Fatal("finished worker retained pending approval")
	}
	if g.state.WebDAVResources[plan.ResourceID].Phase != "initializing" {
		t.Fatal("failed initializer published root")
	}
	os.Chmod(directory, 0700)
	receipt, e := g.WebDAVInitializationReceipt(p, plan.ID)
	if e != nil || receipt.Status != "unknown" || receipt.Code != "initialization_unconfirmed" {
		t.Fatal(receipt, e)
	}
	disk, e := load(g.path)
	if e != nil || disk.Jobs[len(disk.Jobs)-1].Status != "unknown" {
		t.Fatal("unknown not durable", e)
	}
	again, e := g.ExecuteWebDAVInitialization(p, plan.ID, "k-"+strings.Repeat("1", 32))
	if e != nil || again.ID != job.ID || again.Status != "unknown" || calls != 2 {
		t.Fatal("unknown replayed side effect", again, e, calls)
	}
	if _, e = g.PreviewWebDAVInitialization(p, "private-dav", g.state.Version, []string{"alice"}); e == nil {
		t.Fatal("unknown resource implicitly retried")
	}
}

func TestWebDAVAcceptedInitializationSurvivesLogoutWithoutRestoringAuthority(t *testing.T) {
	g, p := fileInitializationGateway(t)
	plan, e := g.PreviewWebDAVInitialization(p, "private-dav", g.state.Version, []string{"alice"})
	if e != nil {
		t.Fatal(e)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	g.webdavCreate = func(parent *os.Root, id string, limits webdavservice.Limits) (*webdavservice.PrivateResources, error) {
		close(entered)
		<-release
		return webdavservice.CreatePrivateWithCustody(parent, id, limits, webdavNativeCustody)
	}
	type outcome struct {
		job Job
		err error
	}
	result := make(chan outcome, 1)
	go func() {
		j, e := g.ExecuteWebDAVInitialization(p, plan.ID, "k-"+strings.Repeat("2", 32))
		result <- outcome{j, e}
	}()
	<-entered
	if !g.mu.TryLock() {
		t.Fatal("native factory retained gateway mutex")
	}
	g.mu.Unlock()
	profile, e := g.PreviewAccountChange(p, AccountDraft{Operation: "profile", DisplayName: "Changed during WebDAV initialization"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, profile.ID, "webdav-interleaved-profile"); e != nil {
		t.Fatal(e)
	}
	fresh, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "webdav-fresh-after-profile")
	if e != nil {
		t.Fatal(e)
	}
	config, e := g.Preview(fresh, Spec{Name: "interleaved-dav-init", Listen: "127.0.0.1:32001", Target: "127.0.0.1:32002", Enabled: false})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(fresh, config.ID, NewID()); e != nil {
		t.Fatal(e)
	}
	g.RevokeAccountSession(p)
	if g.CheckPrincipal(p) == nil {
		t.Fatal("old session not retired")
	}
	before := clone(g.state)
	unblock()
	out := <-result
	if out.err != nil || out.job.Status != "succeeded" {
		t.Fatal(out)
	}
	if g.state.Version != before.Version || g.state.Identity.Version() != before.Identity.Version() || !reflect.DeepEqual(g.state.Services, before.Services) || !reflect.DeepEqual(g.state.Snapshots, before.Snapshots) {
		t.Fatal("initialization overwrote concurrent latest state")
	}
	if g.CheckPrincipal(p) == nil {
		t.Fatal("completion revived old session")
	}
	if _, e = g.ListWebDAVResources(p); e == nil {
		t.Fatal("revoked subject obtained management resource access")
	}
	receipt, e := g.WebDAVInitializationReceipt(fresh, plan.ID)
	if e != nil || receipt.Status != "succeeded" {
		t.Fatal(receipt, e)
	}
	guard := g.state.WebDAVResources[plan.ResourceID]
	g.mu.Lock()
	old := g.state.Identity
	replacement := fixtureIdentity(t)
	g.state.Identity = &replacement
	_, ready := g.webdavGuardLocked(plan.ResourceID, plan.Service)
	g.state.Identity = old
	g.mu.Unlock()
	if ready || guard.OwnerID == replacement.Accounts()[0].ID {
		t.Fatal("new owner/epoch implicitly claimed old resource")
	}
}
