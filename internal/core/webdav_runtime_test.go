package core

import (
	"crypto/tls"
	"fmt"
	"happy.local/happy/internal/webdavservice"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func webdavGatewayFixture(t *testing.T) (*visitorReturnGatewayFixture, WebDAVInitPlan) {
	t.Helper()
	v := newVisitorReturnGatewayFixture(t, "single")
	stopped := copySpec(v.s)
	stopped.Enabled = false
	v.s = v.commit(t, stopped)
	if e := os.Chmod(filepath.Dir(v.g.path), 0700); e != nil {
		t.Fatal(e)
	}
	plan, e := v.g.PreviewWebDAVInitialization(v.p, v.s.Name, v.g.state.Version, []string{"visitor", "other-visitor"})
	if e != nil {
		t.Fatal(e)
	}
	job, e := v.g.ExecuteWebDAVInitialization(v.p, plan.ID, "k-"+strings.Repeat("b", 32))
	if e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	v.s.Kind = "webdav"
	v.s.Target = ""
	v.s.HTTPStripPrefix = false
	v.s.HTTPAuth = &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}
	v.s.WebDAV = &WebDAVPolicy{Version: "private-dav-v1", ResourceID: plan.ResourceID, MaxRequestBytes: 1 << 20, RequestTimeoutSeconds: 10}
	v.s = v.commit(t, v.s)
	v.s.Enabled = true
	stage, e := v.g.StageBusinessAuthUsers(t.Context(), v.p, v.s.Name, []BusinessAuthUserInput{{Username: "visitor", Password: returnTLSSecret}, {Username: "other-visitor", Password: secondUsersSecret}})
	if e != nil {
		t.Fatal(e)
	}
	approval, e := v.g.PreviewBusinessAuth(v.p, v.s, stage.ID)
	if e != nil {
		t.Fatal(e)
	}
	job, e = v.g.Execute(v.p, approval.ID, NewID())
	if e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	v.s = approval.After
	return v, plan
}
func webdavWire(t *testing.T, v *visitorReturnGatewayFixture, user, password, method, path, body string) (int, string) {
	t.Helper()
	r, e := http.NewRequest(method, "https://"+v.s.HTTPHost+path, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	if user != "" {
		r.SetBasicAuth(user, password)
	}
	res, e := v.client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	data, e := io.ReadAll(res.Body)
	if e != nil {
		t.Fatal(e)
	}
	return res.StatusCode, string(data)
}
func TestWebDAVGatewaySharedTLSBusinessSubjectIsolation(t *testing.T) {
	v, _ := webdavGatewayFixture(t)
	code, body := webdavWire(t, v, "visitor", returnTLSSecret, "PUT", "/site/a", "private bytes")
	if code != 201 {
		t.Fatal(code, body)
	}
	code, body = webdavWire(t, v, "visitor", returnTLSSecret, "GET", "/site/a", "")
	if code != 200 || body != "private bytes" {
		t.Fatal(code, body)
	}
	code, body = webdavWire(t, v, "other-visitor", secondUsersSecret, "GET", "/site/a", "")
	if code != 404 {
		t.Fatal(code, body)
	}
	code, body = webdavWire(t, v, "fixture-owner", "synthetic persistent identity fixture", "GET", "/site/a", "")
	if code != 401 {
		t.Fatal("management identity became business authority", code, body)
	}
	code, body = webdavWire(t, v, "", "", "PUT", "/site/anonymous", "no")
	if code != 401 {
		t.Fatal("anonymous write", code, body)
	}
	if _, e := load(v.g.path); e != nil {
		t.Fatal("runtime state cannot reload", e)
	}
}

func webdavApproveUsers(t *testing.T, v *visitorReturnGatewayFixture, users []BusinessAuthUserInput) Plan {
	t.Helper()
	stage, e := v.g.StageBusinessAuthUsers(t.Context(), v.p, v.s.Name, users)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := v.g.PreviewBusinessAuth(v.p, v.s, stage.ID)
	if e != nil {
		t.Fatal(e)
	}
	job, e := v.g.Execute(v.p, plan.ID, NewID())
	if e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	v.s = plan.After
	return plan
}
func TestWebDAVCredentialRotationPreservesButRecreationDoesNotClaim(t *testing.T) {
	v, initial := webdavGatewayFixture(t)
	code, body := webdavWire(t, v, "visitor", returnTLSSecret, "PUT", "/site/a", "retained original")
	if code != 201 {
		t.Fatal(code, body)
	}
	webdavApproveUsers(t, v, []BusinessAuthUserInput{{Username: "visitor", Password: newSyntheticSecret}, {Username: "other-visitor", Password: secondUsersSecret}})
	code, body = webdavWire(t, v, "visitor", newSyntheticSecret, "GET", "/site/a", "")
	if code != 200 || body != "retained original" {
		t.Fatal("rotation changed namespace", code, body)
	}
	code, body = webdavWire(t, v, "visitor", returnTLSSecret, "GET", "/site/a", "")
	if code != 401 {
		t.Fatal("old credential retained", code, body)
	}
	webdavApproveUsers(t, v, []BusinessAuthUserInput{{Username: "other-visitor", Password: secondUsersSecret}})
	webdavApproveUsers(t, v, []BusinessAuthUserInput{{Username: "visitor", Password: newSyntheticSecret}, {Username: "other-visitor", Password: secondUsersSecret}})
	code, body = webdavWire(t, v, "visitor", newSyntheticSecret, "GET", "/site/a", "")
	if code < 400 {
		t.Fatal("same username reclaimed retired namespace", code, body)
	}
	guard := v.g.state.WebDAVResources[initial.ResourceID]
	if !guard.Subjects[0].Retired || guard.Subjects[0].SubjectID != initial.Subjects[0].SubjectID {
		t.Fatal("missing durable retirement", guard)
	}
	disk, e := load(v.g.path)
	if e != nil || !disk.WebDAVResources[initial.ResourceID].Subjects[0].Retired {
		t.Fatal("retirement not durable", e)
	}
}
func TestWebDAVFinalPublicationLinearizesWithRealCredentialReplacement(t *testing.T) {
	v, initial := webdavGatewayFixture(t)
	g := v.g
	// Acquire a real verified business Access, not a management principal or fake.
	r, _ := http.NewRequest("GET", "https://"+v.s.HTTPHost+"/site/a", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	r.TLS = &tls.ConnectionState{}
	r.SetBasicAuth("visitor", returnTLSSecret)
	g.mu.Lock()
	f := g.forwards[v.s.Name]
	g.mu.Unlock()
	access, e := g.webdavAuthority(f, v.s)(r)
	if e != nil {
		t.Fatal(e)
	}
	defer access.Close()
	tx, e := g.webdavResources[initial.ResourceID].Begin(t.Context(), access.SubjectID(), true)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	file, e := tx.FileSystem().OpenFile(t.Context(), "/linearized", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	file.Write([]byte("linearized data"))
	file.Close()
	if e = tx.Prepare(); e != nil {
		t.Fatal(e)
	}
	stage, e := g.StageBusinessAuthUsers(t.Context(), v.p, v.s.Name, []BusinessAuthUserInput{{Username: "visitor", Password: newSyntheticSecret}, {Username: "other-visitor", Password: secondUsersSecret}})
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewBusinessAuth(v.p, v.s, stage.ID)
	if e != nil {
		t.Fatal(e)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	commitDone := make(chan error, 1)
	go func() {
		commitDone <- access.AdmitMutation(func() error { close(entered); <-release; return tx.Commit() })
	}()
	<-entered
	replaceStarted := make(chan struct{})
	replaceDone := make(chan error, 1)
	go func() {
		close(replaceStarted)
		job, e := g.Execute(v.p, plan.ID, NewID())
		if e == nil && job.Status != "succeeded" {
			e = fmt.Errorf("replacement %s", job.Status)
		}
		replaceDone <- e
	}()
	<-replaceStarted
	// This mutex is held by actual final admission, not a separate test lock.
	if g.mu.TryLock() {
		g.mu.Unlock()
		t.Fatal("publication did not own revocation mutex")
	}
	close(release)
	if e = <-commitDone; e != nil {
		t.Fatal(e)
	}
	tx.Rollback()
	if e = <-replaceDone; e != nil {
		t.Fatal(e)
	}
	called := false
	if e = access.AdmitMutation(func() error { called = true; return nil }); e == nil || called {
		t.Fatal("retired business generation admitted final publication")
	}
	code, body := webdavWire(t, v, "visitor", newSyntheticSecret, "GET", "/site/linearized", "")
	if code != 200 || body != "linearized data" {
		t.Fatal("pre-revocation commit missing", code, body)
	}
}

func TestWebDAVCannotStartUnmanagedForward(t *testing.T) {
	f, e := newForward(Spec{Kind: "webdav", Name: "unmanaged-dav", Listen: freeAddress(t)}, make(chan struct{}, 1))
	if e == nil {
		f.close()
		t.Fatal("unmanaged WebDAV listener was created")
	}
}

func TestWebDAVResourceCustodyFenceAppearsInRuntime(t *testing.T) {
	v, plan := webdavGatewayFixture(t)
	parent, e := v.g.webdavParent()
	if e != nil {
		t.Fatal(e)
	}
	defer parent.Close()
	name, _ := webdavservice.PrivateDirectoryName(plan.ResourceID)
	if e = parent.Chmod(name, 0755); e != nil {
		t.Fatal(e)
	}
	defer parent.Chmod(name, 0700)
	code, body := webdavWire(t, v, "visitor", returnTLSSecret, "GET", "/site/a", "")
	if code < 400 {
		t.Fatal("unsafe custody served", code, body)
	}
	state, e := v.g.Snapshot(v.p)
	if e != nil {
		t.Fatal(e)
	}
	if state.Runtime[v.s.Name] != "failed" {
		t.Fatal("fenced resource still reported available", state.Runtime[v.s.Name])
	}
}
