package core

import (
	"context"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func fileLiveGateway(t *testing.T) (*Gateway, Principal, *filebrowser.Store) {
	t.Helper()
	g, p := fileInitializationGateway(t)
	fileInitRun(t, g, p)
	s, e := g.currentFileBrowser()
	if e != nil {
		t.Fatal(e)
	}
	return g, p, s
}
func fileGrant(t *testing.T, g *Gateway, p Principal) filebrowser.Access {
	t.Helper()
	a, e := g.AcquireFileAccess(p)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(a.Close)
	return a
}
func fileCancelled(t *testing.T, a filebrowser.Access) {
	t.Helper()
	select {
	case <-a.Context().Done():
	default:
		t.Fatal("authority was not synchronously cancelled")
	}
	if a.Check() == nil {
		t.Fatal("cancelled authority checked live")
	}
	calls := 0
	if a.AdmitMutation(func() error { calls++; return nil }) == nil || calls != 0 {
		t.Fatal("cancelled authority admitted callback")
	}
}

func TestFileAuthorityIsolation(t *testing.T) {
	g, p, s := fileLiveGateway(t)
	a := fileGrant(t, g, p)
	current, e := g.state.Identity.Resolve(p.Actor, p.AuthVersion)
	if e != nil || a.OwnerID() != current.ID || a.IdentityEpoch() != g.state.Identity.Epoch() || a.IdentityVersion() != g.state.Identity.Version() || a.SessionBinding() == "" || a.SessionBinding() == p.Session {
		t.Fatal("incorrect captured private claims", e)
	}
	deadline, ok := a.Context().Deadline()
	if !ok || !deadline.Equal(p.authority.expires) {
		t.Fatal("missing absolute session deadline")
	}
	if _, e = s.Reserve(a, "private.txt", 0); e != nil {
		t.Fatal(e)
	}
	for name, bad := range map[string]Principal{"bootstrap": {Actor: "bootstrap", Role: "owner"}, "forged-owner": p, "viewer": p, "scoped": p} {
		switch name {
		case "forged-owner":
			bad.Actor = strings.Repeat("f", 64)
		case "viewer":
			bad.Role = "viewer"
		case "scoped":
			bad.Scoped = true
		}
		if grant, err := g.AcquireFileAccess(bad); err == nil {
			grant.Close()
			t.Fatalf("%s acquired files", name)
		}
	}
	fresh, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", p.Session)
	if e != nil {
		t.Fatal(e)
	}
	b := fileGrant(t, g, fresh)
	if b.SessionBinding() == a.SessionBinding() {
		t.Fatal("fresh authority recycled binding")
	}
	snapshot, e := s.List(b)
	if e != nil || len(snapshot.Stages) != 0 {
		t.Fatal("new authority read another session stage", e)
	}
	calls := 0
	marker := errors.New("callback marker")
	if e = b.AdmitMutation(func() error { calls++; return marker }); !errors.Is(e, marker) || calls != 1 {
		t.Fatal("admission did not invoke exactly once", e, calls)
	}
}

func TestFileAuthorityOtherOwnerAndIdentityPublication(t *testing.T) {
	g, p, s := fileLiveGateway(t)
	a := fileGrant(t, g, p)
	if _, e := s.Reserve(a, "owner-private.txt", 0); e != nil {
		t.Fatal(e)
	}
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic other identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if e = g.applyIdentity(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "create", Account: identity.Account{Username: "other-owner", DisplayName: "Other owner", Role: "owner"}, Verifier: verifier}); e != nil {
		t.Fatal(e)
	}
	fileCancelled(t, a)
	other, e := g.AuthenticateIdentity("other-owner", "synthetic other identity fixture", "other-file-session")
	if e != nil {
		t.Fatal(e)
	}
	b := fileGrant(t, g, other)
	snap, e := s.List(b)
	if e != nil || len(snap.Items) != 0 || len(snap.Stages) != 0 || len(snap.Receipts) != 0 {
		t.Fatal("other owner saw private metadata", e)
	}
}

func TestFileTransferRevocation(t *testing.T) {
	for _, mode := range []string{"logout", "replacement", "fence", "close", "expiry", "fallback"} {
		t.Run(mode, func(t *testing.T) {
			g, p, _ := fileLiveGateway(t)
			if mode == "replacement" {
				if _, e := g.IssueManagementSession(p); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "expiry" {
				g.mu.Lock()
				p.authority.expires = time.Now().Add(120 * time.Millisecond)
				g.mu.Unlock()
			}
			a := fileGrant(t, g, p)
			switch mode {
			case "logout":
				g.RevokeAccountSession(p)
			case "replacement":
				fresh, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "replacement-file-session")
				if e != nil {
					t.Fatal(e)
				}
				if _, e = g.IssueManagementSession(fresh, p); e != nil {
					t.Fatal(e)
				}
			case "fence":
				g.mu.Lock()
				g.fence(clone(g.state))
				g.mu.Unlock()
			case "close":
				g.Close()
			case "expiry":
				g.mu.Lock()
				select {
				case <-a.Context().Done():
				case <-time.After(time.Second):
					g.mu.Unlock()
					t.Fatal("hard deadline waited for gateway lock")
				}
				g.mu.Unlock()
			case "fallback":
				g.mu.Lock()
				p.authority.retired = true
				g.mu.Unlock()
				select {
				case <-a.Context().Done():
				case <-time.After(time.Second):
					t.Fatal("fallback missed invalid authority")
				}
			}
			fileCancelled(t, a)
		})
	}
}

func TestFileAuthorityUninitializedAndMissingStore(t *testing.T) {
	g, p := fileInitializationGateway(t)
	a := fileGrant(t, g, p)
	if a.Check() != nil {
		t.Fatal("fresh uninitialized identity grant rejected")
	}
	if _, e := g.currentFileBrowser(); filebrowser.ErrorCode(e) != "files_conflict" {
		t.Fatal("uninitialized store", e)
	}
	if _, e := os.Lstat(fileInitRoot(g)); !os.IsNotExist(e) {
		t.Fatal("read created root", e)
	}
	fileInitRun(t, g, p)
	fileCancelled(t, a)
	if e := os.Rename(fileInitRoot(g), fileInitRoot(g)+"-retained"); e != nil {
		t.Fatal(e)
	}
	if _, e := g.currentFileBrowser(); filebrowser.ErrorCode(e) != "files_storage_unavailable" {
		t.Fatal("missing ready root accepted", e)
	}
	if _, e := os.Lstat(fileInitRoot(g)); !os.IsNotExist(e) {
		t.Fatal("missing root recreated", e)
	}
	recovery := fileGrant(t, g, p)
	if recovery.Check() != nil {
		t.Fatal("current() availability error was confused with identity refusal")
	}
	if _, e := g.currentFileBrowser(); filebrowser.ErrorCode(e) != "files_storage_unavailable" {
		t.Fatal("repeat unavailable read changed code", e)
	}
}

func TestFileSlowStreamsDoNotHoldIdentityLocks(t *testing.T) {
	g, p, s := fileLiveGateway(t)
	a := fileGrant(t, g, p)
	st, e := s.Reserve(a, "blocked.txt", 1)
	if e != nil {
		t.Fatal(e)
	}
	body := &fileAuthorityBody{entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() { _, e := s.Upload(context.Background(), a, st.ID, body); done <- e }()
	select {
	case <-body.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("upload not reading")
	}
	revoke := make(chan struct{})
	go func() { g.RevokeAccountSession(p); close(revoke) }()
	select {
	case <-revoke:
	case <-time.After(time.Second):
		body.Close()
		t.Fatal("payload retained gateway lock")
	}
	fileCancelled(t, a)
	body.Close()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("revoked upload succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upload did not stop")
	}
}

type fileAuthorityBody struct {
	entered, release chan struct{}
	once             sync.Once
	closeOnce        sync.Once
}

func (b *fileAuthorityBody) Read([]byte) (int, error) {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return 0, context.Canceled
}
func (b *fileAuthorityBody) Close() error {
	b.closeOnce.Do(func() { close(b.release) })
	return nil
}

func TestFileAuthorityModuleFenceRecovery(t *testing.T) {
	g, p, s := fileLiveGateway(t)
	a := fileGrant(t, g, p)
	stage, e := s.Reserve(a, "retained.txt", 0)
	if e != nil {
		t.Fatal(e)
	}
	stage, e = s.Upload(context.Background(), a, stage.ID, strings.NewReader(""))
	if e != nil {
		t.Fatal(e)
	}
	snap, e := s.List(a)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := s.Preview(a, filebrowser.Mutation{Operation: "publish", Version: snap.Version, StageID: stage.ID})
	if e != nil {
		t.Fatal(e)
	}
	receipt, e := s.Execute(a, plan.ID, "k-"+strings.Repeat("e", 32))
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(fileInitRoot(g)+"/synthetic-stray", nil, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Reserve(a, "fenced.txt", 0); filebrowser.ErrorCode(e) != "files_storage_uncertain" {
		t.Fatal(e)
	}
	fileCancelled(t, a)
	fresh := fileGrant(t, g, p)
	snap, e = s.List(fresh)
	if e != nil || !snap.Blocked || snap.Observation != "last_verified" || len(snap.Items) != 1 {
		t.Fatal("last verified recovery lost", e)
	}
	got, e := s.Receipt(fresh, plan.ID)
	if e != nil || got.ID != receipt.ID || got.Status != "committed" {
		t.Fatal("original receipt lost", e)
	}
	if fresh.Check() != nil {
		t.Fatal("fresh read-only recovery grant invalid")
	}
	if e = fresh.AdmitMutation(func() error { t.Fatal("recovery grant admitted a mutation callback"); return nil }); e == nil {
		t.Fatal("recovery grant was writable")
	}
	if _, e = s.Reserve(fresh, "no-write.txt", 0); e == nil {
		t.Fatal("fenced write accepted")
	}
	if !g.FileBrowserCapability(p).Blocked {
		t.Fatal("module fence hidden from capability")
	}
}

func TestFileAuthorityPointerBinding(t *testing.T) {
	g, p, s := fileLiveGateway(t)
	a := fileGrant(t, g, p)
	g.mu.Lock()
	g.fileBrowser = nil
	g.invalidateFileAccessLocked()
	g.mu.Unlock()
	defer s.Close()
	fileCancelled(t, a)
}

type fileAuthorityOpenStorage struct {
	filebrowser.Storage
	entered, release, closed chan struct{}
	once                     sync.Once
}

func (s *fileAuthorityOpenStorage) Load() (filebrowser.Image, error) {
	s.once.Do(func() { close(s.entered) })
	<-s.release
	return s.Storage.Load()
}
func (s *fileAuthorityOpenStorage) Close() error { e := s.Storage.Close(); close(s.closed); return e }

func TestFileSlowOpenAndCloseLifetime(t *testing.T) {
	g, p := fileInitializationGateway(t)
	fileInitRun(t, g, p)
	native, e := OpenPrivateFileStorage(fileInitRoot(g))
	if e != nil {
		t.Fatal(e)
	}
	storage := &fileAuthorityOpenStorage{Storage: native, entered: make(chan struct{}), release: make(chan struct{}), closed: make(chan struct{})}
	var release sync.Once
	releaseOpen := func() { release.Do(func() { close(storage.release) }) }
	t.Cleanup(releaseOpen)
	g.fileOpen = func(string) (filebrowser.Storage, error) { return storage, nil }
	a := fileGrant(t, g, p)
	opened := make(chan error, 1)
	go func() { _, e := g.currentFileBrowser(); opened <- e }()
	select {
	case <-storage.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("open did not reach owned barrier")
	}
	revoked := make(chan struct{})
	go func() { g.RevokeAccountSession(p); close(revoked) }()
	select {
	case <-revoked:
	case <-time.After(time.Second):
		releaseOpen()
		t.Fatal("open held identity lock")
	}
	fileCancelled(t, a)
	if _, e = g.currentFileBrowser(); filebrowser.ErrorCode(e) != "files_busy" {
		t.Fatal("concurrent open did not refuse", e)
	}
	fresh, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "close-open-session")
	if e != nil {
		t.Fatal(e)
	}
	closingGrant := fileGrant(t, g, fresh)
	closed := make(chan struct{})
	go func() { g.Close(); close(closed) }()
	select {
	case <-closingGrant.Context().Done():
	case <-time.After(time.Second):
		releaseOpen()
		t.Fatal("close admission held by storage open")
	}
	// Close has published cancellation, but the admitted opening worker still
	// owns the data-directory lifetime lock until the reached Load is released.
	select {
	case <-closed:
		t.Fatal("gateway closed with open in flight")
	default:
	}
	select {
	case <-storage.closed:
		t.Fatal("storage closed during active Load")
	default:
	}
	releaseOpen()
	select {
	case e = <-opened:
		if e == nil {
			t.Fatal("store published after close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("open did not exit")
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("close did not join opening worker")
	}
	select {
	case <-storage.closed:
	default:
		t.Fatal("orphan opened store left live")
	}
}

func TestFileAuthorityMainSaveKeepsExistingQueue(t *testing.T) {
	g, p, _ := fileLiveGateway(t)
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic queued save fixture")
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	p.authority.expires = time.Now().Add(300 * time.Millisecond)
	g.mu.Unlock()
	a := fileGrant(t, g, p)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	writer := g.writer
	g.writer = fileSaveFunc(func(next diskState) error { close(entered); <-release; return writer.Save(next) })
	saved := make(chan error, 1)
	version := g.state.Identity.Version()
	go func() {
		saved <- g.applyIdentity(p.Actor, version, identity.Change{Operation: "create", Account: identity.Account{Username: "queued-owner", DisplayName: "Queued owner", Role: "owner"}, Verifier: verifier})
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("real Save not reached")
	}
	revoked := make(chan struct{})
	go func() { g.RevokeAccountSession(p); close(revoked) }()
	select {
	case <-revoked:
		t.Fatal("revocation bypassed main Save serialization")
	case <-time.After(30 * time.Millisecond):
	}
	select {
	case <-a.Context().Done():
	case <-time.After(time.Second):
		unblock()
		t.Fatal("hard expiry waited for main Save")
	}
	checked := make(chan error, 1)
	go func() { checked <- a.Check() }()
	select {
	case e = <-checked:
		if e == nil {
			t.Fatal("expired grant checked live")
		}
	case <-time.After(time.Second):
		unblock()
		t.Fatal("already expired Check queued")
	}
	unblock()
	if e = <-saved; e != nil {
		t.Fatal(e)
	}
	select {
	case <-revoked:
	case <-time.After(time.Second):
		t.Fatal("revocation did not resume")
	}
	fileCancelled(t, a)
}

func TestFileAuthorityEnrolledViewerAndScopedOwner(t *testing.T) {
	g, p, _ := fileLiveGateway(t)
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic restricted fixture")
	if e != nil {
		t.Fatal(e)
	}
	for _, account := range []identity.Account{{Username: "files-viewer", DisplayName: "Viewer", Role: "viewer"}, {Username: "files-scoped", DisplayName: "Scoped owner", Role: "owner", Scoped: true, ServiceNames: []string{"fixture-service"}}} {
		if e = g.applyIdentity(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "create", Account: account, Verifier: verifier}); e != nil {
			t.Fatal(e)
		}
		restricted, e := g.AuthenticateIdentity(account.Username, "synthetic restricted fixture", "restricted-"+account.Username)
		if e != nil {
			t.Fatal(e)
		}
		if grant, e := g.AcquireFileAccess(restricted); filebrowser.ErrorCode(e) != "files_forbidden" {
			if grant != nil {
				grant.Close()
			}
			t.Fatal("restricted user acquired private metadata", e)
		}
		if g.FileBrowserCapability(restricted).Available {
			t.Fatal("restricted user advertised private files")
		}
		state, e := g.PublicState(restricted)
		if e != nil || state.FileBrowser.Available {
			t.Fatal("restricted snapshot advertised private files", e)
		}
	}
}

func TestFileAuthorityReopenBlockedReceipt(t *testing.T) {
	g, p := fileInitializationGateway(t)
	fileInitRun(t, g, p)
	var fault *fileIntentStopStorage
	g.fileOpen = func(path string) (filebrowser.Storage, error) {
		native, e := OpenPrivateFileStorage(path)
		if e != nil {
			return nil, e
		}
		fault = &fileIntentStopStorage{Storage: native, commits: 100}
		return fault, nil
	}
	s, e := g.currentFileBrowser()
	if e != nil {
		t.Fatal(e)
	}
	a := fileGrant(t, g, p)
	st, e := s.Reserve(a, "unresolved.txt", 0)
	if e != nil {
		t.Fatal(e)
	}
	st, e = s.Upload(context.Background(), a, st.ID, strings.NewReader(""))
	if e != nil {
		t.Fatal(e)
	}
	plan, e := s.Preview(a, filebrowser.Mutation{Operation: "publish", Version: 0, StageID: st.ID})
	if e != nil {
		t.Fatal(e)
	}
	fault.commits = 0
	if _, e = s.Execute(a, plan.ID, "k-"+strings.Repeat("d", 32)); filebrowser.ErrorCode(e) != "files_storage_uncertain" {
		t.Fatal(e)
	}
	fileCancelled(t, a)
	g.Close()
	reopened, e := Open(g.path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(reopened.Close)
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "reopened-recovery-session")
	if e != nil {
		t.Fatal(e)
	}
	capability := reopened.FileBrowserCapability(fresh)
	if !capability.Available || !capability.Initialized || !capability.Blocked {
		t.Fatal("startup concealed unresolved store", capability)
	}
	recovered := fileGrant(t, reopened, fresh)
	live, e := reopened.currentFileBrowser()
	if e != nil {
		t.Fatal(e)
	}
	receipt, e := live.Receipt(recovered, plan.ID)
	if e != nil || receipt.Status != "unknown" || receipt.PlanDigest != plan.Digest || receipt.PlanID != plan.ID {
		t.Fatal("reopen lost original unknown", e)
	}
	if _, e = live.Reserve(recovered, "do-not-write.txt", 0); e == nil {
		t.Fatal("reopen accepted mutation")
	}
}

func TestFileAuthoritySnapshotCapability(t *testing.T) {
	g, p := fileInitializationGateway(t)
	before, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	if !before.FileBrowser.Available || before.FileBrowser.Initialized || before.FileBrowser.Blocked || before.Schema >= 19 {
		t.Fatal("wrong pre-initialization capability", before.FileBrowser)
	}
	plan := fileInitPreview(t, g, p)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	g.fileCreate = func(path string) (filebrowser.Storage, error) {
		close(entered)
		<-release
		return CreatePrivateFileStorage(path)
	}
	initialized := make(chan error, 1)
	go func() { _, e := g.ExecuteFileBrowserInitialization(p, plan.ID, fileInitKey()); initialized <- e }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("initializer did not reach root barrier")
	}
	during, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	if !during.FileBrowser.Available || during.FileBrowser.Initialized || !during.FileBrowser.Blocked || during.Schema != 19 {
		t.Fatal("wrong initializing snapshot", during.FileBrowser, during.Schema)
	}
	unblock()
	for i := 0; i < 100; i++ {
		state, e := g.PublicState(p)
		if e != nil {
			t.Fatal(e)
		}
		if state.FileBrowser.Initialized && state.Schema != 19 {
			t.Fatal("mixed guard/capability snapshot")
		}
	}
	if e = <-initialized; e != nil {
		t.Fatal(e)
	}
	after, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	if !after.FileBrowser.Available || !after.FileBrowser.Initialized || after.FileBrowser.Blocked || after.Schema != 19 {
		t.Fatal("wrong ready snapshot", after.FileBrowser)
	}
	if before.FileBrowser.Initialized || !during.FileBrowser.Blocked {
		t.Fatal("old detached snapshot changed")
	}
	raw, e := json.Marshal(g.state)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(raw), `"fileBrowser"`) {
		t.Fatal("public capability entered disk grammar")
	}
	bootstrap := openTest(t)
	state, e := bootstrap.PublicState(Principal{Actor: "bootstrap", Session: "bootstrap", Role: "owner"})
	if e != nil {
		t.Fatal(e)
	}
	if state.FileBrowser.Available || state.FileBrowser.Initialized {
		t.Fatal("bootstrap advertised private access")
	}
}

func TestFileAuthorityGuardPublication(t *testing.T) {
	g, p := fileInitializationGateway(t)
	before := fileGrant(t, g, p)
	plan := fileInitPreview(t, g, p)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	g.fileCreate = func(path string) (filebrowser.Storage, error) {
		close(entered)
		<-release
		return CreatePrivateFileStorage(path)
	}
	done := make(chan error, 1)
	go func() { _, e := g.ExecuteFileBrowserInitialization(p, plan.ID, fileInitKey()); done <- e }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("root barrier")
	}
	fileCancelled(t, before)
	during := fileGrant(t, g, p)
	if during.Check() != nil {
		t.Fatal("initializing identity grant invalid")
	}
	if _, e := g.currentFileBrowser(); filebrowser.ErrorCode(e) != "files_conflict" {
		t.Fatal("initializing storage became usable", e)
	}
	unblock()
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	fileCancelled(t, during)
	fresh := fileGrant(t, g, p)
	if fresh.Check() != nil {
		t.Fatal("fresh ready grant invalid")
	}
}
