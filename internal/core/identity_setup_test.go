package core

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"happy.local/happy/internal/identity"
)

const setupPassword = "violet lantern river stone"

// openSetupTest is a fresh instance in setup mode, using the shipped policy.
func openSetupTest(t *testing.T) (*Gateway, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	policy, e := identity.BuiltinPolicy()
	if e != nil {
		t.Fatal(e)
	}
	g, e := OpenWithOptions(path, OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	return g, path
}

func TestInitializeIdentityCreatesOwnerAndClosesSetup(t *testing.T) {
	g, path := openSetupTest(t)
	if g.AuthenticationMode() != "setup" {
		t.Fatal("a fresh instance is not in setup mode")
	}
	owner, e := g.InitializeIdentity(SetupDraft{Username: "alice", DisplayName: "Alice"}, setupPassword)
	if e != nil {
		t.Fatal(e)
	}
	if owner.Username != "alice" || owner.DisplayName != "Alice" || owner.Role != "owner" || owner.Scoped || owner.ID == "" || owner.Revision != 1 || owner.AuthVersion != 1 {
		t.Fatalf("wrong first owner: %+v", owner)
	}
	if g.AuthenticationMode() != "local-account" {
		t.Fatal("setup did not close", g.AuthenticationMode())
	}
	if raw, e := os.ReadFile(path + ".identity-required"); e != nil || string(raw) != identityMarker {
		t.Fatal("identity marker missing", e)
	}
	g.mu.Lock()
	schema, jobs, audit := g.state.Schema, len(g.state.Jobs), len(g.state.Audit)
	g.mu.Unlock()
	if schema < 3 || jobs != 1 || audit != 1 {
		t.Fatalf("schema %d, jobs %d, audit %d", schema, jobs, audit)
	}
	p, e := g.AuthenticateIdentity("alice", setupPassword, "setup-session")
	if e != nil {
		t.Fatal(e)
	}
	view, e := g.Snapshot(p)
	if e != nil || len(view.Jobs) != 1 || view.Jobs[0].Operation != setupOperation || view.Jobs[0].Status != "succeeded" || len(view.Audit) != 1 {
		t.Fatalf("setup receipt missing from history: %v", e)
	}
}

func TestInitializeIdentityRejectsBadInputAndKeepsSetupOpen(t *testing.T) {
	g, path := openSetupTest(t)
	for _, tc := range []struct {
		name           string
		draft          SetupDraft
		password, want string
	}{
		{"upper-case username", SetupDraft{Username: "Alice"}, setupPassword, "identity_invalid"},
		{"short username", SetupDraft{Username: "ab"}, setupPassword, "identity_invalid"},
		{"username with space", SetupDraft{Username: "al ice"}, setupPassword, "identity_invalid"},
		{"long display name", SetupDraft{Username: "alice", DisplayName: strings.Repeat("a", 81)}, setupPassword, "identity_invalid"},
		{"short password", SetupDraft{Username: "alice"}, "short", "password_invalid"},
		{"weak password", SetupDraft{Username: "alice"}, "passwordpassword", "password_blocked"},
		{"password contains username", SetupDraft{Username: "alice"}, "alice amber lantern stone", "password_blocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, e := g.InitializeIdentity(tc.draft, tc.password)
			code(t, e, tc.want)
		})
	}
	if g.AuthenticationMode() != "setup" {
		t.Fatal("a refused attempt closed setup")
	}
	if _, e := os.Lstat(path + ".identity-required"); !os.IsNotExist(e) {
		t.Fatal("a refused attempt left an identity marker")
	}
	g.mu.Lock()
	jobs := len(g.state.Jobs)
	g.mu.Unlock()
	if jobs != 0 {
		t.Fatal("a refused attempt was recorded as done", jobs)
	}
	if _, e := g.InitializeIdentity(SetupDraft{Username: "alice"}, setupPassword); e != nil {
		t.Fatal("setup did not stay open after refusals", e)
	}
}

func TestInitializeIdentityDefaultsDisplayNameToUsername(t *testing.T) {
	g, _ := openSetupTest(t)
	owner, e := g.InitializeIdentity(SetupDraft{Username: "alice", DisplayName: "  "}, setupPassword)
	if e != nil || owner.DisplayName != "alice" {
		t.Fatal("blank display name was not replaced by the username", owner.DisplayName, e)
	}
}

func TestInitializeIdentityRefusesSecondCall(t *testing.T) {
	g, _ := openSetupTest(t)
	if _, e := g.InitializeIdentity(SetupDraft{Username: "alice"}, setupPassword); e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	before := clone(g.state)
	g.mu.Unlock()
	_, e := g.InitializeIdentity(SetupDraft{Username: "bob"}, setupPassword)
	code(t, e, "identity_initialized")
	g.mu.Lock()
	after := clone(g.state)
	g.mu.Unlock()
	if before.Version != after.Version || len(after.Jobs) != 1 || len(after.Identity.Accounts()) != 1 {
		t.Fatal("a second setup changed the identity or history")
	}
	if _, e = g.AuthenticateIdentity("bob", setupPassword, "bob-session"); e == nil {
		t.Fatal("a second owner was created")
	}
}

func TestInitializeIdentityAdmitsOnlyOneConcurrentCaller(t *testing.T) {
	g, _ := openSetupTest(t)
	results := make(chan error, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, e := g.InitializeIdentity(SetupDraft{Username: "alice"}, setupPassword)
			results <- e
		}()
	}
	wg.Wait()
	close(results)
	succeeded := 0
	for e := range results {
		if e == nil {
			succeeded++
			continue
		}
		if e.Error() != "identity_initialized" && e.Error() != "password_busy" {
			t.Fatal("unexpected refusal", e)
		}
	}
	if succeeded != 1 {
		t.Fatal("concurrent setups admitted", succeeded)
	}
	g.mu.Lock()
	accounts := len(g.state.Identity.Accounts())
	g.mu.Unlock()
	if accounts != 1 {
		t.Fatal("concurrent setups created several owners", accounts)
	}
}

func TestInitializeIdentityRefusesWhenBlockedOrClosed(t *testing.T) {
	g, _ := openSetupTest(t)
	g.mu.Lock()
	g.state.WriteBlocked = true
	g.mu.Unlock()
	_, e := g.InitializeIdentity(SetupDraft{Username: "alice"}, setupPassword)
	code(t, e, "recovery_required")
	g.mu.Lock()
	g.state.WriteBlocked = false
	g.mu.Unlock()
	g.Close()
	_, e = g.InitializeIdentity(SetupDraft{Username: "alice"}, setupPassword)
	code(t, e, "closed")
}

func TestInitializeIdentityNeedsAPolicy(t *testing.T) {
	g := openTest(t)
	_, e := g.InitializeIdentity(SetupDraft{Username: "alice"}, setupPassword)
	code(t, e, "password_policy_unavailable")
	if g.AuthenticationMode() != "setup" {
		t.Fatal("setup closed without a policy")
	}
}

func TestInitializeIdentitySurvivesReopen(t *testing.T) {
	g, path := openSetupTest(t)
	if _, e := g.InitializeIdentity(SetupDraft{Username: "alice", DisplayName: "Alice"}, setupPassword); e != nil {
		t.Fatal(e)
	}
	g.Close()
	policy, e := identity.BuiltinPolicy()
	if e != nil {
		t.Fatal(e)
	}
	reopened, e := OpenWithOptions(path, OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal("enrolled state did not reopen", e)
	}
	defer reopened.Close()
	if reopened.AuthenticationMode() != "local-account" {
		t.Fatal("setup reopened", reopened.AuthenticationMode())
	}
	p, e := reopened.AuthenticateIdentity("alice", setupPassword, "reopened-session")
	if e != nil || p.Role != "owner" {
		t.Fatal("the setup password did not survive the reopen", e)
	}
	if _, e = reopened.AuthenticateIdentity("alice", "wrong synthetic password", "other-session"); e == nil || e.Error() != "unauthorized" {
		t.Fatal("a wrong password signed in", e)
	}
	_, e = reopened.InitializeIdentity(SetupDraft{Username: "bob"}, setupPassword)
	code(t, e, "identity_initialized")
}

func TestInitializeIdentityTreatsAnAbsentMediaRootAsNothingMounted(t *testing.T) {
	g, path := openSetupTest(t)
	g.setupMediaRoot = filepath.Join(filepath.Dir(path), "absent")
	owner, e := g.InitializeIdentity(SetupDraft{Username: "alice"}, setupPassword)
	if e != nil || owner.ID == "" {
		t.Fatal("an absent user-files directory changed setup", owner.ID, e)
	}
	if _, e := os.Lstat(filepath.Join(filepath.Dir(path), ownedFolderRegistrationName)); !os.IsNotExist(e) {
		t.Fatal("setup registered a library without a mounted directory")
	}
}

// The directory is there but is not a separate mount: the owner is created
// and the failure is reported beside the account, never instead of it.
func TestInitializeIdentityReportsAMediaRootThatIsNotAMount(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	path, media := filepath.Join(root, "state.json"), filepath.Join(root, "files")
	if e := os.Mkdir(media, 0700); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.BuiltinPolicy()
	if e != nil {
		t.Fatal(e)
	}
	g, e := OpenWithOptions(path, OpenOptions{PasswordPolicy: policy, SetupMediaRoot: media})
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	owner, e := g.InitializeIdentity(SetupDraft{Username: "alice"}, setupPassword)
	if owner.ID == "" {
		t.Fatal("a unusable user-files directory prevented the first owner", e)
	}
	code(t, e, "folders_media_mount_unavailable")
	if g.AuthenticationMode() != "local-account" {
		t.Fatal("setup stayed open", g.AuthenticationMode())
	}
	if p, e := g.AuthenticateIdentity("alice", setupPassword, "session"); e != nil || p.Role != "owner" {
		t.Fatal("the owner created beside the failure cannot sign in", e)
	}
	for _, name := range []string{ownedFolderRegistrationName, ownedFolderRootName} {
		if _, e := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(e) {
			t.Fatal("a refused enrollment published", name)
		}
	}
	names, e := os.ReadDir(media)
	if e != nil || len(names) != 0 {
		t.Fatal("a refused enrollment touched the user-files directory", e)
	}
}
