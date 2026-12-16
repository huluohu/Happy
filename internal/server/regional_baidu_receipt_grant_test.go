package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
)

type baiduReceiptGrantFixture struct {
	regionalRouteFixture
	scope    cloudstorage.BrowserStatus
	compared int
	atReturn func()
	atStatus func()
}

func (f *baiduReceiptGrantFixture) Status(string) cloudstorage.BrowserStatus {
	if f.atStatus != nil {
		run := f.atStatus
		f.atStatus = nil
		run()
	}
	return f.scope
}

func (f *baiduReceiptGrantFixture) VerifyBaiduFiles(_ context.Context, _, grant string, files []cloudstorage.BaiduFileDigest, live func() bool, pinned func(string, string) bool) ([]string, error) {
	if !live() || grant != f.scope.BaiduGrantID || len(files) != 1 || pinned == nil ||
		!pinned(f.scope.Folder, strings.Repeat("1", 64)) || pinned(f.scope.Folder, strings.Repeat("2", 64)) {
		return nil, cloudstorage.ErrBaiduRecoveryGrant
	}
	f.compared++
	if f.atReturn != nil {
		f.atReturn()
	}
	return []string{"equal"}, nil
}

func enrollBaiduOwnedAppLibrary(t *testing.T, app, user, password string) {
	t.Helper()
	// TempDir itself follows the process umask. The owner input needs
	// a private parent outside the state that will be archived.
	private := filepath.Join(t.TempDir(), "owner-input")
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(private, "owner-input.json")
	raw, err := json.Marshal(map[string]string{"username": user, "password": password})
	if err != nil || os.WriteFile(input, raw, 0600) != nil {
		t.Fatal("prepare app library owner input")
	}
	local, err := core.OpenLocalIdentity(app, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	if err := local.EnrollOwnedFolders(t.Context(), input, func(plan core.LocalFolderEnrollmentPlan) bool {
		return plan.Operation == "files.folders.enroll" && plan.MediaRoot == "" && plan.MediaProfile == ""
	}); err != nil {
		t.Fatalf("app library enrollment: %v", err)
	}
}

func privateBaiduReceiptServer(t *testing.T) *Server {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.json")
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"fixture","license":"CC0","entries":["synthetic prohibited phrase"]}`))
	if err != nil {
		t.Fatal(err)
	}
	init, err := core.OpenLocalIdentity(path, policy)
	if err != nil {
		t.Fatal(err)
	}
	review, err := init.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "fixture-owner", DisplayName: "Owned test reader"}, "synthetic enrolled server fixture")
	if err == nil {
		_, err = init.Execute(review.ID, true)
	}
	init.Close()
	if err != nil {
		t.Fatal(err)
	}
	enrollBaiduOwnedAppLibrary(t, path, "fixture-owner", "synthetic enrolled server fixture")
	g, err := core.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	return New(g, "unused owned bootstrap", "127.0.0.1:16666", nil)
}

func TestBaiduPairReceiptRejectsGrantRetiredAfterVerification(t *testing.T) {
	testBaiduScheduledReceiptRetirement(t, baiduPairSchedule, "verify-pair-receipt")
}

func TestBaiduUploadReceiptRejectsGrantRetiredAfterVerification(t *testing.T) {
	testBaiduScheduledReceiptRetirement(t, baiduUploadSchedule, "verify-upload-receipt")
}

func testBaiduScheduledReceiptRetirement(t *testing.T, schedule, action string) {
	t.Helper()
	const folder = "/approved"
	original, replacement := strings.Repeat("a", 43), strings.Repeat("b", 43)
	rev := strings.Repeat("c", 48)
	proof := cloudstorage.BaiduFileDigest{Name: "owned.txt", Size: 17, SHA256: strings.Repeat("2", 64)}
	for _, mode := range []string{"unchanged", "disconnected", "replacement same directory", "changed directory", "job replaced during status", "logout during status"} {
		t.Run(mode, func(t *testing.T) {
			s := privateBaiduReceiptServer(t)
			intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
			login := request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"synthetic enrolled server fixture"}`, intent)
			if login.Code != 200 {
				t.Fatal("owner login refused", login.Code)
			}
			owner := login.Result().Cookies()[0]
			principal := s.sessions[owner.Value].principal
			stamp := s.sessionStamp(principal)
			s.requireTLS = true
			s.origin = "https://127.0.0.1:16666"
			f := &baiduReceiptGrantFixture{scope: cloudstorage.BrowserStatus{
				Available: true, Connected: true, Directory: true, Folder: folder, BaiduGrantID: original,
			}}
			s.regionalStorage = map[string]regionalStorageProvider{"baidu": f}
			done := make(chan struct{})
			close(done)
			account, err := cloudstorage.NewBaiduPairReceiptAccount(rev, strings.Repeat("1", 64))
			if err != nil {
				t.Fatal(err)
			}
			s.storageSchedule = &storageScheduleJob{provider: schedule, owner: principal, done: done,
				baiduGrantFingerprint: sha256.Sum256([]byte(original)), baiduPairReceiptRevision: rev,
				baiduPairReceiptAccount: account,
				status: storageScheduleStatus{
					State: "check-remote", Target: folder, baiduPairProof: proof,
					PairRows: []storageSchedulePairRow{{Name: proof.Name, Direction: "upload", State: "unknown"}},
				},
			}
			if err := s.gateway.WithEnrolledFolderMedia(t.Context(), principal, func(_ *fb.FolderMedia, a fb.Access) error {
				_, library, err := s.gateway.BaiduScheduleScope(a)
				s.storageSchedule.baiduReceiptLibrary = library
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if schedule == baiduUploadSchedule {
				s.storageSchedule.status.PairRows = nil
				s.storageSchedule.status.CheckUploadName = proof.Name
			}
			if mode == "unchanged" {
				f.scope.BaiduScheduleUpload = true
				// Poll while a normal folder view holds the exact same library.
				// A busy read must not turn one receipt into two scope changes.
				poll := func() *httptest.ResponseRecorder {
					route := "pair-schedule"
					if schedule == baiduUploadSchedule {
						route = "upload-schedule"
					}
					r := httptest.NewRequest("GET", s.origin+"/api/cloud-storage/baidu/"+route+"/status", nil)
					r.AddCookie(owner)
					r.Header.Set("X-Happy-Session", stamp)
					r.Header.Set("Origin", s.origin)
					w := httptest.NewRecorder()
					s.ServeHTTP(w, r)
					return w
				}
				before := poll()
				if before.Code != 200 || !strings.Contains(before.Body.String(), rev) {
					t.Fatalf("missing initial comparison: %d %s", before.Code, before.Body)
				}
				var busy *httptest.ResponseRecorder
				if err := s.gateway.WithEnrolledFolderMedia(t.Context(), principal, func(_ *fb.FolderMedia, _ fb.Access) error {
					busy = poll()
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				after := poll()
				if after.Code != 200 || before.Body.String() != after.Body.String() {
					t.Fatal("the same live receipt changed across a folder read")
				}
				if busy.Code != http.StatusConflict || !strings.Contains(busy.Body.String(), "cloud_storage_busy") ||
					strings.Contains(busy.Body.String(), proof.Name) || strings.Contains(busy.Body.String(), rev) {
					t.Fatalf("a busy poll fabricated a changed receipt: %d %s", busy.Code, busy.Body)
				}
			}
			f.atReturn = func() {
				switch mode {
				case "disconnected":
					f.scope.Connected = false
					f.scope.BaiduGrantID = ""
				case "replacement same directory":
					f.scope.BaiduGrantID = replacement
				case "changed directory":
					f.scope.Folder = "/other"
				case "job replaced during status":
					f.atStatus = func() {
						s.storageScheduleMu.Lock()
						defer s.storageScheduleMu.Unlock()
						next := *s.storageSchedule
						next.baiduPairReceiptRevision = strings.Repeat("d", 48)
						s.storageSchedule = &next
					}
				case "logout during status":
					f.atStatus = func() {
						s.mu.Lock()
						defer s.mu.Unlock()
						delete(s.sessions, owner.Value)
					}
				}
			}
			wire, err := json.Marshal(map[string]any{"name": proof.Name, "sha256": proof.SHA256, "size": proof.Size, "grant": original, "receiptRevision": rev})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest("POST", s.origin+"/api/cloud-storage/baidu/"+action, strings.NewReader(string(wire)))
			req.AddCookie(owner)
			req.Header.Set("X-Happy-Session", stamp)
			req.Header.Set("Origin", s.origin)
			req.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			s.ServeHTTP(response, req)
			if f.compared != 1 || f.downloads != 0 || f.disconnects != 0 {
				t.Fatalf("expected one read-only verification, no mutation or retry: count=%d status=%d body=%s", f.compared, response.Code, response.Body.String())
			}
			if mode == "unchanged" {
				if response.Code != 200 || !strings.Contains(response.Body.String(), `"result":"equal"`) {
					t.Fatal("fresh exact receipt lost its result", response.Code, response.Body.String())
				}
			} else if mode == "logout during status" {
				if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), "cloud_storage_owner_required") ||
					strings.Contains(response.Body.String(), `"result"`) {
					t.Fatal("retired owner received the comparison", response.Code, response.Body.String())
				}
			} else if response.Code != http.StatusPreconditionFailed ||
				!strings.Contains(response.Body.String(), "baidu_recovery_grant_unverified") ||
				strings.Contains(response.Body.String(), `"result"`) {
				t.Fatal("retired owner consent leaked completed comparison", response.Code, response.Body.String())
			}
		})
	}
}

// A manual upload whose create reply was lost uses verify-file, not the scheduled
// receipt route. The read must stay on the grant present at admission, even
// when the caller selected a legacy single digest without a grant.
type baiduDirectGrantFixture struct {
	baiduReceiptGrantFixture
	observed string
}

func (f *baiduDirectGrantFixture) VerifyBaiduFiles(_ context.Context, _, grant string, files []cloudstorage.BaiduFileDigest, live func() bool, _ func(string, string) bool) ([]string, error) {
	f.observed = grant
	if !live() || grant != "" && grant != f.scope.BaiduGrantID {
		return nil, cloudstorage.ErrBaiduRecoveryGrant
	}
	f.compared++
	results := make([]string, len(files))
	for i := range results {
		results[i] = "equal"
	}
	f.atReturn()
	return results, nil
}

func TestBaiduDirectReceiptRequiresOriginalGrantAtReturn(t *testing.T) {
	s := privateBaiduReceiptServer(t)
	intent := request(s, "GET", "/api/auth/mode", "", nil).Result().Cookies()[0]
	login := request(s, "POST", "/api/login", `{"username":"fixture-owner","password":"synthetic enrolled server fixture"}`, intent)
	if login.Code != 200 {
		t.Fatal("owner login refused", login.Code)
	}
	owner := login.Result().Cookies()[0]
	stamp := s.sessionStamp(s.sessions[owner.Value].principal)
	s.requireTLS = true
	s.origin = "https://127.0.0.1:16666"
	original, replacement := strings.Repeat("a", 43), strings.Repeat("b", 43)
	first := cloudstorage.BaiduFileDigest{Name: "one.txt", Size: 17, SHA256: strings.Repeat("2", 64)}
	second := cloudstorage.BaiduFileDigest{Name: "two.txt", Size: 19, SHA256: strings.Repeat("3", 64)}
	for _, tc := range []struct {
		name, route string
		body        any
		want        string
	}{
		{"upload receipt", "verify-file", baiduVerifyFileInput{first.Name, first.SHA256, first.Size, original}, `"result":"equal"`},
		{"legacy", "verify-file", first, `"result":"equal"`},
		{"batch", "verify-files", map[string]any{"files": []cloudstorage.BaiduFileDigest{first, second}, "grant": original}, `"results":["equal","equal"]`},
	} {
		modes := []string{"unchanged", "disconnected", "same path new consent", "changed path"}
		if tc.route == "verify-files" {
			modes = append(modes, "before admission", "missing grant", "empty grant", "short grant", "null grant")
		}
		for _, mode := range modes {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				f := &baiduDirectGrantFixture{}
				f.scope = cloudstorage.BrowserStatus{Available: true, Connected: true, Directory: true, Folder: "/approved", BaiduGrantID: original}
				s.regionalStorage = map[string]regionalStorageProvider{"baidu": f}
				f.atReturn = func() {
					switch mode {
					case "disconnected":
						f.scope.Connected = false
					case "same path new consent":
						f.scope.BaiduGrantID = replacement
					case "changed path":
						f.scope.Folder = "/other"
					}
				}
				body := tc.body
				rejectBeforeRead := true
				switch mode {
				case "before admission":
					f.scope.BaiduGrantID = replacement
				case "missing grant":
					body = map[string]any{"files": []cloudstorage.BaiduFileDigest{first, second}}
				case "empty grant", "short grant", "null grant":
					bad := map[string]any{"empty grant": "", "short grant": original[:42], "null grant": nil}
					body = map[string]any{"files": []cloudstorage.BaiduFileDigest{first, second}, "grant": bad[mode]}
				default:
					rejectBeforeRead = false
				}
				wire, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest("POST", s.origin+"/api/cloud-storage/baidu/"+tc.route, strings.NewReader(string(wire)))
				req.AddCookie(owner)
				req.Header.Set("X-Happy-Session", stamp)
				req.Header.Set("Origin", s.origin)
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				s.ServeHTTP(rec, req)
				if rejectBeforeRead {
					expected, code := http.StatusPreconditionFailed, "baidu_recovery_grant_unverified"
					if mode == "null grant" {
						expected, code = http.StatusBadRequest, "invalid_input"
					}
					if rec.Code != expected || !strings.Contains(rec.Body.String(), code) ||
						f.observed != "" || f.compared != 0 || f.disconnects != 0 || f.downloads != 0 || strings.Contains(rec.Body.String(), "equal") {
						t.Fatal("unbound batch reached a directory or returned a verdict", rec.Code, f.compared)
					}
					return
				}
				if f.compared != 1 || f.observed != original || f.disconnects != 0 || f.downloads != 0 {
					t.Fatalf("comparison not bound exactly once to admission grant: count=%d status=%d", f.compared, rec.Code)
				}
				if mode == "unchanged" {
					if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.want) {
						t.Fatal("current owner lost verified result", rec.Code, rec.Body.String())
					}
				} else if rec.Code != http.StatusPreconditionFailed || !strings.Contains(rec.Body.String(), "baidu_recovery_grant_unverified") ||
					strings.Contains(rec.Body.String(), "equal") || strings.Contains(rec.Body.String(), `"result`) {
					t.Fatal("retired grant published comparison", rec.Code, rec.Body.String())
				}
			})
		}
	}
}
