//go:build linux || darwin

package server

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
)

type baiduColdHTTPTransport func(*http.Request) (*http.Response, error)

func (f baiduColdHTTPTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// This runs the management and native callback endpoints on real owned
// loopback sockets; the configured provider transport is entirely synthetic.
func TestBaiduOwnedColdHTTPRequiresFreshDirectoryGrant(t *testing.T) {
	t.Run("explicit provider disconnect", func(t *testing.T) { testBaiduOwnedColdHTTPFreshGrant(t, true, nil) })
	t.Run("native shutdown with active consent", func(t *testing.T) { testBaiduOwnedColdHTTPFreshGrant(t, false, nil) })
}

// The original app-local library is copied with its application snapshot.
// Its successful recovery is NOT an independent-media result.
func TestBaiduOwnedColdHTTPAppLibraryPair(t *testing.T) {
	testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{appLocal: true})
}

func TestBaiduOwnedColdHTTPAppLibraryLostCreate(t *testing.T) {
	testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{appLocal: true, loseCreateReply: true})
}

func TestBaiduOwnedColdHTTPUnsavedPairReceiptAccount(t *testing.T) {
	testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{appLocal: true, loseCreateReply: true, unsavedPair: true})
}

const baiduColdRoundInterval = 350 * time.Millisecond

func TestBaiduOwnedColdHTTPPairLostCreateAcrossIntervals(t *testing.T) {
	testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{
		appLocal: true, loseCreateReply: true, unsavedPair: true,
		createBarrier: &baiduCreateBarrier{stored: make(chan struct{}), release: make(chan struct{})},
	})
}

type baiduCreateBarrier struct {
	stored, release chan struct{}
}

func TestBaiduOwnedColdHTTPCompareGrant(t *testing.T) {
	testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{appLocal: true, compareOnly: true})
}

func TestBaiduOwnedColdHTTPTimedOutbound(t *testing.T) {
	for _, mode := range []string{"changed", "lost"} {
		t.Run(mode, func(t *testing.T) {
			testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{appLocal: true, unsavedPair: true, loseCreateReply: true, outbound: mode})
		})
	}
}

// Exercise the real enrolled application library, presenting different
// admission evidence as a negative control. No physical mount is implied.
func testBaiduColdUploadMediaProof(t *testing.T, s *Server, p *baiduOwnedPairProvider) {
	t.Helper()
	s.storageScheduleMu.Lock()
	j := s.storageSchedule
	s.storageScheduleMu.Unlock()
	if j == nil || j.provider != baiduUploadSchedule {
		t.Fatal("missing original upload job")
	}
	select {
	case <-j.done:
	default:
		t.Fatal("proof exposed before drain")
	}
	before := p.operations.Load()
	ctx := t.Context()
	ordinary := baiduPairPlacement{observed: true}
	other := baiduPairPlacement{observed: true, scope: core.MountedFolderMediaReviewScope{MountID: 42, Inode: 17}}
	g := s.gateway
	if _, data, err := g.SnapshotBaiduScheduledUploadSource(ctx, j.owner, j.target.Parent, other.observe); !errors.Is(err, errBaiduPairMedia) || len(data) != 0 {
		t.Fatal("replacement source returned data under the previous placement")
	}
	checks := 0
	proof, data, err := g.SnapshotBaiduScheduledUploadSource(ctx, j.owner, j.target.Parent, func(scope core.MountedFolderMediaReviewScope, err error) error {
		checks++
		return ordinary.observe(scope, err)
	})
	for _, f := range data {
		defer clear(f.Data)
	}
	if err != nil || checks != 2 || len(data) != 1 || data[0].Name != baiduOwnedPairOutName || string(data[0].Data) != baiduOwnedPairOut {
		t.Fatal("unchanged ordinary library did not pass both scope checks", err, checks)
	}
	verify := func(check func(core.MountedFolderMediaReviewScope, error) error) error {
		return g.VerifyBaiduScheduledUploadSource(ctx, j.owner, proof, check)
	}
	if verify(ordinary.observe) != nil || !errors.Is(verify(other.observe), errBaiduPairMedia) || verify(nil) == nil {
		t.Fatal("same filename and content did not require the original placement at transfer")
	}
	readOnly := &fb.Error{Code: "files_storage_read_only"}
	if err := verify(func(scope core.MountedFolderMediaReviewScope, _ error) error {
		return ordinary.observe(scope, readOnly)
	}); err != readOnly {
		t.Fatal("read-only admission was ignored")
	}
	if p.operations.Load() != before || j.status.State != "check-remote" || j.status.Copied != 0 || j.status.CheckUploadName != baiduOwnedPairOutName || j.baiduPairMedia.observed {
		t.Fatal("local evidence recheck modified or resumed the uncertain job")
	}
}

type baiduColdLibrary struct {
	compareOnly     bool
	outbound        string
	createBarrier   *baiduCreateBarrier
	unsavedPair     bool
	appLocal        bool
	mount           string
	loseCreateReply bool
}

func TestBaiduOwnedColdHTTPMountedPair(t *testing.T) {
	if os.Getenv("HAPPY_TEST_BAIDU_NATIVE_MOUNT_APPROVED") != "1" {
		t.Skip("requires a separately approved, empty, real owned writable media mount")
	}
	path := os.Getenv("HAPPY_TEST_BAIDU_NATIVE_MOUNT")
	if !filepath.IsAbs(path) {
		t.Fatal("explicit absolute mount path required")
	}
	testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{mount: path})
}

func testBaiduOwnedColdHTTPFreshGrant(t *testing.T, disconnect bool, library *baiduColdLibrary) {
	t.Helper()
	const user, password = "fixture-owner", "synthetic enrolled server fixture"
	const appID, appSecret = "ownedBaidu", "synthetic-ext-private-baidu-app-key"
	const base, folder, payload = "/api/cloud-storage/baidu/", "/approved", "owned exact UTF-8 文件\n"
	var exchanges, lists, metas, bodies, denied atomic.Int32
	var pairProvider *baiduOwnedPairProvider
	if library != nil {
		if library.appLocal == (library.mount != "") {
			t.Fatal("choose exactly one library fixture")
		}
		pairProvider = newBaiduOwnedPairProvider(folder, "明细.txt", payload)
		pairProvider.loseCreateReply = library.loseCreateReply
		pairProvider.unsavedPair = library.unsavedPair
		pairProvider.outbound = library.outbound
		pairProvider.compareOnly = library.compareOnly
		pairProvider.createBarrier = library.createBarrier
	}
	var renamed, renameAfterBody atomic.Bool
	var callbacks atomic.Value
	token := func(generation int32) string { return fmt.Sprintf("fixture-token-%d", generation) }
	transport := baiduColdHTTPTransport(func(r *http.Request) (*http.Response, error) {
		q, endpoint := r.URL.Query(), r.URL.Host+r.URL.Path
		refuse := func() (*http.Response, error) {
			denied.Add(1)
			return nil, cloudstorage.ErrScope
		}
		if pairProvider != nil && endpoint != "pan.baidu.com/xpan/oauth/get" {
			// Count every attempted operation, including denied and metadata-only reads.
			pairProvider.operations.Add(1)
			if q.Get("access_token") != token(exchanges.Load()) {
				pairProvider.staleToken.Add(1)
				return refuse()
			}
			if response, handled := pairProvider.handle(r, exchanges.Load()); handled {
				if pairProvider.loseCreateReply && q.Get("method") == "create" {
					// The provider has stored the original bytes. Only its reply is lost.
					_ = response.Body.Close()
					// handle has released its mutex; an accidental second
					// round would be able to reach this transport.
					if b := pairProvider.createBarrier; b != nil {
						close(b.stored)
						select {
						case <-b.release:
						case <-r.Context().Done():
							return nil, r.Context().Err()
						case <-time.After(5 * time.Second):
							return nil, context.DeadlineExceeded
						}
					}
					return nil, io.ErrUnexpectedEOF
				}
				return response, nil
			}
			return refuse()
		}
		if r.Method != http.MethodGet {
			return refuse()
		}
		response := ""
		switch endpoint {
		case "pan.baidu.com/xpan/oauth/get":
			callback, _ := callbacks.Load().(string)
			if q.Get("client_id") != appID || q.Get("client_secret") != appSecret || q.Get("redirect_uri") != callback || q.Get("code") != "owned-code" || len(q.Get("state")) != 43 {
				return refuse()
			}
			generation := exchanges.Add(1)
			response = fmt.Sprintf(`{"errno":0,"data":{"access_token":%q,"scope":"basic,netdisk","authorized_paths":[%q],"expires_in":3600,"redirect_uri":%q}}`, token(generation), folder, callback+"?state="+url.QueryEscape(q.Get("state")))
		case "pan.baidu.com/rest/2.0/xpan/file":
			if q.Get("method") != "list" || q.Get("dir") != folder || q.Get("access_token") != token(exchanges.Load()) {
				return refuse()
			}
			lists.Add(1)
			name := "明细.txt"
			if renamed.Load() {
				name = "替代.txt"
			}
			response = fmt.Sprintf(`{"errno":0,"list":[{"fs_id":42,"path":%q,"server_filename":%q,"isdir":0,"size":%d}]}`, folder+"/"+name, name, len(payload))
		case "pan.baidu.com/rest/2.0/xpan/multimedia":
			if q.Get("method") != "filemetas" || q.Get("fsids") != "[42]" || q.Get("access_token") != token(exchanges.Load()) {
				return refuse()
			}
			metas.Add(1)
			response = fmt.Sprintf(`{"errno":0,"list":[{"fs_id":42,"path":"/approved/明细.txt","filename":"明细.txt","isdir":0,"size":%d,"md5":"%x","dlink":"https://d.pcs.baidu.com/file/owned"}]}`, len(payload), md5.Sum([]byte(payload)))
		case "d.pcs.baidu.com/file/owned":
			if q.Get("access_token") != token(exchanges.Load()) {
				return refuse()
			}
			bodies.Add(1)
			if renameAfterBody.CompareAndSwap(true, false) {
				renamed.Store(true)
			}
			response = payload
		default:
			return refuse()
		}
		return &http.Response{StatusCode: 200, ContentLength: int64(len(response)), Body: io.NopCloser(strings.NewReader(response))}, nil
	})
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(dir, 0700) != nil {
		t.Fatal("make private owned app root", err)
	}
	originalState := filepath.Join(dir, "state.json")
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"fixture","license":"CC0","entries":["synthetic prohibited value"]}`))
	if err != nil {
		t.Fatal(err)
	}
	initialize, err := core.OpenLocalIdentity(originalState, policy)
	if err != nil {
		t.Fatal(err)
	}
	review, err := initialize.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: user, DisplayName: "Fixture owner"}, password)
	if err == nil {
		_, err = initialize.Execute(review.ID, true)
	}
	initialize.Close()
	if err != nil {
		t.Fatal(err)
	}

	if pairProvider != nil {
		if library.appLocal {
			enrollBaiduOwnedAppLibrary(t, originalState, user, password)
		} else {
			enrollBaiduOwnedMountedMedia(t, originalState, library.mount, user, password)
		}
	}

	// Keep the actual upload journal outside both application snapshots and
	// outside any separately enrolled user-files mount.
	journalParent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal("resolve private journal parent", err)
	}
	journal := filepath.Join(journalParent, "native-upload-journal")
	if err := os.Mkdir(journal, 0700); err != nil {
		t.Fatal(err)
	}
	journalIdentity := strings.Repeat("a", 64)
	marker := filepath.Join(journal, "baidu-journal.identity")
	if err := os.WriteFile(marker, []byte(journalIdentity+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fingerprint, err := cloudstorage.BaiduUploadJournalFingerprint(journal)
	if err != nil {
		t.Fatal(err)
	}
	private, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(private, 0700) != nil {
		t.Fatal("could not provision the separate private profile role")
	}
	secretPath := filepath.Join(private, "client-secret")
	if err := os.WriteFile(secretPath, []byte(appSecret+"\n"), 0600); err != nil {
		t.Fatal("could not provision private synthetic app credentials")
	}
	checkPrivateFile := func(path string, expected []byte) {
		t.Helper()
		info, statErr := os.Lstat(path)
		b, readErr := os.ReadFile(path)
		if statErr != nil || readErr != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || sha256.Sum256(b) != sha256.Sum256(expected) {
			t.Fatal("external private app material was changed or its permissions weakened")
		}
	}
	start := func(path string) (*deviceHTTPSClient, *core.Gateway, *httptest.Server, string, net.Listener) {
		t.Helper()
		gateway, err := core.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(gateway.Close)
		h := httptest.NewUnstartedServer(nil)
		t.Cleanup(h.Close)
		origin := "https://" + h.Listener.Addr().String()
		port, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		callback := "http://" + port.Addr().String() + "/baidu/callback"
		t.Cleanup(func() { _ = port.Close() })
		callbacks.Store(callback)
		g, err := NewWithOrigin(gateway, "owned-unused-bootstrap", origin, nil)
		if err != nil {
			t.Fatal(err)
		}
		// The real callback listens on an OS-picked owned port, so each
		// process has an immutable profile pointing at the same secret.
		profilePath := filepath.Join(private, fmt.Sprintf("native-%d.json", exchanges.Load()))
		raw, err := json.Marshal(map[string]any{
			"version": 1, "clientId": appID, "clientSecretFile": secretPath,
			"folder": folder, "callback": callback, "uploadJournalDirectory": journal,
			"uploadJournalIdentity": journalIdentity, "uploadJournalFingerprint": fingerprint,
		})
		if err != nil || os.WriteFile(profilePath, raw, 0600) != nil {
			t.Fatal("could not provision private native startup profile")
		}
		t.Cleanup(func() { checkPrivateFile(profilePath, raw) })
		profile, err := core.LoadBaiduNativeProfile(profilePath, filepath.Dir(path))
		if err != nil || profile.ClientID != appID || profile.Secret != appSecret {
			t.Fatal("external app credentials were not admitted")
		}
		if err = g.ConfigureRegionalBaiduUpload(profile.ClientID, profile.Secret, profile.Folder, profile.Callback, profile.UploadJournal, profile.JournalIdentity, profile.JournalFingerprint, transport); err != nil {
			t.Fatal(err)
		}
		if pairProvider != nil {
			g.storageScheduleInterval = baiduColdRoundInterval
		}
		h.Config.Handler = g
		h.StartTLS()
		client := h.Client()
		client.Jar, _ = cookiejar.New(nil)
		client.Timeout = 3 * time.Second
		return &deviceHTTPSClient{client: client, origin: origin}, gateway, h, callback, port
	}
	login := func(c *deviceHTTPSClient) {
		t.Helper()
		if w := c.call(t, "/api/auth/mode", nil); w.status != 200 {
			t.Fatal("login intent", w.status)
		}
		if w := c.call(t, "/api/login", map[string]string{"username": user, "password": password}); w.status != 200 {
			t.Fatal("owner login", w.status)
		}
		c.refresh(t)
	}
	var retiredDisconnect string
	authorizeFixture := func(c *deviceHTTPSClient, callback, retiredReview string) string {
		t.Helper()
		w := c.call(t, base+"begin", struct{}{})
		var begin cloudstorage.BrowserStart
		if w.status != 200 || json.Unmarshal(w.body, &begin) != nil || begin.Folder != folder {
			t.Fatal("exact directory authorization did not start", w.status)
		}
		u, err := url.Parse(begin.URL)
		if err != nil || u.Host != "pan.baidu.com" || u.Query().Get("redirect_uri") != callback || len(u.Query().Get("state")) != 43 {
			t.Fatal("unexpected owned authorization link")
		}
		cbh := &http.Client{Transport: &http.Transport{}, Timeout: time.Second}
		defer cbh.CloseIdleConnections()
		res, err := cbh.Get(callback + "?" + url.Values{"state": {u.Query().Get("state")}, "code": {"owned-code"}}.Encode())
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatal("owned native callback failed", res.StatusCode)
		}
		status := c.call(t, base+"status", nil)
		var review cloudstorage.BrowserStatus
		if status.status != 200 || json.Unmarshal(status.body, &review) != nil || review.BaiduReviewID == "" {
			t.Fatal("native callback did not queue consent review", status.status)
		}
		if review.BaiduDisconnectRevision != "" {
			t.Fatal("unconnected review acquired a disconnect revision")
		}
		if retiredDisconnect != "" {
			w = c.call(t, base+"disconnect", map[string]string{"revision": retiredDisconnect})
			if w.status != 409 || !strings.Contains(string(w.body), "baidu_disconnect_review_required") {
				t.Fatal("old disconnect affected a new pending confirmation", w.status)
			}
		}
		if retiredReview != "" {
			if review.BaiduReviewID == retiredReview {
				t.Fatal("cold authorization reused the retired review")
			}
			before := [4]int32{exchanges.Load(), lists.Load(), bodies.Load(), denied.Load()}
			w = c.call(t, base+"directory/finish", map[string]string{"review": retiredReview})
			if w.status != 409 || !strings.Contains(string(w.body), "cloud_storage_operation_refused") ||
				before != ([4]int32{exchanges.Load(), lists.Load(), bodies.Load(), denied.Load()}) {
				t.Fatal("retired review reached provider after a distinct fresh callback", w.status)
			}
			w = c.call(t, base+"status", nil)
			var retained cloudstorage.BrowserStatus
			if w.status != 200 || json.Unmarshal(w.body, &retained) != nil ||
				retained.Connected || retained.BaiduReviewID != review.BaiduReviewID {
				t.Fatal("retired confirmation changed the pending fresh review", w.status)
			}
		}
		w = c.call(t, base+"directory/finish", map[string]string{"review": review.BaiduReviewID})
		if w.status != 200 {
			t.Fatal("fresh owner consent was not accepted", w.status)
		}
		if pairProvider != nil {
			// Consent is not an instruction to browse. Preserve the ordinary
			// read controls below only in the standalone download fixture.
			return review.BaiduReviewID
		}
		w = c.call(t, base+"list", nil)
		var catalog cloudstorage.Catalog
		if w.status != 200 || json.Unmarshal(w.body, &catalog) != nil || len(catalog.Entries) != 1 || catalog.Entries[0].Name != "明细.txt" {
			t.Fatal("exact approved folder roster missing", w.status)
		}
		w = c.call(t, base+"download", map[string]any{"id": catalog.Entries[0].ID, "selected": catalog.Entries[0]})
		if w.status != 200 || w.tls == 0 || sha256.Sum256(w.body) != sha256.Sum256([]byte(payload)) {
			t.Fatal("TLS exact approved byte read failed", w.status)
		}
		return review.BaiduReviewID
	}
	original, gateway, server, callback, held := start(originalState)
	login(original)
	// The fixed port is occupied by an owned reservation. Begin must refuse
	// without exchanging a token or claiming the configured endpoint.
	if w := original.call(t, base+"begin", struct{}{}); w.status != 409 || exchanges.Load() != 0 || denied.Load() != 0 {
		t.Fatal("occupied native callback did not fail closed", w.status)
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	retiredReview := authorizeFixture(original, callback, "")
	var pair baiduOwnedHTTPPair
	if pairProvider != nil {
		if pairProvider.operations.Load() != 0 || denied.Load() != 0 {
			t.Fatal("initial consent touched provider data")
		}
		pair = saveOriginalBaiduHTTPPair(t, original, pairProvider, library.mount)
	}
	oldAuth := original.cookie(t)
	oldStamp := original.stamp
	if oldAuth == "" {
		t.Fatal("missing original authorized owner cookie")
	}
	grantOf := func(c *deviceHTTPSClient) string {
		t.Helper()
		var status cloudstorage.BrowserStatus
		if w := c.call(t, base+"status", nil); w.status != 200 || json.Unmarshal(w.body, &status) != nil || !status.Connected || len(status.BaiduGrantID) != 43 {
			t.Fatal("missing exact live owned directory consent", w.status)
		}
		return status.BaiduGrantID
	}
	revisionOf := func(c *deviceHTTPSClient) string {
		t.Helper()
		var status cloudstorage.BrowserStatus
		if w := c.call(t, base+"status", nil); w.status != 200 || json.Unmarshal(w.body, &status) != nil || !status.Connected || len(status.BaiduDisconnectRevision) != 64 {
			t.Fatal("missing live disconnect revision", w.status)
		}
		return status.BaiduDisconnectRevision
	}
	originalGrant := grantOf(original)
	retiredDisconnect = revisionOf(original)
	if disconnect {
		if w := original.call(t, base+"disconnect", map[string]string{"revision": retiredDisconnect}); w.status != 200 {
			t.Fatal("could not disconnect original provider", w.status)
		}
	}
	// A native shutdown stops the listener and drains current schedules;
	// it does not require a preceding user-level cloud Disconnect.
	app := server.Config.Handler.(*Server)
	server.Close()
	drain, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	drainErr := app.DrainStorageSchedules(drain)
	cancel()
	if drainErr != nil {
		t.Fatal("original native service did not drain before app snapshot", drainErr)
	}
	gateway.Close()
	originalBytes, err := os.ReadFile(originalState)
	if err != nil {
		t.Fatal(err)
	}
	coldPath := stageOwnedColdCopy(t, originalState)
	originalInfo, e1 := os.Stat(originalState)
	coldInfo, e2 := os.Stat(coldPath)
	coldBytes, e3 := os.ReadFile(coldPath)
	if e1 != nil || e2 != nil || e3 != nil || os.SameFile(originalInfo, coldInfo) || sha256.Sum256(coldBytes) != sha256.Sum256(originalBytes) {
		t.Fatal("cold gateway state is not an exact independent file")
	}
	for _, unexpected := range []string{appSecret, secretPath, token(1), originalGrant, retiredReview, retiredDisconnect, oldAuth} {
		if unexpected == "" || strings.Contains(string(coldBytes), unexpected) {
			t.Fatal("persistent application JSON contains private Baidu or owner material")
		}
	}
	checkPrivateFile(secretPath, []byte(appSecret+"\n"))
	cold, _, coldServer, callback, held := start(coldPath)
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	cold.stamp = oldStamp
	if w := cold.callWithHeaders(t, base+"status", nil, map[string]string{"Cookie": core.ManagementCookieName + "=" + oldAuth}); w.status != 401 {
		t.Fatal("old owner session reached cold gateway", w.status)
	}
	cold.stamp = ""
	login(cold)
	before := [3]int32{exchanges.Load(), lists.Load(), bodies.Load()}
	var coldStatus cloudstorage.BrowserStatus
	if w := cold.call(t, base+"status", nil); w.status != 200 || json.Unmarshal(w.body, &coldStatus) != nil || coldStatus.Connected || coldStatus.BaiduReviewID != "" || coldStatus.BaiduGrantID != "" || coldStatus.BaiduDisconnectRevision != "" {
		t.Fatal("copied gateway revived old provider consent", w.status)
	}
	if w := cold.call(t, base+"download", map[string]string{"id": "42"}); w.status == 200 {
		t.Fatal("cold gateway exposed bytes without fresh consent")
	}
	if before != ([3]int32{exchanges.Load(), lists.Load(), bodies.Load()}) {
		t.Fatal("cold gateway contacted provider before fresh consent")
	}
	if pairProvider != nil {
		testBaiduColdPairFinish(t, cold, pairProvider, pair, library.mount, originalGrant, func(retired string) string {
			return authorizeFixture(cold, callback, retired)
		}, func() string { return grantOf(cold) }, func() string { return revisionOf(cold) }, retiredReview, func() int32 { return exchanges.Load() }, func() int32 { return denied.Load() })
		if pairProvider.outbound == "lost" {
			testBaiduColdUploadMediaProof(t, coldServer.Config.Handler.(*Server), pairProvider)
		}
		checkPrivateFile(secretPath, []byte(appSecret+"\n"))
		last, err := os.ReadFile(originalState)
		if err != nil || sha256.Sum256(last) != sha256.Sum256(originalBytes) {
			t.Fatal("pair replay changed original app-state snapshot")
		}
		return
	}
	authorizeFixture(cold, callback, retiredReview)
	currentDisconnect := revisionOf(cold)
	if currentDisconnect == retiredDisconnect {
		t.Fatal("cold restart restored a disconnect selector")
	}
	for _, revision := range []string{"", retiredDisconnect, retiredReview} {
		w := cold.call(t, base+"disconnect", map[string]string{"revision": revision})
		if w.status != 409 || !strings.Contains(string(w.body), "baidu_disconnect_review_required") || revisionOf(cold) != currentDisconnect {
			t.Fatal("an old disconnect affected the cold owner's new connection", w.status)
		}
	}
	if grantOf(cold) == originalGrant {
		t.Fatal("cold replacement reused the original application grant")
	}

	// The provider still uses the same numeric ID. Check both stale selection
	// before fetching bytes and a row that changes after bytes were read.
	var selectedCatalog cloudstorage.Catalog
	if w := cold.call(t, base+"list", nil); w.status != 200 ||
		json.Unmarshal(w.body, &selectedCatalog) != nil || len(selectedCatalog.Entries) != 1 {
		t.Fatal("missing selected cold row", w.status)
	}
	selected := selectedCatalog.Entries[0]
	selectedWire, err := json.Marshal(map[string]any{"id": selected.ID, "selected": selected})
	if err != nil {
		t.Fatal(err)
	}
	downloadSelected := func() (int, http.Header, []byte) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, cold.origin+base+"download", strings.NewReader(string(selectedWire)))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", cold.origin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Happy-Session", cold.stamp)
		response, err := cold.client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 4096))
		if err != nil || response.TLS == nil {
			t.Fatal("selected response was not a complete real TLS read", err)
		}
		return response.StatusCode, response.Header.Clone(), body
	}

	for _, late := range []bool{false, true} {
		startMeta, startBodies := metas.Load(), bodies.Load()
		var wantMeta, wantBodies int32
		if late {
			renameAfterBody.Store(true)
			// The selected read independently checks per-ID metadata before and
			// after the body, then checks the reviewed directory roster again.
			wantMeta, wantBodies = 2, 1
		} else {
			renamed.Store(true)
		}
		status, headers, body := downloadSelected()
		var refusal map[string]string
		if status != http.StatusConflict || headers.Get("Content-Disposition") != "" ||
			headers.Get("X-Happy-SHA256") != "" || strings.Contains(string(body), payload) ||
			json.Unmarshal(body, &refusal) != nil || refusal["code"] != "cloud_storage_operation_refused" ||
			metas.Load() != startMeta+wantMeta || bodies.Load() != startBodies+wantBodies ||
			renameAfterBody.Load() {
			t.Fatalf("selection drift escaped the exact attachment gate: late=%t status=%d", late, status)
		}
		renamed.Store(false)
	}
	status, headers, attachment := downloadSelected()
	wantSHA := fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
	if status != http.StatusOK || headers.Get("X-Happy-SHA256") != wantSHA ||
		!strings.HasPrefix(headers.Get("Content-Disposition"), "attachment;") || string(attachment) != payload {
		t.Fatal("the same fresh grant and restored exact selection did not produce the expected attachment", status)
	}
	// The actual writable native profile and exact live directory consent are
	// present. No user-files mount/registration was supplied. Explicit Start
	// must fail before launching any schedule or doing even a provider read.
	countsBeforeStart := [4]int32{exchanges.Load(), lists.Load(), bodies.Load(), denied.Load()}
	// A cold login may approve the same folder under a different grant. An
	// old one-way review must not silently arm a job on that replacement.
	reviewSchedule := func(domain, grant string) string {
		lease := sha256.Sum256([]byte(grant))
		return fmt.Sprintf("%x", sha256.Sum256(append([]byte(domain), lease[:]...)))
	}
	const importDomain = "happy:baidu:scheduled-import:v1\x00"
	freshGrant := grantOf(cold)
	inbound := map[string]any{"sourceFolder": folder, "destination": cloudBatchTarget{
		Parent: "root", Revision: 1, Version: 1, Generation: 1}, "confirm": true}
	for _, reviewed := range []string{"", reviewSchedule(importDomain, originalGrant),
		reviewSchedule("happy:baidu:saved-pair-start:v1\x00", freshGrant)} {
		if reviewed != "" {
			inbound["reviewedGrant"] = reviewed
		}
		if response := cold.call(t, base+"schedule/start", inbound); response.status != http.StatusConflict ||
			!strings.Contains(string(response.body), "baidu_import_review_changed") {
			t.Fatal("missing, stale or cross-purpose inbound review reached local media", response.status)
		}
	}
	inbound["reviewedGrant"] = reviewSchedule(importDomain, freshGrant)
	if response := cold.call(t, base+"schedule/start", inbound); response.status != http.StatusServiceUnavailable ||
		!strings.Contains(string(response.body), "files_storage_unavailable") {
		t.Fatal("fresh inbound review did not enforce current local storage", response.status)
	}
	var inboundStatus storageScheduleStatus
	if response := cold.call(t, base+"schedule/status", nil); response.status != http.StatusOK ||
		json.Unmarshal(response.body, &inboundStatus) != nil || inboundStatus.Active || inboundStatus.State != "idle" ||
		countsBeforeStart != ([4]int32{exchanges.Load(), lists.Load(), bodies.Load(), denied.Load()}) {
		t.Fatal("refused inbound review started a job or contacted the provider", response.status)
	}

	const pairDomain = "happy:baidu:scheduled-pair:v1\x00"
	const uploadDomain = "happy:baidu:scheduled-upload:v1\x00"
	for _, tc := range []struct{ route, domain, other string }{
		{"pair-schedule", pairDomain, uploadDomain},
		{"upload-schedule", uploadDomain, pairDomain},
	} {
		payloadStart := map[string]any{"remoteFolder": folder, "localSource": cloudBatchTarget{
			Parent: "root", Revision: 1, Version: 1, Generation: 1}, "confirm": true}
		for _, reviewed := range []string{"", reviewSchedule(tc.domain, originalGrant),
			reviewSchedule(tc.other, freshGrant), reviewSchedule(importDomain, freshGrant),
			reviewSchedule("happy:baidu:saved-pair-start:v1\x00", freshGrant)} {
			if reviewed != "" {
				payloadStart["reviewedGrant"] = reviewed
			}
			if response := cold.call(t, base+tc.route+"/start", payloadStart); response.status != http.StatusConflict ||
				!strings.Contains(string(response.body), "baidu_schedule_review_changed") {
				t.Fatal(tc.route, "missing, stale or cross-purpose direct review reached local media", response.status)
			}
		}
		payloadStart["reviewedGrant"] = reviewSchedule(tc.domain, freshGrant)
		if response := cold.call(t, base+tc.route+"/start", payloadStart); response.status != http.StatusServiceUnavailable ||
			!strings.Contains(string(response.body), "files_storage_unavailable") {
			t.Fatal(tc.route, "fresh direct review did not enforce current local storage", response.status)
		}
		var schedule storageScheduleStatus
		if response := cold.call(t, base+tc.route+"/status", nil); response.status != http.StatusOK ||
			json.Unmarshal(response.body, &schedule) != nil || schedule.State != "idle" || schedule.Active ||
			countsBeforeStart != ([4]int32{exchanges.Load(), lists.Load(), bodies.Load(), denied.Load()}) {
			t.Fatal(tc.route, "invalid admission started a job or touched the owned provider", response.status)
		}
	}
	checkBaiduSavedPairLocalPreflight(t, cold, base, folder, func() [4]int32 {
		return [4]int32{exchanges.Load(), lists.Load(), bodies.Load(), denied.Load()}
	})
	journalFiles, err := os.ReadDir(journal)
	if err != nil || len(journalFiles) != 1 || journalFiles[0].Name() != filepath.Base(marker) {
		t.Fatal("missing media started a provider reservation", err)
	}
	if w := cold.call(t, base+"disconnect", map[string]string{"revision": currentDisconnect}); w.status != 200 {
		t.Fatal("could not disconnect owned cold provider", w.status)
	}
	if exchanges.Load() != 2 || bodies.Load() != 4 || denied.Load() != 0 {
		t.Fatal("provider exchanges/body reads were repeated or escaped the owned fixture")
	}
	checkPrivateFile(secretPath, []byte(appSecret+"\n"))
	last, err := os.ReadFile(originalState)
	if err != nil || sha256.Sum256(last) != sha256.Sum256(originalBytes) {
		t.Fatal("cold gateway altered original app records")
	}
}
