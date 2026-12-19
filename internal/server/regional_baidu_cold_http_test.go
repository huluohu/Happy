//go:build linux || darwin

package server

import (
	"bytes"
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
func TestBaiduOwnedColdHTTPOriginalPairHistory(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprintf("lost-provider-response=%t", lost), func(t *testing.T) {
			testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{appLocal: true, loseCreateReply: lost, history: true})
		})
	}
}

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
	for _, mode := range []string{"changed", "lost", "later-lost"} {
		t.Run(mode, func(t *testing.T) {
			testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{appLocal: true, unsavedPair: true, loseCreateReply: mode == "lost" || mode == "changed", outbound: mode})
		})
	}
}

func TestBaiduOwnedColdHTTPProviderPCSReceipt(t *testing.T) {
	t.Run("paired import and upload after fresh authorization", func(t *testing.T) {
		testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{appLocal: true, pcsWithoutErrno: true})
	})
	t.Run("timed upload verifies completed receipt after reopening", func(t *testing.T) {
		testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{appLocal: true, unsavedPair: true,
			standaloneHistory: true, timedAllKeptOriginal: "settled", pcsWithoutErrno: true})
	})
	t.Run("lost final receipt does not repeat the original upload after reopening", func(t *testing.T) {
		testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{appLocal: true, unsavedPair: true,
			standaloneHistory: true, loseCreateReply: true, pcsWithoutErrno: true})
	})
}

func TestBaiduOwnedColdHTTPTimedUploadOriginalAttempt(t *testing.T) {
	testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{appLocal: true, unsavedPair: true, loseCreateReply: true, standaloneHistory: true})
}

func TestBaiduOwnedColdHTTPTimedUploadAllKeptOriginal(t *testing.T) {
	for _, closure := range []string{"open", "malformed", "wrong-btd1", "unreadable", "settled"} {
		t.Run(closure, func(t *testing.T) {
			testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{
				appLocal: true, unsavedPair: true, loseCreateReply: closure != "settled",
				standaloneHistory: true, timedAllKeptOriginal: closure,
			})
		})
	}
}

func TestBaiduOwnedTimedUploadHistoryCloseFailureHTTPS(t *testing.T) {
	testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{appLocal: true, unsavedPair: true, standaloneHistory: true, timedCloseFault: true})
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
	ordinary := baiduPairPlacement{observed: true, library: j.baiduReceiptLibrary}
	other := baiduPairPlacement{observed: true, library: j.baiduReceiptLibrary, scope: core.MountedFolderMediaReviewScope{MountID: 42, Inode: 17}}
	g := s.gateway
	if _, data, err := g.SnapshotBaiduScheduledUploadSource(ctx, j.owner, j.target.Parent, other.observeBaidu); !errors.Is(err, errBaiduPairMedia) || len(data) != 0 {
		t.Fatal("replacement source returned data under the previous placement")
	}
	checks := 0
	proof, data, err := g.SnapshotBaiduScheduledUploadSource(ctx, j.owner, j.target.Parent, func(scope core.MountedFolderMediaReviewScope, library core.BaiduScheduleLibrary, err error) error {
		checks++
		return ordinary.observeBaidu(scope, library, err)
	})
	for _, f := range data {
		defer clear(f.Data)
	}
	if err != nil || checks != 2 || len(data) != 1 || data[0].Name != baiduOwnedPairOutName || string(data[0].Data) != baiduOwnedPairOut {
		t.Fatal("unchanged ordinary library did not pass both scope checks", err, checks)
	}
	verify := func(check func(core.MountedFolderMediaReviewScope, core.BaiduScheduleLibrary, error) error) error {
		return g.VerifyBaiduScheduledUploadSource(ctx, j.owner, proof, check)
	}
	if verify(ordinary.observeBaidu) != nil || !errors.Is(verify(other.observeBaidu), errBaiduPairMedia) || verify(nil) == nil {
		t.Fatal("same filename and content did not require the original placement at transfer")
	}
	readOnly := &fb.Error{Code: "files_storage_read_only"}
	if err := verify(func(scope core.MountedFolderMediaReviewScope, library core.BaiduScheduleLibrary, _ error) error {
		return ordinary.observeBaidu(scope, library, readOnly)
	}); err != readOnly {
		t.Fatal("read-only admission was ignored")
	}
	if p.operations.Load() != before || j.status.State != "check-remote" || j.status.Copied != 0 || j.status.CheckUploadName != baiduOwnedPairOutName || j.baiduPairMedia.observed {
		t.Fatal("local evidence recheck modified or resumed the uncertain job")
	}
}

func TestBaiduOwnedReviewedImportHTTP(t *testing.T) {
	testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{appLocal: true, reviewImport: true})
}

func TestBaiduOwnedReviewedImportListedDigestHTTP(t *testing.T) {
	testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{appLocal: true, reviewImport: true, listedDigest: true})
}

type baiduColdLibrary struct {
	libraryRoute         string
	reviewImport         bool
	listedDigest         bool
	compareOnly          bool
	outbound             string
	createBarrier        *baiduCreateBarrier
	unsavedPair          bool
	appLocal             bool
	mount                string
	loseCreateReply      bool
	history              bool
	standaloneHistory    bool
	timedCloseFault      bool
	timedAllKeptOriginal string
	pcsWithoutErrno      bool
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
		pairProvider.withListedDigest = library.listedDigest
		pairProvider.pcsWithoutErrno = library.pcsWithoutErrno
		pairProvider.coldComparison = library.history
		pairProvider.unsavedPair = library.unsavedPair
		pairProvider.standaloneTimedOriginal = library.standaloneHistory
		pairProvider.outbound = library.outbound
		pairProvider.compareOnly = library.compareOnly
		pairProvider.createBarrier = library.createBarrier
	}
	var renamed, renameAfterBody atomic.Bool
	var callbacks atomic.Value
	token := func(generation int32) string { return fmt.Sprintf("fixture-token-%d", generation) }
	var breakTimedClose func() error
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
				if q.Get("method") == "create" && breakTimedClose != nil {
					if err := breakTimedClose(); err != nil {
						response.Body.Close()
						return nil, err
					}
				}
				if q.Get("method") == "create" && (pairProvider.loseCreateReply || pairProvider.outbound == "later-lost" && r.PostForm.Get("path") == folder+"/"+baiduOwnedLaterOutName) {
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
			if library.libraryRoute != "" {
				enrollBaiduOwnedAppLibrary(t, originalState, user, password)
				moveBaiduAppLibrary(t, dir, "", "spare-")
			}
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
	if library != nil && library.timedCloseFault {
		breakTimedClose = func() error {
			record, e := filepath.Glob(filepath.Join(journal, "*.timed-attempt"))
			if e != nil || len(record) != 1 {
				return fmt.Errorf("closure fixture did not find original record: %v", e)
			}
			name := strings.TrimSuffix(record[0], ".timed-attempt") + ".timed-settled"
			if err := os.WriteFile(name, []byte("synthetic partial close"), 0600); err != nil {
				return err
			}
			return nil
		}
	}
	enrollment, err := cloudstorage.InitNewBaiduUploadJournal(journal)
	if err != nil || enrollment.Directory != journal {
		t.Fatal("could not initialize the fresh portable upload journal", err)
	}
	journalIdentity, fingerprint := enrollment.Identity, enrollment.Fingerprint
	marker := filepath.Join(journal, "baidu-journal.identity")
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
	var timedOriginal fb.Item
	if pairProvider != nil {
		if pairProvider.operations.Load() != 0 || denied.Load() != 0 {
			t.Fatal("initial consent touched provider data")
		}
		if library.libraryRoute != "" {
			for i := 0; i < 2; i++ {
				var st cloudstorage.BrowserStatus
				if r := original.call(t, base+"status", nil); r.status != 200 || json.Unmarshal(r.body, &st) != nil || st.BaiduDisconnectRevision == "" {
					t.Fatal("missing consent")
				}
				if r := original.call(t, base+"disconnect", map[string]string{"revision": st.BaiduDisconnectRevision}); r.status != 200 {
					t.Fatal("consent retirement", r.status)
				}
				retiredReview = authorizeFixture(original, callback, retiredReview)
			}
			testBaiduAppLibrarySwap(t, original, pairProvider, dir, library.libraryRoute)
			if exchanges.Load() != 3 || denied.Load() != 0 {
				t.Fatal("unexpected provider request")
			}
			return
		}
		if library.reviewImport {
			defer gateway.Close()
			defer server.Close()
			testBaiduOwnedReviewedImport(t, original, pairProvider, func() { retiredReview = authorizeFixture(original, callback, retiredReview) })
			if exchanges.Load() != 3 || denied.Load() != 0 || pairProvider.writes() != ([3]int32{}) {
				t.Fatal("unexpected transfer or authorization")
			}
			return
		}
		if library.standaloneHistory {
			timedOriginal = seedBaiduLocal(t, original, listBaiduOwnedPairFolder(t, original, "root", ""))
			if library.timedCloseFault {
				seedBaiduLocalFile(t, original, listBaiduOwnedPairFolder(t, original, "root", ""), "z-unattempted.txt", "owned later file")
			}
		} else {
			pair = saveOriginalBaiduHTTPPair(t, original, pairProvider, library.mount)
		}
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
	if library != nil && library.standaloneHistory {
		listing := listBaiduOwnedPairFolder(t, original, "root", "")
		body := map[string]any{"remoteFolder": folder, "localSource": baiduHTTPPairTarget(listing), "confirm": true,
			"reviewedGrant": baiduHTTPPairReview("happy:baidu:scheduled-upload:v1\x00", originalGrant)}
		reviewBaiduOwnedSchedule(t, original, "upload-schedule", body)
		if w := original.call(t, base+"upload-schedule/start", body); w.status != 200 {
			t.Fatal("original regular owner upload did not start", w.status)
		}
		for until := time.Now().Add(4 * time.Second); ; {
			var got storageScheduleStatus
			w := original.call(t, base+"upload-schedule/status", nil)
			if w.status != 200 || json.Unmarshal(w.body, &got) != nil {
				t.Fatal("original status", w.status)
			}
			if library.timedCloseFault && got.State == "upload-record-unverified" && !got.Active {
				if got.Copied != 1 || got.Uploaded != 1 || got.TotalUploaded != 1 || got.CheckUploadName != "" || got.CheckUploadReceiptRevision != "" {
					t.Fatalf("verified remote bytes and local failure were conflated: %+v", got)
				}
				break
			}
			if library.timedAllKeptOriginal == "settled" && got.Active && (got.State == "waiting" || got.State == "complete") && got.Rounds > 0 {
				if got.TotalUploaded != 1 || got.CheckUploadName != "" {
					t.Fatalf("the original settled control did not record a verified upload: %+v", got)
				}
				if w := original.call(t, base+"upload-schedule/stop", map[string]string{"job": got.StopJob}); w.status != 200 {
					t.Fatal("could not stop original settled control", w.status)
				}
				break
			}
			if !library.timedCloseFault && got.State == "check-remote" && !got.Active && got.CheckUploadName == timedOriginal.Name {
				break
			}
			if time.Now().After(until) {
				t.Fatalf("did not see original unknown receipt: %+v", got)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if pairProvider.writes() != ([3]int32{1, 1, 1}) {
			t.Fatal("original upload did not write exactly once")
		}
		if library.timedCloseFault {
			ops := pairProvider.operations.Load()
			time.Sleep(3 * baiduColdRoundInterval)
			if ops != pairProvider.operations.Load() {
				t.Fatal("failure retried or reached another file")
			}
			server.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			if err := server.Config.Handler.(*Server).DrainStorageSchedules(ctx); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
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
	coldPath := originalState
	if library == nil || !library.standaloneHistory {
		coldPath = stageOwnedColdCopy(t, originalState)
	}
	originalInfo, e1 := os.Stat(originalState)
	coldInfo, e2 := os.Stat(coldPath)
	coldBytes, e3 := os.ReadFile(coldPath)
	if e1 != nil || e2 != nil || e3 != nil || os.SameFile(originalInfo, coldInfo) != (library != nil && library.standaloneHistory) ||
		sha256.Sum256(coldBytes) != sha256.Sum256(originalBytes) {
		t.Fatal("cold gateway storage identity or contents differ from fixture intent")
	}
	for _, unexpected := range []string{appSecret, secretPath, token(1), originalGrant, retiredReview, retiredDisconnect, oldAuth} {
		if unexpected == "" || strings.Contains(string(coldBytes), unexpected) {
			t.Fatal("persistent application JSON contains private Baidu or owner material")
		}
	}
	checkPrivateFile(secretPath, []byte(appSecret+"\n"))
	cold, coldGateway, coldServer, callback, held := start(coldPath)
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
	if library != nil && library.standaloneHistory {
		const route = "verify-timed-upload-original"
		list := func(id string) fb.FolderListing { return listBaiduOwnedPairFolder(t, cold, id, "") }
		selection := func(folder fb.FolderListing, item fb.Item, grant string) map[string]any {
			return map[string]any{"grant": grant, "folder": folder.Current, "item": item,
				"localObservation": baiduListedObservation(t, cold, baiduHTTPPairTarget(folder))}
		}
		check := func(body any, status int) string {
			w := cold.call(t, base+route, body)
			if w.status != status || w.tls == 0 {
				t.Fatalf("original timed attempt: want TLS %d, got %d %s", status, w.status, w.body)
			}
			if status != 200 {
				return ""
			}
			var m map[string]string
			if json.Unmarshal(w.body, &m) != nil || len(m) != 1 {
				t.Fatal("present comparison incorrectly claims operation history", string(w.body))
			}
			return m["comparison"]
		}
		root := list("root")
		if len(root.Items) != 1 || root.Items[0] != timedOriginal {
			t.Fatal("original local bytes lost at restart")
		}
		check(selection(root, timedOriginal, originalGrant), 412)
		wrong := authorizeFixture(cold, callback, retiredReview) // Fixture generation 2 belongs to another actual account.
		roster := pairProvider.roster.Load()
		check(selection(root, timedOriginal, grantOf(cold)), 412)
		if pairProvider.roster.Load() != roster {
			t.Fatal("wrong account contacted original remote directory")
		}
		if w := cold.call(t, base+"disconnect", map[string]string{"revision": revisionOf(cold)}); w.status != 200 {
			t.Fatal("cannot retire wrong grant")
		}
		authorizeFixture(cold, callback, wrong)
		fresh := grantOf(cold)
		if fresh == originalGrant {
			t.Fatal("old grant revived")
		}
		check(selection(root, timedOriginal, originalGrant), 412)
		if closure := library.timedAllKeptOriginal; closure != "" {
			markers, err := filepath.Glob(filepath.Join(journal, "*.timed-attempt"))
			if err != nil || len(markers) != 1 {
				t.Fatal("missing exact original timer's durable attempt", err)
			}
			marker := strings.TrimSuffix(markers[0], ".timed-attempt") + ".timed-settled"
			switch closure {
			case "settled":
				if raw, err := os.ReadFile(marker); err != nil || !bytes.HasPrefix(raw, []byte("BTD1 ")) {
					t.Fatal("normal owned upload did not create a genuine settled receipt", err)
				}
			case "malformed", "wrong-btd1", "unreadable":
				raw := []byte("partial retained journal close")
				if closure != "malformed" {
					raw = []byte(fmt.Sprintf("BTD1 %064x\n", 37))
				}
				f, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				if err != nil {
					t.Fatal("could not arrange an owned malformed, changed or unreadable close", err)
				}
				_, writeErr := f.Write(raw)
				if err = f.Close(); writeErr != nil || err != nil {
					t.Fatal("write owned close fixture", writeErr, err)
				}
				if closure == "unreadable" {
					if err := os.Chmod(marker, 0000); err != nil {
						t.Fatal("make owned close unreadable", err)
					}
				}
			}
			// The remote listing still finds every selected name and size,
			// but the one original attempted item is no longer those bytes.
			pairProvider.mu.Lock()
			pairProvider.outboundNamesake = strings.Repeat("!", len(baiduOwnedPairOut))
			pairProvider.mu.Unlock()
			start := func(listing fb.FolderListing) {
				t.Helper()
				body := map[string]any{"remoteFolder": folder, "localSource": baiduHTTPPairTarget(listing), "confirm": true,
					"reviewedGrant": baiduHTTPPairReview("happy:baidu:scheduled-upload:v1\x00", fresh)}
				reviewBaiduOwnedSchedule(t, cold, "upload-schedule", body)
				if w := cold.call(t, base+"upload-schedule/start", body); w.status != 200 || w.tls == 0 {
					t.Fatal("fresh original timer could not start", w.status, string(w.body))
				}
			}
			read := func(done func(storageScheduleStatus) bool) storageScheduleStatus {
				t.Helper()
				for until := time.Now().Add(4 * time.Second); ; {
					var got storageScheduleStatus
					w := cold.call(t, base+"upload-schedule/status", nil)
					if w.status != 200 || w.tls == 0 || json.Unmarshal(w.body, &got) != nil {
						t.Fatal("could not read timer", w.status)
					}
					if done(got) {
						return got
					}
					if time.Now().After(until) {
						t.Fatalf("no completed round or terminal state: %+v", got)
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
			beforeReads, beforeWrites := pairProvider.outboundReads.Load(), pairProvider.writes()
			start(root)
			out := read(func(st storageScheduleStatus) bool {
				if st.State == "check-prior" {
					return st.CheckUploadName != "" // Published only after the original worker drains.
				}
				return !st.Active || st.Rounds > 0 && (st.State == "waiting" || st.State == "complete")
			})
			if pairProvider.outboundReads.Load() != beforeReads || pairProvider.writes() != beforeWrites {
				t.Fatal("timer automatically opened the file or resent the original write")
			}
			if closure == "settled" {
				if !out.Active || (out.State != "waiting" && out.State != "complete") || out.Kept != 1 || out.TotalUploaded != 0 ||
					out.CheckUploadName != "" || out.CheckUploadReceiptRevision != "" {
					t.Fatalf("true original BTD1 did not permit an ordinary kept row: %+v", out)
				}
				if w := cold.call(t, base+"upload-schedule/stop", map[string]string{"job": out.StopJob}); w.status != 200 {
					t.Fatal("could not stop settled control", w.status)
				}
				return
			}
			if closure == "open" {
				if out.State != "check-prior" || out.Active || out.Kept != 0 || out.TotalUploaded != 0 ||
					out.CheckUploadName != timedOriginal.Name || len(out.CheckUploadReceiptRevision) == 0 {
					t.Fatalf("unresolved original counted as kept instead of stopping for read-only check: %+v", out)
				}
				if got := check(selection(root, timedOriginal, fresh), 200); got != "conflict" ||
					pairProvider.outboundReads.Load() <= beforeReads || pairProvider.writes() != beforeWrites {
					t.Fatal("explicit original readback did not report current different bytes without writing", got)
				}
			} else {
				if out.State != "pair-local-record-unverified" || out.Active || out.Kept != 0 || out.TotalUploaded != 0 ||
					out.CheckUploadName != "" || out.CheckUploadReceiptRevision != "" {
					t.Fatalf("untrustworthy original close counted as kept or issued a receipt: %+v", out)
				}
				if _, err := os.Lstat(marker); err != nil {
					t.Fatal("timer removed untrustworthy original evidence", err)
				}
				check(selection(root, timedOriginal, fresh), 412)
				if pairProvider.outboundReads.Load() != beforeReads || pairProvider.writes() != beforeWrites {
					t.Fatal("bad close allowed an original-file replay or readback")
				}
			}
			// A genuinely different local folder with the very same name and
			// bytes is an ordinary kept row, not the original attempted item.
			created := cold.call(t, "/api/files/folders/create", fb.FolderCreateRequest{
				Parent: "root", Name: "Independent kept source", ParentRevision: root.Current.Revision, Version: root.Version, Generation: root.Generation,
			})
			var other fb.FolderRecord
			if created.status != 201 || json.Unmarshal(created.body, &other) != nil {
				t.Fatal("create independent local folder", created.status)
			}
			clone := seedBaiduLocal(t, cold, list(other.ID))
			if clone.ID == timedOriginal.ID || clone.Name != timedOriginal.Name || clone.SHA256 != timedOriginal.SHA256 {
				t.Fatal("different source control did not use genuine same-name/content bytes")
			}
			beforeReads = pairProvider.outboundReads.Load()
			start(list(other.ID))
			out = read(func(st storageScheduleStatus) bool {
				return !st.Active || st.Rounds > 0 && (st.State == "waiting" || st.State == "complete")
			})
			if !out.Active || (out.State != "waiting" && out.State != "complete") || out.Kept != 1 || out.TotalUploaded != 0 ||
				out.CheckUploadName != "" || pairProvider.outboundReads.Load() != beforeReads || pairProvider.writes() != beforeWrites {
				t.Fatalf("independent ordinary kept file was tied to another source's retry receipt: %+v", out)
			}
			if w := cold.call(t, base+"upload-schedule/stop", map[string]string{"job": out.StopJob}); w.status != 200 {
				t.Fatal("could not stop owned control round", w.status)
			}
			return
		}
		if got := check(selection(root, timedOriginal, fresh), 200); got != "equal" {
			t.Fatal("original local attempt did not match present remote bytes", got)
		}
		// A legacy exact fence without the new source-and-account commitment
		// still blocks re-submit but cannot claim an original receipt.
		companions, err := filepath.Glob(filepath.Join(journal, "*.timed-attempt"))
		if err != nil || len(companions) != 1 {
			t.Fatal("the original journal did not retain one scoped companion", err)
		}
		held := companions[0] + ".fixture-held"
		if err = os.Rename(companions[0], held); err != nil {
			t.Fatal(err)
		}
		roster = pairProvider.roster.Load()
		check(selection(root, timedOriginal, fresh), 412)
		if pairProvider.roster.Load() != roster {
			t.Fatal("legacy fence without owner evidence read cloud files")
		}
		if err = os.Rename(held, companions[0]); err != nil {
			t.Fatal(err)
		}
		invalidClose := strings.TrimSuffix(companions[0], ".timed-attempt") + ".timed-settled"
		if err = os.WriteFile(invalidClose, []byte("synthetic incomplete close"), 0600); err != nil {
			t.Fatal(err)
		}
		check(selection(root, timedOriginal, fresh), 412)
		if pairProvider.roster.Load() != roster {
			t.Fatal("malformed close was treated as absent")
		}
		if err = os.Remove(invalidClose); err != nil {
			t.Fatal(err)
		}

		// An exact same-name/byte clone in another enrolled folder is not the original item.
		created := cold.call(t, "/api/files/folders/create", fb.FolderCreateRequest{Parent: "root", Name: "Different source", ParentRevision: root.Current.Revision, Version: root.Version, Generation: root.Generation})
		var other fb.FolderRecord
		if created.status != 201 || json.Unmarshal(created.body, &other) != nil {
			t.Fatal("clone folder", created.status)
		}
		same := seedBaiduLocal(t, cold, list(other.ID))
		neverseen := seedBaiduLocalFile(t, cold, list(other.ID), "No original record.txt", "owned untouched data")
		roster = pairProvider.roster.Load()
		check(selection(list(other.ID), same, fresh), 412)
		check(selection(list(other.ID), neverseen, fresh), 412)
		if pairProvider.roster.Load() != roster || pairProvider.writes() != ([3]int32{1, 1, 1}) {
			t.Fatal("recovery read an unproved source or replayed a submission")
		}
		var idle storageScheduleStatus
		w := cold.call(t, base+"upload-schedule/status", nil)
		if w.status != 200 || json.Unmarshal(w.body, &idle) != nil || idle.State != "idle" || idle.Active || idle.TotalUploaded != 0 {
			t.Fatal("read-only check created or credited another timer")
		}
		return
	}
	if library != nil && library.history {
		wrong := authorizeFixture(cold, callback, retiredReview)
		if w := cold.call(t, base+"disconnect", map[string]string{"revision": revisionOf(cold)}); w.status != 200 {
			t.Fatal("disconnect wrong account", w.status)
		}
		review := authorizeFixture(cold, callback, wrong)
		grant := grantOf(cold)
		listing := listBaiduOwnedPairFolder(t, cold, pair.saved.Local.ID, "")
		request := map[string]any{"remoteFolder": folder, "localSource": baiduHTTPPairTarget(listing),
			"presetId": pair.saved.ID, "confirm": true, "reviewedGrant": baiduHTTPPairReview("happy:baidu:saved-pair-start:v1\x00", grant)}
		if w := cold.call(t, base+"pair-schedule/start", request); w.status != 200 {
			t.Fatal("could not start original saved pair", w.status)
		}
		// Observe the worker privately. No client has read its first result.
		running := coldServer.Config.Handler.(*Server)
		limit := time.Now().Add(5 * time.Second)
		for {
			running.storageScheduleMu.Lock()
			j := running.storageSchedule
			ready := j != nil && j.status.Rounds >= 1 && (library.loseCreateReply && j.status.State == "check-remote" ||
				!library.loseCreateReply && j.status.State == "complete" && j.status.TotalUploaded == 1)
			running.storageScheduleMu.Unlock()
			if ready {
				break
			}
			if time.Now().After(limit) {
				t.Fatal("original round did not reach the expected receipt boundary")
			}
			time.Sleep(10 * time.Millisecond)
		}
		// Drop the complete original status reply at the transport, before
		// any browser consumer sees the body. Do not submit another Start.
		req, err := http.NewRequest(http.MethodGet, cold.origin+base+"pair-schedule/status", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", cold.origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("X-Happy-Session", cold.stamp)
		req.Header.Set("X-Happy-Owner", cold.owner)
		resp, err := cold.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil || n == 0 || resp.StatusCode != http.StatusOK || resp.TLS == nil {
			t.Fatal("no actual TLS response to discard")
		}
		coldServer.Close()
		ctx, done := context.WithTimeout(t.Context(), 2*time.Second)
		defer done()
		if err := running.DrainStorageSchedules(ctx); err != nil {
			t.Fatal(err)
		}
		coldGateway.Close()
		ops, identities := pairProvider.operations.Load(), pairProvider.uinfo.Load()
		if pairProvider.writes() != ([3]int32{1, 1, 1}) {
			t.Fatal("expected exactly one original transfer")
		}
		fresh, _, _, nextCallback, port := start(coldPath)
		if err := port.Close(); err != nil {
			t.Fatal(err)
		}
		login(fresh)
		unchanged := baiduOwnedPendingStage(t, coldPath)
		defer unchanged()
		file := cloudstorage.BaiduFileDigest{Name: baiduOwnedPairOutName, Size: len(baiduOwnedPairOut),
			SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(baiduOwnedPairOut)))}
		check := func(preset, current string, f cloudstorage.BaiduFileDigest, confirmed bool) {
			t.Helper()
			w := fresh.call(t, base+"pair-schedule/history", map[string]any{"preset": preset, "grant": current, "file": f})
			unchanged()
			if !confirmed {
				if w.status != 412 || strings.Contains(string(w.body), "storedId") {
					t.Fatal("unproven historical result", w.status)
				}
				return
			}
			var got struct {
				File     cloudstorage.BaiduFileDigest
				Preset   string
				StoredID string
			}
			var wire map[string]json.RawMessage
			if w.status != 200 || w.tls == 0 || json.Unmarshal(w.body, &got) != nil || got.File != file ||
				got.Preset != pair.saved.ID || got.StoredID != "75" || json.Unmarshal(w.body, &wire) != nil || len(wire) != 3 {
				t.Fatal("missing or unexpected original provider evidence", w.status)
			}
		}
		check(pair.saved.ID, grant, file, false)
		authorizeFixture(fresh, nextCallback, review)
		current := grantOf(fresh)
		check(pair.saved.ID, grant, file, false)
		check("other", current, file, false)
		if current == grant || pairProvider.operations.Load() != ops {
			t.Fatal("retired review or wrong preset reached provider")
		}
		pairProvider.changeUK.Store(true)
		check(pair.saved.ID, current, file, false)
		pairProvider.changeUK.Store(false)
		other := file
		other.SHA256 = strings.Repeat("b", 64)
		check(pair.saved.ID, current, other, false)
		check(pair.saved.ID, current, file, !library.loseCreateReply)
		check(pair.saved.ID, current, file, !library.loseCreateReply)
		if !library.loseCreateReply {
			// Keep the original app root, registration and journal. A byte-for-byte
			// replacement of only the enrolled file library is not the original.
			replaced := baiduOwnedReplaceLibrary(t, coldPath)
			w := fresh.call(t, base+"pair-schedule/history", map[string]any{"preset": pair.saved.ID, "grant": current, "file": file})
			replaced()
			unchanged()
			if w.status != 412 || strings.Contains(string(w.body), "storedId") {
				t.Fatal("replacement library inherited original result", w.status)
			}
			check(pair.saved.ID, current, file, true)
		}
		var idle storageScheduleStatus
		if w := fresh.call(t, base+"pair-schedule/status", nil); w.status != 200 || json.Unmarshal(w.body, &idle) != nil ||
			idle.Active || idle.State != "idle" || idle.Rounds != 0 || pairProvider.writes() != ([3]int32{1, 1, 1}) ||
			pairProvider.operations.Load()-ops != pairProvider.uinfo.Load()-identities || pairProvider.uinfo.Load() <= identities ||
			pairProvider.staleToken.Load() != 0 || denied.Load() != 0 {
			t.Fatal("read restored a task, consumed stale authority or transferred data")
		}
		compare := func(preset, grant string, selected cloudstorage.BaiduFileDigest, want string) {
			t.Helper()
			w := fresh.call(t, base+"pair-schedule/compare-current", map[string]any{"preset": preset, "grant": grant, "file": selected})
			unchanged()
			if want == "" {
				if w.status != 412 || strings.Contains(string(w.body), "comparison") {
					t.Fatal("unapproved comparison", w.status)
				}
				return
			}
			var got struct {
				Comparison string
				File       cloudstorage.BaiduFileDigest
				Preset     string
			}
			var raw map[string]json.RawMessage
			if w.status != 200 || w.tls == 0 || json.Unmarshal(w.body, &got) != nil ||
				got.Comparison != want || got.File != selected || got.Preset != preset ||
				json.Unmarshal(w.body, &raw) != nil || len(raw) != 3 {
				t.Fatal("current content confused with original receipt", w.status)
			}
		}
		rosters, bodies := pairProvider.roster.Load(), pairProvider.inboundBodies.Load()
		compare("other", current, file, "")
		compare(pair.saved.ID, grant, file, "")
		pairProvider.changeUK.Store(true)
		compare(pair.saved.ID, current, file, "")
		pairProvider.changeUK.Store(false)
		if pairProvider.roster.Load() != rosters {
			t.Fatal("wrong authority read current directory")
		}
		compare(pair.saved.ID, current, other, "conflict")
		compare(pair.saved.ID, current, file, "equal")
		check(pair.saved.ID, current, file, !library.loseCreateReply)
		if w := fresh.call(t, base+"pair-schedule/status", nil); w.status != 200 || json.Unmarshal(w.body, &idle) != nil ||
			idle.Active || idle.State != "idle" || idle.Rounds != 0 || pairProvider.writes() != ([3]int32{1, 1, 1}) ||
			pairProvider.inboundBodies.Load() != bodies || pairProvider.staleToken.Load() != 0 || denied.Load() != 0 {
			t.Fatal("comparison started another job, transferred another file or retried a write")
		}
		return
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

func readBaiduImportSelection(t *testing.T, c *deviceHTTPSClient, p *baiduOwnedPairProvider) (cloudstorage.BaiduImportReview, cloudstorage.Entry) {
	t.Helper()
	const base = "/api/cloud-storage/baidu/"
	var status cloudstorage.BrowserStatus
	w := c.call(t, base+"status", nil)
	if w.status != 200 || json.Unmarshal(w.body, &status) != nil || !status.Connected || status.Folder != p.folder || len(status.BaiduGrantID) != 43 || len(status.BaiduDisconnectRevision) != 64 {
		t.Fatal("directory status")
	}
	var list cloudstorage.Catalog
	w = c.call(t, base+"list", nil)
	if w.status != 200 || json.Unmarshal(w.body, &list) != nil || len(list.Entries) != 1 || list.Entries[0].Name != p.inboundName {
		t.Fatal("listed selection")
	}
	return cloudstorage.BaiduImportReview{Folder: status.Folder, Revision: status.BaiduDisconnectRevision, Grant: status.BaiduGrantID}, list.Entries[0]
}

func testBaiduOwnedReviewedImport(t *testing.T, c *deviceHTTPSClient, p *baiduOwnedPairProvider, reauthorize func()) {
	t.Helper()
	const base = "/api/cloud-storage/baidu/"
	read := func() (cloudstorage.BaiduImportReview, cloudstorage.Entry) { return readBaiduImportSelection(t, c, p) }
	target := func(name string) fb.FolderUploadRequest {
		root := listBaiduOwnedPairFolder(t, c, "root", "")
		w := c.call(t, "/api/files/folders/create", fb.FolderCreateRequest{Parent: "root", ParentRevision: root.Current.Revision, Name: name, Version: root.Version, Generation: root.Generation})
		var f fb.FolderRecord
		if w.status != 201 || json.Unmarshal(w.body, &f) != nil || f.Parent != "root" {
			t.Fatal("create import destination", w.status)
		}
		l := listBaiduOwnedPairFolder(t, c, f.ID, "")
		return fb.FolderUploadRequest{Parent: f.ID, ParentRevision: l.Current.Revision, Name: p.inboundName, Version: l.Version, Generation: l.Generation}
	}
	dst := target("reviewed")
	old, selected := read()
	targetBefore := cloudBatchTarget{Parent: dst.Parent, Revision: dst.ParentRevision, Version: dst.Version, Generation: dst.Generation}
	pending := map[string]any{"selected": []cloudstorage.Entry{selected}, "destination": targetBefore, "review": old, "localObservation": baiduListedObservation(t, c, targetBefore), "confirm": false}
	var batch cloudBatchResult
	if w := c.call(t, base+"batch/preview", pending); w.status != 200 || json.Unmarshal(w.body, &batch) != nil || len(batch.Selection) != 43 {
		t.Fatal("no initial batch approval", w.status)
	}
	if w := c.call(t, base+"disconnect", map[string]string{"revision": old.Revision}); w.status != 200 {
		t.Fatal("disconnect", w.status)
	}
	reauthorize()
	fresh, same := read()
	if old.Revision == fresh.Revision || old.Grant == fresh.Grant || selected != same {
		t.Fatal("expected new lease for identical entry")
	}
	const grantHeader = "X-Happy-Baidu-Directory-Grant"
	priorOperations := p.operations.Load()
	for grant, want := range map[string]int{old.Grant: 412, "malformed": 400} {
		reply := c.callWithHeaders(t, base+"list", nil, map[string]string{grantHeader: grant})
		if reply.status != want || reply.tls == 0 || p.operations.Load() != priorOperations {
			t.Fatalf("unreviewed listing reached replacement provider: status=%d want=%d", reply.status, want)
		}
	}
	download := map[string]any{"id": same.ID, "selected": same}
	archive := map[string]any{"selected": []cloudstorage.Entry{same}}
	for _, transfer := range []struct {
		route string
		body  any
	}{{"download", download}, {"export", archive}} {
		w := c.callWithHeaders(t, base+transfer.route, transfer.body, map[string]string{grantHeader: old.Grant})
		if w.status != 412 || w.tls == 0 || p.operations.Load() != priorOperations {
			t.Fatalf("unreviewed %s reached replacement provider: status=%d", transfer.route, w.status)
		}
	}
	approvedGrant := map[string]string{grantHeader: fresh.Grant}
	if w := c.callWithHeaders(t, base+"download", map[string]any{"id": same.ID}, approvedGrant); w.status != 400 || p.operations.Load() != priorOperations {
		t.Fatalf("grant-bound ID-only download was not refused: %d", w.status)
	}
	var approvedListing cloudstorage.Catalog
	reply := c.callWithHeaders(t, base+"list", nil, map[string]string{grantHeader: fresh.Grant})
	if reply.status != 200 || reply.tls == 0 || json.Unmarshal(reply.body, &approvedListing) != nil ||
		len(approvedListing.Entries) != 1 || approvedListing.Entries[0] != same || p.operations.Load() != priorOperations+1 {
		t.Fatalf("missing exact reviewed directory roster: status=%d", reply.status)
	}
	listed := baiduListedObservation(t, c, cloudBatchTarget{Parent: dst.Parent, Revision: dst.ParentRevision, Version: dst.Version, Generation: dst.Generation})
	request := map[string]any{"selected": selected, "confirm": true, "destination": dst, "localObservation": listed}
	before := p.operations.Load()
	pending["confirm"], pending["selection"] = true, batch.Selection
	for _, source := range []cloudstorage.BaiduImportReview{old, fresh} {
		pending["review"] = source
		if w := c.call(t, base+"batch/commit", pending); w.status != 412 || p.operations.Load() != before {
			t.Fatal("reconnected grant inherited batch", w.status)
		}
	}
	for _, review := range []any{nil, old, cloudstorage.BaiduImportReview{Folder: fresh.Folder, Grant: old.Grant, Revision: fresh.Revision}} {
		if review != nil {
			request["review"] = review
		}
		if w := c.call(t, base+"import-reviewed", request); w.status != 412 || w.tls == 0 {
			t.Fatal("unreviewed selection reached import", w.status)
		}
	}
	if w := c.call(t, base+"import", request); w.status != 412 {
		t.Fatal("legacy route ignored review", w.status)
	}
	if p.operations.Load() != before || len(listBaiduOwnedPairFolder(t, c, dst.Parent, "").Items) != 0 {
		t.Fatal("stale review touched storage")
	}
	check := func() {
		const route = "import-reviewed"
		w := c.call(t, base+route, request)
		var item fb.Item
		if w.status != 201 || w.tls == 0 || json.Unmarshal(w.body, &item) != nil || item.Name != p.inboundName || item.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(p.inbound))) || p.inboundBodies.Load() != 1 {
			t.Fatal("missing exact imported item", w.status)
		}
		l := listBaiduOwnedPairFolder(t, c, dst.Parent, "")
		if len(l.Items) != 1 || l.Items[0] != item {
			t.Fatal("missing retained item")
		}
		before := p.operations.Load()
		dst.Generation, dst.Version, dst.ParentRevision = l.Generation, l.Version, l.Current.Revision
		request["destination"] = dst
		if w := c.call(t, base+route, request); w.status < 400 || p.operations.Load() != before {
			t.Fatal("duplicate reached provider", w.status)
		}
		l = listBaiduOwnedPairFolder(t, c, dst.Parent, "")
		if len(l.Items) != 1 || l.Items[0] != item {
			t.Fatal("duplicate changed destination")
		}
	}
	request["review"] = fresh
	if p.withListedDigest {
		originalBody := p.inbound
		for _, oldListing := range []bool{false, true} {
			p.mu.Lock()
			p.inbound = "!" + originalBody[1:]
			if oldListing {
				p.listedDigestOverride = fmt.Sprintf("%x", md5.Sum([]byte(originalBody)))
			}
			p.mu.Unlock()
			w := c.call(t, base+"import-reviewed", request)
			p.mu.Lock()
			p.inbound, p.listedDigestOverride = originalBody, ""
			p.mu.Unlock()
			if w.tls == 0 || w.status != 412 || p.inboundBodies.Load() != 0 ||
				len(listBaiduOwnedPairFolder(t, c, dst.Parent, "").Items) != 0 {
				t.Fatalf("same-size changed file reached CDN or disk (stale listing=%v): %d", oldListing, w.status)
			}
		}
		if len(selected.Version) == 0 {
			t.Fatal("provider-listed digest was not carried to the review")
		}
		withoutDigest := selected
		withoutDigest.Version = ""
		request["selected"] = withoutDigest
		if w := c.call(t, base+"import-reviewed", request); w.status != 412 || p.inboundBodies.Load() != 0 {
			t.Fatal("cannot drop listed digest", w.status)
		}
		request["selected"] = selected
	}
	check()
	dst = target("legacy")
	legacy := map[string]any{"selected": selected, "confirm": true, "destination": dst}
	before = p.operations.Load()
	if w := c.call(t, base+"import", legacy); w.status != 412 || p.operations.Load() != before || len(listBaiduOwnedPairFolder(t, c, dst.Parent, "").Items) != 0 {
		t.Fatal("legacy import was not retired", w.status)
	}
	if p.withListedDigest {
		if w := c.callWithHeaders(t, base+"download", download, approvedGrant); w.status != 200 || string(w.body) != p.inbound || p.inboundBodies.Load() != 2 {
			t.Fatal("matching digest broke reviewed download", w.status)
		}
		if w := c.callWithHeaders(t, base+"export", archive, approvedGrant); w.status != 200 || !bytes.HasPrefix(w.body, []byte("PK\x03\x04")) || p.inboundBodies.Load() != 3 {
			t.Fatal("matching digest broke verified archive", w.status)
		}
		batchDir := cloudBatchTarget{Parent: dst.Parent, Revision: dst.ParentRevision, Version: dst.Version, Generation: dst.Generation}
		batchReq := map[string]any{"selected": []cloudstorage.Entry{selected}, "review": fresh, "destination": batchDir,
			"localObservation": baiduListedObservation(t, c, batchDir), "confirm": false}
		var preview, committed cloudBatchResult
		if w := c.call(t, base+"batch/preview", batchReq); w.status != 200 || json.Unmarshal(w.body, &preview) != nil || len(preview.Selection) != 43 || p.inboundBodies.Load() != 3 {
			t.Fatal("digest-bearing batch preview reached content or failed", w.status)
		}
		batchReq["selection"], batchReq["confirm"] = preview.Selection, true
		if w := c.call(t, base+"batch/commit", batchReq); w.status != 200 || json.Unmarshal(w.body, &committed) != nil || len(committed.Rows) != 1 ||
			committed.Rows[0].Status != "stored" || committed.Rows[0].SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(p.inbound))) ||
			p.inboundBodies.Load() != 4 || len(listBaiduOwnedPairFolder(t, c, dst.Parent, "").Items) != 1 {
			t.Fatal("matching digest broke guarded batch import", w.status)
		}
		before := p.operations.Load()
		if w := c.call(t, base+"batch/commit", batchReq); w.status != 412 || p.operations.Load() != before || p.writes() != ([3]int32{}) {
			t.Fatal("completed batch replayed or attempted a remote write", w.status)
		}
	}
	p.listFailure.Store(31034) // A rate limit is not evidence that authorization expired.
	if w := c.callWithHeaders(t, base+"list", nil, approvedGrant); w.status != 409 {
		t.Fatalf("unexpected rate-limit handling: %d", w.status)
	}
	live, _ := read()
	if live.Grant != fresh.Grant {
		t.Fatal("rate limit retired a valid grant")
	}
	route, code := "list", int32(20016)
	var payload any
	if p.withListedDigest {
		route, code, payload = "export", 20017, archive
	}
	p.listFailure.Store(code)
	at := p.operations.Load()
	if w := c.callWithHeaders(t, base+route, payload, approvedGrant); w.status != 410 || p.operations.Load() != at+1 {
		t.Fatalf("documented grant rejection did not retire %s: %d", route, w.status)
	}
	var view cloudstorage.BrowserStatus
	if w := c.call(t, base+"status", nil); w.status != 200 || json.Unmarshal(w.body, &view) != nil ||
		view.Connected || view.Awaiting || view.BaiduGrantID != "" {
		t.Fatalf("expired grant still displayed as active: %d", w.status)
	}
	if w := c.callWithHeaders(t, base+route, payload, approvedGrant); w.status != 412 || p.operations.Load() != at+1 {
		t.Fatalf("retired grant read the provider again: %d", w.status)
	}
	reauthorize()
	replacement, _ := read()
	if replacement.Grant == fresh.Grant {
		t.Fatal("owner could not start a distinct fresh authorization")
	}
}

// Only the owned app-local cold fixture calls this helper. Add an unrelated
// interrupted upload before history reads; neither success nor refusal may
// perform the normal writable reopen/discard path.
func baiduOwnedPendingStage(t *testing.T, state string) func() {
	t.Helper()
	dir := filepath.Join(filepath.Dir(state), "private-folders-v1", "private-files-v1")
	index := filepath.Join(dir, "index.json")
	raw, err := os.ReadFile(index)
	var frame struct {
		Index struct {
			Generation uint64
			Records    []struct{ OwnerID, OwnerEpoch string }
		}
	}
	if err != nil || json.Unmarshal(raw, &frame) != nil || len(frame.Index.Records) == 0 ||
		strings.Count(string(raw), `"stages":[]`) != 1 {
		t.Fatal("expected clean app-local file index", err)
	}
	owner := frame.Index.Records[0]
	staged := "b-" + strings.Repeat("e", 32)
	fragment := []byte("partial")
	stage := fb.Stage{ID: "s-" + strings.Repeat("e", 32), Name: "other.txt", Bytes: 64,
		Status: "uploading", ExpiresAt: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}
	wire, err := json.Marshal(stage)
	if err != nil || owner.OwnerID == "" || owner.OwnerEpoch == "" {
		t.Fatal("missing owner or staged payload", err)
	}
	row := fmt.Sprintf(`"stages":[{"ownerId":%q,"ownerEpoch":%q,"blobId":%q,"sessionHash":%q,"stage":%s}]`,
		owner.OwnerID, owner.OwnerEpoch, staged, strings.Repeat("f", 64), wire)
	generation := frame.Index.Generation
	pending := strings.Replace(string(raw), fmt.Sprintf(`"generation":%d,`, generation),
		fmt.Sprintf(`"generation":%d,`, generation+1), 1)
	if pending == string(raw) {
		t.Fatal("missing original generation")
	}
	pending = strings.Replace(pending, `"stages":[]`, row, 1)
	path := filepath.Join(dir, staged)
	fd, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = fd.Write(fragment)
	if end := fd.Close(); err != nil || end != nil {
		t.Fatal(err, end)
	}
	if err := os.WriteFile(index, []byte(pending), 0600); err != nil {
		t.Fatal(err)
	}
	before, e1 := os.Lstat(index)
	held, e2 := os.Lstat(path)
	if e1 != nil || e2 != nil {
		t.Fatal(e1, e2)
	}
	return func() {
		t.Helper()
		after, e1 := os.Lstat(index)
		remains, e2 := os.Lstat(path)
		indexBytes, e3 := os.ReadFile(index)
		partBytes, e4 := os.ReadFile(path)
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || !os.SameFile(before, after) || !os.SameFile(held, remains) ||
			!before.ModTime().Equal(after.ModTime()) || !held.ModTime().Equal(remains.ModTime()) ||
			string(indexBytes) != pending || string(partBytes) != string(fragment) {
			t.Fatal("read-only receipt lookup canceled or mutated another upload")
		}
	}
}

func baiduOwnedReplaceLibrary(t *testing.T, state string) func() {
	t.Helper()
	dir := filepath.Join(filepath.Dir(state), "private-folders-v1", "private-files-v1")
	original := dir + ".held"
	if err := os.Rename(dir, original); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(original)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			t.Fatal("unexpected library fixture entry")
		}
		body, err := os.ReadFile(filepath.Join(original, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, entry.Name()), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return func() {
		t.Helper()
		if err := os.Rename(dir, dir+".copy"); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(original, dir); err != nil {
			t.Fatal(err)
		}
	}
}

func testBaiduSingleLibrary(t *testing.T, c *deviceHTTPSClient, p *baiduOwnedPairProvider, target cloudBatchTarget, dir string, swap func()) {
	t.Helper()
	const route = "/api/cloud-storage/baidu/import-reviewed"
	review, selected := readBaiduImportSelection(t, c, p)
	listed := baiduListedObservation(t, c, target)
	request := map[string]any{"selected": selected, "confirm": true, "review": review,
		"destination": fb.FolderUploadRequest{Parent: target.Parent, ParentRevision: target.Revision, Name: selected.Name, Version: target.Version, Generation: target.Generation}}
	imported := func() fb.Item {
		t.Helper()
		for _, x := range listBaiduOwnedPairFolder(t, c, target.Parent, "").Items {
			if x.Name == selected.Name {
				return x
			}
		}
		return fb.Item{}
	}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(p.inbound)))
	before := p.operations.Load()
	swap()
	if baiduListedObservation(t, c, target) == listed {
		t.Fatal("not independent libraries")
	}
	for _, value := range []string{"", listed, "broken"} {
		if value != "" {
			request["localObservation"] = value
		}
		w := c.call(t, route, request)
		if w.status != 412 || !strings.Contains(string(w.body), "baidu_import_review_changed") || p.operations.Load() != before || imported().ID != "" {
			t.Fatal("stale single import", w.status, "body reads", p.inboundBodies.Load(), "matching bytes on replacement", imported().SHA256 == digest)
		}
	}
	swap()
	request["localObservation"] = listed
	// The original library was valid at submission. Replace it only after
	// the provider has accepted the file read and before local publication.
	swapBeforeBaiduBody(p, dir)
	if w := c.call(t, route, request); w.status != 412 || p.inboundBodies.Load() != 1 || imported().ID != "" || baiduListedObservation(t, c, target) == listed {
		t.Fatal("late change not fenced", w.status)
	}
	swap()
	if imported().ID != "" {
		t.Fatal("unexpected write on original")
	}
	w := c.call(t, route, request)
	var receipt struct {
		fb.Item
		Observation string `json:"localObservation"`
	}
	if w.status != 201 || w.tls == 0 || json.Unmarshal(w.body, &receipt) != nil || receipt.Observation != listed || receipt.SHA256 != digest || receipt.Item != imported() || p.inboundBodies.Load() != 2 || p.writes() != ([3]int32{}) {
		t.Fatal("original target receipt mismatch", w.status)
	}
	swap()
	if imported().ID != "" {
		t.Fatal("replacement received the original transfer")
	}
}

func swapBeforeBaiduBody(p *baiduOwnedPairProvider, dir string) {
	p.mu.Lock()
	p.beforeBody = func() error {
		if err := renameBaiduAppLibrary(dir, "", "holding-"); err != nil {
			return err
		}
		if err := renameBaiduAppLibrary(dir, "spare-", ""); err != nil {
			return err
		}
		return renameBaiduAppLibrary(dir, "holding-", "spare-")
	}
	p.mu.Unlock()
}

func testBaiduBatchLibrary(t *testing.T, c *deviceHTTPSClient, p *baiduOwnedPairProvider, target cloudBatchTarget, dir string, swap func()) {
	t.Helper()
	const base = "/api/cloud-storage/baidu/"
	review, _ := readBaiduImportSelection(t, c, p)
	// In addition to the new file, expose a second remote entry that already
	// exists locally. The occupied item must never be fetched or replaced.
	p.mu.Lock()
	p.stored = true
	p.mu.Unlock()
	var catalog cloudstorage.Catalog
	if w := c.call(t, base+"list", nil); w.status != 200 || json.Unmarshal(w.body, &catalog) != nil || len(catalog.Entries) != 2 {
		t.Fatal("missing batch rows", w.status)
	}
	entries := catalog.Entries
	if entries[0].Name != p.inboundName {
		entries[0], entries[1] = entries[1], entries[0]
	}
	listed := baiduListedObservation(t, c, target)
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(p.inbound)))
	stored := func() bool {
		t.Helper()
		for _, item := range listBaiduOwnedPairFolder(t, c, target.Parent, "").Items {
			if item.Name == p.inboundName {
				if item.SHA256 != digest {
					t.Fatal("wrong local bytes")
				}
				return true
			}
		}
		return false
	}
	request := map[string]any{"destination": target, "selected": entries, "confirm": false}
	old := c.call(t, base+"batch/preview", request)
	swap()
	if baiduListedObservation(t, c, target) == listed {
		t.Fatal("same library")
	}
	request["confirm"] = true
	if w := c.call(t, base+"batch/commit", request); old.status != 412 || w.status != 412 || stored() {
		t.Fatal("legacy preview/commit", old.status, w.status, "body reads", p.inboundBodies.Load(), "matching file on replacement", stored())
	}
	request["review"], request["localObservation"] = review, listed
	refuse := func(route string) {
		t.Helper()
		before := p.operations.Load()
		if w := c.call(t, base+"batch/"+route, request); w.status != 412 || !strings.Contains(string(w.body), "baidu_import_review_changed") || p.operations.Load() != before || stored() {
			t.Fatal("stale batch touched provider or destination", route, w.status)
		}
	}
	request["confirm"] = false
	refuse("preview")
	swap()
	preview := func() string {
		t.Helper()
		delete(request, "selection")
		request["confirm"] = false
		before := p.operations.Load()
		var out cloudBatchResult
		w := c.call(t, base+"batch/preview", request)
		if w.status != 200 || w.tls == 0 || json.Unmarshal(w.body, &out) != nil || len(out.Selection) != 43 || len(out.Rows) != 2 || out.Rows[0].Status != "available" || out.Rows[1].Status != "exists" || p.operations.Load() != before {
			t.Fatal("batch preview", w.status)
		}
		request["confirm"], request["selection"] = true, out.Selection
		return out.Selection
	}
	preview()
	swap()
	refuse("commit")
	swap()
	refuse("commit")
	retired := preview()
	newer := preview()
	if retired == newer {
		t.Fatal("preview not replaced")
	}
	request["selection"] = retired
	refuse("commit")
	request["selection"] = newer
	request["selected"] = entries[:1]
	refuse("commit")
	request["selected"] = entries
	refuse("commit")
	preview()
	changed := target
	changed.Version++
	request["destination"] = changed
	refuse("commit")
	request["destination"] = target
	refuse("commit")
	preview()
	swapBeforeBaiduBody(p, dir)
	if w := c.call(t, base+"batch/commit", request); w.status != 412 || p.inboundBodies.Load() != 1 || stored() || baiduListedObservation(t, c, target) == listed {
		t.Fatal("late batch change", w.status)
	}
	swap()
	refuse("commit")
	token := preview()
	var receipt struct {
		cloudBatchResult
		Observation string `json:"localObservation"`
	}
	w := c.call(t, base+"batch/commit", request)
	if w.status != 200 || w.tls == 0 || json.Unmarshal(w.body, &receipt) != nil || receipt.Observation != listed || receipt.Selection != token || len(receipt.Rows) != 2 || receipt.Rows[0].Status != "stored" || receipt.Rows[0].SHA256 != digest || receipt.Rows[1].Status != "exists" || !stored() || p.inboundBodies.Load() != 2 || p.writes() != ([3]int32{}) {
		t.Fatal("original batch receipt", w.status)
	}
	before := p.operations.Load()
	if w := c.call(t, base+"batch/commit", request); w.status != 412 || p.operations.Load() != before {
		t.Fatal("batch replay", w.status)
	}
	swap()
	if stored() {
		t.Fatal("batch reached replacement")
	}
}
