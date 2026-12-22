package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/staticassets"
	"happy.local/happy/web"
	"html"
	"io"
	"io/fs"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// These owned fixture calls bypass the UI to exercise the server's final
// gate. Bind them to the same reviewed grant and operation as the UI.
const baiduDirectReviewJS = `async (grant,operation)=>{
	if(!/^[A-Za-z0-9_-]{43}$/.test(grant))throw Error("missing fixture directory grant");
	const encode=new TextEncoder();
	const lease=new Uint8Array(await crypto.subtle.digest("SHA-256",encode.encode(grant)));
	const domain=encode.encode("happy:baidu:scheduled-"+operation+":v1\x00");
	const bytes=new Uint8Array(domain.length+lease.length);
	bytes.set(domain);bytes.set(lease,domain.length);
	return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),x=>x.toString(16).padStart(2,"0")).join("");
}`

type regionalTestTransport struct {
	dst *url.URL
	rt  http.RoundTripper
}

func (m regionalTestTransport) RoundTrip(in *http.Request) (*http.Response, error) {
	switch in.URL.Host {
	case "oauth2.googleapis.com", "www.googleapis.com", "openapi.baidu.com", "pan.baidu.com", "d.pcs.baidu.com", "api.dropboxapi.com", "content.dropboxapi.com":
	default:
		return nil, fmt.Errorf("unexpected owned fixture origin")
	}
	r := in.Clone(in.Context())
	r.Host = in.URL.Host
	r.URL.Host = m.dst.Host
	return m.rt.RoundTrip(r)
}

type regionalBrowserTab struct {
	ID  string `json:"id"`
	WS  string `json:"webSocketDebuggerUrl"`
	URL string `json:"url"`
}

// regionalBrowserPage returns the tab the browser was started with. Recent
// Chromium builds list their own internal pages first; those reject navigation.
func regionalBrowserPage(tabs []regionalBrowserTab) int {
	for i, tab := range tabs {
		if tab.WS != "" && strings.HasPrefix(tab.URL, "about:blank") {
			return i
		}
	}
	for i, tab := range tabs {
		if tab.WS != "" {
			return i
		}
	}
	return -1
}

// regionalBrowserTabs waits for the tab the browser was started with. A
// browser may publish its debugging port before that page exists.
func regionalBrowserTabs(t *testing.T, port string) ([]regionalBrowserTab, int) {
	t.Helper()
	for until := time.Now().Add(30 * time.Second); time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
		res, err := http.Get("http://127.0.0.1:" + port + "/json/list")
		if err != nil {
			continue
		}
		var tabs []regionalBrowserTab
		err = json.NewDecoder(res.Body).Decode(&tabs)
		res.Body.Close()
		if err != nil {
			continue
		}
		if startTab := regionalBrowserPage(tabs); startTab >= 0 {
			return tabs, startTab
		}
	}
	t.Fatal("Chromium tab")
	return nil, -1
}

func regionalBrowserDial(t *testing.T, port string) *websocket.Conn {
	t.Helper()
	tabs, startTab := regionalBrowserTabs(t, port)
	ws, _, err := websocket.DefaultDialer.Dial(tabs[startTab].WS, nil)
	if err != nil {
		t.Fatal(err)
	}
	return ws
}

func TestRegionalOwnedChromiumConsentListDownloadDisconnect(t *testing.T) {
	bin := os.Getenv("HAPPY_REGIONAL_CHROMIUM")
	if bin == "" {
		t.Skip("set HAPPY_REGIONAL_CHROMIUM to an installed Chromium")
	}
	official115 := os.Getenv("HAPPY_TEST_115_OFFICIAL") == "1"
	var official115Fixture *official115OwnedFixture
	officialAlipan := os.Getenv("HAPPY_TEST_ALIPAN_OPEN") == "1"
	var officialAlipanFixture *ownedAlipanOpen
	googleImport := os.Getenv("HAPPY_TEST_GOOGLE_IMPORT") == "1"
	googleUpload := os.Getenv("HAPPY_TEST_GOOGLE_UPLOAD") == "1"
	pickerEnabled := os.Getenv("HAPPY_REGIONAL_TEST_PICKER") == "1" || googleImport || googleUpload
	const googleUploadBytes = "isolated approved Google upload bytes"
	var googleJournal string
	var googleAlloc, googleWrites atomic.Int32
	var googleHidden atomic.Bool
	var googleCreated string // guarded by stateMu
	fillEnabled := os.Getenv("HAPPY_TEST_DROPBOX_FILL") == "1"
	dropboxImport := os.Getenv("HAPPY_TEST_DROPBOX_IMPORT") == "1"
	alipanWrite := os.Getenv("HAPPY_TEST_ALIPAN_WRITE") == "1"
	alipanNativeWrite := alipanWrite && os.Getenv("HAPPY_TEST_ALIPAN_NATIVE_WRITE") == "1"
	alipanConsecutive := alipanNativeWrite && os.Getenv("HAPPY_TEST_ALIPAN_CONSECUTIVE") == "1"
	alipanWallCadence := alipanNativeWrite && os.Getenv("HAPPY_TEST_ALIPAN_WALL_CADENCE") == "1"
	wallCadenceArmed := false
	alipanPreset := alipanWrite && os.Getenv("HAPPY_TEST_ALIPAN_PRESET") == "1"
	const alipanSavedName = "阿里云盘保存配对样本"
	const alipanPresetOutName = "child-preset-out.bin"
	const alipanPresetOutBytes = "exact new local file for the original child"
	var alipanPresetWrites int32
	var alipanSavedLocal string
	alipanProfile := !alipanWrite && os.Getenv("HAPPY_TEST_ALIPAN_PROFILE") == "1"
	alipanQR := alipanWrite || alipanProfile || os.Getenv("HAPPY_TEST_ALIPAN_QR") == "1"
	alipanReference := alipanQR || os.Getenv("HAPPY_TEST_ALIPAN_REFERENCE") == "1"
	var ali *alipanBrowserFixture
	quarkProcessEnabled := os.Getenv("HAPPY_TEST_QUARK_PROCESS") == "1"
	quarkEnabled := os.Getenv("HAPPY_TEST_QUARK_OWNED") == "1" || quarkProcessEnabled
	var quark *ownedQuarkBrowserFixture
	var quarkProcess *ownedQuarkProcessBrowserFixture
	ref115Write := os.Getenv("HAPPY_TEST_115_WRITE") == "1"
	ref115Preset := ref115Write && os.Getenv("HAPPY_TEST_115_PRESET") == "1"
	ref115TimedExpiry := ref115Write && os.Getenv("HAPPY_TEST_115_TIMED_EXPIRY") == "1"
	ref115TimedLostReply := ref115Write && os.Getenv("HAPPY_TEST_115_TIMED_LOST_REPLY") == "1"
	ref115TimedUnknown := ref115TimedExpiry || ref115TimedLostReply
	if ref115TimedExpiry && ref115TimedLostReply {
		t.Fatal("select only one 115 timed unknown-receipt fixture")
	}
	const pair115Folder = "115 双向补齐样本"
	var saved115Folder string
	ref115Enabled := os.Getenv("HAPPY_TEST_115_REFERENCE") == "1" || ref115Write
	var ref115 *reference115BrowserFixture
	var refMetaAtEnd, refBodyAtEnd int32
	var dropboxChanged atomic.Bool
	var dropboxChangedByteRequests atomic.Int32
	baiduTimedUpload := os.Getenv("HAPPY_TEST_BAIDU_TIMED_UPLOAD") == "1"
	timedUploadGrantLoss := baiduTimedUpload && os.Getenv("HAPPY_TEST_BAIDU_TIMED_UPLOAD_GRANT_LOSS") == "1"
	baiduLifecycle := os.Getenv("HAPPY_TEST_BAIDU_LIFECYCLE") == "1" || baiduTimedUpload
	baiduTimedPair := os.Getenv("HAPPY_TEST_BAIDU_TIMED_PAIR") == "1"
	baiduPreset := baiduTimedPair && os.Getenv("HAPPY_TEST_BAIDU_PRESET") == "1"
	baiduSyncRelay := os.Getenv("HAPPY_TEST_BAIDU_SYNC_RELAY") == "1"
	if baiduSyncRelay && (runtime.GOOS != "linux" || (!baiduTimedUpload && !baiduTimedPair)) {
		t.Fatal("select a Linux Baidu scheduled-write fixture for sync relay validation")
	}
	baiduRelay := os.Getenv("HAPPY_TEST_BAIDU_RELAY") == "1"
	baiduRelayBinary := os.Getenv("HAPPY_TEST_BAIDU_RELAY_BINARY")
	if baiduRelay && (!baiduPreset || runtime.GOOS != "linux") {
		t.Fatal("select the Baidu restore fixture on Linux for relay validation")
	}
	var presetNew, presetWrong, verifyDrift atomic.Bool
	var verifyPages atomic.Int32
	const presetFile = "after-restart.txt"
	const presetBytes = "independent bytes added after isolated archive"
	const presetOutFile = "local-after-restart.txt"
	const presetOutBytes = "new independent local content after verified cold reopen"
	var presetOutSent, presetOutStored string // guarded by stateMu
	baiduPair := os.Getenv("HAPPY_TEST_BAIDU_PAIR") == "1" || baiduTimedPair
	var pairNewRemote atomic.Bool
	const pairLater = "independent file added after the first timed round"
	var pairInboundUnavailable atomic.Bool
	var baiduPairTarget string
	var baiduPairUncertainTarget string
	const pairSecond = "second independent inbound fixture"
	baiduDeviceBatch := os.Getenv("HAPPY_TEST_BAIDU_DEVICE_BATCH") == "1"
	baiduFill := os.Getenv("HAPPY_TEST_BAIDU_FILL") == "1" || baiduLifecycle || baiduPair || baiduDeviceBatch
	exportEnabled := os.Getenv("HAPPY_TEST_REGIONAL_EXPORT") == "1" || baiduFill
	earlyWrite := os.Getenv("HAPPY_TEST_BAIDU_EARLY_WRITE")
	if earlyWrite != "" && (!baiduLifecycle || earlyWrite != "lost" && earlyWrite != "instant") {
		t.Fatal("select lost or instant only in the full Baidu lifecycle")
	}
	wantAfterUnknown := int32(6)
	if earlyWrite != "" {
		wantAfterUnknown = 4
	}
	var baiduFillWrites atomic.Int32
	var fillSent, fillStored, fillLost string // guarded by stateMu
	const fillNewName = "fill-created.txt"
	const fillUnknownName = "a-fill-unknown.txt"
	const fillNewPayload = "synthetic Baidu folder fill exact bytes"
	baiduImport := os.Getenv("HAPPY_TEST_BAIDU_IMPORT") == "1"
	baiduUpload := os.Getenv("HAPPY_TEST_BAIDU_UPLOAD") == "1"
	baiduUploadRecovery := baiduUpload && os.Getenv("HAPPY_TEST_BAIDU_UPLOAD_RECOVERY") == "1"
	baiduColdManual := baiduUploadRecovery && os.Getenv("HAPPY_TEST_BAIDU_COLD_MANUAL") == "1"
	var baiduOriginalManualGrant string
	baiduCompare := os.Getenv("HAPPY_TEST_BAIDU_COMPARE") == "1"
	baiduSchedule := os.Getenv("HAPPY_TEST_BAIDU_SCHEDULE") == "1" || baiduLifecycle
	baiduDirectory := os.Getenv("HAPPY_TEST_BAIDU_DIRECTORY") == "1" || baiduUpload || baiduFill || baiduSchedule
	var scheduleMode atomic.Int32
	baiduRosterDrift := os.Getenv("HAPPY_TEST_BAIDU_ROSTER_DRIFT") == "1"
	var baiduDriftListings atomic.Int32
	var scheduleNext atomic.Int32
	var scheduleContent, scheduleDriftContent atomic.Int32
	baiduInboundRosterDrift := os.Getenv("HAPPY_TEST_BAIDU_INBOUND_ROSTER_DRIFT") == "1"
	var baiduScheduleTarget string
	var baiduWrites atomic.Int32
	var baiduUnknown, baiduIncompletePart atomic.Bool
	var baiduJournal string
	baiduJournalIdentity := strings.Repeat("e", 64)
	var baiduJournalFingerprint string
	var baiduSlice, baiduCreated, baiduLost string // guarded by stateMu
	const uploadPartSize = 4 << 20
	uploadBytes := strings.Repeat("w", uploadPartSize) + "owned new bytes do not overwrite original"
	chunkHashes, _ := json.Marshal([]string{
		fmt.Sprintf("%x", md5.Sum([]byte(uploadBytes[:uploadPartSize]))),
		fmt.Sprintf("%x", md5.Sum([]byte(uploadBytes[uploadPartSize:]))),
	})
	var loopback, directoryState string
	var directoryExchanges atomic.Int32
	var directoryNarrow atomic.Bool
	tokenForGrant := func(n int32) string {
		if baiduSchedule && n >= 3 {
			return fmt.Sprintf("only-baidu-grant-%d", n)
		}
		return "only-baidu-token"
	}
	isBaiduToken := func(got string) bool { return got == tokenForGrant(directoryExchanges.Load()) }
	if baiduDirectory {
		r, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		loopback = "http://" + r.Addr().String() + "/baidu/callback"
		r.Close()
	}
	if baiduImport || baiduCompare {
		exportEnabled = true
	}
	var s *Server
	var alipanStaleJournal, quarkTarget string
	var enrolledState, importedTarget, batchTarget, googleTarget, dropboxTarget, baiduCompareTarget, alipanTarget, baiduFillUnknownTarget string
	if officialAlipan || official115 || fillEnabled || baiduImport || googleImport || dropboxImport || alipanReference || ref115Enabled || baiduCompare || baiduFill || googleUpload || baiduSchedule || quarkEnabled || baiduUploadRecovery {
		s, enrolledState = regionalEnrolledFiles(t)
	} else {
		s = enrolledFixture(t)
	}
	if baiduSchedule {
		s.storageScheduleInterval = 2500 * time.Millisecond
	}
	if quarkEnabled {
		s.storageScheduleInterval = 2200 * time.Millisecond
	}
	if baiduTimedPair || ref115Write {
		s.storageScheduleInterval = 4 * time.Second
	}
	assets, e := fs.Sub(web.Assets, "dist")
	if e != nil {
		t.Fatal(e)
	}
	s.static = staticassets.New(assets)
	var crossSiteCallbacks, baiduSetupRequests atomic.Int32
	startHTTPS := newOwnedRegionalHTTPS(t, baiduLifecycle || ref115Enabled || alipanWrite || baiduColdManual)
	app := startHTTPS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/cloud-storage/baidu/setup/status" {
			baiduSetupRequests.Add(1)
		}
		if r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/oauth/callback") && !strings.Contains(r.URL.Path, "/alipan-reference/") {
			if r.Header.Get("Cookie") != "" {
				t.Error("cross-site callback received an existing Strict management cookie")
			}
			crossSiteCallbacks.Add(1)
		}
		s.ServeHTTP(w, r)
	}))
	defer app.Close()
	s.host = app.Listener.Addr().String()
	s.origin = app.URL
	s.requireTLS = true
	var calls atomic.Int32
	var gChallenge, dChallenge, dWriteChallenge string
	var stateMu sync.Mutex
	const gBytes = "exact Google Drive fixture bytes"
	var driveVersionChanged atomic.Bool
	var restrictedMedia atomic.Int32
	type documentFixture struct {
		name, native, mime, part, extension string
		data                                []byte
	}
	docs := map[string]documentFixture{}
	docHits := atomic.Int32{}
	if googleImport {
		docs = map[string]documentFixture{
			"GoogleDoc":    {"项目说明", "document", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "word/document.xml", "docx", nil},
			"GoogleSheet":  {"项目表格", "spreadsheet", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xl/workbook.xml", "xlsx", nil},
			"GoogleSlide":  {"项目演示", "presentation", "application/vnd.openxmlformats-officedocument.presentationml.presentation", "ppt/presentation.xml", "pptx", nil},
			"GoogleOldDoc": {"旧的授权文档", "document", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "word/document.xml", "docx", nil},
		}
		for id, doc := range docs {
			var b bytes.Buffer
			z := zip.NewWriter(&b)
			for _, name := range []string{"[Content_Types].xml", doc.part} {
				w, e := z.Create(name)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = io.WriteString(w, "fixture "+id+" "+name); e != nil {
					t.Fatal(e)
				}
			}
			if e := z.Close(); e != nil {
				t.Fatal(e)
			}
			doc.data = b.Bytes()
			docs[id] = doc
		}
	}
	ownedPickerScript := ownedGooglePickerScript
	if googleImport {
		ownedPickerScript = strings.Replace(ownedPickerScript, `documents:[{id}]`, `documents:(id==="GoogleFile"?["GoogleFile","TwinA","TwinB","Replace","Denied","GoogleDoc","GoogleSheet","GoogleSlide"].map(id=>({id})):[{id}])`, 1)
	}
	const dBytes = "exact Dropbox delivered fixture bytes"
	dBlock := sha256.Sum256([]byte(dBytes))
	dHash := sha256.Sum256(dBlock[:])
	dMeta := fmt.Sprintf(`{".tag":"file","id":"id:DropboxFile","name":"dropbox.txt","path_lower":"/approved/dropbox.txt","rev":"ab012cd","size":%d,"content_hash":"%x"}`, len(dBytes), dHash)
	const dStable = "exact Dropbox second import fixture"
	const dChanging = "revision fence test"
	dbRow := func(id, name, rev, contents string) string {
		block := sha256.Sum256([]byte(contents))
		hash := sha256.Sum256(block[:])
		return fmt.Sprintf(`{".tag":"file","id":%q,"name":%q,"path_lower":%q,"rev":%q,"size":%d,"content_hash":"%x"}`, id, name, "/approved/"+strings.ToLower(name), rev, len(contents), hash)
	}
	dbChange := func() string {
		if dropboxChanged.Load() {
			return dbRow("id:Changed", "changed.txt", "ab012aa", "changed by provider")
		}
		return dbRow("id:Changed", "changed.txt", "ab012bb", dChanging)
	}

	var fillPuts atomic.Int32
	var exportFail atomic.Bool
	var baiduFail, baiduRevokeManual, baiduSelectedDownloadChanged atomic.Bool
	var baiduSelectedDownloadBodies atomic.Int32
	var baiduSelectionDisappears atomic.Bool
	var baiduSelectionDisappearingBodies atomic.Int32
	var baiduMetadataOnly atomic.Bool
	var baiduMetadataOnlyHits, baiduMetadataOnlyBodies atomic.Int32
	var baiduBatchMoveAfterBody atomic.Bool
	var baiduBatchMovedBodies atomic.Int32
	const changedDownloadName, changedDownloadData = "provider-renamed.txt", "changed bytes after the reviewed directory listing"
	var baiduManualBodies atomic.Int32
	var baiduBrowseRevoked atomic.Bool
	baiduManualGrantRevoke := os.Getenv("HAPPY_TEST_BAIDU_MANUAL_GRANT_REVOKE") == "1"
	var fillRace atomic.Bool
	fillRemote := map[string]string{"Equal.TXT": "exact same case-alias bytes", "Conflict.TXT": "their original bytes"}
	const expectedNew = "new bytes from Happy"
	const raceContent = "bytes from another authorized sync"
	fillMeta := func(name, text string) string {
		part := sha256.Sum256([]byte(text))
		sum := sha256.Sum256(part[:])
		return fmt.Sprintf(`{".tag":"file","id":%q,"name":%q,"path_lower":%q,"rev":"012abc012abc","size":%d,"content_hash":"%x"}`, "id:"+strings.TrimSuffix(name, filepath.Ext(name)), name, "/approved/"+strings.ToLower(name), len(text), sum)
	}
	const bBytes = "exact Baidu Netdisk fixture bytes"
	const bExtra = "another selected Baidu file, independently verified"
	if official115 {
		official115Fixture = configureOwnedOfficial115(t, s)
		if os.Getenv("HAPPY_TEST_115_OFFICIAL_SCHEDULE") == "1" {
			s.storageScheduleInterval = 4 * time.Second
		}
	}
	if officialAlipan {
		officialAlipanFixture = configureOwnedAlipanOpen(t, s)
	}
	peer := startHTTPS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if officialAlipan && r.URL.Path == "/owned/alipan-open" {
			officialAlipanFixture.consent(t, r, w)
			return
		}
		if official115 && r.URL.Path == "/owned/115-open" {
			official115Fixture.consent(t, r, w)
			return
		}
		q := r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		provider := ""
		if r.URL.Path == "/owned/google" {
			provider = "google"
			stateMu.Lock()
			gChallenge = q.Get("code_challenge")
			stateMu.Unlock()
			if q.Get("scope") != "https://www.googleapis.com/auth/drive.file" || q.Get("code_challenge_method") != "S256" {
				t.Error("Google browser protection mismatch")
				w.WriteHeader(403)
				return
			}
		}
		if baiduDirectory && r.URL.Path == "/owned/baidu-dir" {
			if q.Get("authorization_type") != "directory" || q.Get("scope") != "basic,netdisk" || q.Get("redirect_uri") != loopback || len(q.Get("state")) != 43 || q.Get("response_type") != "code" {
				t.Error("invalid official directory consent")
				w.WriteHeader(403)
				return
			}
			stateMu.Lock()
			directoryState = q.Get("state")
			stateMu.Unlock()
			params := url.Values{"state": {q.Get("state")}, "code": {"owned-baidu-dir"}}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			refused := url.Values{"state": {q.Get("state")}, "error": {"access_denied"}}
			fmt.Fprintf(w, `<!doctype html><title>Owned directory approval</title><a id="approve" href="%s">Approve directory</a><a id="deny" href="%s">Deny directory</a>`,
				html.EscapeString(loopback+"?"+params.Encode()), html.EscapeString(loopback+"?"+refused.Encode()))
			return
		}
		if r.URL.Path == "/owned/baidu" {
			provider = "baidu"
			if q.Get("scope") != "basic,netdisk" {
				t.Error("Baidu scope mismatch")
				w.WriteHeader(403)
				return
			}
		}
		if r.URL.Path == "/owned/dropbox" {
			provider = "dropbox"
			stateMu.Lock()
			if q.Get("scope") == "files.content.write" && fillEnabled {
				dWriteChallenge = q.Get("code_challenge")
				provider = "dropbox-write"
			} else {
				dChallenge = q.Get("code_challenge")
			}
			stateMu.Unlock()
			if (q.Get("scope") != "files.metadata.read files.content.read" && !(fillEnabled && q.Get("scope") == "files.content.write")) || q.Get("token_access_type") != "online" || q.Get("code_challenge_method") != "S256" {
				t.Error("Dropbox consent scope mismatch")
				w.WriteHeader(403)
				return
			}
		}
		if provider != "" {
			want := app.URL + regionalPrefix + provider + "/oauth/callback"
			if provider == "dropbox-write" {
				want = app.URL + regionalPrefix + "dropbox/write/oauth/callback"
			}
			if q.Get("redirect_uri") != want || len(q.Get("state")) != 43 || q.Get("response_type") != "code" {
				t.Error("provider received invalid callback")
				w.WriteHeader(403)
				return
			}
			v := url.Values{"state": {q.Get("state")}, "code": {"owned-" + provider}}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, `<!doctype html><title>Owned authorization test</title><a id="approve" href="%s">Approve %s</a>`, html.EscapeString(want+"?"+v.Encode()), provider)
			return
		}
		// Chrome may fetch an icon from the local consent page. This is not a
		// provider request; retain the strict provider count for every other path.
		if host, _, err := net.SplitHostPort(r.Host); err == nil &&
			(host == "localhost" || host == "127.0.0.1") &&
			r.Method == http.MethodGet && r.URL.Path == "/favicon.ico" && r.URL.RawQuery == "" {
			t.Log("browser fetched the loopback consent icon, not a provider API")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		calls.Add(1)
		switch r.Host {
		case "oauth2.googleapis.com":
			if r.Method != "POST" || r.URL.Path != "/token" || r.ParseForm() != nil {
				t.Error("Google token request")
				w.WriteHeader(403)
				return
			}
			hash := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			stateMu.Lock()
			c := gChallenge
			stateMu.Unlock()
			if r.PostForm.Get("code") != "owned-google" || r.PostForm.Get("client_secret") != "owned-google-secret" ||
				base64.RawURLEncoding.EncodeToString(hash[:]) != c || c == "" {
				t.Error("Google token binding")
				w.WriteHeader(403)
				return
			}
			io.WriteString(w, `{"access_token":"only-google-token","scope":"https://www.googleapis.com/auth/drive.file","token_type":"Bearer","expires_in":3600}`)
		case "openapi.baidu.com":
			if r.Method != "GET" || r.URL.Path != "/oauth/2.0/token" || q.Get("client_secret") != "owned-baidu-secret" || q.Get("code") != "owned-baidu" ||
				q.Get("redirect_uri") != app.URL+regionalPrefix+"baidu/oauth/callback" {
				t.Error("Baidu token binding")
				w.WriteHeader(403)
				return
			}
			io.WriteString(w, `{"access_token":"only-baidu-token","scope":"basic netdisk","expires_in":2592000,"refresh_token":"discard-this"}`)
		case "www.googleapis.com":
			if r.Header.Get("Authorization") != "Bearer only-google-token" || q.Get("access_token") != "" {
				t.Error("Google credential")
				w.WriteHeader(403)
				return
			}
			items := map[string][4]string{"GoogleFile": {"google.txt", gBytes, "2", "true"}}
			if googleImport {
				items["TwinA"] = [4]string{"同名.txt", "first different content", "3", "true"}
				items["TwinB"] = [4]string{"同名.txt", "second different content", "4", "true"}
				items["OlderUnpicked"] = [4]string{"以前授权.txt", "this app opened me previously", "5", "true"}
				items["Replace"] = [4]string{"随后变更.txt", "v1 bytes", "9007199254740993", "true"}
				items["Denied"] = [4]string{"禁止下载.txt", "provider denies", "7", "false"}
				if driveVersionChanged.Load() {
					items["Replace"] = [4]string{"随后变更.txt", "v2 bytes", "9007199254740994", "true"}
				}
			}
			entry := func(id string) string {
				if doc, ok := docs[id]; ok {
					return fmt.Sprintf(`{"id":%q,"name":%q,"mimeType":"application/vnd.google-apps.%s","parents":["GoogleFolder"],"version":"9007199254740997","trashed":false,"isAppAuthorized":true,"capabilities":{"canDownload":true}}`, id, doc.name, doc.native)
				}
				record := items[id]
				return fmt.Sprintf(`{"id":%q,"name":%q,"mimeType":"text/plain","parents":["GoogleFolder"],"version":%q,"size":%q,"trashed":false,"isAppAuthorized":true,"sha256Checksum":"%x","capabilities":{"canDownload":%s}}`, id, record[0], record[2], strconv.Itoa(len(record[1])), sha256.Sum256([]byte(record[1])), record[3])
			}
			switch r.URL.Path {
			case "/drive/v3/files/generateIds":
				if !googleUpload || r.Method != "GET" || q.Get("count") != "1" || q.Get("space") != "drive" || q.Get("type") != "files" {
					w.WriteHeader(403)
					return
				}
				googleAlloc.Add(1)
				io.WriteString(w, `{"ids":["GoogleReserved"],"space":"drive","kind":"drive#generatedIds"}`)
			case "/upload/drive/v3/files":
				if !googleUpload || r.Method != "POST" || q.Get("uploadType") != "multipart" {
					w.WriteHeader(403)
					return
				}
				kind, param, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
				if e != nil || kind != "multipart/related" || param["boundary"] == "" {
					t.Error("bad create wire")
					w.WriteHeader(400)
					return
				}
				m := multipart.NewReader(r.Body, param["boundary"])
				h, e := m.NextPart()
				if e != nil {
					t.Error(e)
					w.WriteHeader(400)
					return
				}
				var in struct {
					ID, Name, MimeType string
					Parents            []string
				}
				if json.NewDecoder(h).Decode(&in) != nil || in.ID != "GoogleReserved" || in.Name != "新文件.txt" || in.MimeType != "application/octet-stream" || len(in.Parents) != 1 || in.Parents[0] != "GoogleFolder" {
					t.Error("upload escaped exact intended identity")
					w.WriteHeader(400)
					return
				}
				b, e := m.NextPart()
				if e != nil {
					t.Error(e)
					w.WriteHeader(400)
					return
				}
				got, e := io.ReadAll(io.LimitReader(b, 1024))
				if e != nil || string(got) != googleUploadBytes {
					t.Error("create bytes differed")
					w.WriteHeader(400)
					return
				}
				if googleWrites.Add(1) != 1 {
					t.Error("duplicate create")
					w.WriteHeader(409)
					return
				}
				stateMu.Lock()
				googleCreated = string(got)
				stateMu.Unlock()
				w.WriteHeader(503) // Accepted independently; no definitive receipt.
			case "/drive/v3/files/GoogleReserved":
				stateMu.Lock()
				data := googleCreated
				stateMu.Unlock()
				if !googleUpload || googleHidden.Load() || data == "" {
					w.WriteHeader(404)
					return
				}
				if q.Get("alt") == "media" {
					io.WriteString(w, data)
					return
				}
				fmt.Fprintf(w, `{"id":"GoogleReserved","name":"新文件.txt","mimeType":"application/octet-stream","parents":["GoogleFolder"],"version":"2","trashed":false,"size":%q,"sha256Checksum":"%x","capabilities":{"canDownload":true}}`, strconv.Itoa(len(data)), sha256.Sum256([]byte(data)))
			case "/drive/v3/files/GoogleFolder":
				io.WriteString(w, `{"id":"GoogleFolder","name":"owned","mimeType":"application/vnd.google-apps.folder","version":"1","trashed":false,"capabilities":{"canAddChildren":true}}`)
			case "/drive/v3/files/NeighborFile":
				io.WriteString(w, `{"id":"NeighborFile","name":"foreign.txt","parents":["Neighbor"],"mimeType":"text/plain","version":"1","size":"4","trashed":false}`)
			case "/drive/v3/files":
				if q.Get("q") != "'GoogleFolder' in parents and trashed = false" {
					t.Error("unexpected folder scope")
					w.WriteHeader(403)
					return
				}
				entries := []string{entry("GoogleFile")}
				if googleImport {
					for _, id := range []string{"TwinA", "TwinB", "OlderUnpicked", "Replace", "Denied", "GoogleDoc", "GoogleSheet", "GoogleSlide", "GoogleOldDoc"} {
						entries = append(entries, entry(id))
					}
				}
				fmt.Fprintf(w, `{"files":[%s]}`, strings.Join(entries, ","))
			default:
				id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
				if key, export := strings.CutSuffix(id, "/export"); export {
					doc, ok := docs[key]
					if !ok || key == "GoogleOldDoc" || q.Get("mimeType") != doc.mime || r.Method != "GET" {
						t.Error("invalid Google native document request")
						w.WriteHeader(403)
						return
					}
					docHits.Add(1)
					w.Header().Set("Content-Type", doc.mime)
					w.Write(doc.data)
					return
				}
				if _, ok := docs[id]; ok {
					io.WriteString(w, entry(id))
					return
				}
				record, ok := items[id]
				if !ok {
					w.WriteHeader(404)
					return
				}
				if q.Get("alt") == "media" {
					if id != "GoogleFile" {
						restrictedMedia.Add(1)
					}
					io.WriteString(w, record[1])
				} else {
					io.WriteString(w, entry(id))
				}
			}
		case "pan.baidu.com":
			if baiduDirectory && r.URL.Path == "/xpan/oauth/get" {
				stateMu.Lock()
				state := directoryState
				stateMu.Unlock()
				if q.Get("method") != "token" || q.Get("client_id") != "ownedBaidu" || q.Get("client_secret") != "owned-baidu-secret" || q.Get("state") != state ||
					state == "" || q.Get("redirect_uri") != loopback || q.Get("code") != "owned-baidu-dir" {
					t.Error("invalid official exchange")
					w.WriteHeader(403)
					return
				}
				exchanges := directoryExchanges.Add(1)
				token := tokenForGrant(exchanges)
				directory := "/approved"
				if directoryNarrow.Load() {
					directory = "/approved-elsewhere"
				}
				fmt.Fprintf(w, `{"errno":0,"data":{"access_token":%q,"scope":"basic,netdisk","authorized_paths":[%q],"expires_in":1800,"redirect_uri":%q}}`, token, directory, loopback+"?state="+url.QueryEscape(state))
				return
			}
			if !isBaiduToken(q.Get("access_token")) || r.Header.Get("Authorization") != "" {
				t.Error("Baidu credential")
				w.WriteHeader(403)
				return
			}
			switch r.URL.Path {
			case "/rest/2.0/xpan/nas":
				if (!baiduTimedPair && !baiduTimedUpload && !baiduSyncRelay) || r.Method != "GET" || q.Get("method") != "uinfo" {
					t.Error("unexpected Baidu account lookup")
					w.WriteHeader(403)
					return
				}
				uk := 9223372036854775000
				if presetWrong.Load() {
					uk--
				}
				fmt.Fprintf(w, `{"errno":0,"uk":%d,"baidu_name":"do not retain this label"}`, uk)
			case "/rest/2.0/xpan/file":
				if baiduFill && r.Method == "POST" && (q.Get("method") == "precreate" || q.Get("method") == "create") {
					baiduFillWrites.Add(1)
					if r.ParseForm() != nil {
						t.Error("bad fill form")
						w.WriteHeader(400)
						return
					}
					path := r.PostForm.Get("path")
					plain := "/approved/" + fillNewName
					unknown := "/approved/" + fillUnknownName
					coldOut := baiduPreset && presetNew.Load() && path == "/approved/"+presetOutFile
					payload := fillNewPayload
					if coldOut {
						payload = presetOutBytes
					}
					sum := fmt.Sprintf(`["%x"]`, md5.Sum([]byte(payload)))
					if (path != plain && path != unknown && !coldOut) || r.PostForm.Get("rtype") != "0" ||
						r.PostForm.Get("size") != strconv.Itoa(len(payload)) || r.PostForm.Get("block_list") != sum {
						t.Error("Baidu fill attempted conflicted/unknown scope or wrong bytes")
						w.WriteHeader(400)
						return
					}
					stateMu.Lock()
					defer stateMu.Unlock()
					if (path == plain && fillStored != "") || (path == unknown && fillLost != "") || (coldOut && presetOutStored != "") {
						t.Error("Baidu fill repeated a write")
						w.WriteHeader(409)
						return
					}
					if coldOut {
						if q.Get("method") == "precreate" {
							fmt.Fprint(w, `{"errno":0,"return_type":1,"uploadid":"owned-fill","block_list":[0]}`)
							return
						}
						if r.PostForm.Get("uploadid") != "owned-fill" || presetOutSent != presetOutBytes {
							t.Error("cold Baidu create without exact part")
							w.WriteHeader(400)
							return
						}
						presetOutStored = presetOutSent
						fmt.Fprintf(w, `{"errno":0,"fs_id":75,"path":%q,"size":%d,"isdir":0}`, path, len(presetOutStored))
						return
					}
					if q.Get("method") == "precreate" {
						fillSent = ""
						if path == unknown && (earlyWrite != "" || baiduPair) {
							// Precreate itself may land bytes. Unless an identity
							// was returned, our deliberately stale read view cannot
							// verify it. This must not reach part/final create.
							fillLost = fillNewPayload
							if earlyWrite == "instant" {
								fmt.Fprint(w, `{"errno":0,"return_type":2,"uploadid":""}`)
							} else {
								conn, _, err := http.NewResponseController(w).Hijack()
								if err != nil {
									t.Error("cannot lose the precreate response", err)
									w.WriteHeader(503)
									return
								}
								_ = conn.Close()
							}
							return
						}
						fmt.Fprint(w, `{"errno":0,"return_type":1,"uploadid":"owned-fill","block_list":[0]}`)
						return
					}
					if r.PostForm.Get("uploadid") != "owned-fill" || fillSent != fillNewPayload {
						t.Error("invalid Baidu fill final create")
						w.WriteHeader(400)
						return
					}
					if path == unknown {
						fillLost = fillSent
						if timedUploadGrantLoss {
							fmt.Fprintf(w, `{"errno":0,"fs_id":63,"path":%q,"size":%d,"isdir":0}`, path, len(fillLost))
							return
						}
						w.WriteHeader(503)
						return
					}
					fillStored = fillSent
					fmt.Fprintf(w, `{"errno":0,"fs_id":61,"path":%q,"size":%d,"isdir":0}`, plain, len(fillStored))
					return
				}
				if baiduUpload && r.Method == "POST" && (q.Get("method") == "precreate" || q.Get("method") == "create") {
					baiduWrites.Add(1)
					expected := "/approved/baidu.txt"
					if baiduUnknown.Load() {
						expected = "/approved/unknown.txt"
					}
					if baiduIncompletePart.Load() {
						expected = "/approved/incomplete.txt"
					}
					if r.ParseForm() != nil || r.PostForm.Get("path") != expected || r.PostForm.Get("rtype") != "1" || r.PostForm.Get("size") != strconv.Itoa(len(uploadBytes)) || r.PostForm.Get("block_list") != string(chunkHashes) {
						t.Error("Baidu upload scope, bytes or overwrite strategy wrong")
						w.WriteHeader(403)
						return
					}
					if q.Get("method") == "precreate" {
						stateMu.Lock()
						baiduSlice = ""
						stateMu.Unlock()
						io.WriteString(w, `{"errno":0,"return_type":1,"uploadid":"owned-upload","block_list":[1,0]}`)
						return
					}
					if r.PostForm.Get("uploadid") != "owned-upload" || baiduIncompletePart.Load() {
						t.Error("wrong Baidu upload ID")
						w.WriteHeader(403)
						return
					}
					stateMu.Lock()
					if baiduUnknown.Load() {
						baiduLost = baiduSlice
					} else {
						baiduCreated = baiduSlice
					}
					stateMu.Unlock()
					if baiduUnknown.Load() {
						w.WriteHeader(503)
						return
					}
					fmt.Fprintf(w, `{"errno":0,"fs_id":51,"path":"/approved/baidu (1).txt","size":%d,"isdir":0}`, len(uploadBytes))
					return
				}
				if q.Get("dir") != "/approved" {
					t.Error("Baidu directory escaped")
					w.WriteHeader(403)
					return
				}
				if baiduSelectionDisappears.Load() && baiduSelectionDisappearingBodies.Load() > 0 {
					io.WriteString(w, `{"errno":0,"list":[]}`)
					return
				}
				if baiduBatchMoveAfterBody.Load() && baiduBatchMovedBodies.Load() > 0 {
					fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":43,"path":"/approved/附录.txt","server_filename":"附录.txt","isdir":0,"size":%d}]}`, len(bExtra))
					return
				}
				if baiduBrowseRevoked.Load() {
					io.WriteString(w, `{"errno":-6}`)
					return
				}
				entry := fmt.Sprintf(`{"fs_id":42,"path":"/approved/baidu.txt","server_filename":"baidu.txt","isdir":0,"size":%d}`, len(bBytes))
				if baiduSelectedDownloadChanged.Load() {
					entry = fmt.Sprintf(`{"fs_id":42,"path":%q,"server_filename":%q,"isdir":0,"size":%d}`, "/approved/"+changedDownloadName, changedDownloadName, len(changedDownloadData))
				}
				if baiduRosterDrift && scheduleMode.Load() == 3 {
					switch q.Get("start") {
					case "0":
						first := baiduDriftListings.Add(1) == 1
						head := `{"fs_id":99,"path":"/approved/first-deleted","server_filename":"first-deleted","isdir":1}`
						if !first {
							// The omitted conflict is still present. After the
							// earlier row was removed, it has shifted to page 1.
							head = fmt.Sprintf(`{"fs_id":43,"path":"/approved/附录.txt","server_filename":"附录.txt","isdir":0,"size":%d}`, len(bExtra))
						}
						rows := []string{entry, head}
						for i := range 198 {
							rows = append(rows, fmt.Sprintf(`{"fs_id":%d,"path":"/approved/drift-%d","server_filename":"drift-%d","isdir":1}`, 500+i, i, i))
						}
						fmt.Fprintf(w, `{"errno":0,"list":[%s]}`, strings.Join(rows, ","))
					case "200":
						io.WriteString(w, `{"errno":0,"list":[]}`)
					default:
						t.Error("unexpected drifting listing offset")
						w.WriteHeader(403)
					}
					return
				}
				if mode := scheduleMode.Load(); baiduSchedule && mode != 0 {
					if r.Method != "GET" || q.Get("method") != "list" || q.Get("limit") != "200" {
						t.Error("unexpected method or schedule page size")
						w.WriteHeader(403)
						return
					}
					switch q.Get("start") {
					case "0":
						candidate := fmt.Sprintf(`{"fs_id":71,"path":"/approved/scheduled-new.txt","server_filename":"scheduled-new.txt","isdir":0,"size":%d}`, len(bExtra))
						if mode == 4 && scheduleDriftContent.Load() != 0 {
							candidate = `{"fs_id":200,"path":"/approved/changed","server_filename":"changed","isdir":1}`
						}
						rows := []string{entry, candidate}
						for i := range 198 {
							rows = append(rows, fmt.Sprintf(`{"fs_id":%d,"path":"/approved/test-dir-%d","server_filename":"test-dir-%d","isdir":1}`, 300+i, i, i))
						}
						fmt.Fprintf(w, `{"errno":0,"list":[%s]}`, strings.Join(rows, ","))
					case "200":
						scheduleNext.Add(1)
						if mode == 1 {
							io.WriteString(w, `{"errno":-6}`)
						} else {
							io.WriteString(w, `{"errno":0,"list":[]}`)
						}
					default:
						t.Error("unexpected schedule offset")
						w.WriteHeader(403)
					}
					return
				}
				if verifyDrift.Load() && verifyPages.Add(1) == 2 {
					// The authorized roster changed after an exact body read.
					// The verifier must withhold the apparent match.
					fmt.Fprint(w, `{"errno":0,"list":[]}`)
					return
				}
				if baiduUploadRecovery {
					stateMu.Lock()
					if baiduLost != "" {
						entry += fmt.Sprintf(`,{"fs_id":52,"path":"/approved/unknown.txt","server_filename":"unknown.txt","isdir":0,"size":%d}`, len(baiduLost))
					}
					stateMu.Unlock()
				}
				if exportEnabled {
					entry += fmt.Sprintf(`,{"fs_id":43,"path":"/approved/附录.txt","server_filename":"附录.txt","isdir":0,"size":%d}`, len(bExtra))
				}
				if baiduPair {
					entry += fmt.Sprintf(` ,{"fs_id":72,"path":"/approved/z-inbound.txt","server_filename":"z-inbound.txt","isdir":0,"size":%d}`, len(pairSecond))
				}
				if baiduPreset && presetNew.Load() {
					entry += fmt.Sprintf(`,{"fs_id":74,"path":"/approved/%s","server_filename":%q,"isdir":0,"size":%d}`, presetFile, presetFile, len(presetBytes))
				}
				if baiduTimedPair && pairNewRemote.Load() {
					entry += fmt.Sprintf(`,{"fs_id":73,"path":"/approved/later-remote.txt","server_filename":"later-remote.txt","isdir":0,"size":%d}`, len(pairLater))
				}
				if baiduFill {
					stateMu.Lock()
					if presetOutStored != "" {
						entry += fmt.Sprintf(`,{"fs_id":75,"path":"/approved/%s","server_filename":%q,"isdir":0,"size":%d}`, presetOutFile, presetOutFile, len(presetOutStored))
					}
					if fillStored != "" {
						entry += fmt.Sprintf(`,{"fs_id":61,"path":"/approved/%s","server_filename":%q,"isdir":0,"size":%d}`, fillNewName, fillNewName, len(fillStored))
					}
					stateMu.Unlock()
				}
				fmt.Fprintf(w, `{"errno":0,"list":[%s]}`, entry)
			case "/rest/2.0/xpan/multimedia":
				if baiduPreset && q.Get("fsids") == "[75]" {
					stateMu.Lock()
					data := presetOutStored
					stateMu.Unlock()
					if data == "" {
						w.WriteHeader(404)
						return
					}
					fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":75,"path":"/approved/%s","filename":%q,"isdir":0,"size":%d,"md5":"%x","dlink":"https://d.pcs.baidu.com/file/preset-upload"}]}`, presetOutFile, presetOutFile, len(data), md5.Sum([]byte(data)))
					return
				}
				if baiduPreset && presetNew.Load() && q.Get("fsids") == "[74]" {
					fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":74,"path":"/approved/%s","filename":%q,"isdir":0,"size":%d,"md5":"%x","dlink":"https://d.pcs.baidu.com/file/preset-new"}]}`, presetFile, presetFile, len(presetBytes), md5.Sum([]byte(presetBytes)))
					return
				}
				if baiduSchedule && q.Get("fsids") == "[71]" && (scheduleMode.Load() == 2 || scheduleMode.Load() == 4) && isBaiduToken(q.Get("access_token")) {
					fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":71,"path":"/approved/scheduled-new.txt","filename":"scheduled-new.txt","isdir":0,"size":%d,"md5":"%x","dlink":"https://d.pcs.baidu.com/file/scheduled"}]}`, len(bExtra), md5.Sum([]byte(bExtra)))
					return
				}
				if timedUploadGrantLoss && q.Get("fsids") == "[63]" {
					io.WriteString(w, `{"errno":-6}`)
					return
				}
				if baiduFill && q.Get("fsids") == "[61]" {
					stateMu.Lock()
					data := fillStored
					stateMu.Unlock()
					if data == "" {
						w.WriteHeader(404)
						return
					}
					fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":61,"path":"/approved/%s","filename":%q,"isdir":0,"size":%d,"md5":"%x","dlink":"https://d.pcs.baidu.com/file/fill"}]}`, fillNewName, fillNewName, len(data), md5.Sum([]byte(data)))
					return
				}
				if baiduUploadRecovery && q.Get("fsids") == "[52]" {
					stateMu.Lock()
					data := baiduLost
					stateMu.Unlock()
					if data == "" {
						w.WriteHeader(404)
						return
					}
					fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":52,"path":"/approved/unknown.txt","filename":"unknown.txt","isdir":0,"size":%d,"md5":"%x","dlink":"https://d.pcs.baidu.com/file/manual-unknown"}]}`, len(data), md5.Sum([]byte(data)))
					return
				}
				if baiduUpload && q.Get("fsids") == "[51]" {
					fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":51,"path":"/approved/baidu (1).txt","filename":"baidu (1).txt","isdir":0,"size":%d,"md5":"%x","dlink":"https://d.pcs.baidu.com/file/new"}]}`, len(uploadBytes), md5.Sum([]byte(uploadBytes)))
					return
				}
				if baiduPair && q.Get("fsids") == "[72]" {
					fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":72,"path":"/approved/z-inbound.txt","filename":"z-inbound.txt","isdir":0,"size":%d,"md5":"%x","dlink":"https://d.pcs.baidu.com/file/pair-second"}]}`, len(pairSecond), md5.Sum([]byte(pairSecond)))
					return
				}
				if baiduTimedPair && pairNewRemote.Load() && q.Get("fsids") == "[73]" {
					fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":73,"path":"/approved/later-remote.txt","filename":"later-remote.txt","isdir":0,"size":%d,"md5":"%x","dlink":"https://d.pcs.baidu.com/file/pair-later"}]}`, len(pairLater), md5.Sum([]byte(pairLater)))
					return
				}
				if exportEnabled && q.Get("fsids") == "[43]" {
					fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":43,"path":"/approved/附录.txt","filename":"附录.txt","isdir":0,"size":%d,"md5":"%x","dlink":"https://d.pcs.baidu.com/file/extra"}]}`, len(bExtra), md5.Sum([]byte(bExtra)))
					return
				}
				if q.Get("fsids") != "[42]" {
					t.Error("wrong file identity")
					w.WriteHeader(403)
					return
				}
				if baiduRevokeManual.Load() && baiduManualBodies.Load() > 0 {
					io.WriteString(w, `{"errno":-6}`)
					return
				}
				if baiduMetadataOnly.Load() && !q.Has("dlink") {
					baiduMetadataOnlyHits.Add(1)
					fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":42,"path":"/approved/baidu.txt","filename":"baidu.txt","isdir":0,"size":%d,"md5":"%x"}]}`, len(bBytes), md5.Sum([]byte(bBytes)))
					return
				}
				if baiduSelectedDownloadChanged.Load() {
					fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":42,"path":%q,"filename":%q,"isdir":0,"size":%d,"md5":"%x","dlink":"https://d.pcs.baidu.com/file/owned"}]}`, "/approved/"+changedDownloadName, changedDownloadName, len(changedDownloadData), md5.Sum([]byte(changedDownloadData)))
					return
				}
				fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":42,"path":"/approved/baidu.txt","filename":"baidu.txt","isdir":0,"size":%d,"md5":"%x","dlink":"https://d.pcs.baidu.com/file/owned"}]}`, len(bBytes), md5.Sum([]byte(bBytes)))
			default:
				w.WriteHeader(404)
			}
		case "api.dropboxapi.com":
			if r.Method != "POST" {
				w.WriteHeader(405)
				return
			}
			if r.URL.Path == "/oauth2/token" {
				if r.ParseForm() != nil {
					w.WriteHeader(400)
					return
				}
				d := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
				stateMu.Lock()
				challenge := dChallenge
				kind := r.PostForm.Get("code")
				if kind == "owned-dropbox-write" {
					challenge = dWriteChallenge
				}
				stateMu.Unlock()
				if (kind != "owned-dropbox" && !(fillEnabled && kind == "owned-dropbox-write")) || r.PostForm.Get("client_secret") != "owned-dropbox-secret" || challenge != base64.RawURLEncoding.EncodeToString(d[:]) {
					t.Error("Dropbox proof key binding")
					w.WriteHeader(403)
					return
				}
				if kind == "owned-dropbox-write" {
					io.WriteString(w, `{"access_token":"only-dropbox-writer","token_type":"bearer","scope":"files.content.write","account_id":"dbid:OwnedFixture","expires_in":14400}`)
				} else {
					io.WriteString(w, `{"access_token":"only-dropbox-token","token_type":"bearer","scope":"files.content.read files.metadata.read","account_id":"dbid:OwnedFixture","expires_in":14400}`)
				}
				return
			}
			if r.Header.Get("Authorization") != "Bearer only-dropbox-token" {
				t.Error("Dropbox bearer")
				w.WriteHeader(403)
				return
			}
			var body struct {
				Path, Cursor string
				Recursive    bool
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				w.WriteHeader(400)
				return
			}
			switch r.URL.Path {
			case "/2/files/list_folder":
				if body.Path != "/approved" || body.Recursive {
					t.Error("Dropbox selected path")
					w.WriteHeader(403)
					return
				}
				fmt.Fprintf(w, `{"entries":[%s],"cursor":"dbx-continued","has_more":true}`, dMeta)
			case "/2/files/list_folder/continue":
				if body.Cursor != "dbx-continued" {
					t.Error("Dropbox cursor")
					w.WriteHeader(403)
					return
				}
				if fillEnabled {
					stateMu.Lock()
					if fillRace.Load() {
						fillRemote["Race.TXT"] = raceContent
					}
					var rows []string
					for n, b := range fillRemote {
						rows = append(rows, fillMeta(n, b))
					}
					stateMu.Unlock()
					fmt.Fprintf(w, `{"entries":[%s],"cursor":"dbx-final","has_more":false}`, strings.Join(rows, ","))
				} else {
					if dropboxImport {
						fmt.Fprintf(w, `{"entries":[%s,%s],"cursor":"dbx-final","has_more":false}`, dbRow("id:Stable", "second.txt", "ab012cc", dStable), dbChange())
					} else {
						io.WriteString(w, `{"entries":[],"cursor":"dbx-final","has_more":false}`)
					}
				}
			case "/2/files/get_metadata":
				if dropboxImport && body.Path == "id:Stable" {
					io.WriteString(w, dbRow("id:Stable", "second.txt", "ab012cc", dStable))
					return
				}
				if dropboxImport && body.Path == "id:Changed" {
					io.WriteString(w, dbChange())
					return
				}
				if fillEnabled {
					if body.Path == "/approved" {
						io.WriteString(w, `{".tag":"folder","name":"Approved","id":"id:ApprovedFolder","path_lower":"/approved"}`)
						return
					}
					stateMu.Lock()
					for n, b := range fillRemote {
						if body.Path == "id:"+strings.TrimSuffix(n, filepath.Ext(n)) {
							io.WriteString(w, fillMeta(n, b))
							stateMu.Unlock()
							return
						}
					}
					stateMu.Unlock()
				}
				if body.Path != "id:DropboxFile" {
					t.Error("Dropbox file ID")
					w.WriteHeader(404)
					return
				}
				io.WriteString(w, dMeta)
			default:
				w.WriteHeader(404)
			}
		case "content.dropboxapi.com":
			if dropboxImport && r.Method == "POST" && r.URL.Path == "/2/files/download" && r.Header.Get("Authorization") == "Bearer only-dropbox-token" {
				switch r.Header.Get("Dropbox-API-Arg") {
				case `{"path":"id:Stable"}`:
					w.Header().Set("Dropbox-API-Result", dbRow("id:Stable", "second.txt", "ab012cc", dStable))
					io.WriteString(w, dStable)
					return
				case `{"path":"id:Changed"}`:
					dropboxChangedByteRequests.Add(1)
					w.WriteHeader(409)
					return
				}
			}
			if fillEnabled && r.URL.Path == "/2/files/upload" {
				fillPuts.Add(1)
				b, _ := io.ReadAll(r.Body)
				h := r.Header.Get("Dropbox-API-Arg")
				if r.Header.Get("Authorization") != "Bearer only-dropbox-writer" || !strings.Contains(h, `"path":"id:ApprovedFolder/New.txt"`) ||
					!strings.Contains(h, `"mode":"add"`) || !strings.Contains(h, `"strict_conflict":true`) || !strings.Contains(h, `"autorename":false`) || string(b) != expectedNew {
					t.Error("Dropbox fill attempted unreviewed or replacing write")
					w.WriteHeader(400)
					return
				}
				stateMu.Lock()
				if _, exists := fillRemote["New.txt"]; exists {
					stateMu.Unlock()
					t.Error("duplicate write attempt")
					w.WriteHeader(409)
					return
				}
				fillRemote["New.txt"] = string(b)
				stateMu.Unlock()
				io.WriteString(w, fillMeta("New.txt", string(b)))
				return
			}
			if fillEnabled && r.Method == "POST" && r.URL.Path == "/2/files/download" && r.Header.Get("Authorization") == "Bearer only-dropbox-token" {
				stateMu.Lock()
				for n, b := range fillRemote {
					if r.Header.Get("Dropbox-API-Arg") == `{"path":"id:`+strings.TrimSuffix(n, filepath.Ext(n))+`"}` {
						if n == "Equal.TXT" && exportFail.Load() {
							w.WriteHeader(503)
							stateMu.Unlock()
							return
						}
						w.Header().Set("Dropbox-API-Result", strings.Replace(fillMeta(n, b), `".tag":"file",`, "", 1))
						io.WriteString(w, b)
						stateMu.Unlock()
						return
					}
				}
				stateMu.Unlock()
			}

			if r.Method != "POST" || r.URL.Path != "/2/files/download" || r.Header.Get("Dropbox-API-Arg") != `{"path":"id:DropboxFile"}` || r.Header.Get("Authorization") != "Bearer only-dropbox-token" {
				t.Error("Dropbox binary request")
				w.WriteHeader(403)
				return
			}
			w.Header().Set("Dropbox-API-Result", strings.Replace(dMeta, `".tag":"file",`, "", 1))
			io.WriteString(w, dBytes)
		case "d.pcs.baidu.com":
			if baiduPreset && r.URL.Path == "/file/preset-upload" && isBaiduToken(q.Get("access_token")) {
				stateMu.Lock()
				data := presetOutStored
				stateMu.Unlock()
				io.WriteString(w, data)
				return
			}
			if baiduPreset && presetNew.Load() && r.URL.Path == "/file/preset-new" && isBaiduToken(q.Get("access_token")) {
				io.WriteString(w, presetBytes)
				return
			}
			if baiduTimedPair && pairNewRemote.Load() && r.URL.Path == "/file/pair-later" && isBaiduToken(q.Get("access_token")) {
				io.WriteString(w, pairLater)
				return
			}
			if baiduPair && r.URL.Path == "/file/pair-second" && isBaiduToken(q.Get("access_token")) {
				if pairInboundUnavailable.Load() {
					w.WriteHeader(503)
				} else {
					io.WriteString(w, pairSecond)
				}
				return
			}
			if baiduFill && r.URL.Path == "/rest/2.0/pcs/superfile2" && q.Get("uploadid") == "owned-fill" {
				baiduFillWrites.Add(1)
				path := q.Get("path")
				coldOut := baiduPreset && presetNew.Load() && path == "/approved/"+presetOutFile
				if (path != "/approved/"+fillNewName && path != "/approved/"+fillUnknownName && !coldOut) ||
					r.Method != "POST" || !isBaiduToken(q.Get("access_token")) || q.Get("method") != "upload" || q.Get("partseq") != "0" {
					t.Error("Baidu fill part outside approved scope")
					w.WriteHeader(400)
					return
				}
				f, _, e := r.FormFile("file")
				if e != nil {
					t.Error(e)
					w.WriteHeader(400)
					return
				}
				data, e := io.ReadAll(f)
				f.Close()
				payload := fillNewPayload
				if coldOut {
					payload = presetOutBytes
				}
				if e != nil || string(data) != payload {
					t.Error("Baidu fill part mismatch")
					w.WriteHeader(400)
					return
				}
				stateMu.Lock()
				if coldOut {
					presetOutSent = string(data)
				} else {
					fillSent = string(data)
				}
				stateMu.Unlock()
				fmt.Fprintf(w, `{"errno":0,"md5":"%x"}`, md5.Sum(data))
				return
			}
			if baiduFill && r.URL.Path == "/file/fill" && isBaiduToken(q.Get("access_token")) {
				stateMu.Lock()
				data := fillStored
				stateMu.Unlock()
				io.WriteString(w, data)
				return
			}
			if baiduUpload && r.URL.Path == "/rest/2.0/pcs/superfile2" {
				baiduWrites.Add(1)
				if r.Method != "POST" || q.Get("method") != "upload" || !isBaiduToken(q.Get("access_token")) || q.Get("uploadid") != "owned-upload" || q.Get("type") != "tmpfile" {
					t.Error("Baidu chunk upload contract")
					w.WriteHeader(403)
					return
				}
				file, _, e := r.FormFile("file")
				if e != nil {
					t.Error(e)
					w.WriteHeader(403)
					return
				}
				data, e := io.ReadAll(file)
				file.Close()
				wantOffset := 0
				want := uploadBytes[:uploadPartSize]
				switch q.Get("partseq") {
				case "0":
				case "1":
					wantOffset = uploadPartSize
					want = uploadBytes[uploadPartSize:]
				default:
					t.Error("unexpected Baidu chunk number")
					w.WriteHeader(403)
					return
				}
				if e != nil || string(data) != want {
					t.Error("Baidu chunk upload bytes")
					w.WriteHeader(403)
					return
				}
				if baiduIncompletePart.Load() && q.Get("partseq") == "1" {
					io.WriteString(w, `{"errno":0,"md5":"00000000000000000000000000000000"}`)
					return
				}
				stateMu.Lock()
				if len(baiduSlice) != wantOffset {
					t.Error("Baidu chunks arrived out of order")
				}
				baiduSlice += string(data)
				stateMu.Unlock()
				fmt.Fprintf(w, `{"errno":0,"md5":"%x"}`, md5.Sum(data))
				return
			}
			if baiduUploadRecovery && r.URL.Path == "/file/manual-unknown" && isBaiduToken(q.Get("access_token")) {
				stateMu.Lock()
				stored := baiduLost
				stateMu.Unlock()
				io.WriteString(w, stored)
				return
			}
			if baiduUpload && r.URL.Path == "/file/new" && isBaiduToken(q.Get("access_token")) {
				stateMu.Lock()
				stored := baiduCreated
				stateMu.Unlock()
				io.WriteString(w, stored)
				return
			}
			if baiduSchedule && r.URL.Path == "/file/scheduled" {
				if r.Method != "GET" || !isBaiduToken(q.Get("access_token")) || r.Header.Get("Authorization") != "" {
					t.Error("unexpected scheduled CDN authorization")
					w.WriteHeader(403)
					return
				}
				if scheduleMode.Load() == 4 {
					scheduleDriftContent.Add(1)
				} else {
					scheduleContent.Add(1)
				}
				io.WriteString(w, bExtra)
				return
			}
			if (r.URL.Path != "/file/owned" && !(exportEnabled && r.URL.Path == "/file/extra")) || !isBaiduToken(q.Get("access_token")) || r.Header.Get("User-Agent") != "pan.baidu.com" || r.Header.Get("Authorization") != "" {
				t.Error("Baidu CDN credential")
				w.WriteHeader(403)
				return
			}
			if r.URL.Path == "/file/extra" {
				io.WriteString(w, bExtra)
			} else {
				if baiduFail.Load() {
					w.WriteHeader(503)
					return
				}
				if baiduRevokeManual.Load() {
					baiduManualBodies.Add(1)
				}
				if baiduSelectedDownloadChanged.Load() {
					baiduSelectedDownloadBodies.Add(1)
					io.WriteString(w, changedDownloadData)
					return
				}
				if baiduSelectionDisappears.Load() {
					baiduSelectionDisappearingBodies.Add(1)
				}
				if baiduBatchMoveAfterBody.Load() {
					baiduBatchMovedBodies.Add(1)
				}
				if baiduMetadataOnly.Load() {
					baiduMetadataOnlyBodies.Add(1)
				}
				io.WriteString(w, bBytes)
			}
		default:
			w.WriteHeader(404)
		}
	}))
	defer peer.Close()
	dest, _ := url.Parse(peer.URL)
	transport := regionalTestTransport{dest, peer.Client().Transport}
	if e := s.ConfigureRegionalStorage("google", "owned.apps.googleusercontent.com", "owned-google-secret", "GoogleFolder", transport); e != nil {
		t.Fatal(e)
	}
	if googleUpload {
		googleJournal = filepath.Join(t.TempDir(), "google-journal")
		if e := os.Mkdir(googleJournal, 0700); e != nil {
			t.Fatal(e)
		}
		if e := s.ConfigureRegionalGooglePickerUpload("owned.apps.googleusercontent.com", "owned-google-secret", "GoogleFolder", "1234567890", "synthetic-browser-key", googleJournal, transport); e != nil {
			t.Fatal(e)
		}
	} else if pickerEnabled {
		if e := s.ConfigureRegionalGooglePicker("owned.apps.googleusercontent.com", "owned-google-secret", "", "1234567890", "synthetic-browser-key", transport); e != nil {
			t.Fatal(e)
		}
	}
	var syncRelay string
	if baiduSyncRelay {
		var e error
		syncRelay, e = os.MkdirTemp("", "bdsync.")
		if e != nil {
			t.Fatal(e)
		}
		defer os.RemoveAll(syncRelay)
		relayContext, stop := context.WithCancel(context.Background())
		relayDone := make(chan error, 1)
		go func() { relayDone <- cloudstorage.RunBaiduCallbackRelay(relayContext, syncRelay, loopback) }()
		defer func() {
			stop()
			select {
			case e := <-relayDone:
				if e != nil {
					t.Error(e)
				}
			case <-time.After(3 * time.Second):
				t.Error("sync relay failed to exit")
			}
		}()
		raw, e := url.Parse(loopback)
		if e != nil {
			t.Fatal(e)
		}
		ready := false
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
			conn, e := net.DialTimeout("tcp4", raw.Host, 100*time.Millisecond)
			if e == nil {
				conn.Close()
				ready = true
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !ready {
			t.Fatal("sync relay did not bind")
		}
	}
	configureBaiduWriter := func(target *Server) error {
		if baiduSyncRelay {
			return target.ConfigureRegionalBaiduRelayedSync("ownedBaidu", "owned-baidu-secret", "/approved", loopback, syncRelay, baiduJournal, baiduJournalIdentity, baiduJournalFingerprint, func() bool { return true }, transport)
		}
		return target.ConfigureRegionalBaiduUpload("ownedBaidu", "owned-baidu-secret", "/approved", loopback, baiduJournal, baiduJournalIdentity, baiduJournalFingerprint, transport)
	}
	if baiduUpload || baiduFill {
		baiduJournal = filepath.Join(t.TempDir(), "journal")
		if e := os.Mkdir(baiduJournal, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(baiduJournal, "baidu-journal.identity"), []byte(baiduJournalIdentity+"\n"), 0600); e != nil {
			t.Fatal(e)
		}
		var fingerprintErr error
		baiduJournalFingerprint, fingerprintErr = cloudstorage.BaiduUploadJournalFingerprint(baiduJournal)
		if fingerprintErr != nil {
			t.Fatal(fingerprintErr)
		}
		if e := configureBaiduWriter(s); e != nil {
			t.Fatal(e)
		}
		if baiduSyncRelay {
			c := s.regionalStorage["baidu"]
			if _, e := c.Begin("synthetic-relay-preflight"); e != nil {
				t.Fatalf("relayed writer callback socket unavailable: %v", e)
			}
			c.Disconnect("synthetic-relay-preflight")
		}
	} else if baiduDirectory {
		if e := s.ConfigureRegionalBaiduDirectory("ownedBaidu", "owned-baidu-secret", "/approved", loopback, transport); e != nil {
			t.Fatal(e)
		}
	} else if e := s.ConfigureRegionalStorage("baidu", "ownedBaidu", "owned-baidu-secret", "/approved", transport); e != nil {
		t.Fatal(e)
	}
	if fillEnabled {
		dir, e := filepath.EvalSymlinks(t.TempDir())
		if e != nil {
			t.Fatal(e)
		}
		dir = filepath.Join(dir, "journal")
		if e = os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		if e = s.ConfigureRegionalDropboxFill("ownedDropbox", "owned-dropbox-secret", "/approved", dir, transport); e != nil {
			t.Fatal(e)
		}
		query := s.regionalStorage["dropbox"].Status("none")
		if !query.WriteAvailable {
			t.Fatal("fixture write not available")
		}
	} else {
		if e := s.ConfigureRegionalStorage("dropbox", "ownedDropbox", "owned-dropbox-secret", "/approved", transport); e != nil {
			t.Fatal(e)
		}
	}

	profile := t.TempDir()
	download := t.TempDir()
	sig := sha256.Sum256(app.Certificate().RawSubjectPublicKeyInfo)
	sig2 := sha256.Sum256(peer.Certificate().RawSubjectPublicKeyInfo)
	pins := base64.StdEncoding.EncodeToString(sig[:]) + "," + base64.StdEncoding.EncodeToString(sig2[:])
	if alipanReference {
		ali = newAlipanBrowserFixture(t, app.URL, alipanWrite)
		if alipanProfile || alipanNativeWrite {
			ali.profileData = filepath.Dir(enrolledState)
			ali.nativeWriter = alipanNativeWrite
		}
		ali.attachProfile(t, s, alipanQR)
		extra := sha256.Sum256(ali.api.Certificate().RawSubjectPublicKeyInfo)
		pins += "," + base64.StdEncoding.EncodeToString(extra[:])
	}
	if ref115Enabled {
		ref115 = start115BrowserFixture(t, app.URL, startHTTPS, ref115Write)
		ref115.attach(t, s)
	}
	if quarkProcessEnabled {
		quarkProcess = newOwnedQuarkProcessBrowserFixture(t)
		quarkProcess.attach(t, s)
	} else if quarkEnabled {
		quark = newOwnedQuarkBrowserFixture(t)
		if os.Getenv("HAPPY_TEST_QUARK_WRITE") == "1" {
			quark.writer = newOwnedQuarkWriterFixture(t)
		}
		quark.attach(t, s)
	}
	maps := "MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1"
	// These disposable profiles cannot complete a browser first-run dialog.
	cmd := exec.Command(bin, "--no-first-run", "--no-proxy-server", "--disable-background-networking", "--disable-dev-shm-usage", "--remote-debugging-port=0", "--user-data-dir="+profile, "--host-resolver-rules="+maps, "--ignore-certificate-errors-spki-list="+pins, "about:blank")
	cmd.Env = append(os.Environ(), "XDG_CACHE_HOME="+filepath.Join(profile, "cache"))
	log, e := os.Create(filepath.Join(profile, "chromium.log"))
	if e != nil {
		t.Fatal(e)
	}
	defer log.Close()
	cmd.Stdout = log
	cmd.Stderr = log
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	browserExited := make(chan struct{})
	var browserExitErr error
	go func() {
		browserExitErr = cmd.Wait()
		close(browserExited)
	}()
	// Only report before any navigation or test credentials enter the browser.
	startupLog := func() string {
		logFile, err := os.Open(log.Name())
		if err != nil {
			return ""
		}
		defer logFile.Close()
		output, _ := io.ReadAll(io.LimitReader(logFile, 4096))
		return string(bytes.TrimSpace(output))
	}
	defer func() {
		select {
		case <-browserExited:
			return
		case <-time.After(3 * time.Second):
		}
		_ = cmd.Process.Kill()
		<-browserExited
	}()
	var browserProbe func() any
	wait := func(desc string, check func() bool) {
		t.Helper()
		budget := 8 * time.Second
		if desc == "Chromium debugging port" {
			// Browser process bootstrap is not a product timing assertion.
			// Keep UI waits strict while giving cold hosted runners time to
			// start real Chrome. Process exit still fails immediately.
			budget = 30 * time.Second
		} else if baiduTimedUpload || baiduTimedPair {
			budget = 14 * time.Second
		} else if alipanWrite {
			budget = 22 * time.Second
		} else if quarkEnabled && os.Getenv("HAPPY_TEST_QUARK_TIMED_PAIR") == "1" {
			budget = 18 * time.Second
		}
		poll := 50 * time.Millisecond
		if wallCadenceArmed && strings.HasPrefix(desc, "Alipan timed ") {
			budget = storageScheduleInterval + 25*time.Second
			poll = 750 * time.Millisecond
		}
		for until := time.Now().Add(budget); time.Now().Before(until); time.Sleep(poll) {
			if check() {
				return
			}
		}
		if desc == "Chromium debugging port" {
			t.Logf("Chromium startup output: %q", startupLog())
		} else if browserProbe != nil {
			t.Logf("browser state: %v", browserProbe())
		}
		t.Fatalf("did not observe %s", desc)
	}
	var port string
	wait("Chromium debugging port", func() bool {
		select {
		case <-browserExited:
			t.Fatalf("Chromium exited before opening its debugging port (%v); startup output: %q", browserExitErr, startupLog())
		default:
		}
		b, e := os.ReadFile(filepath.Join(profile, "DevToolsActivePort"))
		if e != nil {
			return false
		}
		port = strings.Split(string(b), "\n")[0]
		return port != ""
	})
	tabs, startTab := regionalBrowserTabs(t, port)
	ws, _, e := websocket.DefaultDialer.Dial(tabs[startTab].WS, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer ws.Close()
	defer func() {
		ws.SetWriteDeadline(time.Now().Add(time.Second))
		_ = ws.WriteJSON(map[string]any{"id": 999999, "method": "Browser.close"})
		select {
		case <-browserExited:
		case <-time.After(1500 * time.Millisecond):
		}
	}()
	id := 0
	call := func(method string, p map[string]any) json.RawMessage {
		t.Helper()
		id++
		if e := ws.WriteJSON(map[string]any{"id": id, "method": method, "params": p}); e != nil {
			t.Fatal(e)
		}
		ws.SetReadDeadline(time.Now().Add(12 * time.Second))
		for {
			var r struct {
				ID     int
				Method string
				Params json.RawMessage
				Result json.RawMessage
				Error  json.RawMessage
			}
			if e := ws.ReadJSON(&r); e != nil {
				t.Fatal(e)
			}
			if r.Method == "Fetch.requestPaused" {
				var ev struct {
					RequestID string `json:"requestId"`
					Request   struct{ URL string }
				}
				if json.Unmarshal(r.Params, &ev) != nil {
					t.Fatal("invalid authored fixture request")
				}
				if pickerEnabled && ev.Request.URL == "https://apis.google.com/js/api.js" {
					if e := ws.WriteJSON(map[string]any{"id": 800000 + id, "method": "Fetch.fulfillRequest", "params": map[string]any{
						"requestId": ev.RequestID, "responseCode": 200, "body": base64.StdEncoding.EncodeToString([]byte(ownedPickerScript)),
						"responseHeaders": []map[string]string{{"name": "Content-Type", "value": "application/javascript"}},
					}}); e != nil {
						t.Fatal(e)
					}
					continue
				}
				u, e := url.Parse(ev.Request.URL)
				provider := ""
				if e == nil && u.Scheme == "https" && u.Host == "accounts.google.com" && u.Path == "/o/oauth2/v2/auth" {
					provider = "google"
				}
				if e == nil && u.Scheme == "https" && u.Host == "openapi.baidu.com" && u.Path == "/oauth/2.0/authorize" {
					provider = "baidu"
				}
				if e == nil && u.Scheme == "https" && u.Host == "www.dropbox.com" && u.Path == "/oauth2/authorize" {
					provider = "dropbox"
				}
				if official115 && e == nil && u.Scheme == "https" && u.Host == "passportapi.115.com" && u.Path == "/open/authorize" {
					provider = "115-open"
				}
				if officialAlipan && e == nil && u.Scheme == "https" && u.Host == alipanOpenAPIHost && u.Path == "/oauth/authorize" {
					provider = "alipan-open"
				}
				if provider == "" {
					t.Fatal("unknown third-party browser request")
				}
				if e = ws.WriteJSON(map[string]any{"id": 900000 + id, "method": "Fetch.fulfillRequest", "params": map[string]any{
					"requestId": ev.RequestID, "responseCode": 302, "responseHeaders": []map[string]string{{"name": "Location", "value": strings.Replace(peer.URL, "127.0.0.1", "localhost", 1) + "/owned/" + provider + "?" + u.RawQuery}},
				}}); e != nil {
					t.Fatal(e)
				}
				continue
			}
			if r.ID != id {
				continue
			}
			if len(r.Error) > 0 {
				if method == "Runtime.evaluate" && (strings.Contains(string(r.Error), "Inspected target navigated or closed") || strings.Contains(string(r.Error), "Cannot find context")) {
					return nil
				}
				t.Fatalf("CDP %s: %s", method, r.Error)
			}
			return r.Result
		}
	}
	js := func(expr string) any {
		t.Helper()
		var r struct {
			Result           struct{ Value any }
			ExceptionDetails json.RawMessage
		}
		out := call("Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true, "awaitPromise": true})
		if json.Unmarshal(out, &r) != nil || len(r.ExceptionDetails) > 0 {
			return nil
		}
		return r.Result.Value
	}
	browserProbe = func() any {
		return js(`({origin:location.origin,path:location.pathname,text:document.body?.innerText.slice(0,500)})`)
	}
	call("Fetch.enable", map[string]any{"patterns": []map[string]string{{"urlPattern": "https://accounts.google.com/o/oauth2/v2/auth*"}, {"urlPattern": "https://openapi.baidu.com/oauth/2.0/authorize*"}, {"urlPattern": "https://apis.google.com/js/api.js"}, {"urlPattern": "https://www.dropbox.com/oauth2/authorize*"}, {"urlPattern": "https://passportapi.115.com/open/authorize*"}, {"urlPattern": "https://openapi.alipan.com/oauth/authorize*"}}})
	call("Browser.setDownloadBehavior", map[string]any{"behavior": "allow", "downloadPath": download})
	t.Logf("navigate: %s", call("Page.navigate", map[string]any{"url": app.URL + "/cloud-storage"}))
	wait("Happy workspace", func() bool { return js(`!!document.querySelector("#workspace")`) == true })
	status := js(`(async()=>{await fetch("/api/auth/mode");return (await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})})).status;})()`)
	if status != float64(200) {
		t.Fatalf("real browser owner login: %v", status)
	}
	call("Page.navigate", map[string]any{"url": app.URL + "/"})
	wait("Happy Vue navigation", func() bool {
		return js(`!!document.querySelector('button[aria-controls="nav-group-storage"]')`) == true
	})
	js(`{const group=document.querySelector('button[aria-controls="nav-group-storage"]'); if (group.getAttribute("aria-expanded")==="false") group.click()}`)
	wait("file navigation label", func() bool {
		return js(`[...document.querySelectorAll("#nav-group-storage button .navigation-label")].some(x=>x.textContent==="文件管理")`) == true
	})
	js(`[...document.querySelectorAll("#nav-group-storage button .navigation-label")].find(x=>x.textContent==="文件管理")?.closest("button")?.click()`)
	wait("Happy file manager cloud-drive entry", func() bool { return js(`!!document.querySelector('a[href="/cloud-storage"]')`) == true })
	js(`document.querySelector('a[href="/cloud-storage"]').click()`)
	if os.Getenv("HAPPY_TEST_BAIDU_SETUP_UI") == "1" {
		before := calls.Load()
		wait("safe host-managed Baidu setup status", func() bool {
			return js(`(()=>{const p=document.querySelector("#provider-baidu [data-baidu-setup]");return p?.dataset.mode==="managed-read-only"&&p.textContent.includes("已由主机配置为只读")&&!p.querySelector("input,button,a")&&!p.textContent.includes("/approved")})()`) == true
		})
		if calls.Load() != before {
			t.Fatal("Baidu setup display contacted the owned provider")
		}
		t.Log("Baidu owner workspace displays host-managed read-only setup without provider I/O or an editor")
	}
	if officialAlipan {
		runOwnedAlipanOpen(t, officialAlipanFixture, download, js, wait)
	}
	if official115 {
		runOwnedOfficial115Browser(t, official115Fixture, download, js, wait)
	}
	for _, p := range []struct{ name, file, data string }{{"google", "google.txt", gBytes}, {"baidu", "baidu.txt", bBytes}, {"dropbox", "dropbox.txt", dBytes}} {
		selectButton := `[...document.querySelectorAll("#provider-` + p.name + ` button")]`
		click := func(label string) {
			t.Helper()
			s := strconv.Quote(label)
			wait(label, func() bool { return js(selectButton+`.some(x=>x.textContent===`+s+`)`) == true })
			js(selectButton + `.find(x=>x.textContent===` + s + `)?.click()`)
		}
		var proof func(int32)
		if baiduDirectory && p.name == "baidu" {
			var outcome, retiredAuth, retiredReview string
			statusReview := func() any {
				return js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const r=await fetch("/api/cloud-storage/baidu/status",{headers:{"X-Happy-Session":sessionStamp}});return (await r.json()).baiduDirectoryReview||""})()`)
			}
			postReview := func(action, review string) any {
				return js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();return (await fetch("/api/cloud-storage/baidu/directory/"+` + strconv.Quote(action) + `,{method:"POST",headers:{"X-Happy-Session":sessionStamp,"Content-Type":"application/json"},body:JSON.stringify({review:` + strconv.Quote(review) + `})})).status})()`)
			}
			proof = func(expectExchanges int32) {
				t.Helper()
				if os.Getenv("HAPPY_TEST_BAIDU_SETUP_UI") == "1" && retiredReview == "" {
					setApp := func(value string) bool {
						return js(`(()=>{const i=document.querySelector("#provider-baidu [data-baidu-directory-app-review]");if(!i||i.disabled)return false;i.value=`+strconv.Quote(value)+`;return true})()`) == true
					}
					wait("optional Baidu App ID is editable", func() bool { return setApp("fixture-wrong-app") })
					before := calls.Load()
					click("准备目录授权")
					wait("exact App ID mismatch leaves original owner unconnected", func() bool {
						return js(`(()=>{const x=document.querySelector("#provider-baidu"),i=x?.querySelector("[data-baidu-directory-app-review]");return !!i&&!i.disabled&&i.value===""&&!x.querySelector("a[target=_blank]")&&document.body.innerText.includes("与当前部署不符。未开始授权。")})()`) == true
					})
					if calls.Load() != before || statusReview() != "" || !setApp("ownedBaidu") {
						t.Fatal("mismatched app started consent, called provider or could not be corrected")
					}
				}
				click("准备目录授权")
				var auth *url.URL
				wait("native directory authorization tab link", func() bool {
					a, ok := js(`document.querySelector("#provider-baidu a[target=_blank]")?.href`).(string)
					if !ok {
						return false
					}
					auth, _ = url.Parse(a)
					return auth != nil
				})
				if auth.Scheme != "https" || auth.Host != "pan.baidu.com" || auth.Path != "/union/oauth/authorize" {
					t.Fatal("wrong auth URL")
				}
				if auth.String() == retiredAuth {
					t.Fatal("a fresh authorization reused the retired review")
				}
				review, _ := statusReview().(string)
				if len(review) != 43 || review == auth.Query().Get("state") || review == retiredReview {
					t.Fatal("missing exact local review or sensitive callback state exposed")
				}
				if retiredReview != "" && (postReview("cancel", retiredReview) != float64(409) || statusReview() != review) {
					t.Fatal("a stale cancellation affected the fresh local review")
				}
				if os.Getenv("HAPPY_TEST_BAIDU_SETUP_UI") == "1" {
					const selector = `#provider-baidu [data-baidu-setup-refresh]`
					wait("host setup check available without changing pending consent", func() bool {
						return js(`!!document.querySelector(`+strconv.Quote(selector)+`) && document.querySelector("#provider-baidu [data-baidu-setup]")?.dataset.mode==="managed-read-only"`) == true
					})
					beforeSetup, beforeProvider := baiduSetupRequests.Load(), calls.Load()
					click("重新检查接入状态")
					wait("explicit local setup refresh completed", func() bool {
						return baiduSetupRequests.Load() > beforeSetup && js(`document.querySelector(`+strconv.Quote(selector)+`)?.disabled===false && document.querySelector("#provider-baidu [data-baidu-setup]")?.dataset.mode==="managed-read-only"`) == true
					})
					if baiduSetupRequests.Load() != beforeSetup+1 || calls.Load() != beforeProvider ||
						js(`document.querySelector("#provider-baidu a[target=_blank]")?.href`) != auth.String() {
						t.Fatal("local setup refresh replaced pending consent or contacted Baidu")
					}
				}
				oldDocument := js(`performance.timeOrigin`)
				call("Page.reload", map[string]any{"ignoreCache": true})
				wait("same owner can reopen the exact pending authorization after refresh", func() bool {
					return js(`performance.timeOrigin`) != oldDocument && js(`document.querySelector("#provider-baidu a[target=_blank]")?.href`) == auth.String()
				})
				statusPolicy := js(`(async()=>{const auth=await(await fetch("/api/account/me")).json();const status=await fetch("/api/cloud-storage/baidu/status",{headers:{"X-Happy-Session":auth.session.stamp}});const denied=await fetch("/api/cloud-storage/baidu/status",{headers:{"X-Happy-Session":"unrelated-session"}});return status.headers.get("Cache-Control")+":"+denied.status})()`)
				if statusPolicy != "no-store:401" {
					t.Fatalf("pending authorization status policy: %v", statusPolicy)
				}
				wait("finish stays disabled until callback", func() bool {
					return js(`(()=>{const x=document.querySelector("#provider-baidu");return x?.querySelector("[data-baidu-directory-finish]")?.disabled===true&&x?.querySelector("[data-baidu-directory-status]")?.textContent.includes("尚未收到回调")})()`) == true
				})
				fakeAddress := strings.Replace(peer.URL, "127.0.0.1", "localhost", 1) + "/owned/baidu-dir?" + auth.RawQuery
				separateTab := os.Getenv("HAPPY_TEST_BAIDU_AUTH_TAB") == "1"
				var originalTabDocument any
				beforeProvider := calls.Load()
				if separateTab {
					originalTabDocument = js(`performance.timeOrigin`)
					var target struct{ TargetID string }
					if e := json.Unmarshal(call("Target.createTarget", map[string]any{"url": fakeAddress}), &target); e != nil || target.TargetID == "" || tabs[0].ID == "" {
						t.Fatal("could not open the owned approval tab", e)
					}
					secondary, _, e := websocket.DefaultDialer.Dial("ws://127.0.0.1:"+port+"/devtools/page/"+target.TargetID, nil)
					if e != nil {
						t.Fatal(e)
					}
					defer secondary.Close()
					id := 0
					evaluate := func(expr string) bool {
						t.Helper()
						id++
						_ = secondary.SetReadDeadline(time.Now().Add(3 * time.Second))
						if e := secondary.WriteJSON(map[string]any{"id": id, "method": "Runtime.evaluate", "params": map[string]any{"expression": expr, "returnByValue": true}}); e != nil {
							t.Fatal(e)
						}
						for {
							var answer struct {
								ID     int
								Result struct{ Result struct{ Value bool } }
							}
							if e := secondary.ReadJSON(&answer); e != nil {
								t.Fatal(e)
							}
							if answer.ID == id {
								return answer.Result.Result.Value
							}
						}
					}
					wait("owned directory consent in a second browser tab", func() bool { return evaluate(`!!document.querySelector("#approve")`) })
					selector, received := "#approve", "Authorization was received"
					if outcome == "deny" {
						selector, received = "#deny", "Authorization was not granted"
					}
					evaluate(`document.querySelector(` + strconv.Quote(selector) + `)?.click(); true`)
					wait("native HTTP loopback received", func() bool {
						return evaluate(`document.body?.innerText.includes(` + strconv.Quote(received) + `)`)
					})
					call("Target.closeTarget", map[string]any{"targetId": target.TargetID})
					call("Target.activateTarget", map[string]any{"targetId": tabs[startTab].ID})
				} else {
					call("Page.navigate", map[string]any{"url": fakeAddress})
					wait("owned directory consent", func() bool { return js(`!!document.querySelector("#approve")`) == true })
					js(`document.querySelector("#approve")?.click()`)
					wait("native HTTP loopback received", func() bool { return js(`document.body?.innerText.includes("Authorization was received")`) == true })
				}
				if directoryExchanges.Load() != expectExchanges-1 {
					t.Fatal("callback exchanged without management approval")
				}
				registered, err := url.Parse(loopback)
				if err != nil {
					t.Fatal(err)
				}
				if baiduSyncRelay {
					// The helper keeps listening; the one-shot backend has closed.
					response, err := (&http.Client{Timeout: time.Second}).Get(registered.String() + "?state=consumed")
					if err != nil {
						t.Fatal(err)
					}
					response.Body.Close()
					if response.StatusCode != http.StatusServiceUnavailable {
						t.Fatalf("consumed callback still routed: %d", response.StatusCode)
					}
				} else if check, err := net.DialTimeout("tcp", registered.Host, time.Second); err == nil {
					check.Close()
					t.Fatal("callback listener remained reachable before management approval")
				}
				if !separateTab {
					call("Page.navigate", map[string]any{"url": app.URL + "/cloud-storage"})
				}
				assertEnded := func(notice string) {
					t.Helper()
					wait("end notice, no old action and a fresh authorization entry", func() bool {
						return js(`(()=>{const x=document.querySelector("#provider-baidu");return x?.querySelector("[data-baidu-directory-ended]")?.textContent.includes(`+strconv.Quote(notice)+`)&&!x.querySelector("[data-baidu-directory-finish], a[target=_blank]")&&[...x.querySelectorAll("button")].some(b=>b.textContent==="准备目录授权")})()`) == true
					})
					if !separateTab || js(`performance.timeOrigin`) != originalTabDocument || calls.Load() != beforeProvider || directoryExchanges.Load() != expectExchanges-1 {
						t.Fatal("ended callback touched the provider or reloaded the original document")
					}
					if statusReview() != "" {
						t.Fatal("ended review remains exposed")
					}
					retiredAuth, retiredReview = auth.String(), review
				}
				if outcome == "deny" {
					assertEnded("此次授权已结束")
					return
				}
				wait("received callback is visible, enables Finish, and removes the old authorization link", func() bool {
					return js(`(()=>{const x=document.querySelector("#provider-baidu");return x?.querySelector("[data-baidu-directory-finish]")?.disabled===false&&x?.querySelector("[data-baidu-directory-status]")?.textContent.includes("已收到百度授权回调")&&!x?.querySelector("a[target=_blank]")&&!x?.innerText.includes("浏览目录")})()`) == true
				})
				reloaded := separateTab && js(`performance.timeOrigin`) != originalTabDocument
				if providerCalls, exchanges := calls.Load()-beforeProvider, directoryExchanges.Load()-expectExchanges+1; reloaded || providerCalls != 0 || exchanges != 0 {
					t.Fatalf("before explicit Baidu approval: original tab reloaded=%t, provider requests=%d, directory exchanges=%d", reloaded, providerCalls, exchanges)
				}
				if retiredReview != "" && (postReview("finish", retiredReview) != float64(409) || directoryExchanges.Load() != expectExchanges-1 || calls.Load() != beforeProvider || statusReview() != review) {
					t.Fatal("a stale confirmation affected the newly ready local review")
				}
				if outcome == "cancel" {
					click("取消此次授权")
					assertEnded("已取消此次授权")
					call("Page.reload", map[string]any{"ignoreCache": true})
					wait("cancelled code still unavailable after reload", func() bool {
						return js(`(()=>{const x=document.querySelector("#provider-baidu");return !!x&&!x.querySelector("[data-baidu-directory-finish], a[target=_blank]")&&[...x.querySelectorAll("button")].some(b=>b.textContent==="准备目录授权")})()`) == true
					})
					if calls.Load() != beforeProvider {
						t.Fatal("reload after cancellation touched the provider")
					}
					return
				}
				click("授权后完成连接")
				wait("native directory code exchanged in management", func() bool { return directoryExchanges.Load() == expectExchanges })
			}
			if os.Getenv("HAPPY_TEST_BAIDU_AUTH_END") == "1" {
				if os.Getenv("HAPPY_TEST_BAIDU_AUTH_TAB") != "1" {
					t.Fatal("authorization end lives in the original tab")
				}
				outcome = "deny"
				proof(1)
				outcome = "cancel"
				proof(1)
				outcome = ""
				t.Log("Baidu received explicit denial and cancelled a received reply in the unchanged Happy tab, no upstream exchange or lease revival after reload; both expose fresh authorization")
			}
			directoryNarrow.Store(true)
			proof(1)
			wait("lookalike grant did not enable Baidu", func() bool {
				return js(`[...document.querySelectorAll("#provider-baidu button")].some(b=>b.textContent==="准备目录授权")`) == true
			})
			directoryNarrow.Store(false)
			proof(2)
			if retiredReview != "" {
				browseReady := func() bool {
					return js(`[...document.querySelectorAll("#provider-baidu button")].some(x=>x.textContent==="浏览目录")`) == true
				}
				wait("connected UI after explicit finish", browseReady)
				before := calls.Load()
				if postReview("cancel", retiredReview) != float64(409) || statusReview() != "" || calls.Load() != before || !browseReady() {
					t.Fatal("stale cancellation touched a connected drive")
				}
			}
			t.Log("Baidu directory: actual Chromium recovered the same pending link after refresh, then used fixed loopback; callback port closed before management approval; same-session finish required; lookalike provider grant refused")
			if os.Getenv("HAPPY_TEST_BAIDU_AUTH_TAB") == "1" {
				t.Log("Baidu callback in a second Chromium tab: original document disabled Finish while waiting, reported readiness without a reload or provider request, and connected only after explicit Finish")
			}
		} else {
			click("前往官方授权")
			wait("owned "+p.name+" provider approval", func() bool { return js(`!!document.querySelector("#approve")`) == true })
			js(`document.querySelector("#approve")?.click()`)
		}
		if pickerEnabled && p.name == "google" {
			click("选择 Google Drive 目录")
			wait("isolated Picker page", func() bool { return js(`!!document.querySelector("#launch:not(:disabled)")`) == true })
			js(`document.querySelector("#launch").click()`)
			wait("folder select from Picker", func() bool { return js(`!!document.querySelector("#pickInside")`) == true })
			js(`document.querySelector("#pickInside").click()`)
			click("授权目录内文件")
			wait("isolated Picker files page", func() bool { return js(`!!document.querySelector("#launch:not(:disabled)")`) == true })
			js(`document.querySelector("#launch").click()`)
			wait("neighbor select fixture", func() bool { return js(`!!document.querySelector("#pickOutside")`) == true })
			js(`document.querySelector("#pickOutside").click()`)
			wait("out-of-scope Picker selection refused", func() bool {
				return js(`document.querySelector("#feedback")?.textContent.includes("不在允许")`) == true
			})
			js(`document.querySelector("#launch").click()`)
			wait("new Picker request", func() bool {
				return js(`document.querySelectorAll("#pickInside").length===1 && !document.querySelector("#pickInside").disabled`) == true
			})
			js(`document.querySelector("#pickInside").click()`)
		}
		click("浏览目录")
		if p.name == "baidu" && os.Getenv("HAPPY_TEST_BAIDU_BROWSE_REVOKED") == "1" {
			if proof == nil {
				t.Fatal("browse grant witness requires directory consent mode")
			}
			const row = `document.querySelector("#provider-baidu>ul")?.textContent.includes("baidu.txt")`
			const ready = `[...document.querySelectorAll("#provider-baidu button")].some(x=>x.textContent==="准备目录授权")`
			wait("initial Baidu list", func() bool { return js(row) == true })
			baiduBrowseRevoked.Store(true)
			before := calls.Load()
			click("浏览目录")
			wait("revoked list leaves authorization controls and a clear expiry notice", func() bool {
				return js(ready) == true &&
					js(`document.querySelector("#feedback")?.textContent.includes("百度网盘授权已失效")`) == true
			})
			if js(row) == true || calls.Load() != before+1 {
				t.Fatal("revoked list retained file actions or contacted the provider again")
			}
			oldDocument := js(`performance.timeOrigin`)
			call("Page.reload", map[string]any{"ignoreCache": true})
			wait("reload keeps new consent mandatory", func() bool {
				return js(`performance.timeOrigin`) != oldDocument && js(ready) == true
			})
			if calls.Load() != before+1 {
				t.Fatal("reload retried revoked grant")
			}
			baiduBrowseRevoked.Store(false)
			proof(directoryExchanges.Load() + 1)
			click("浏览目录")
			wait("fresh explicit grant restores list", func() bool { return js(row) == true })
			t.Log("Baidu browse expiry: removed stale file controls, zero replay on reload, and fresh exact approved list restored")
		}
		if p.name == "baidu" && os.Getenv("HAPPY_TEST_BAIDU_SELECTED_DOWNLOAD") == "1" {
			wait("original Baidu selection", func() bool {
				return js(`document.querySelector("#provider-baidu>ul")?.textContent.includes("baidu.txt")`) == true
			})
			// Keep the ID-based metadata and body identical; the exact
			// authorized directory listing stops showing the row after transfer.
			baiduSelectionDisappears.Store(true)
			js(`(()=>{const fetch0=window.fetch;window.fetch=async(url,...args)=>{
				const res=await fetch0(url,...args);
				if(url==="/api/cloud-storage/baidu/download"){
					window.fetch=fetch0;
					window.ownedBaiduPostcheck=[res.status,res.headers.get("Content-Disposition")||"",res.headers.get("X-Happy-SHA256")||""].join(":");
				}
				return res;
			};})()`)
			click("下载")
			moved := filepath.Join(download, p.file)
			staleFeedback := func() bool {
				return js(`document.querySelector("#feedback")?.textContent.includes("请重新浏览目录")`) == true
			}
			wait("Baidu rechecks directory after receiving the body", func() bool {
				_, saved := os.Stat(moved)
				return !os.IsNotExist(saved) || staleFeedback()
			})
			if _, err := os.Stat(moved); !os.IsNotExist(err) || !staleFeedback() || baiduSelectionDisappearingBodies.Load() != 1 || js(`window.ownedBaiduPostcheck`) != "409::" {
				t.Fatal("directory no longer confirms the chosen row: browser must not save the fetched body")
			}
			legacyDownload := `(async()=>{const {session}=await(await fetch("/api/account/me")).json();
				const response=await fetch("/api/cloud-storage/baidu/download",{method:"POST",
					headers:{"X-Happy-Session":session.stamp,"Content-Type":"application/json"},body:JSON.stringify({id:"42"})});
				return [response.status,response.headers.get("Content-Disposition")||"",response.headers.get("X-Happy-SHA256")||"",await response.text()];
			})()`
			baiduSelectionDisappearingBodies.Store(0)
			legacy, ok := js(legacyDownload).([]any)
			if !ok || len(legacy) != 4 || legacy[0] != float64(409) || legacy[1] != "" || legacy[2] != "" ||
				strings.Contains(fmt.Sprint(legacy[3]), bBytes) || baiduSelectionDisappearingBodies.Load() != 1 {
				t.Fatalf("legacy ID-only authenticated download delivered an unconfirmed attachment: %v", legacy)
			}
			baiduSelectionDisappears.Store(false)
			fresh, ok := js(legacyDownload).([]any)
			if !ok || len(fresh) != 4 || fresh[0] != float64(200) || fresh[1] == "" || fresh[2] == "" || fresh[3] != bBytes {
				t.Fatalf("unchanged legacy ID-only download lost compatibility: %v", fresh)
			}
			js(`document.querySelector("#feedback").textContent=""`)
			t.Log("Baidu real Chromium: selected-row and ID-only downloads withheld bytes after the row disappeared; unchanged ID-only download returned the exact body")
			baiduSelectedDownloadChanged.Store(true)
			click("下载")
			wait("stale Baidu download refused or unexpected bytes fetched", func() bool {
				return baiduSelectedDownloadBodies.Load() != 0 || js(`document.querySelector("#feedback")?.textContent.includes("请重新浏览目录")`) == true
			})
			if baiduSelectedDownloadBodies.Load() != 0 {
				t.Fatal("stale Baidu selection reached the changed object's CDN body")
			}
			if _, err := os.Stat(filepath.Join(download, p.file)); !os.IsNotExist(err) {
				t.Fatal("browser saved a stale Baidu selection")
			}
			click("浏览目录")
			wait("refreshed Baidu selection", func() bool {
				return js(`document.querySelector("#provider-baidu>ul")?.textContent.includes("provider-renamed.txt")`) == true
			})
			click("下载")
			wait("updated file downloaded under its selected exact name", func() bool {
				data, err := os.ReadFile(filepath.Join(download, changedDownloadName))
				return err == nil && string(data) == changedDownloadData
			})
			if baiduSelectedDownloadBodies.Load() != 1 {
				t.Fatal("fresh selection fetched more than one body")
			}
			baiduSelectedDownloadChanged.Store(false)
			click("浏览目录")
			t.Log("Baidu real download: stale row refused before body, refreshed row saved under exact name with exact bytes")
		}
		metadataOnly := p.name == "baidu" && os.Getenv("HAPPY_TEST_BAIDU_METADATA_ONLY") == "1"
		if metadataOnly {
			baiduMetadataOnly.Store(true)
		}
		click("下载")
		wait(p.file+" written by Chromium", func() bool {
			data, err := os.ReadFile(filepath.Join(download, p.file))
			return err == nil && string(data) == p.data
		})
		if metadataOnly {
			baiduMetadataOnly.Store(false)
			if baiduMetadataOnlyHits.Load() != 1 || baiduMetadataOnlyBodies.Load() != 1 {
				t.Fatal("expected one body and one authenticated Baidu metadata-only proof")
			}
			t.Log("Baidu exact browser download: one authorized body, one post-download identity/digest proof without a new download link")
		}
		if baiduSchedule && p.name == "baidu" {
			initial := js(ownedStageFilesJS("百度定时导入验收", [][]string{{"baidu.txt", "synthetic existing namesake"}}))
			if id, ok := initial.(string); ok && strings.HasPrefix(id, "d-") {
				baiduScheduleTarget = id
			} else {
				t.Fatal("local target", initial)
			}
			snapshot := func() any { return js(ownedBaiduScheduleSnapshotJS(baiduScheduleTarget)) }
			initialBytes := snapshot()
			expected := func(data any, want map[string]string) {
				t.Helper()
				got, _ := json.Marshal(data)
				exact, _ := json.Marshal(want)
				if string(got) != string(exact) {
					t.Fatalf("actual local bytes %s; want %s", got, exact)
				}
			}
			expected(initialBytes, map[string]string{"baidu.txt": "synthetic existing namesake"})
			waitStatus := func(state string, rounds int) {
				t.Helper()
				wait("Baidu scheduled "+state, func() bool {
					return js(`(()=>{const p=document.querySelector("[data-schedule-receipt]");return p?.dataset.state===`+strconv.Quote(state)+`&&Number(p.dataset.rounds)>=`+strconv.Itoa(rounds)+`})()`) == true
				})
			}
			startSchedule := func() {
				t.Helper()
				click("选择本机目录")
				click("百度定时导入验收")
				selector := `#provider-baidu [data-schedule-start]:not(:disabled)`
				wait("enabled scheduled import confirmation", func() bool {
					return js(`!!document.querySelector(`+strconv.Quote(selector)+`)&&document.querySelector("#provider-baidu .baidu-schedule").textContent.includes("/approved → 百度定时导入验收")`) == true
				})
				clicked := js(`(()=>{const b=document.querySelector(` + strconv.Quote(selector) + `);if(!b)return false;b.click();return true})()`)
				if clicked != true {
					t.Fatal("schedule button disappeared", clicked)
				}
			}
			scheduleMode.Store(1)
			startSchedule()
			waitStatus("auth-failed", 1)
			expected(snapshot(), map[string]string{"baidu.txt": "synthetic existing namesake"})
			before := calls.Load()
			time.Sleep(2700 * time.Millisecond)
			if calls.Load() != before || scheduleContent.Load() != 0 || scheduleNext.Load() != 1 || directoryExchanges.Load() != 2 {
				t.Fatal("failed second page downloaded/retained/retried old grant")
			}
			proof(3)
			if baiduInboundRosterDrift {
				scheduleMode.Store(4)
				startSchedule()
				state := func() string {
					current, _ := js(`document.querySelector("[data-schedule-receipt]")?.dataset.state ?? ""`).(string)
					return current
				}
				wait("Baidu inbound roster outcome", func() bool {
					current := state()
					return current == "check-remote-roster" || current == "complete"
				})
				if got := state(); got != "check-remote-roster" {
					t.Fatalf("timed import trusted a changed remote roster: state=%q, local=%v", got, snapshot())
				}
				if js(`document.querySelector("[data-schedule-receipt]")?.textContent.includes("本轮未复制文件")`) != true {
					t.Fatal("operator outcome did not say that no files were copied")
				}
				expected(snapshot(), map[string]string{"baidu.txt": "synthetic existing namesake"})
				before := calls.Load()
				time.Sleep(2700 * time.Millisecond)
				if scheduleDriftContent.Load() != 1 || calls.Load() != before {
					t.Fatal("changed inbound roster replayed or never read the original exact body")
				}
				t.Log("Baidu timed inbound: exact body withheld after candidate left approved roster; no local import or automatic retry")
			}
			scheduleMode.Store(2)
			startSchedule()
			waitStatus("complete", 1)
			expected(snapshot(), map[string]string{"baidu.txt": "synthetic existing namesake", "scheduled-new.txt": bExtra})
			waitStatus("complete", 2)
			if scheduleContent.Load() != 1 || scheduleNext.Load() < 3 {
				t.Fatal("repeat copied twice or did not enumerate full and terminal pages")
			}
			if baiduLifecycle {
				click("停止定时导入")
				waitStatus("stopped", 2)
				scheduleMode.Store(0)
				click("浏览目录")
			}
			t.Log("Baidu scheduled: HTTP 200 errno -6 on page 2 stopped grant with no writes/retry; freshly approved grant imported exact bytes; same-name unchanged; repeat zero byte transfer")
		}
		if exportEnabled {
			selectFile := func(name string) {
				t.Helper()
				expr := `[...document.querySelectorAll("#provider-` + p.name + ` label")].find(x=>x.textContent===` + strconv.Quote(name) + `)?.querySelector("input")`
				wait("selectable "+name, func() bool { return js(`!!(`+expr+`)`) == true })
				js(`(` + expr + `).click()`)
			}
			selectFile(p.file)
			expected := map[string]string{p.file: p.data}
			if p.name == "baidu" {
				selectFile("附录.txt")
				expected["附录.txt"] = bExtra
			}
			if p.name == "dropbox" && fillEnabled {
				selectFile("Equal.TXT")
				expected["Equal.TXT"] = "exact same case-alias bytes"
			}
			archive := filepath.Join(download, "Happy-"+p.name+"-export.zip")
			click(fmt.Sprintf("下载所选 ZIP (%d)", len(expected)))
			wait("browser wrote "+p.name+" ZIP", func() bool {
				_, err := os.Stat(archive)
				return err == nil
			})
			verifyRegionalBrowserZIP(t, archive, expected)
			t.Logf("browser downloaded and verified %d exact %s ZIP entries and SHA-256 manifest", len(expected), p.name)
			if p.name == "dropbox" && fillEnabled {
				if err := os.Remove(archive); err != nil {
					t.Fatal(err)
				}
				exportFail.Store(true)
				click("下载所选 ZIP (2)")
				wait("no partially downloaded ZIP after a later file fails", func() bool {
					return js(`document.querySelector("#feedback")?.textContent.includes("没有生成 ZIP")`) == true
				})
				if _, err := os.Stat(archive); !os.IsNotExist(err) {
					t.Fatal("partial export", err)
				}
				exportFail.Store(false)
			}
		}
		if googleUpload && p.name == "google" {
			setFile := func(name string) {
				click("上传普通文件到 Google Drive")
				js(`(()=>{const i=document.querySelector("#provider-google input[type=file]");const d=new DataTransfer();d.items.add(new File([` + strconv.Quote(googleUploadBytes) + `],` + strconv.Quote(name) + `));i.files=d.files})()`)
			}
			gotPanel := func(text string) {
				wait(text, func() bool {
					return js(`document.querySelector("#provider-google .regional-import")?.textContent.includes(`+strconv.Quote(text)+`)`) == true
				})
			}
			doUpload := func(name, want string) {
				prior := googleWrites.Load()
				setFile(name)
				click("预览上传")
				wait("Google shows explicit destination and digest", func() bool { return js(`!!document.querySelector("[data-action=google-upload-confirm]")`) == true })
				gotPanel("→ GoogleFolder")
				if googleWrites.Load() != prior {
					t.Fatal("Google write before confirmation")
				}
				click("确认上传到此目录")
				gotPanel(want)
			}
			doUpload("google.txt", "同名冲突，保留原件")
			if googleWrites.Load() != 0 || googleAlloc.Load() != 0 {
				t.Fatal("conflict mutated provider")
			}
			googleHidden.Store(true)
			doUpload("新文件.txt", "结果未确认")
			doUpload("新文件.txt", "该文件名有此前的上传记录")
			googleHidden.Store(false)
			click("核对以前的上传")
			gotPanel("已上传并读回校验： 新文件.txt")
			if googleWrites.Load() != 1 || googleAlloc.Load() != 1 {
				t.Fatal("Google upload automatically replayed")
			}
			if path := os.Getenv("HAPPY_GOOGLE_UPLOAD_SCREENSHOT"); path != "" {
				js(`document.querySelector("#provider-google .regional-import").scrollIntoView({block:"center",behavior:"instant"})`)
				shot := call("Page.captureScreenshot", map[string]any{"format": "png", "captureBeyondViewport": false})
				var im struct{ Data string }
				if json.Unmarshal(shot, &im) != nil {
					t.Fatal("capture Google receipt")
				}
				b, e := base64.StdEncoding.DecodeString(im.Data)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(path, b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			t.Log("Google create by real Chromium: preview made no writes, visible name conflict preserved, unknown creates exactly once, read-only receipt verifies exact body")
		}
		if googleImport && p.name == "google" {
			for _, id := range []string{"GoogleDoc", "GoogleSheet", "GoogleSlide"} {
				doc := docs[id]
				click("下载 (." + doc.extension + ")")
				wait(doc.name+" native export saved by Chromium", func() bool {
					got, e := os.ReadFile(filepath.Join(download, doc.name+"."+doc.extension))
					return e == nil && bytes.Equal(got, doc.data)
				})
			}
			noOldButton := js(`[...document.querySelectorAll("#provider-google li")].filter(x=>x.textContent.includes("旧的授权文档")).every(x=>!x.querySelector("[data-action=google-document-download]"))`)
			staleDocument := js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const headers={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"}; const req=(b)=>fetch("/api/cloud-storage/google/document-download",{method:"POST",headers,body:JSON.stringify(b)});const a=await req({id:"GoogleOldDoc",name:"旧的授权文档",version:"9007199254740997",extension:"docx"});const b=await req({id:"GoogleDoc",name:"项目说明",version:"9007199254740996",extension:"docx"});return a.status+":"+b.status})()`)
			if noOldButton != true || staleDocument != "409:409" || docHits.Load() != 3 {
				t.Fatal("Google native document scope failed", noOldButton, staleDocument, docHits.Load())
			}
			t.Log("Google Docs, Sheets and Slides direct download: exact converted bytes saved; old Picker grants and stale revisions denied")
			dest := js(`(async()=>{const me=await(await fetch("/api/account/me")).json();
             const headers={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};
             const root=await(await fetch("/api/files/folders?parent=root",{headers})).json();const r=await fetch("/api/files/folders/create",{method:"POST",headers,body:JSON.stringify({parent:"root",name:"Google 导入",parentRevision:root.current.revision,version:root.version,generation:root.generation})});
             return r.ok?(await r.json()).id:r.status;})()`)
			folder, ok := dest.(string)
			googleTarget = folder
			if !ok || !folderIDWire.MatchString(folder) {
				t.Fatal("Google destination absent", dest)
			}
			// The old file exists, is marked app-authorized, and is in the
			// same reported folder, but the current Picker omitted it.
			unauthorized := js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const headers={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};const folder=await(await fetch("/api/files/folders?parent=root",{headers})).json();const list=await(await fetch("/api/cloud-storage/google/list",{headers})).json();const f=list.entries.find(x=>x.id==="OlderUnpicked");const r=await fetch("/api/cloud-storage/google/batch/preview",{method:"POST",headers,body:JSON.stringify({selected:[f],destination:{parent:"root",parentRevision:folder.current.revision,version:folder.version,generation:folder.generation},confirm:false})});return r.status})()`)
			if unauthorized != float64(409) {
				t.Fatal("app-authorized old file escaped Picker selection", unauthorized)
			}
			// Reset checkbox contents after the earlier optional ZIP.
			js(`document.querySelectorAll("#provider-google input:checked").forEach(e=>e.click())`)
			for _, id := range []string{"GoogleFile", "TwinA", "TwinB", "Replace", "Denied"} {
				js(`document.querySelector("#provider-google input[value='"+` + strconv.Quote(id) + `+"']").click()`)
			}
			const panel = `document.querySelector("#provider-google .regional-import")`
			open := func() { click("将所选存入 Happy (5)"); click("Google 导入"); click("预览批量导入") }
			expect := func(want string) {
				t.Helper()
				wait(want, func() bool {
					return js(`[...`+panel+`.querySelectorAll("li[data-batch-status]")].map(x=>x.dataset.batchStatus).join(",")===`+strconv.Quote(want)) == true
				})
			}
			open()
			expect("available,source-conflict,source-conflict,available,available")
			driveVersionChanged.Store(true)
			click("确认批量导入")
			expect("stored,source-conflict,source-conflict,source-unavailable,source-unavailable")
			if restrictedMedia.Load() != 0 {
				t.Fatal("a name conflict, changed version or provider denial reached media")
			}
			payload := js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const headers={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};const parent=` + strconv.Quote(folder) + `;const out=await(await fetch("/api/files/folders?parent="+parent,{headers})).json();if(out.items?.length!==1||out.items[0].name!=="google.txt")return out.items;const f=out.items[0];return (await fetch("/api/files/folders/download",{method:"POST",headers,body:JSON.stringify({parent,fileId:f.id,revision:f.revision,sha256:f.sha256})})).text()})()`)
			if payload != gBytes {
				t.Fatal("Google local import persisted wrong bytes", payload)
			}
			if pathname := os.Getenv("HAPPY_TEST_GOOGLE_SCREENSHOT"); pathname != "" {
				js(panel + `.scrollIntoView({block:"center"})`)
				var shot struct{ Data string }
				raw := call("Page.captureScreenshot", map[string]any{"format": "png", "captureBeyondViewport": false})
				e := json.Unmarshal(raw, &shot)
				png, decodeErr := base64.StdEncoding.DecodeString(shot.Data)
				if e != nil || decodeErr != nil || len(png) < 1024 {
					t.Fatal("invalid Google browser evidence")
				}
				if e = os.WriteFile(pathname, png, 0600); e != nil {
					t.Fatal(e)
				}
			}
			js(`document.querySelectorAll("#provider-google input:checked").forEach(e=>{if(e.value!=="GoogleFile")e.click()})`)
			stale := calls.Load()
			click("将所选存入 Happy (1)")
			click("Google 导入")
			click("预览批量导入")
			expect("exists")
			if calls.Load() != stale || js(panel+`.innerText.includes("确认批量导入")`) != false {
				t.Fatal("repeat attempted writes")
			}

			t.Log("Google import: actual Picker, old authorized but unselected ID denied, duplicate names preserve both originals, changed equal-length version and canDownload denial never fetched, exact selected file saved")
		}

		if baiduCompare && p.name == "baidu" {
			out := js(ownedStageFilesJS("百度对比样本", [][]string{
				{"baidu.txt", bBytes}, {"附录.txt", strings.Repeat("!", len(bExtra))}, {"本地新文件.txt", "a file not present in the grant"},
			}))
			var ok bool
			baiduCompareTarget, ok = out.(string)
			if !ok || !folderIDWire.MatchString(baiduCompareTarget) {
				t.Fatalf("staging exact owned compare samples: %v", out)
			}
			pane := `document.querySelector("#provider-baidu")`
			open := func() {
				click("对比百度网盘目录")
				click("百度对比样本")
			}
			read := func(want string) {
				click("查看文件差异")
				wait("owned compare "+want, func() bool {
					return js(`[...`+pane+`.querySelectorAll("[data-baidu-compare-result]")].map(x=>x.dataset.baiduCompareResult).sort().join(",")===`+strconv.Quote(want)) == true
				})
				if js(pane+`.querySelector(".dropbox-fill").textContent.includes("不上传、不覆盖")`) != true {
					t.Fatal("missing no-write operator boundary")
				}
			}
			writes := baiduWrites.Load()
			open()
			read("conflict,equal,not-visible")
			if pngPath := os.Getenv("HAPPY_TEST_BAIDU_COMPARE_SCREENSHOT"); pngPath != "" {
				js(pane + `.querySelector(".dropbox-fill").scrollIntoView({block:"center"})`)
				var shot struct{ Data string }
				if e := json.Unmarshal(call("Page.captureScreenshot", map[string]any{"format": "png"}), &shot); e != nil {
					t.Fatal(e)
				}
				data, e := base64.StdEncoding.DecodeString(shot.Data)
				if e != nil || len(data) < 5000 {
					t.Fatal("bad comparison proof screenshot", e)
				}
				if e = os.WriteFile(pngPath, data, 0600); e != nil {
					t.Fatal(e)
				}
			}
			open()
			read("conflict,equal,not-visible")
			baiduFail.Store(true)
			open()
			read("conflict,not-visible,unverified")
			baiduFail.Store(false)
			if baiduWrites.Load() != writes {
				t.Fatal("read-only comparison sent a provider write")
			}
			t.Log("Baidu comparison: real browser chooses registered folder and verifies equal bytes, same-length conflict, unseen file, an unreadable file and repeat no writes")
		}

		if baiduUpload && p.name == "baidu" {
			// Same names and notices recur. Only this confirmation may satisfy its wait.
			issued := 0
			runUpload := func(filename string, want string) {
				t.Helper()
				before := baiduWrites.Load()
				click("上传到百度网盘")
				// Browser File objects carry only synthetic fixture bytes.
				js(`(()=>{const i=document.querySelector("#provider-baidu input[type=file]");const dt=new DataTransfer();dt.items.add(new File(["w".repeat(` + strconv.Itoa(uploadPartSize) + `),` + strconv.Quote(uploadBytes[uploadPartSize:]) + `],` + strconv.Quote(filename) + `));i.files=dt.files})()`)
				click("预览上传")
				wait("explicit upload approval", func() bool { return js(`!!document.querySelector("[data-action=baidu-upload-confirm]")`) == true })
				if baiduWrites.Load() != before {
					t.Fatal("provider mutation before approval")
				}
				click("确认上传到此目录")
				issued++
				wait(want, func() bool {
					return js(`(()=>{const rows=document.querySelectorAll("#provider-baidu .regional-import [data-baidu-device-receipt]"),p=rows[rows.length-1];return rows.length===`+strconv.Itoa(issued)+`&&p.dataset.baiduDeviceReceipt!=="pending"&&p.firstElementChild?.textContent===`+strconv.Quote(filename+" → /approved")+`&&p.textContent.includes(`+strconv.Quote(want)+`)})()`) == true
				})
			}
			runUpload("baidu.txt", "已上传并读回校验： baidu (1).txt")
			if baiduWrites.Load() != 4 {
				t.Fatal("first provider operations", baiduWrites.Load())
			}
			baiduUnknown.Store(true)
			runUpload("unknown.txt", "结果未确认")
			stateMu.Lock()
			storedWithoutReceipt := baiduLost
			stateMu.Unlock()
			if storedWithoutReceipt != uploadBytes || baiduWrites.Load() != 8 {
				t.Fatal("unknown upload was retried automatically or fixture did not persist it")
			}
			var previousGrant string
			if baiduUploadRecovery {
				readPriorGrant := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();return (await(await fetch("/api/cloud-storage/baidu/status",{headers:{"X-Happy-Session":sessionStamp}})).json()).baiduDirectoryGrant})()`)
				previousGrant, _ = readPriorGrant.(string)
				baiduOriginalManualGrant = previousGrant
				if len(previousGrant) != 43 {
					t.Fatal("missing exact authorization continuity marker")
				}
				wait("uncertain receipt retains exact name without offering a retry", func() bool {
					return js(`(()=>{const p=document.querySelector("#provider-baidu .regional-import [data-baidu-device-receipt=unconfirmed]");return p?.querySelector("[data-baidu-manual-recovery]")&&p.textContent.includes("unknown.txt → /approved")&&!document.querySelector("[data-action=baidu-upload-confirm]")})()`) == true
				})
				before := calls.Load()
				js(`document.querySelector("#provider-baidu [data-baidu-manual-recovery]").click()`)
				lastProbe := browserProbe
				browserProbe = func() any {
					return js(`({panel:document.querySelector("#provider-baidu .regional-import")?.innerText,feedback:document.querySelector("#feedback")?.textContent,local:window.ownedManualRecoveryStatus})`)
				}
				js(`{const old=window.fetch;window.fetch=async function(input,opts){const r=await old(input,opts);if(typeof input==="string"&&input.endsWith("/baidu/verify-file")){const body=await r.clone().json();window.ownedManualRecoveryStatus=[r.status,body.result||body.code||body.error||""];}return r;}}`)
				selectOriginal := func(ch string) {
					js(`(()=>{const i=document.querySelector("#provider-baidu [data-baidu-verify-file-input]");const dt=new DataTransfer();dt.items.add(new File([` + strconv.Quote(ch) + `.repeat(` + strconv.Itoa(uploadPartSize) + `),` + strconv.Quote(uploadBytes[uploadPartSize:]) + `],"unknown.txt"));i.files=dt.files;i.dispatchEvent(new Event("change"))})()`)
					wait("manual recovery control is enabled", func() bool {
						return js(`!!document.querySelector("#provider-baidu [data-baidu-verify-file-run]:not(:disabled)")`) == true
					})
					js(`document.querySelector("#provider-baidu [data-baidu-verify-file-run]").click()`)
				}
				selectOriginal("q")
				wait("same-name, same-size wrong local file rejected before any provider call", func() bool {
					return js(`!!document.querySelector("#provider-baidu [data-baidu-manual-recovery-mismatch]")`) == true
				})
				if calls.Load() != before || baiduWrites.Load() != 8 {
					t.Fatal("invalid local file contacted provider or caused a write")
				}
				selectOriginal("w")
				wait("specific original file matched actual owned provider bytes", func() bool {
					return js(`(()=>{const rows=document.querySelectorAll("#provider-baidu .regional-import [data-baidu-device-receipt]"),p=rows[1];return rows.length===2&&rows[0].textContent.includes("已上传并读回校验： baidu (1).txt")&&p.dataset.baiduDeviceReceipt==="unconfirmed"&&p.textContent.includes("unknown.txt → /approved")&&p.querySelector('[data-baidu-verify-file-result="equal"]')&&p.textContent.includes("不能确认上次是否上传成功")&&!p.textContent.includes("已上传并读回校验")})()`) == true
				})
				browserProbe = lastProbe
				if calls.Load() <= before || baiduWrites.Load() != 8 {
					t.Fatal("exact local file verification skipped the provider or replayed a write")
				}
			}
			runUpload("unknown.txt", "该文件名有此前的上传记录")
			if baiduWrites.Load() != 8 {
				t.Fatal("prior attempt was not fenced")
			}
			baiduUnknown.Store(false)
			baiduIncompletePart.Store(true)
			runUpload("incomplete.txt", "结果未确认")
			if baiduWrites.Load() != 11 {
				t.Fatal("invalid last-part acknowledgement caused final publication or retry")
			}
			runUpload("incomplete.txt", "该文件名有此前的上传记录")
			if baiduWrites.Load() != 11 {
				t.Fatal("incomplete attempt was not fenced")
			}
			// The original is still independently downloadable.
			fresh := js(`(async()=>{const me=await(await fetch("/api/account/me")).json();return (await fetch("/api/cloud-storage/baidu/download",{method:"POST",headers:{"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"},body:JSON.stringify({id:"42"})})).text()})()`)
			if fresh != bBytes {
				t.Fatal("original content changed", fresh)
			}
			if baiduUploadRecovery {
				baiduIncompletePart.Store(false)
				click("断开连接")
				proof(directoryExchanges.Load() + 1)
				wait("new synthetic authorization connected", func() bool {
					return js(`[...document.querySelectorAll("#provider-baidu button")].some(b=>b.textContent==="浏览目录")`) == true
				})
				before := calls.Load()
				recheck := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const rsp=await fetch("/api/cloud-storage/baidu/verify-file",{method:"POST",headers:{"X-Happy-Session":sessionStamp,"Content-Type":"application/json"},body:JSON.stringify({grant:` + strconv.Quote(previousGrant) + `,name:"unknown.txt",sha256:` + strconv.Quote(fmt.Sprintf("%x", sha256.Sum256([]byte(uploadBytes)))) + `,size:` + strconv.Itoa(len(uploadBytes)) + `})});return rsp.status})()`)
				stalePreview := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();return (await fetch("/api/cloud-storage/baidu/upload/preview",{method:"POST",headers:{"X-Happy-Session":sessionStamp,"Content-Type":"application/json"},body:JSON.stringify({grant:` + strconv.Quote(previousGrant) + `,name:"unknown.txt",sha256:` + strconv.Quote(fmt.Sprintf("%x", sha256.Sum256([]byte(uploadBytes)))) + `,size:` + strconv.Itoa(len(uploadBytes)) + `})})).status})()`)
				if recheck != float64(412) || stalePreview != float64(409) || calls.Load() != before || baiduWrites.Load() != 11 {
					t.Fatal("stale receipt or stale preview acquired a replacement grant or reached provider")
				}
				t.Log("Baidu manual uncertain upload: operator reselected exact original; same-name wrong bytes made zero provider requests; read-only match proved content only and no write replay; replacement grant refused the old receipt without provider contact")
			}
			t.Log("Baidu browser upload confirms exact multi-part bytes, preserves same-name original, refuses final create on a bad last-block receipt and fences a lost-result retry")
		}
		if baiduTimedPair && p.name == "baidu" {
			const folder = "百度定时双向样本"
			raw := js(ownedStageFilesJS(folder, [][]string{{"baidu.txt", "kept local namesake"}}))
			var ok bool
			baiduPairTarget, ok = raw.(string)
			if !ok || !folderIDWire.MatchString(baiduPairTarget) {
				t.Fatal("could not seed pair", raw)
			}
			const zone = `#provider-baidu [data-schedule-direction=pair]`
			start := func(name string) {
				t.Helper()
				wait("schedule pair choice", func() bool {
					return js(`document.querySelector(`+strconv.Quote(zone+" [data-schedule-choose]")+`)?.hidden===false`) == true
				})
				js(`document.querySelector(` + strconv.Quote(zone+" [data-schedule-choose]") + `).click()`)
				click(name)
				wait("explicit unsaved account review", func() bool {
					return js(`!!document.querySelector(`+strconv.Quote(zone+" [data-baidu-schedule-review]:enabled")+`)`) == true
				})
				js(`document.querySelector(` + strconv.Quote(zone+" [data-baidu-schedule-review]") + `).click()`)
				wait("account and directory reviewed", func() bool {
					return js(`!!document.querySelector(`+strconv.Quote(zone+" [data-schedule-start]:enabled")+`)`) == true
				})
				click("启动定时双向补齐")
			}
			check := func(state string, round, up, down int) {
				t.Helper()
				wait(fmt.Sprintf("pair %s %d/+%d/-%d", state, round, up, down), func() bool {
					item := strconv.Quote(zone + " [data-schedule-receipt]")
					return js(`(()=>{const r=document.querySelector(`+item+`);return !!r&&r.dataset.state===`+strconv.Quote(state)+`&& Number(r.dataset.rounds)>=`+strconv.Itoa(round)+` && Number(r.dataset.uploaded)===`+strconv.Itoa(up)+` && Number(r.dataset.imported)===`+strconv.Itoa(down)+`})()`) == true
				})
			}
			if baiduPreset {
				js(`document.querySelector("#provider-baidu [data-schedule-direction=pair] [data-schedule-choose]").click()`)
				click(folder)
				before := calls.Load()
				expectedCallsBeforeStart := before + 1
				lostSave := os.Getenv("HAPPY_TEST_BAIDU_FIRST_SAVE_LOST") == "1"
				browseWhileSaving := os.Getenv("HAPPY_TEST_BAIDU_FIRST_SAVE_BROWSE") == "1"
				if lostSave {
					wait("explicit unsaved account review", func() bool {
						return js(`!!document.querySelector(`+strconv.Quote(zone+" [data-baidu-schedule-review]:enabled")+`)`) == true
					})
					js(`document.querySelector(` + strconv.Quote(zone+" [data-baidu-schedule-review]") + `).click()`)
					wait("account and directory reviewed", func() bool {
						return js(`!!document.querySelector(`+strconv.Quote(zone+" [data-schedule-start]:enabled")+`)`) == true
					})
					if calls.Load() != before+1 || baiduFillWrites.Load() != 0 {
						t.Fatal("explicit account review must only request account identity")
					}
					before++
					expectedCallsBeforeStart++
					wait("first unsaved Start is rendered before arming response loss", func() bool {
						return js(`!!document.querySelector(`+strconv.Quote(zone+" [data-schedule-start]")+`)`) == true
					})
					if js(`(()=>{const q=document.querySelector(`+strconv.Quote(zone+" [data-schedule-start]")+`);if(!q)return false;const raw=window.fetch.bind(window), prefix="/api/cloud-storage/baidu/";
					const f=window.firstSaveFault={old:q, starts:0, allow:false};
					window.fetch=(input,init)=>{const path=new URL(typeof input==="string"?input:input.href||input.url,location.href).pathname;
					if(path===prefix+"pair-preset/save"&&init?.method==="POST")return raw(input,init).then(r=>{f.saved=r.ok;return new Promise((resolve,reject)=>{f.lose=()=>reject(new Error("owned fixture dropped the successful save response"))})});
					if(path===prefix+"pair-schedule/start"&&init?.method==="POST"){f.starts++;f.body=JSON.parse(init.body);if(!f.allow)return Promise.reject(new Error("fixture refused a premature Start before provider"));window.fetch=raw;}
					if(path===prefix+"list")return raw(input,init).then(r=>{f.browsed=r.ok;return r});
					return raw(input,init)};return true;})()`) != true {
						t.Fatal("missing first unsaved Start")
					}
				}
				click("保存这对目录（不启动）")
				if lostSave {
					wait("live Save committed while its browser response is held", func() bool {
						return js(`window.firstSaveFault?.saved===true&&typeof window.firstSaveFault.lose==="function"`) == true
					})
					if js(`(()=>{const f=window.firstSaveFault;f.old.click();return !f.old.isConnected&&f.starts===0})()`) != true || calls.Load() != before+1 || baiduFillWrites.Load() != 0 {
						t.Fatal("pending Save retained or dispatched pre-save Start")
					}
					if browseWhileSaving {
						click("浏览目录")
						wait("owned explicit browse completed while the Save response was held", func() bool {
							return js(`window.firstSaveFault?.browsed===true&&document.querySelector('#provider-baidu [data-action="baidu-browse"]')?.disabled===false`) == true
						})
						expectedCallsBeforeStart = calls.Load()
						if expectedCallsBeforeStart <= before+1 || baiduFillWrites.Load() != 0 {
							t.Fatal("fixture did not perform only the expected additional browse")
						}
					}
					js(`window.firstSaveFault.lose()`)
				}
				wait("saved pair replaces the pre-save start review without activating workers", func() bool {
					return js(`(()=>{const p=document.querySelector(`+strconv.Quote(zone)+`);return p?.querySelector("[data-baidu-preset-paused]")?.textContent.includes("百度定时双向样本 ↔ /approved")&&p.querySelector("[data-schedule-receipt]")?.dataset.state==="idle"&&!p.querySelector("[data-schedule-start]")})()`) == true
				})
				if calls.Load() != expectedCallsBeforeStart {
					t.Fatal("save must only request account identity apart from the explicit optional browse", calls.Load()-before)
				}
				click("使用已保存配对")
				if lostSave {
					if js(`(async()=>{const f=window.firstSaveFault;const {session}=await(await fetch("/api/account/me")).json();const r=await fetch("/api/cloud-storage/baidu/pair-preset",{headers:{"X-Happy-Session":session.stamp}});f.id=(await r.json()).preset?.id;return r.ok&&!!f.id&&f.starts===0&&(f.allow=true)})()`) != true || calls.Load() != expectedCallsBeforeStart {
						t.Fatal("lost Save was not recovered locally without provider work")
					}
				}
				click("启动定时双向补齐")
				if lostSave {
					wait("explicit first Start includes exactly the persisted pair from the lost Save", func() bool {
						return js(`(()=>{const f=window.firstSaveFault;return f.starts===1&&f.body?.presetId===f.id})()`) == true
					})
				}
			} else {
				start(folder)
			}
			check("complete", 1, 0, 2)

			if baiduPreset {
				wait("active job has no saved local folder edit control", func() bool {
					return js(`!document.querySelector("#provider-baidu [data-baidu-preset-edit]")`) == true
				})
				activeEdit := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json(),headers={"X-Happy-Session":session.stamp,"Content-Type":"application/json"};
					const url="/api/cloud-storage/baidu/pair-preset", before=await(await fetch(url,{headers})).json(), f=await(await fetch("/api/files/folders?parent="+before.preset.local.id,{headers})).json();
					const local={parent:f.current.id,parentRevision:f.current.revision,version:f.version,generation:f.generation};
					const r=await fetch(url+"/save",{headers,method:"POST",body:JSON.stringify({id:before.preset.id,local})}), after=await(await fetch(url,{headers})).json();
					return r.status+":"+(before.preset.id===after.preset.id);
				})()`)
				if activeEdit != "409:true" {
					t.Fatal("running exact pair did not fence direct saved-folder changes", activeEdit)
				}
			}
			if baiduFillWrites.Load() != 0 {
				t.Fatal("first pair round made remote writes")
			}
			staged := js(`(async()=>{const parent=` + strconv.Quote(baiduPairTarget) + `;const name=` + strconv.Quote(fillNewName) + `;const data=` + strconv.Quote(fillNewPayload) + `;const {sessionStamp}=await(await fetch("/api/state")).json();const headers={"X-Happy-Session":sessionStamp};const f=await(await fetch("/api/files/folders?parent="+parent,{headers})).json();const token=btoa(JSON.stringify({parent,name,parentRevision:f.current.revision,version:f.version,generation:f.generation})).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");return (await fetch("/api/files/folders/upload",{method:"POST",headers:{...headers,"Content-Type":"application/octet-stream","X-Happy-Folder-Upload":token},body:data})).status})()`)
			if staged != float64(201) {
				t.Fatal("local addition between rounds", staged)
			}
			pairNewRemote.Store(true)
			check("complete", 2, 1, 1)
			check("complete", 3, 0, 0)
			checkJobProgress := func(running bool) {
				t.Helper()
				item := strconv.Quote(zone + " [data-schedule-receipt]")
				wire := js(`(()=>{const r=document.querySelector(` + item + `);const ends=Date.parse(r.dataset.windowEnds),now=Date.now();return [r.dataset.totalUploaded,r.dataset.totalImported,ends>now&&ends<=now+30*60*1000,r.textContent.includes("本次任务累计上传 1，导入 3"),r.textContent.includes("到期不会自动续跑")]})()`)
				got, _ := json.Marshal(wire)
				want := fmt.Sprintf(`["1","3",true,true,%t]`, running)
				if string(got) != want {
					t.Fatalf("Baidu operator lost the cumulative transfers or task window: got %s want %s", got, want)
				}
			}
			checkJobProgress(true)
			if baiduFillWrites.Load() != 3 {
				t.Fatal("next pair round replayed a finished upload")
			}
			click("停止定时双向补齐")
			check("stopped", 3, 0, 0)
			checkJobProgress(false)
			got, _ := json.Marshal(js(ownedBaiduScheduleSnapshotJS(baiduPairTarget)))
			want, _ := json.Marshal(map[string]string{"baidu.txt": "kept local namesake", "z-inbound.txt": pairSecond, fillNewName: fillNewPayload, "附录.txt": bExtra, "later-remote.txt": pairLater})
			if string(got) != string(want) {
				t.Fatal("scheduled local contents", string(got))
			}
			stateMu.Lock()
			created := fillStored
			stateMu.Unlock()
			if created != fillNewPayload {
				t.Fatal("scheduled remote contents")
			}
			t.Log("Scheduled pair: same directories filled on both sides, read back exact bytes, and repeated with zero mutations")
			const failFolder = "百度定时双向失败样本"
			failure := js(ownedStageFilesJS(failFolder, [][]string{{"baidu.txt", bBytes}, {fillNewName, fillNewPayload}, {"z-inbound.txt", pairSecond}, {"later-remote.txt", pairLater}, {fillUnknownName, fillNewPayload}}))
			baiduPairUncertainTarget, ok = failure.(string)
			if !ok || !folderIDWire.MatchString(baiduPairUncertainTarget) {
				t.Fatal("negative fixture", failure)
			}
			start(failFolder)
			check("check-remote", 1, 0, 0)
			uncertain := js(`(()=>{const r=document.querySelector("#provider-baidu [data-schedule-direction=pair] [data-schedule-receipt]");return r.dataset.totalUploaded==="0"&&r.dataset.totalImported==="0"&&r.textContent.includes("本次任务累计上传 0，导入 0")&&!r.textContent.includes("到期不会自动续跑")})()`)
			if uncertain != true {
				t.Fatal("a new job inherited previous totals or counted an uncertain upload")
			}
			wait("Baidu UI distinguishes the uncertain upload from an unattempted import", func() bool {
				return js(`(()=>{const list=document.querySelector("#provider-baidu [data-regional-timed-pair-rows]");return !!list && list.querySelector('[data-direction="upload"][data-outcome="unknown"]')?.textContent.includes(`+strconv.Quote(fillUnknownName)+`) && list.querySelector('[data-direction="import"][data-outcome="not-started"]')?.textContent.includes("附录.txt")})()`) == true
			})
			prior := calls.Load()
			time.Sleep(4400 * time.Millisecond)
			if calls.Load() != prior || baiduFillWrites.Load() != 4 {
				t.Fatal("scheduled pair retried uncertain write")
			}
			got, _ = json.Marshal(js(ownedBaiduScheduleSnapshotJS(baiduPairUncertainTarget)))
			if strings.Contains(string(got), "附录.txt") {
				t.Fatal("continued import after unknown upload")
			}
			t.Log("Scheduled pair: first unknown upload stopped both directions; no automatic replay")
			liveCalls := calls.Load()
			liveWrites := baiduFillWrites.Load()
			retainedJournal := baiduJournal + ".original"
			if err := os.Rename(baiduJournal, retainedJournal); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(baiduJournal, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(baiduJournal, "baidu-journal.identity"), []byte(baiduJournalIdentity+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			pinStatus := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json();const headers={"X-Happy-Session":session.stamp,"Content-Type":"application/json"};const s=await(await fetch("/api/cloud-storage/baidu/status",{headers})).json();const r=await fetch("/api/cloud-storage/baidu/upload/preview",{method:"POST",headers,body:"{}"});return [s.connected,s.baiduUpload===true,r.status]})()`)
			pinResult, _ := json.Marshal(pinStatus)
			if string(pinResult) != `[true,false,404]` || calls.Load() != liveCalls || baiduFillWrites.Load() != liveWrites {
				t.Fatal("copied journal allowed a browser write or disturbed read consent", string(pinResult))
			}
			if err := os.RemoveAll(baiduJournal); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(retainedJournal, baiduJournal); err != nil {
				t.Fatal(err)
			}
			t.Log("Baidu live browser: copied marker cannot authorize upload; read consent survives and no provider calls were made")

			if baiduSyncRelay {
				start(folder)
				check("complete", 1, 0, 0)
				before := baiduFillWrites.Load()
				presetWrong.Store(true)
				check("pair-account-changed", 2, 0, 0)
				presetWrong.Store(false)
				if baiduFillWrites.Load() != before {
					t.Fatal("relayed job made a write after account drift")
				}
				t.Log("relayed Chromium sync: a changed account after arming stops the job")
			}

			// Re-arm the successful pair so the standard disconnect occurs
			// while a real schedule is live, not only after it had expired.
			start(folder)
			check("complete", 1, 0, 0)
		}
		if baiduPair && !baiduTimedPair && p.name == "baidu" {
			const local = "百度双向补齐样本"
			// The first import by sorted name is ASCII. Fail that download so
			// the returned receipt must keep the earlier verified upload.
			value := js(ownedStageFilesJS(local, [][]string{{"baidu.txt", "kept local namesake"}, {fillNewName, fillNewPayload}}))
			var valid bool
			baiduPairTarget, valid = value.(string)
			if !valid || !folderIDWire.MatchString(baiduPairTarget) {
				t.Fatal("pair fixture folder", value)
			}
			// Pin one unchanged namesake, two candidate directions, and a
			// second missing inbound file to exercise the version-bound next insert.
			waitRows := func(state, want string) {
				t.Helper()
				wait("pair "+state+" "+want, func() bool {
					return js(`document.querySelector("#provider-baidu [data-pair-state]")?.dataset.pairState===`+strconv.Quote(state)+`&&[...document.querySelectorAll("#provider-baidu [data-pair-result]")].map(x=>x.dataset.pairDirection+":"+x.dataset.pairResult).sort().join(",")===`+strconv.Quote(want)) == true
				})
			}
			begin := func() {
				click("百度网盘双向补齐")
				click(local)
				click("预览双向补齐")
			}
			begin()
			waitRows("preview", "import:planned,import:planned,upload:planned")
			if baiduFillWrites.Load() != 0 {
				t.Fatal("pair preview performed write")
			}
			pairInboundUnavailable.Store(true)
			click("确认执行这次补齐")
			waitRows("stopped", "import:not-started,import:not-started,upload:verified")
			if baiduFillWrites.Load() != 3 {
				t.Fatal("verified upload must have exactly one transaction")
			}
			pairInboundUnavailable.Store(false)
			click("重新查看目录")
			click("预览双向补齐")
			waitRows("preview", "import:planned,import:planned")
			click("确认执行这次补齐")
			waitRows("complete", "import:verified,import:verified")
			click("重新查看目录")
			click("预览双向补齐")
			waitRows("preview", "")
			if baiduFillWrites.Load() != 3 {
				t.Fatal("pair replayed acknowledged upload")
			}
			got, _ := json.Marshal(js(ownedBaiduScheduleSnapshotJS(baiduPairTarget)))
			want, _ := json.Marshal(map[string]string{"baidu.txt": "kept local namesake", "z-inbound.txt": pairSecond, fillNewName: fillNewPayload, "附录.txt": bExtra})
			if string(got) != string(want) {
				t.Fatal("wrong local content", string(got))
			}
			original := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json();return await(await fetch("/api/cloud-storage/baidu/download",{method:"POST",headers:{"X-Happy-Session":session.stamp,"Content-Type":"application/json"},body:JSON.stringify({id:"42"})})).text()})()`)
			if original != bBytes {
				t.Fatal("namesake changed", original)
			}
			t.Log("Baidu pair: actual browser surfaced partial receipt, then fresh confirmation only imported pending bytes; same-name originals retained on both sides")
			const uncertain = "百度双向结果不明样本"
			value = js(ownedStageFilesJS(uncertain, [][]string{{"baidu.txt", bBytes}, {fillNewName, fillNewPayload}, {"z-inbound.txt", pairSecond}, {fillUnknownName, fillNewPayload}}))
			unknownTarget, ok := value.(string)
			if !ok || !folderIDWire.MatchString(unknownTarget) {
				t.Fatal("unknown pair fixture folder", value)
			}
			click("百度网盘双向补齐")
			click(uncertain)
			for round := 0; round < 2; round++ {
				click("预览双向补齐")
				waitRows("preview", "import:planned,upload:planned")
				click("确认执行这次补齐")
				waitRows("stopped", "import:not-started,upload:unknown")
				if baiduFillWrites.Load() != 4 {
					t.Fatal("pair replayed uncertain precreate")
				}
				if round == 0 {
					click("重新查看目录")
				}
			}
			stateMu.Lock()
			lost := fillLost
			stateMu.Unlock()
			localUnknown, _ := json.Marshal(js(ownedBaiduScheduleSnapshotJS(unknownTarget)))
			wantUnknown, _ := json.Marshal(map[string]string{"baidu.txt": bBytes, fillNewName: fillNewPayload, "z-inbound.txt": pairSecond, fillUnknownName: fillNewPayload})
			if lost != fillNewPayload || string(localUnknown) != string(wantUnknown) {
				t.Fatal("unknown outbound did not stop inbound", string(localUnknown))
			}
			t.Log("Baidu pair: lost precreate response halted before importing; renewed preview and explicit confirmation could not repeat the uncertain write")

		}
		if baiduDeviceBatch && p.name == "baidu" {
			clickBatch := func(action string) {
				t.Helper()
				selector := strconv.Quote("[data-action=baidu-device-batch-" + action + "]")
				wait(action, func() bool { return js("!!document.querySelector("+selector+")") == true })
				if js(`(()=>{const el=document.querySelector(`+selector+`);el.click();return true})()`) != true {
					t.Fatal("unable to click device batch action", action)
				}
			}
			choose := func(items [][2]string) {
				t.Helper()
				clickBatch("open")
				encoded, err := json.Marshal(items)
				if err != nil {
					t.Fatal(err)
				}
				js(`(()=>{const input=document.querySelector("[data-baidu-device-batch-files]");const selection=new DataTransfer();for(const [name,payload] of ` + string(encoded) + `) selection.items.add(new File([payload],name));input.files=selection.files;input.dispatchEvent(new Event("change",{bubbles:true}))})()`)
				clickBatch("preview")
				wait("device batch exact review", func() bool {
					return js(`!!document.querySelector("[data-action=baidu-device-batch-confirm]")`) == true
				})
			}
			receipt := func(expected string) {
				t.Helper()
				wait("device batch receipt "+expected, func() bool {
					return js(`[...document.querySelectorAll("[data-baidu-device-batch-status]")].map(x=>x.dataset.baiduDeviceBatchStatus).join(",")===`+strconv.Quote(expected)) == true
				})
			}
			initial := baiduFillWrites.Load()
			choose([][2]string{{"baidu.txt", strings.Repeat("!", len(bBytes))}, {fillNewName, fillNewPayload}})
			if baiduFillWrites.Load() != initial {
				t.Fatal("device batch review mutated Baidu")
			}
			clickBatch("confirm")
			receipt("conflict,stored")
			if baiduFillWrites.Load() != initial+3 {
				t.Fatal("device batch did not perform exactly one new file creation")
			}
			choose([][2]string{{fillUnknownName, fillNewPayload}, {"z-device-must-not-run.txt", "never send this file"}})
			clickBatch("confirm")
			receipt("unknown,not-attempted")
			js(`(()=>{window.ownedBatchVerifyCalls=0;const original=window.fetch.bind(window);
				window.fetch=(url,init)=>{if(url==="/api/cloud-storage/baidu/verify-files")window.ownedBatchVerifyCalls++;
					return original(url,init)};})()`)
			wait("read-only recovery beside stopped receipt", func() bool {
				return js(`!!document.querySelector("[data-baidu-device-batch-verify]")`) == true
			})
			js(`document.querySelector("[data-baidu-device-batch-verify]").click()`)
			wait("fresh recovery picker", func() bool {
				return js(`!!document.querySelector("[data-baidu-verify-file-input]") && document.querySelector("[data-baidu-verify-file-input]").files.length===0`) == true
			})
			if js(`window.ownedBatchVerifyCalls`) != float64(0) || baiduFillWrites.Load() != initial+wantAfterUnknown {
				t.Fatal("opening read-only recovery started an operation")
			}
			js(`(()=>{const d=new DataTransfer();d.items.add(new File([` + strconv.Quote(fillNewPayload) + `],` + strconv.Quote(fillNewName) + `));
				d.items.add(new File([` + strconv.Quote(fillNewPayload) + `],` + strconv.Quote(fillUnknownName) + `));
				const picker=document.querySelector("[data-baidu-verify-file-input]");
				picker.files=d.files;picker.dispatchEvent(new Event("change",{bubbles:true}));})()`)
			if js(`window.ownedBatchVerifyCalls`) != float64(0) {
				t.Fatal("selecting recovery files started verification without a click")
			}
			js(`document.querySelector("[data-baidu-verify-file-run]").click()`)
			wait("current contents, not a rewritten past receipt", func() bool {
				return js(`[...document.querySelectorAll("[data-baidu-verify-row]")].map(row=>row.dataset.baiduVerifyRow).join(",")==="equal,not-visible" &&
					[...document.querySelectorAll("[data-baidu-device-batch-status]")].map(row=>row.dataset.baiduDeviceBatchStatus).join(",")==="unknown,not-attempted"`) == true
			})
			if js(`window.ownedBatchVerifyCalls`) != float64(1) || baiduFillWrites.Load() != initial+wantAfterUnknown {
				t.Fatal("read-only recovery retried or wrote")
			}
			stateMu.Lock()
			stored, uncertain := fillStored, fillLost
			stateMu.Unlock()
			if stored != fillNewPayload || uncertain != fillNewPayload || baiduFillWrites.Load() != initial+wantAfterUnknown {
				t.Fatal("device batch lost bytes, retried, or advanced after an uncertain operation")
			}
			choose([][2]string{{fillUnknownName, fillNewPayload}, {"z-device-must-not-run.txt", "never send this file"}})
			clickBatch("confirm")
			receipt("prior-reservation,not-attempted")
			if baiduFillWrites.Load() != initial+wantAfterUnknown {
				t.Fatal("fresh device batch review bypassed the resolved-name journal fence")
			}
			t.Log("Baidu direct device batch Chromium: exact review without writes; namesake retained, one verified new file, fresh review cannot bypass an uncertain create")
		}

		if baiduFill && !baiduPair && !baiduDeviceBatch && p.name == "baidu" {
			for _, fixture := range []struct {
				folder string
				items  [][]string
			}{
				{"百度单向补齐样本", [][]string{{"baidu.txt", bBytes}, {"附录.txt", strings.Repeat("!", len(bExtra))}, {fillNewName, fillNewPayload}}},
				{"百度不确定样本", [][]string{{fillUnknownName, fillNewPayload}, {"z-fill-must-not-run.txt", "not allowed after the unknown result"}}},
			} {
				id := js(ownedStageFilesJS(fixture.folder, fixture.items))
				if sid, ok := id.(string); !ok || !folderIDWire.MatchString(sid) {
					t.Fatalf("owned fill folder staging: %v", id)
				} else if fixture.folder == "百度不确定样本" {
					baiduFillUnknownTarget = sid
				}
			}
			open := func(name, want string) {
				t.Helper()
				click("单向补齐到百度网盘")
				click(name)
				click("预览需要补齐的文件")
				wait(want, func() bool {
					return js(`[...document.querySelectorAll("#provider-baidu [data-baidu-fill-result]")].map(x=>x.dataset.baiduFillResult).sort().join(",")===`+strconv.Quote(want)) == true
				})
			}
			commit := func(want string) {
				t.Helper()
				click("确认单向补齐")
				wait(want, func() bool {
					return js(`[...document.querySelectorAll("#provider-baidu [data-baidu-fill-result]")].map(x=>x.dataset.baiduFillResult).sort().join(",")===`+strconv.Quote(want)) == true
				})
			}
			if baiduTimedUpload {
				const zone = `#provider-baidu [data-schedule-direction=outbound]`
				state := func(want string, rounds int) {
					t.Helper()
					wait("scheduled upload "+want, func() bool {
						item := strconv.Quote(zone + " [data-schedule-receipt]")
						return js(`(()=>{const p=document.querySelector(`+item+`);const want=`+strconv.Quote(want)+`;return !!p&&(p.dataset.state===want||want==="complete"&&p.dataset.state==="scanning")&&Number(p.dataset.rounds)>=`+strconv.Itoa(rounds)+`})()`) == true
					})
				}
				start := func(folder string) {
					t.Helper()
					wait("scheduled upload choose", func() bool {
						return js(`document.querySelector(`+strconv.Quote(zone+" [data-schedule-choose]")+`)?.hidden===false`) == true
					})
					js(`document.querySelector(` + strconv.Quote(zone+" [data-schedule-choose]") + `).click()`)
					selected := `[...document.querySelectorAll(` + strconv.Quote(zone+" button") + `)].find(x=>x.textContent===` + strconv.Quote(folder) + `)`
					wait(folder, func() bool { return js("!!("+selected+")") == true })
					js("(" + selected + ").click()")
					wait("explicit local → Baidu", func() bool {
						return js(`document.querySelector(`+strconv.Quote(zone)+`)?.textContent.includes(`+strconv.Quote(folder+" → /approved")+`)&&!!document.querySelector(`+strconv.Quote(zone+" [data-baidu-schedule-review]:enabled")+`)`) == true
					})
					lastProbe := browserProbe
					defer func() { browserProbe = lastProbe }()
					// Observe only owned fixture state and response status; do
					// not wrap fetch, log a body or re-submit a lost review.
					since := js(`performance.now()`)
					browserProbe = func() any {
						started, _ := since.(float64)
						return js(`(()=>{const z=document.querySelector(` + strconv.Quote(zone) + `), q=s=>z?.querySelector(s);
							const safe=new Set(["/api/cloud-storage/baidu/status","/api/cloud-storage/baidu/upload-schedule/status","/api/cloud-storage/baidu/upload-schedule/review"]);
							return {visible:!document.hidden,feedback:document.querySelector("#feedback")?.textContent?.slice(0,180),
								choice:q("[data-schedule-choose]")?.hidden,review:q("[data-baidu-schedule-review]")?.disabled,
								start:q("[data-schedule-start]")?.disabled,state:q("[data-schedule-receipt]")?.dataset.state,
								requests:performance.getEntriesByType("resource").flatMap(e=>{
									const u=new URL(e.name);return u.origin===location.origin&&e.startTime>=` + strconv.FormatFloat(started, 'f', 2, 64) + `&&safe.has(u.pathname)?[[u.pathname,e.responseStatus??0]]:[];
								}).slice(-16)};
						})()`)
					}
					if js(`(()=>{const r=document.querySelector(`+strconv.Quote(zone+" [data-baidu-schedule-review]:enabled")+`);if(!r)return false;r.click();return true})()`) != true {
						t.Fatalf("owned outbound review control changed before dispatch: %v", browserProbe())
					}
					wait("account and directory reviewed for "+folder, func() bool {
						return js(`!!document.querySelector(`+strconv.Quote(zone+" [data-schedule-start]:enabled")+`)`) == true
					})
					js(`document.querySelector(` + strconv.Quote(zone+" [data-schedule-start]") + `).click()`)
				}
				if baiduRosterDrift {
					scheduleMode.Store(3)
					start("百度单向补齐样本")
					state("check-remote-roster", 1)
					prior := calls.Load()
					time.Sleep(2700 * time.Millisecond)
					if baiduFillWrites.Load() != 0 || baiduDriftListings.Load() != 2 || calls.Load() != prior {
						t.Fatal("drifting pages wrote or resumed without approval")
					}
					scheduleMode.Store(0)
					t.Log("Baidu offset drift: successful pages silently omitted a conflict; second roster differed, no mutation, no automatic retry")
				}
				start("百度单向补齐样本")
				state("complete", 2)
				if js(`document.querySelector(`+strconv.Quote(zone+" [data-schedule-receipt]")+`).dataset.kept`) != "3" || baiduFillWrites.Load() != 3 {
					t.Fatal("subsequent round did not preserve all three names")
				}
				if result := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json();const r=await fetch("/api/cloud-storage/baidu/download",{method:"POST",headers:{"X-Happy-Session":session.stamp,"Content-Type":"application/json"},body:JSON.stringify({id:"42"})});return await r.text()})()`); result != bBytes {
					t.Fatal("scheduled upload changed the namesake")
				}
				click("停止定时上传")
				state("stopped", 2)
				start("百度不确定样本")
				state("check-remote", 1)
				time.Sleep(2700 * time.Millisecond)
				if baiduFillWrites.Load() != wantAfterUnknown {
					t.Fatal("scheduled upload retried or moved past the uncertain file")
				}
				checkOpener := zone + " [data-baidu-scheduled-check]"
				verifyStoppedName := func(rejectWrong bool) {
					t.Helper()
					wait("exact Baidu timed outbound file can be compared read-only", func() bool {
						return js(`document.querySelector(`+strconv.Quote(checkOpener)+`)?.textContent.endsWith(`+strconv.Quote(fillUnknownName)+`)`) == true
					})
					before := calls.Load()
					js(`document.querySelector(` + strconv.Quote(checkOpener) + `).click()`)
					pick := func(name string) {
						t.Helper()
						js(`(()=>{const zone=document.querySelector(` + strconv.Quote(zone) + `), panel=zone.querySelector("[data-baidu-scheduled-verifier]"),d=new DataTransfer();
							d.items.add(new File([` + strconv.Quote(fillNewPayload) + `],` + strconv.Quote(name) + `));
							const input=panel.querySelector("input[type=file]");input.files=d.files;input.dispatchEvent(new Event("change",{bubbles:true}));
							panel.querySelector("[data-baidu-verify-file-run]").click()})()`)
					}
					if rejectWrong {
						pick("different.txt")
						wait("nearest outbound file cannot trigger provider I/O", func() bool {
							return js(`!!document.querySelector(`+strconv.Quote(zone+" [data-baidu-manual-recovery-mismatch]")+`)`) == true
						})
					}
					if calls.Load() != before {
						t.Fatal("opening or the wrong file contacted the Baidu provider")
					}
					pick(fillUnknownName)
					wait("current remote roster did not show the exact expected name", func() bool {
						return js(`document.querySelector(`+strconv.Quote(zone+" [data-baidu-verify-file-result]")+`)?.dataset.baiduVerifyFileResult==="not-visible"`) == true
					})
					// Two account checks enclose the two roster reads.
					if calls.Load() != before+4 || baiduFillWrites.Load() != wantAfterUnknown {
						t.Fatal("comparison was not a single current read-only check")
					}
				}
				if timedUploadGrantLoss {
					connected := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json();const r=await fetch("/api/cloud-storage/baidu/status",{headers:{"X-Happy-Session":session.stamp}});return (await r.json()).connected})()`)
					if connected != false {
						t.Fatal("remote readback revoked the Baidu grant but status stayed connected")
					}
					wait("uncertain write preserved while fresh consent is required", func() bool {
						return js(`[...document.querySelectorAll("#provider-baidu button")].some(x=>x.textContent==="准备目录授权")&&document.querySelector("#provider-baidu [data-schedule-direction=outbound] [data-schedule-receipt]")?.dataset.state==="check-remote"`) == true
					})
					if js(`document.querySelector("#provider-baidu [data-schedule-direction=outbound] [data-schedule-choose]")?.hidden`) != true {
						t.Fatal("an expired write grant enabled scheduled upload")
					}
					if js(`!!document.querySelector(`+strconv.Quote(checkOpener)+`)`) != false {
						t.Fatal("expired outbound grant still exposed recovery against a stale scope")
					}
					beforeReplacementConsent := directoryExchanges.Load()
					click("准备目录授权")
					var freshLink string
					wait("new outbound Baidu grant starts only with explicit fresh consent", func() bool {
						freshLink, _ = js(`document.querySelector("#provider-baidu a[target=_blank]")?.href`).(string)
						return strings.HasPrefix(freshLink, "https://pan.baidu.com/")
					})
					freshURL, parseErr := url.Parse(freshLink)
					if parseErr != nil || freshURL.Host != "pan.baidu.com" {
						t.Fatal("expected owned Baidu consent URL")
					}
					call("Page.navigate", map[string]any{"url": strings.Replace(peer.URL, "127.0.0.1", "localhost", 1) + "/owned/baidu-dir?" + freshURL.RawQuery})
					wait("owned replacement consent", func() bool { return js(`!!document.querySelector("#approve")`) == true })
					js(`document.querySelector("#approve").click()`)
					wait("fresh owned local consent receipt", func() bool { return js(`document.body?.innerText.includes("Authorization was received")`) == true })
					call("Page.navigate", map[string]any{"url": app.URL + "/cloud-storage"})
					click("授权后完成连接")
					wait("same approved directory does not inherit an old grant's recovery", func() bool {
						return js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json(),headers={"X-Happy-Session":session.stamp};const base="/api/cloud-storage/baidu/";
							const current=await(await fetch(base+"status",{headers})).json(),old=await(await fetch(base+"upload-schedule/status",{headers})).json();
							return current.connected&&current.folder==="/approved"&&old.state==="check-remote"&&!old.checkUploadName&&!document.querySelector(`+strconv.Quote(checkOpener)+`);
						})()`) == true
					})
					if directoryExchanges.Load() != beforeReplacementConsent+1 {
						t.Fatal("the explicit replacement consent did not perform exactly one exchange")
					}
					t.Log("Baidu outbound readback revoked the exact grant after create; fresh same-path consent did not inherit the old schedule recovery action")
					// This branch deliberately reconnected for the negative check.
					// Return to the disconnected state expected by the common fixture.
					click("断开连接")
					wait("same-path replacement grant disconnected", func() bool {
						return js(`document.querySelector("#feedback")?.textContent.startsWith("已断开")`) == true
					})
				} else {
					verifyStoppedName(true)
					start("百度不确定样本")
					state("check-prior", 1)
					if js(`document.querySelector("#provider-baidu [data-schedule-direction=outbound] [data-schedule-receipt]")?.textContent.includes("它不是网盘回执")`) != true {
						t.Fatal("prior local record was not distinguished from a provider receipt")
					}
					verifyStoppedName(false)
					t.Log("Baidu outbound uncertainty and prior local fence both offer explicit read-only exact-name verification; neither result replays a transfer")
				}
				stateMu.Lock()
				saved, lost := fillStored, fillLost
				stateMu.Unlock()
				if saved != fillNewPayload || lost != fillNewPayload || baiduFillWrites.Load() != wantAfterUnknown {
					t.Fatal("scheduled upload wrong disposition or replay")
				}
				t.Log("Baidu scheduled upload: exact addition; conflicting namesake retained; repeat zero writes; unknown first transfer halted before next file and refused repeat")
			} else {
				open("百度单向补齐样本", "conflict,equal,not-visible")
				if baiduFillWrites.Load() != 0 {
					t.Fatal("preview wrote to Baidu")
				}
				commit("conflict,equal,stored")
				if baiduFillWrites.Load() != 3 {
					t.Fatal("incorrect count for one new file")
				}
				open("百度单向补齐样本", "conflict,equal,equal")
				if baiduFillWrites.Load() != 3 || js(`!!document.querySelector("[data-action=baidu-fill-commit]")`) != false {
					t.Fatal("confirmed bytes offered another write")
				}
				open("百度不确定样本", "not-visible,not-visible")
				commit("not-attempted,unknown")
				if baiduFillWrites.Load() != wantAfterUnknown {
					t.Fatal("unknown result did not stop remainder")
				}
				open("百度不确定样本", "not-visible,not-visible")
				commit("not-attempted,reserved")
				stateMu.Lock()
				saved, lost := fillStored, fillLost
				stateMu.Unlock()
				if saved != fillNewPayload || lost != fillNewPayload || baiduFillWrites.Load() != wantAfterUnknown {
					t.Fatal("bad readback or repeated unknown upload")
				}
				t.Log("Baidu one-way fill Chromium: identical and conflicting names untouched; just one verified exact creation, no rename; uncertain result halted remaining files and was not retried")
			}
		}

		if baiduImport && p.name == "baidu" {
			// Select a new destination in the actual Happy Files custody area.
			prepare := js(`(async()=>{
              const me=await(await fetch("/api/account/me")).json();
              const headers={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};
              const root=await(await fetch("/api/files/folders?parent=root",{headers})).json();
              const r=await fetch("/api/files/folders/create",{method:"POST",headers,body:JSON.stringify({parent:"root",name:"网盘导入",parentRevision:root.current.revision,version:root.version,generation:root.generation})});
              return r.ok ? (await r.json()).id : r.status;
            })()`)
			dest, ok := prepare.(string)
			if !ok || !folderIDWire.MatchString(dest) {
				t.Fatalf("failed to create owned destination: %v", prepare)
			}
			importedTarget = dest
			list := `(async()=>{const me=await(await fetch("/api/account/me")).json();return await(await fetch("/api/files/folders?parent="+` + strconv.Quote(dest) + `,{headers:{"X-Happy-Session":me.session.stamp}})).json()})()`
			begin := func(name string) {
				t.Helper()
				row := `[...document.querySelectorAll("#provider-baidu>ul>li")].find(x=>x.textContent.includes(` + strconv.Quote(name) + `))`
				js(row + `?.querySelector('button[data-action=baidu-import-choose]').click()`)
				click("网盘导入")
			}
			begin("附录.txt")
			click("确认存入此文件夹")
			wait("verified Baidu import receipt", func() bool {
				return js(`document.querySelector("#provider-baidu .regional-import")?.textContent.includes("已核对并保存")`) == true
			})
			manifest, _ := json.Marshal(js(list))
			var media struct {
				Items []struct {
					ID, Name, SHA256 string
					Revision         uint64
				}
			}
			if json.Unmarshal(manifest, &media) != nil || len(media.Items) != 1 || media.Items[0].Name != "附录.txt" || media.Items[0].SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(bExtra))) {
				t.Fatalf("invalid imported receipt or wrong target %s", manifest)
			}
			downloadBody, _ := json.Marshal(map[string]any{"parent": dest, "fileId": media.Items[0].ID, "revision": media.Items[0].Revision, "sha256": media.Items[0].SHA256})
			got := js(`(async()=>{const me=await(await fetch("/api/account/me")).json();return (await fetch("/api/files/folders/download",{method:"POST",headers:{"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"},body:` + strconv.Quote(string(downloadBody)) + `})).text()})()`)
			if got != bExtra {
				t.Fatalf("stored Baidu content differs: %v", got)
			}
			begin("附录.txt")
			beforeDup := calls.Load()
			click("确认存入此文件夹")
			wait("duplicate rejected", func() bool {
				return js(`document.querySelector("#provider-baidu .regional-import")?.textContent.includes("未收到成功回执")`) == true
			})
			if calls.Load() != beforeDup {
				t.Fatal("namesake should be refused before new provider calls")
			}
			baiduFail.Store(true)
			begin("baidu.txt")
			click("确认存入此文件夹")
			wait("late failure did not offer success", func() bool {
				return js(`document.querySelector("#provider-baidu .regional-import")?.textContent.includes("未收到成功回执")`) == true
			})
			baiduFail.Store(false)
			afterward, _ := json.Marshal(js(list))
			if string(afterward) != string(manifest) {
				t.Fatalf("conflict or failed provider changed local folder: %s versus %s", afterward, manifest)
			}
			if baiduManualGrantRevoke {
				if proof == nil {
					t.Fatal("manual grant witness requires directory consent mode")
				}
				baiduRevokeManual.Store(true)
				begin("baidu.txt")
				click("确认存入此文件夹")
				wait("expired manual authorization becomes visible", func() bool {
					return js(`document.querySelector("#feedback").textContent.includes("百度网盘授权已失效")||document.querySelector("#provider-baidu .regional-import")?.textContent.includes("未收到成功回执")`) == true
				})
				const controls = `[...document.querySelectorAll("#provider-baidu button")].some(x=>x.textContent==="准备目录授权")`
				if js(controls) != true || js(`document.querySelector("#provider-baidu [data-action=baidu-import-choose]")===null`) != true {
					t.Fatal("expired Baidu grant left connected controls active")
				}
				if got, _ := json.Marshal(js(list)); string(got) != string(manifest) || baiduManualBodies.Load() != 1 {
					t.Fatalf("expired import changed local files or did not exercise exact download: %s", got)
				}
				before := calls.Load()
				oldDocument := js(`performance.timeOrigin`)
				call("Page.reload", map[string]any{"ignoreCache": true})
				wait("fresh page still requires consent", func() bool {
					return js(`performance.timeOrigin`) != oldDocument && js(controls) == true
				})
				if calls.Load() != before {
					t.Fatal("refresh contacted provider for retired manual import")
				}
				baiduRevokeManual.Store(false)
				proof(directoryExchanges.Load() + 1)
				click("浏览目录")
				wait("fresh consent lists the owned Baidu file", func() bool {
					return js(`document.querySelector("#provider-baidu>ul")?.textContent.includes("baidu.txt")`) == true
				})
				if js(`document.querySelectorAll("#provider-baidu input[type=checkbox]:checked").length`) != float64(0) {
					t.Fatal("fresh consent retained the old file selection")
				}
				t.Log("Baidu manual import: exact body fetched, expired at metadata recheck, no local write or replay after browser reload; fresh consent restored directory access")
				// The independent batch test below starts from a reviewed new selection.
				js(`document.querySelectorAll("#provider-baidu input[type=checkbox]").forEach(x=>x.click())`)
			}
			t.Log("Baidu: real browser approved import to an owned folder, Chinese name + exact bytes through independent read-back, no provider call for namesake or publication after provider failure")
		}
		if baiduImport && p.name == "baidu" {
			prepareFolder := func(name string) string {
				value := js(`(async()=>{const me=await(await fetch("/api/account/me")).json();
                 const headers={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};
                 const root=await(await fetch("/api/files/folders?parent=root",{headers})).json();
                 const r=await fetch("/api/files/folders/create",{method:"POST",headers,body:JSON.stringify({parent:"root",name:` + strconv.Quote(name) + `,parentRevision:root.current.revision,version:root.version,generation:root.generation})});
                 return r.ok ? (await r.json()).id : r.status;})()`)
				id, ok := value.(string)
				if !ok || !folderIDWire.MatchString(id) {
					t.Fatalf("could not create Baidu batch folder: %v", value)
				}
				return id
			}
			batchTarget = prepareFolder("批量导入")
			faultTarget := prepareFolder("故障隔离")
			panel := `document.querySelector("#provider-baidu .regional-import")`
			verifyRows := func(a, b string) {
				t.Helper()
				want := strconv.Quote(a + "," + b)
				wait("batch statuses "+a+","+b, func() bool {
					return js(`[...`+panel+`.querySelectorAll("li[data-batch-status]")].map(e=>e.dataset.batchStatus).join(",")===`+want) == true
				})
			}
			openBatch := func(folder string) {
				t.Helper()
				click("将所选存入 Happy (2)")
				click(folder)
				click("预览批量导入")
			}
			beforePreview := calls.Load()
			openBatch("批量导入")
			verifyRows("available", "available")
			if calls.Load() != beforePreview {
				t.Fatal("preview contacted Baidu")
			}
			click("确认批量导入")
			verifyRows("stored", "stored")
			listBatch := func(parent string) map[string]string {
				t.Helper()
				val := js(`(async()=>{const me=await(await fetch("/api/account/me")).json();
              const headers={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};
              const parent=` + strconv.Quote(parent) + `;const folder=await(await fetch("/api/files/folders?parent="+parent,{headers})).json();
              const result={};for(const f of folder.items??[]){
               const response=await fetch("/api/files/folders/download",{method:"POST",headers,body:JSON.stringify({parent,fileId:f.id,revision:f.revision,sha256:f.sha256})});
               if(!response.ok)throw Error();result[f.name]=await response.text();
              }return result;})()`)
				raw, _ := json.Marshal(val)
				var out map[string]string
				if json.Unmarshal(raw, &out) != nil || out == nil {
					t.Fatalf("batch readback failed: %v", val)
				}
				return out
			}
			payload := listBatch(batchTarget)
			if len(payload) != 2 || payload["baidu.txt"] != bBytes || payload["附录.txt"] != bExtra {
				t.Fatalf("wrong batch bytes: %+v", payload)
			}
			if pathname := os.Getenv("HAPPY_TEST_BATCH_SCREENSHOT"); pathname != "" {
				js(panel + `.scrollIntoView({block:"center"})`)
				var shot struct{ Data string }
				raw := call("Page.captureScreenshot", map[string]any{"format": "png", "captureBeyondViewport": false})
				e := json.Unmarshal(raw, &shot)
				png, decodeErr := base64.StdEncoding.DecodeString(shot.Data)
				if e != nil || decodeErr != nil || len(png) < 1024 {
					t.Fatal("invalid browser evidence screenshot")
				}
				if e = os.WriteFile(pathname, png, 0600); e != nil {
					t.Fatal(e)
				}
			}
			countBeforeRepeat := calls.Load()
			openBatch("批量导入")
			verifyRows("exists", "exists")
			if calls.Load() != countBeforeRepeat || js(panel+`.innerText.includes("确认批量导入")`) != false {
				t.Fatal("repeat can overwrite existing files")
			}
			baiduFail.Store(true)
			openBatch("故障隔离")
			click("确认批量导入")
			verifyRows("source-unavailable", "stored")
			baiduFail.Store(false)
			payload = listBatch(faultTarget)
			if len(payload) != 1 || payload["附录.txt"] != bExtra {
				t.Fatalf("provider failure published wrong data: %+v", payload)
			}
			movedTarget := prepareFolder("文件已移出授权目录")
			baiduBatchMoveAfterBody.Store(true)
			openBatch("文件已移出授权目录")
			verifyRows("available", "available")
			click("确认批量导入")
			// A body can still be accessible by ID after the selected row
			// moved. Only a fresh folder listing can prove membership.
			verifyRows("source-unavailable", "stored")
			baiduBatchMoveAfterBody.Store(false)
			payload = listBatch(movedTarget)
			if baiduBatchMovedBodies.Load() != 1 || len(payload) != 1 || payload["附录.txt"] != bExtra {
				t.Fatalf("post-download directory drift published wrong data: %+v", payload)
			}
			staleTarget := prepareFolder("过期预览")
			openBatch("过期预览")
			verifyRows("available", "available")
			_ = prepareFolder("版本变化")
			beforeStale := calls.Load()
			click("确认批量导入")
			wait("stale target rejected", func() bool { return js(panel+`.textContent.includes("未收到成功回执")`) == true })
			if calls.Load() != beforeStale || len(listBatch(staleTarget)) != 0 {
				t.Fatal("stale target caused provider read or local write")
			}
			t.Log("Baidu batch actual browser: preview no provider usage, two-file exact import, repeat no provider calls/no overwrite, partial source failure has accurate receipt and no half-file")
		}

		if dropboxImport && p.name == "dropbox" {
			dst := js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};const x=await(await fetch("/api/files/folders?parent=root",{headers:h})).json();const r=await fetch("/api/files/folders/create",{method:"POST",headers:h,body:JSON.stringify({parent:"root",name:"Dropbox 导入",parentRevision:x.current.revision,version:x.version,generation:x.generation})});return r.ok?(await r.json()).id:r.status})()`)
			var ok bool
			dropboxTarget, ok = dst.(string)
			if !ok || !folderIDWire.MatchString(dropboxTarget) {
				t.Fatal("Dropbox target absent", dst)
			}
			js(`document.querySelectorAll("#provider-dropbox input[type=checkbox]").forEach(x=>{if(!x.checked)x.click()})`)
			open := func(want string) { click(want); click("Dropbox 导入"); click("预览批量导入") }
			before := calls.Load()
			open("将所选存入 Happy (3)")
			wait("explicit Dropbox confirmation", func() bool {
				return js(`document.querySelector("#provider-dropbox .regional-import")?.innerText.includes("确认批量导入")`) == true
			})
			if calls.Load() != before {
				t.Fatal("preview contacted Dropbox")
			}
			dropboxChanged.Store(true)
			click("确认批量导入")
			wait("Dropbox receipt", func() bool {
				return js(`[...document.querySelectorAll("#provider-dropbox [data-batch-status]")].map(x=>x.dataset.batchStatus).join(",")==="stored,stored,source-unavailable"`) == true
			})
			if dropboxChangedByteRequests.Load() != 0 {
				t.Fatal("changed revision was downloaded")
			}
			js(`document.querySelector("#provider-dropbox input[value='id:Changed']").click()`)
			before = calls.Load()
			open("将所选存入 Happy (2)")
			wait("Dropbox repeat both existing", func() bool {
				return js(`[...document.querySelectorAll("#provider-dropbox [data-batch-status]")].every(x=>x.dataset.batchStatus==="exists")&&document.querySelectorAll("#provider-dropbox [data-batch-status]").length===2`) == true
			})
			if calls.Load() != before {
				t.Fatal("existing names contacted Dropbox")
			}
			t.Log("Dropbox import real browser: two verified files, changed revision not fetched, repeat no provider reads or writes")
		}

		if fillEnabled && p.name == "dropbox" {
			click("单独授权 Dropbox 写入")
			wait("separate Dropbox write approval", func() bool { return js(`!!document.querySelector("#approve")`) == true })
			js(`document.querySelector("#approve").click()`)
			wait("Dropbox allowed to stage owned Happy media", func() bool { return js(selectButton+`.some(x=>x.textContent==="单向补齐")`) == true })
			witness := js(ownedStageFilesJS("同步源", [][]string{
				{"equal.txt", "exact same case-alias bytes"}, {"conflict.txt", "mine against theirs"}, {"Race.txt", "local competing bytes"}, {"New.txt", "new bytes from Happy"},
			}))
			if id, ok := witness.(string); !ok || !folderIDWire.MatchString(id) {
				t.Fatalf("stage isolated Dropbox source: %v", witness)
			}
			click("单向补齐")
			click("同步源")
			click("预览需要补齐的文件")
			wait("first reviewed create-only plan", func() bool {
				return js(`[...document.querySelectorAll("#provider-dropbox .dropbox-fill li")].filter(x=>x.dataset.result==="conditional-create").length===2`) == true
			})
			if fillPuts.Load() != 0 {
				t.Fatal("preview mutated provider")
			}
			fillRace.Store(true)
			click("确认单向补齐")
			wait("create-only receipt with race conflict", func() bool {
				return js(`[...document.querySelectorAll("#provider-dropbox .dropbox-fill li")].some(x=>x.dataset.result==="verified") && [...document.querySelectorAll("#provider-dropbox .dropbox-fill li")].filter(x=>x.dataset.result==="conflict").length===2`) == true
			})
			if fillPuts.Load() != 1 {
				t.Fatal("expected exactly one missing-file POST", fillPuts.Load())
			}
			click("再选或重跑")
			click("预览需要补齐的文件")
			click("确认单向补齐")
			wait("second run skipped byte-equal files", func() bool {
				return js(`document.querySelector("#provider-dropbox .dropbox-fill h3")?.textContent==="补齐回执" && [...document.querySelectorAll("#provider-dropbox .dropbox-fill li")].filter(x=>x.dataset.result==="equal").length===2 && [...document.querySelectorAll("#provider-dropbox .dropbox-fill li")].filter(x=>x.dataset.result==="conflict").length===2`) == true
			})
			if fillPuts.Load() != 1 {
				t.Fatal("rerun repeated a write")
			}
			stateMu.Lock()
			unchanged := fillRemote["Conflict.TXT"] == "their original bytes" && fillRemote["Equal.TXT"] == "exact same case-alias bytes" && fillRemote["Race.TXT"] == raceContent && fillRemote["New.txt"] == expectedNew
			stateMu.Unlock()
			if !unchanged {
				t.Fatal("remote spelling or bytes changed")
			}
			t.Log("Dropbox real Happy Files chooser and two review/confirm runs: only the missing file created and verified; remotely competing names unchanged; repeat zero writes")
		}
		if !(timedUploadGrantLoss && p.name == "baidu") {
			click("断开连接")
			wait("disconnect notice", func() bool {
				return js(`document.querySelector("#feedback")?.textContent.startsWith("已断开")`) == true
			})
		}
		before := calls.Load()
		status = js(`(async()=>{const {sessionStamp}=await (await fetch("/api/state")).json();return (await fetch("/api/cloud-storage/` + p.name + `/list",{headers:{"X-Happy-Session":sessionStamp}})).status;})()`)
		if status != float64(409) || calls.Load() != before {
			t.Fatal("disconnected provider was contacted")
		}
		if baiduSchedule && p.name == "baidu" {
			time.Sleep(2700 * time.Millisecond)
			if calls.Load() != before {
				t.Fatal("scheduled work continued after disconnect")
			}
		}
		if baiduCompare && p.name == "baidu" {
			got := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();return (await fetch("/api/cloud-storage/baidu/compare",{method:"POST",headers:{"X-Happy-Session":sessionStamp,"Content-Type":"application/json"},body:JSON.stringify({folder:` + strconv.Quote(baiduCompareTarget) + `})})).status})()`)
			if got != float64(404) || calls.Load() != before {
				t.Fatal("comparison tried to access the disconnected provider", got)
			}
		}

	}
	alipanClick := func(selector string) {
		t.Helper()
		full := strconv.Quote("#provider-alipan-reference " + selector)
		wait(selector, func() bool { return js(`!!document.querySelector(`+full+`)`) == true })
		js(`document.querySelector(` + full + `).click()`)
	}
	alipanPreviewUpload := func(name, content string, reps int, selected bool) {
		t.Helper()
		where, button := "approved-folder", "[data-alipan-open]"
		if selected {
			where, button = "approved-folder / 交付文档 / 归档", "[data-alipan-child-open]"
		}
		alipanClick(button)
		js(`(()=>{const d=new DataTransfer();d.items.add(new File([` + strconv.Quote(content) + `.repeat(` + strconv.Itoa(reps) + `)],` + strconv.Quote(name) + `));document.querySelector("[data-alipan-upload]").files=d.files;})()`)
		js(`(()=>{if(window.alipanTraceInstalled)return;window.alipanTraceInstalled=true;const original=window.fetch;window.fetch=async(...a)=>{const r=await original(...a);if(typeof a[0]==="string"&&a[0].includes("/alipan-reference/write/preview")){const j=await r.clone().json();window.alipanTrace={status:r.status, code:j.code||"", folder:j.folder||"", hasReview:!!j.review}}return r;};})()`)
		alipanClick("[data-alipan-preview]")
		wait("review displays exact selected folder", func() bool {
			state := js(`document.querySelector("[data-alipan-result]")?.getAttribute("data-alipan-result")`)
			if state == "not-started" {
				t.Fatalf("preview not started: %v", js(`window.alipanTrace`))
			}
			return js(`document.querySelector("#provider-alipan-reference .regional-import")?.textContent.includes(`+strconv.Quote(name+" → "+where)+`)`) == true
		})
	}
	alipanUploadState := func(name, want string) {
		t.Helper()
		wait(name+" "+want, func() bool {
			return js(`document.querySelector("[data-alipan-result]")?.getAttribute("data-alipan-result")`) == want
		})
	}
	runAlipanUpload := func(name, content string, reps int, want string) {
		t.Helper()
		alipanPreviewUpload(name, content, reps, false)
		alipanClick("[data-alipan-confirm]")
		alipanUploadState(name, want)
	}
	openAlipanGrandchild := func() {
		t.Helper()
		p := `[...document.querySelectorAll("#provider-alipan-reference button")].find(x=>x.textContent==="浏览目录")`
		wait("Alipan connected", func() bool { return js("!!("+p+")") == true })
		js("(" + p + ").click()")
		alipanClick(`[data-action=alipan-folder-open][aria-label="打开子目录 交付文档"]`)
		alipanClick(`[data-action=alipan-folder-open][aria-label="打开子目录 归档"]`)
		wait("selected upload ready", func() bool { return js(`!!document.querySelector("[data-alipan-child-open]")`) == true })
	}
	const childRaceBytes = "provider may commit after final dispatch"

	if alipanReference {
		buttons := `[...document.querySelectorAll("#provider-alipan-reference button")]`
		click := func(name string, index int) {
			t.Helper()
			selector := buttons + ".filter(x=>x.textContent===" + strconv.Quote(name) + ")[" + strconv.Itoa(index) + "]"
			wait(name, func() bool { return js("!!("+selector+")") == true })
			js("(" + selector + ")?.click()")
		}
		read := func(id string) any {
			return js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const t=await fetch("/api/cloud-storage/alipan-reference/download",{method:"POST",headers:{"Content-Type":"application/json","X-Happy-Session":me.session.stamp},body:JSON.stringify({id:` + strconv.Quote(id) + `})});return t.status})()`)
		}
		if alipanQR {
			const buttonText = "使用隔离扫码授权"
			click(buttonText, 0)
			wait("QR safe link and disclosure", func() bool {
				scope := "账号级只读权限"
				if alipanWrite {
					scope = "模拟账号级读写权限"
				}
				return js(`(()=>{const p=document.getElementById("provider-alipan-reference");const l=p.querySelector("a");return p.textContent.includes(`+strconv.Quote(scope)+`)&&l?.href===`+strconv.Quote(ali.api.URL+"/owned-reference/qr-card")+`&&l.rel==="noopener noreferrer"})()`) == true
			})
			click("检查扫码结果", 0)
			wait("wait for scan", func() bool { return js(`document.getElementById("feedback").textContent==="等待扫码"`) == true })
			if ali.qrPolled.Load() != 1 || ali.exchanges.Load() != 0 {
				t.Fatal("not authorized before scan")
			}
			click("取消", 0)
			wait("first QR canceled", func() bool { return js(buttons+`.some(x=>x.textContent==="使用隔离扫码授权")`) == true })
			click(buttonText, 0)
			wait("new QR issued", func() bool { return ali.qrStarted.Load() == 2 })
			ali.qrScanned.Store(true)
			click("检查扫码结果", 0)
			wait("scan does not authorize until confirmed", func() bool {
				return js(`document.getElementById("feedback").textContent==="已扫码，请确认授权"`) == true
			})
			if ali.exchanges.Load() != 0 {
				t.Fatal("a scan without confirmation exchanged a token")
			}
			ali.qrApproved.Store(true)          // owned provider test signal of confirmed scan
			time.Sleep(2100 * time.Millisecond) // bounded by the QR adapter's minimum polling interval
			click("检查扫码结果", 0)
		} else {
			click("进入隔离授权样例", 0)
			wait("owned consent page", func() bool { return js(`!!document.querySelector("#approve-alipan")`) == true })
			if ali.exchanges.Load() != 0 {
				t.Fatal("no consent yet")
			}
			js(`document.querySelector("#approve-alipan").click()`)
		}
		click("浏览目录", 0)
		wait("both independent pages and nothing else", func() bool {
			return js(`[...document.querySelectorAll("#provider-alipan-reference>ul>li")].map(e=>e.querySelector("span")?.textContent).join("|")==="交付清单.txt|会议记录.txt"`) == true
		})
		for i, f := range []string{"Report", "Notes"} {
			click("下载", i)
			wait("download exact "+f, func() bool {
				b, e := os.ReadFile(filepath.Join(download, ali.names[f]))
				return e == nil && bytes.Equal(b, ali.data[f])
			})
		}
		if ali.exchanges.Load() != 1 || ali.transfers.Load() != 2 {
			t.Fatal("unexpected reference requests")
		}
		if pngPath := os.Getenv("HAPPY_TEST_ALIPAN_SCREENSHOT"); pngPath != "" {
			js(`document.querySelector("#provider-alipan-reference")?.scrollIntoView({block:"center"})`)
			var image struct{ Data string }
			result := call("Page.captureScreenshot", map[string]any{"format": "png"})
			if e := json.Unmarshal(result, &image); e != nil {
				t.Fatal(e)
			}
			data, e := base64.StdEncoding.DecodeString(image.Data)
			if e != nil || len(data) < 5000 {
				t.Fatal("bad isolated proof screenshot", e)
			}
			if e = os.WriteFile(pngPath, data, 0600); e != nil {
				t.Fatal(e)
			}
		}
		if read("SiblingFile") != float64(409) || ali.transfers.Load() != 2 {
			t.Fatal("sibling accessed")
		}
		ali.moved.Store(true)
		if read("Report") != float64(409) || ali.transfers.Load() != 2 {
			t.Fatal("moved source accessed")
		}
		ali.moved.Store(false)
		ali.rejectDrive.Store(true)
		if read("Report") != float64(409) || ali.transfers.Load() != 2 {
			t.Fatal("wrong drive accessed")
		}
		ali.rejectDrive.Store(false)
		dest := js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const headers={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};const root=await(await fetch("/api/files/folders?parent=root",{headers})).json();const r=await fetch("/api/files/folders/create",{method:"POST",headers,body:JSON.stringify({parent:"root",name:"阿里云盘样例",parentRevision:root.current.revision,version:root.version,generation:root.generation})});return r.ok?(await r.json()).id:r.status})()`)
		folder, ok := dest.(string)
		if !ok || !folderIDWire.MatchString(folder) {
			t.Fatal("Alipan local folder absent", dest)
		}
		alipanTarget = folder
		openImport := func(i int) {
			js(`document.querySelectorAll("[data-action=alipan-reference-import-choose]")[` + strconv.Itoa(i) + `].click()`)
			click("阿里云盘样例", 0)
			wait("local preview", func() bool {
				return js(`!!document.querySelector("[data-action=alipan-reference-import-confirm]")`) == true
			})
		}
		confirm := func(want string) {
			started := js(`(()=>{document.querySelector("[data-action=alipan-reference-import-confirm]").click();return document.querySelector("#provider-alipan-reference .regional-import")?.textContent.includes("正在存入 Happy，等待保存回执")})()`)
			if started != true {
				t.Fatal("Alipan import did not show its pending save receipt", started)
			}
			// This is a storage transfer, not a fast session-control request.
			// Give the client its actual 70-second deadline without changing
			// how long the server may spend on the save.
			for until := time.Now().Add(73 * time.Second); time.Now().Before(until); time.Sleep(180 * time.Millisecond) {
				if js(`document.querySelector("#provider-alipan-reference .regional-import")?.textContent.includes(`+strconv.Quote(want)+`)`) == true {
					return
				}
			}
			t.Fatalf("missing Alipan import receipt %q", want)
		}
		beforePreview := ali.calls.Load()
		openImport(0)
		if ali.calls.Load() != beforePreview {
			t.Fatal("preview contacted Alipan")
		}
		confirm("已核对并保存")
		if ali.transfers.Load() != 3 {
			t.Fatal("expected one import transfer")
		}
		want := fmt.Sprintf("%x", sha256.Sum256(ali.data["Report"]))
		reread := func() any {
			return js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};const parent=` + strconv.Quote(folder) + `;const b=await(await fetch("/api/files/folders?parent="+parent,{headers:h})).json();const f=b.items?.[0];if(b.items?.length!==1||f.name!=="交付清单.txt")return "folder mismatch";const r=await fetch("/api/files/folders/download",{method:"POST",headers:h,body:JSON.stringify({parent,fileId:f.id,revision:f.revision,sha256:f.sha256})});const data=await r.arrayBuffer();return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",data)),v=>v.toString(16).padStart(2,"0")).join("")})()`)
		}
		if checked := reread(); checked != want {
			t.Fatal("Alipan local readback", checked)
		}
		beforePreview = ali.calls.Load()
		openImport(0)
		confirm("未收到成功回执")
		if ali.calls.Load() != beforePreview || reread() != want {
			t.Fatal("existing local name contacted source or was replaced")
		}
		ali.moved.Store(true)
		openImport(1)
		confirm("未收到成功回执")
		ali.moved.Store(false)
		if ali.transfers.Load() != 3 || reread() != want {
			t.Fatal("moved source downloaded or altered local state")
		}
		t.Log("Alipan reference import: Chromium preview without upstream call, explicitly confirmed >5 MiB exact snapshot, duplicate and moved source refused")
		if alipanQR {
			ali.childFolders.Store(true)
			folderCall := func(handle string) any {
				return js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const t=await fetch("/api/cloud-storage/alipan-reference/folder/list",{method:"POST",headers:{"Content-Type":"application/json","X-Happy-Session":me.session.stamp},body:JSON.stringify({handle:` + strconv.Quote(handle) + `})});return t.ok?await t.json():t.status})()`)
			}
			before := ali.calls.Load()
			if folderCall("child-folder") != float64(409) || folderCall("ali-view.forged") != float64(409) ||
				read("ali-view.forged") != float64(409) || ali.calls.Load() != before {
				t.Fatal("unminted identifiers reached the provider")
			}
			listed, ok := folderCall("").(map[string]any)
			if !ok {
				t.Fatal("root roster absent")
			}
			var child string
			for _, x := range listed["entries"].([]any) {
				e := x.(map[string]any)
				if e["name"] == "交付文档" {
					child, _ = e["id"].(string)
				}
			}
			if !strings.HasPrefix(child, "ali-view.") || strings.Contains(child, "child-folder") {
				t.Fatal("no opaque folder selection")
			}
			ali.childMoved.Store(true)
			beforeTransfers := ali.transfers.Load()
			if folderCall(child) != float64(409) || ali.transfers.Load() != beforeTransfers {
				t.Fatal("moved child was served")
			}
			ali.childMoved.Store(false)
			ali.childWrongDrive.Store(true)
			if folderCall(child) != float64(409) || ali.transfers.Load() != beforeTransfers {
				t.Fatal("wrong-drive child was served")
			}
			ali.childWrongDrive.Store(false)

			hasFolder := func(name string) bool {
				return js(`[...document.querySelectorAll("[data-action=alipan-folder-open]")].some(x=>x.getAttribute("aria-label")===`+strconv.Quote("打开子目录 "+name)+`)`) == true
			}
			openFolder := func(name string) {
				wait("folder "+name, func() bool { return hasFolder(name) })
				js(`[...document.querySelectorAll("[data-action=alipan-folder-open]")].find(x=>x.getAttribute("aria-label")===` + strconv.Quote("打开子目录 "+name) + `).click()`)
			}
			click("浏览目录", 0)
			openFolder("交付文档")
			openFolder("归档")
			wait("nested breadcrumb and exact roster", func() bool {
				return js(`(()=>{const p=document.getElementById("provider-alipan-reference");return p.textContent.includes("approved-folder / 交付文档 / 归档")&&p.querySelectorAll(":scope > ul > li").length===1&&p.querySelector(":scope > ul > li").textContent.includes("子目录样例.txt")&&(!p.querySelector("[data-alipan-open]")||p.querySelector("[data-alipan-open]").hidden)})()`) == true
			})
			before = ali.calls.Load()
			if folderCall(child) != float64(409) || ali.calls.Load() != before {
				t.Fatal("old folder selection did not expire after navigation")
			}
			ali.childMoveDuringRead.Store(true)
			click("下载", 0)
			wait("moved ancestor cannot deliver", func() bool {
				return ali.childMoved.Load() && js(`document.getElementById("feedback").textContent.includes("操作未完成")`) == true
			})
			if _, err := os.Stat(filepath.Join(download, ali.names["Nested"])); !os.IsNotExist(err) {
				t.Fatal("browser released bytes after an ancestor moved", err)
			}
			ali.childMoved.Store(false)
			click("下载", 0)
			wait("child download exact bytes", func() bool {
				b, e := os.ReadFile(filepath.Join(download, ali.names["Nested"]))
				return e == nil && bytes.Equal(b, ali.data["Nested"])
			})
			js(`document.querySelector("[data-action=alipan-reference-import-choose]").click()`)
			wait("child import confirm", func() bool {
				return js(`!!document.querySelector("[data-action=alipan-reference-import-confirm]")`) == true
			})
			confirm("已核对并保存")
			childDigest := js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};const b=await(await fetch("/api/files/folders?parent=root",{headers:h})).json();const f=b.items.find(x=>x.name==="子目录样例.txt");const r=await fetch("/api/files/folders/download",{method:"POST",headers:h,body:JSON.stringify({parent:"root",fileId:f.id,revision:f.revision,sha256:f.sha256})});return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",await r.arrayBuffer())),x=>x.toString(16).padStart(2,"0")).join("")})()`)
			if childDigest != fmt.Sprintf("%x", sha256.Sum256(ali.data["Nested"])) {
				t.Fatal("nested local readback", childDigest)
			}
			click("返回上一级", 0)
			wait("back to first level", func() bool { return hasFolder("归档") })
			click("返回上一级", 0)
			wait("back to authorized root", func() bool { return hasFolder("交付文档") })
			ali.childFolders.Store(false)
			t.Log("Alipan QR child folders: Chromium two-level browse/back, byte-exact download and confirmed import, unminted and stale handles refused with zero provider calls, wrong drive and moved ancestor refused; post-transfer move never delivered browser bytes")
		}

		if alipanProfile {
			beforeBodies, beforeCalls := ali.transfers.Load(), ali.calls.Load()
			rejected := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":session.stamp,"Content-Type":"application/json"},p="/api/cloud-storage/alipan-reference/";const s=await(await fetch(p+"status",{headers:h})).json();const out=[];for(const path of ["write/preview","pair-schedule/start","pair-preset/save"])out.push((await fetch(p+path,{method:"POST",headers:h,body:"{}"})).status);return [s.connected,!!s.alipanWrite,...out].join(":")})()`)
			if rejected != "true:false:404:404:404" || beforeCalls != ali.calls.Load() {
				t.Fatal("read-only profile opened a write or issued requests", rejected)
			}
			ali.badMedia.Store(true)
			if status := read("Report"); status != float64(409) || beforeBodies != ali.transfers.Load() || ali.unlistedVisits.Load() != 0 {
				t.Fatal("non-enrolled download origin accepted", status)
			}
			ali.badMedia.Store(false)
			ali.bearerInLocator.Store(true)
			if out := read("Report"); out != float64(409) || ali.transfers.Load() != beforeBodies {
				t.Fatal("bearer reflected into a signed-looking query escaped", out)
			}
			ali.bearerInLocator.Store(false)
			ali.mediaRedirect.Store(true)
			if out := read("Report"); out != float64(409) || ali.transfers.Load() != beforeBodies+1 || ali.unlistedVisits.Load() != 0 {
				t.Fatal("byte host redirect followed", out)
			}
			ali.mediaRedirect.Store(false)
			t.Log("Alipan opt-in profile used its own CA; no write/schedule, unlisted download origin refused before requesting bytes")
		}
		if alipanWrite {
			f := ali.writeFixture
			const pattern, reps = "verified-owned-part", 250000
			runAlipanUpload("new.bin", pattern, reps, "verified")
			const baseFile = "file-1"
			got, _ := ali.file(baseFile)
			if !bytes.Equal(got, bytes.Repeat([]byte(pattern), reps)) || f.created.Load() != 1 || f.put.Load() != 2 || f.complete.Load() != 1 {
				t.Fatal("multipart success did not reach independent exact readback")
			}
			if os.Getenv("HAPPY_TEST_ALIPAN_PART_ROSTER") == "1" {
				if f.roster.Load() != 2 {
					t.Fatal("successful upload did not read both receipt pages")
				}
				for _, tc := range []struct {
					name  string
					pages int32
				}{{"part-roster-mismatch.bin", 2}, {"part-roster-incomplete.bin", 1}, {"part-roster-cross-session.bin", 1}} {
					c, p, v := f.created.Load(), f.put.Load(), f.roster.Load()
					runAlipanUpload(tc.name, pattern, reps, "unknown")
					runAlipanUpload(tc.name, pattern, reps, "unknown")
					if f.created.Load() != c+1 || f.put.Load() != p+2 || f.roster.Load() != v+tc.pages || f.complete.Load() != 1 {
						t.Fatal("receipt uncertainty finalized or replayed a staged upload", tc.name)
					}
				}
				t.Log("Alipan owned Chromium: complete only after two exact receipt pages; the wrong ETag, missing next page and wrong upload session stay unknown, no complete or repeat mutation")
				return
			}
			runAlipanUpload("new.bin", "would overwrite original", 1, "kept")
			if f.created.Load() != 1 || f.put.Load() != 2 || f.complete.Load() != 1 {
				t.Fatal("same-name upload escaped local check")
			}
			runAlipanUpload("raced.txt", "must not overwrite contender", 1, "kept")
			contender, _ := ali.file("file-2")
			if string(contender) != "existing contender" || f.put.Load() != 2 || f.complete.Load() != 1 {
				t.Fatal("raced name was overwritten")
			}
			runAlipanUpload("rapid.txt", "rapid known bytes", 1, "verified")
			if f.put.Load() != 2 || f.complete.Load() != 1 {
				t.Fatal("rapid response caused byte write")
			}
			runAlipanUpload("bad-url.bin", pattern, reps, "unknown")
			if f.put.Load() != 2 || f.complete.Load() != 1 {
				t.Fatal("first part sent before checking second part target")
			}
			runAlipanUpload("revoked.bin", pattern, reps, "unknown")
			if f.put.Load() != 3 || f.complete.Load() != 1 {
				t.Fatal("new write occurred after revoke")
			}
			f.revoke.Store(false)
			alipanStaleJournal = alipanCopyJournal(t, f.journal)
			runAlipanUpload("lost.bin", pattern, reps, "unknown")
			lost, _ := ali.file("file-6")
			if !bytes.Equal(lost, bytes.Repeat([]byte(pattern), reps)) || f.created.Load() != 6 || f.put.Load() != 5 || f.complete.Load() != 2 {
				t.Fatal("lost completion did not commit fixture bytes before withholding outcome")
			}
			runAlipanUpload("missing-binding.txt", "same filename and exact bytes, no returned identity", 1, "unknown")
			allocated, _ := ali.file("file-7")
			if string(allocated) != "same filename and exact bytes, no returned identity" || f.created.Load() != 7 || f.put.Load() != 5 || f.complete.Load() != 2 {
				t.Fatal("fixture did not allocate exact namesake without a returned identity")
			}
			t.Log("Alipan owned QR write: Chromium explicit confirmation, two parts exact byte readback, original and raced names kept, rapid verified without PUT, unsafe part address refused before byte transfer, authorization loss blocks further parts")
			ali.childFolders.Store(true)
			openAlipanGrandchild()
			alipanPreviewUpload("child-good.bin", "exact selected child payload", 1, true)
			alipanClick("[data-alipan-confirm]")
			alipanUploadState("child-good.bin", "verified")
			good, _ := ali.file("child-file-1")
			if string(good) != "exact selected child payload" || f.parent("child-file-1") != "grandchild-folder" {
				t.Fatal("selected-child uploaded wrong content or directory")
			}
			alipanPreviewUpload("child-good.bin", "must not overwrite", 1, true)
			alipanClick("[data-alipan-confirm]")
			alipanUploadState("child keeps existing", "kept")
			unchanged, _ := ali.file("child-file-1")
			if !bytes.Equal(unchanged, good) || f.childCreated.Load() != 1 || f.childPut.Load() != 1 || f.childComplete.Load() != 1 {
				t.Fatal("child same-name upload mutated original")
			}

			alipanPreviewUpload("child-before.bin", "must not leave the browser boundary", 1, true)
			ali.childMoved.Store(true)
			alipanClick("[data-alipan-confirm]")
			alipanUploadState("child moved before dispatch", "not-started")
			if f.childCreated.Load() != 1 || f.childPut.Load() != 1 || f.childComplete.Load() != 1 {
				t.Fatal("pre-dispatch move did not prevent all mutations")
			}
			ali.childMoved.Store(false)

			f.childCompleteReceived, f.childAllowComplete = make(chan struct{}), make(chan struct{})
			f.childMoveAfterComplete.Store(true)
			alipanPreviewUpload("child-race.bin", childRaceBytes, 1, true)
			alipanClick("[data-alipan-confirm]")
			select {
			case <-f.childCompleteReceived:
				close(f.childAllowComplete)
			case <-time.After(6 * time.Second):
				t.Fatal("fixture did not receive the final request")
			}
			alipanUploadState("child moved after dispatch", "unknown")
			remote, _ := ali.file("child-file-2")
			if !ali.childMoved.Load() || string(remote) != childRaceBytes || f.childCreated.Load() != 2 || f.childPut.Load() != 2 ||
				f.childComplete.Load() != 2 || f.created.Load() != 7 || f.put.Load() != 5 || f.complete.Load() != 2 {
				t.Fatal("in-flight case did not commit once to original child or changed root")
			}
			ali.childMoved.Store(false)
			if alipanPreset {
				openAlipanGrandchild()
				got := js(ownedStageFilesJS(alipanSavedName, [][]string{{"子目录样例.txt", "keep local namesake in cold pair"}, {"child-good.bin", string(good)}, {alipanPresetOutName, alipanPresetOutBytes}}))
				var ok bool
				alipanSavedLocal, ok = got.(string)
				if !ok || !folderIDWire.MatchString(alipanSavedLocal) {
					t.Fatal("Ali preset staging", got)
				}
				scope := `#provider-alipan-reference [data-schedule-direction=pair]`
				wait("Ali child preset picker enabled", func() bool {
					return js(`(()=>{const b=document.querySelector("`+scope+` [data-schedule-choose]");return !!b&&!b.hidden&&!b.disabled})()`) == true
				})
				js(`document.querySelector("` + scope + ` [data-schedule-choose]").click()`)
				localButton := `[...document.querySelectorAll("` + scope + ` button")].find(b=>b.textContent===` + strconv.Quote(alipanSavedName) + `)`
				wait("Ali saved pair local folder", func() bool { return js("!!("+localButton+")") == true })
				js("(" + localButton + ").click()")
				alipanClick("[data-baidu-preset-save]")
				wait("Ali directory pair saved without a task", func() bool {
					return js(`document.querySelector("`+scope+` [data-baidu-preset-paused]")?.textContent.includes("approved-folder / 交付文档 / 归档")`) == true
				})
				if f.childCreated.Load() != 2 || f.childPut.Load() != 2 || f.created.Load() != 7 {
					t.Fatal("saving Ali pairing ran a write")
				}
			}
			ali.childFolders.Store(false)
			t.Log("Alipan selected-child upload: explicit full-path review, exact bytes only in grandchild, same-name kept, pre-dispatch move did not reach any mutation route, final request received before move and committed once, browser kept this uncertain")

		}
		click("断开连接", 0)
		beginLabel := "进入隔离授权样例"
		if alipanQR {
			beginLabel = "使用隔离扫码授权"
		}
		wait("Alipan disconnected", func() bool { return js(buttons+".some(x=>x.textContent==="+strconv.Quote(beginLabel)+")") == true })
		before := ali.calls.Load()
		if read("Report") != float64(409) || ali.calls.Load() != before {
			t.Fatal("disconnected reference requested provider")
		}
		t.Log("Alipan reference through actual Chromium: live test consent · two paged exact downloads · sibling/moved/wrong-drive refusal")
	}

	runRefWrite := func(action, name, data, want string) {
		t.Helper()
		ask := func(selector string) {
			t.Helper()
			full := strconv.Quote("#provider-115-reference " + selector)
			wait(selector, func() bool { return js(`!!document.querySelector(`+full+`)`) == true })
			js(`document.querySelector(` + full + `).click()`)
		}
		focus := func(sel string, f string) {
			t.Helper()
			full := strconv.Quote("#provider-115-reference " + sel)
			wait(sel, func() bool { return js(`!!document.querySelector(`+full+`)`) == true })
			js(`(()=>{const input=document.querySelector(` + full + `);` + f + `})()`)
		}
		if action == "write" {
			ask("[data-reference115-open]")
			focus("[data-reference115-upload]", `const d=new DataTransfer();d.items.add(new File([`+strconv.Quote(data)+`],`+strconv.Quote(name)+`,{type:"application/octet-stream"}));input.files=d.files`)
			ask("[data-reference115-preview]")
			ask("[data-reference115-confirm]")
		} else {
			ask("[data-reference115-check]")
			focus("[data-reference115-check-name]", `input.value=`+strconv.Quote(name))
			ask("[data-reference115-check-submit]")
		}
		wait(action+" "+name+" "+want, func() bool {
			return js(`document.querySelector("#provider-115-reference [data-reference115-result]")?.dataset.reference115Result===`+strconv.Quote(want)) == true
		})
	}
	if ref115Enabled {
		buttons := `[...document.querySelectorAll("#provider-115-reference button")]`
		click := func(name string) {
			t.Helper()
			b := buttons + `.find(v=>v.textContent===` + strconv.Quote(name) + `)`
			wait(name, func() bool { return js("!!("+b+")") == true })
			js("(" + b + ").click()")
		}
		feedback := func(want string) {
			t.Helper()
			wait(want, func() bool {
				return js(`document.getElementById("feedback").textContent.includes(`+strconv.Quote(want)+`)`) == true
			})
		}
		connect := func(n int32) {
			t.Helper()
			click("授权自建测试目录")
			wait("owned 115 consent", func() bool { return js(`!!document.querySelector("#approve-115")`) == true })
			if ref115.exchanges.Load() != n-1 {
				t.Fatal("no 115 exchange before approval")
			}
			js(`document.querySelector("#approve-115").click()`)
			wait("scoped 115 consent accepted", func() bool {
				return ref115.exchanges.Load() == n && js(buttons+`.some(v=>v.textContent==="浏览目录")`) == true
			})
		}
		rows := func(want string) {
			t.Helper()
			wait("visible 115 roster", func() bool {
				return js(`[...document.querySelectorAll("#provider-115-reference>ul>li>span")].map(x=>x.textContent).join("|")===`+strconv.Quote(want)) == true
			})
		}
		connect(1)
		ref115.unavailable.Store(true)
		click("浏览目录")
		feedback("暂不可用")
		rows("")
		if ref115.pageTwo.Load() != 1 || ref115.byteCalls.Load() != 0 || js(buttons+`.some(v=>v.textContent==="授权自建测试目录")`) == true || js(`!!document.querySelector("#provider-115-reference>ul>li")`) == true {
			t.Fatal("later page outage exposed a partial/empty result or discarded grant")
		}
		ref115.unavailable.Store(false)
		click("浏览目录")
		rows(owned115First + "|" + owned115Second)
		click("下载")
		wait("exact 115 download", func() bool {
			b, e := os.ReadFile(filepath.Join(download, owned115First))
			return e == nil && string(b) == owned115FirstBytes
		})
		if ref115.byteCalls.Load() != 1 || ref115.exchanges.Load() != 1 {
			t.Fatal("wrong download/grant count")
		}
		const importSecond = `document.querySelector('#provider-115-reference>ul>li:nth-child(2) [data-action="115-reference-import-choose"]')`
		for attempt := 0; attempt < 2; attempt++ {
			js(importSecond + ".click()")
			click("确认存入此文件夹")
			if attempt == 0 {
				wait("115 exact import acknowledged", func() bool {
					return js(`document.querySelector("#provider-115-reference").textContent.includes("已核对并保存")`) == true
				})
			} else {
				wait("115 same-name file preserved", func() bool {
					return js(`document.querySelector("#provider-115-reference").textContent.includes("未收到成功回执")`) == true
				})
			}
		}
		if ref115.byteCalls.Load() != 2 || ref115.exchanges.Load() != 1 {
			t.Fatal("repeated import fetched despite destination conflict")
		}
		t.Log("115 reference: explicit local import reached enrolled Happy Files; duplicate was refused before another download")
		ref115.moved.Store(true)
		click("下载")
		feedback("未读取文件")
		if ref115.issued.Load() != 3 || ref115.byteCalls.Load() != 2 {
			t.Fatal("moved file reached the byte origin")
		}
		ref115.moved.Store(false)
		ref115.expired.Store(true)
		click("浏览目录")
		feedback("授权已失效")
		wait("115 account reauthorization required", func() bool { return js(buttons+`.some(v=>v.textContent==="授权自建测试目录")`) == true })
		ref115.expired.Store(false)
		connect(2)
		click("浏览目录")
		rows(owned115First + "|" + owned115Second)
		ref115.holdRead.Store(true)
		click("下载")
		select {
		case <-ref115.metadataEntered:
		case <-time.After(5 * time.Second):
			t.Fatal("115 address was not issued before holding the scope recheck")
		}
		if ref115.issued.Load() != 4 {
			t.Fatal("115 late disconnect phase not exercised")
		}
		click("断开连接")
		select {
		case <-ref115.metadataCancelled:
		case <-time.After(5 * time.Second):
			t.Fatal("disconnect did not cancel in-flight scope check")
		}
		wait("115 local disconnect done", func() bool { return js(buttons+`.some(v=>v.textContent==="授权自建测试目录")`) == true })
		refMetaAtEnd, refBodyAtEnd = ref115.apiCalls.Load(), ref115.byteCalls.Load()
		if refBodyAtEnd != 2 {
			t.Fatal("a byte request escaped after disconnect")
		}
		t.Log("115 reference: page-two outage refused partial rows and preserved consent; exact separate-origin bytes read; moved file and disconnect before bytes made zero byte requests")
		if ref115Write {
			ref115.holdRead.Store(false)
			connect(3)
			runRefWrite("write", owned115Good, owned115GoodData, "verified")
			runRefWrite("write", owned115Race, owned115RaceProbe, "kept")
			runRefWrite("write", owned115Lost, owned115LostData, "unknown")
			runRefWrite("check", owned115Lost, "", "unknown")
			writing := ref115.writeState
			_, original, ok := writing.extraFile("Competitor")
			if !ok || original != owned115RaceData || writing.allocations.Load() != 3 || writing.stages.Load() != 3 || writing.publishes.Load() != 2 {
				t.Fatal("115 wrote past callback error or overwrote the competitor")
			}
			if ref115Preset {
				made := js(ownedStageFilesJS(pair115Folder, [][]string{{owned115First, "local original with the same name"}, {owned115Pair, owned115PairData}}))
				var ok bool
				saved115Folder, ok = made.(string)
				if !ok || !folderIDWire.MatchString(saved115Folder) {
					t.Fatal("failed to stage the saved 115 source", made)
				}
				const pane = "#provider-115-reference [data-schedule-direction=pair]"
				wait("115 preset can choose a local folder", func() bool {
					return js(`(()=>{const b=document.querySelector("`+pane+` [data-schedule-choose]");return !!b&&!b.hidden})()`) == true
				})
				js(`document.querySelector("` + pane + ` [data-schedule-choose]").click()`)
				wait("115 preset source available", func() bool {
					return js(`[...document.querySelectorAll("`+pane+` button")].some(x=>x.textContent===`+strconv.Quote(pair115Folder)+`)`) == true
				})
				js(`[...document.querySelectorAll("` + pane + ` button")].find(x=>x.textContent===` + strconv.Quote(pair115Folder) + `).click()`)
				wait("115 preset save entry", func() bool { return js(`!!document.querySelector("`+pane+` [data-baidu-preset-save]")`) == true })
				before := ref115.apiCalls.Load()
				js(`document.querySelector("` + pane + ` [data-baidu-preset-save]").click()`)
				wait("115 saved pair displays paused", func() bool {
					return js(`document.querySelector("`+pane+` [data-baidu-preset-paused]")?.textContent.includes(`+strconv.Quote(pair115Folder)+`)`) == true
				})
				if ref115.apiCalls.Load() != before || writing.allocations.Load() != 3 {
					t.Fatal("saving paired settings performed I/O")
				}
			}
			click("断开连接")
			wait("115 write local disconnect", func() bool { return js(buttons+`.some(v=>v.textContent==="授权自建测试目录")`) == true })
			refMetaAtEnd, refBodyAtEnd = ref115.apiCalls.Load(), ref115.byteCalls.Load()
			t.Log("115 reference: actual browser verified a new file, retained a racing name at publication and left stored-but-callback-failed bytes unresolved")
		}

	}
	if quarkProcessEnabled {
		quarkProcess.checkBrowserFlow(t, js, wait, download)
	} else if quarkEnabled {
		quarkTarget = quark.checkBrowserFlow(t, js, wait, download)
		if quark.writer != nil {
			quark.writer.checkWriteBrowser(t, js, wait, false)
			if os.Getenv("HAPPY_TEST_QUARK_PAIR") == "1" {
				quark.checkPairedBrowser(t, js, wait)
			}
		}
		quark.checkScheduledBrowser(t, js, wait)
		if quark.writer != nil && os.Getenv("HAPPY_TEST_QUARK_OUTBOUND") == "1" {
			quark.writer.checkOutboundBrowser(t, js, wait, false)
		}
		if quark.writer != nil && os.Getenv("HAPPY_TEST_QUARK_TIMED_PAIR") == "1" {
			// Leave enough wall time to stage a new local file between two
			// observed rounds even under concurrent browser/crypto gates.
			s.storageScheduleInterval = 4 * time.Second
			quark.checkTimedPairBrowser(t, js, wait, false)
		}
	}
	beforeLocales := calls.Load()
	for _, l := range []struct{ locale, title string }{
		{"zh-Hans", "网盘"},
		{"zh-Hant", "網路磁碟"},
		{"lzh-Hant", "雲藏"},
		{"en", "Cloud drives"},
		{"fr", "Stockage cloud"},
		{"eo", "Nubdiskoj"},
	} {
		js(`localStorage.setItem("happy.preferences",JSON.stringify({locale:` + strconv.Quote(l.locale) + `}))`)
		call("Page.reload", map[string]any{})
		wait(l.locale+" cloud workspace", func() bool {
			return js(`document.documentElement.lang===`+strconv.Quote(l.locale)+` && document.querySelector("h1")?.textContent===`+strconv.Quote(l.title)+` && !!document.querySelector("#provider-dropbox")`) == true
		})
	}
	if calls.Load() != beforeLocales {
		t.Fatal("reopening localized disconnected workspace contacted a provider")
	}
	if officialAlipan || official115 || baiduImport || googleImport || dropboxImport || alipanReference || ref115Enabled || baiduCompare || baiduFill || googleUpload || baiduSchedule || quarkEnabled || baiduColdManual {
		if alipanWrite {
			got := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp,"Content-Type":"application/json"};const p=await fetch("/api/preview",{method:"POST",headers:h,body:JSON.stringify({name:"alipan-cold-marker",listen:"127.0.0.1:28081",target:"127.0.0.1:28082",enabled:false})});if(!p.ok)return p.status;const plan=await p.json();return (await fetch("/api/execute",{method:"POST",headers:h,body:JSON.stringify({planId:plan.id,key:"alipan-cold-marker",confirm:true})})).status})()`)
			if got != float64(200) {
				t.Fatalf("seed owned local rule: %v", got)
			}
		}
		quarkCold := quark != nil && quark.writer != nil && os.Getenv("HAPPY_TEST_QUARK_COLD_PAIR") == "1"
		if quarkCold {
			got := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp,"Content-Type":"application/json"};const p=await fetch("/api/preview",{method:"POST",headers:h,body:JSON.stringify({name:"quark-cold-marker",listen:"127.0.0.1:28085",target:"127.0.0.1:28086",enabled:false})});if(!p.ok)return p.status;const plan=await p.json();return (await fetch("/api/execute",{method:"POST",headers:h,body:JSON.stringify({planId:plan.id,key:"quark-cold-marker",confirm:true})})).status})()`)
			if got != float64(200) {
				t.Fatal("seed owned Quark local rule", got)
			}
		}
		if quarkEnabled {
			drain, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			err := s.DrainStorageSchedules(drain)
			cancel()
			if err != nil {
				t.Fatal(err)
			}
			if quarkCold {
				select {
				case <-quark.writer.timedPairDrain.cancelled:
				default:
					t.Fatal("native drain returned before the provider read cancelled")
				}
				got := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp,"Content-Type":"application/json"};const prefix="/api/cloud-storage/quark-reference/pair-schedule/";const x=await(await fetch(prefix+"status",{headers:h})).json();const start=await fetch(prefix+"start",{method:"POST",headers:h,body:"{}"});return [x.state,x.active,x.rounds,x.totalUploaded,x.totalImported,start.status].join(":")})()`)
				if got != "stopped:false:0:0:0:503" {
					t.Fatal("drain admitted a replacement or counted an uncompleted round", got)
				}
			}
		}
		app.Close()
		s.gateway.Close()
		if alipanWrite {
			f := ali.writeFixture
			snapshotWrites := func() [6]int32 {
				return [6]int32{f.created.Load(), f.put.Load(), f.complete.Load(), f.childCreated.Load(), f.childPut.Load(), f.childComplete.Load()}
			}
			beforeWrites := snapshotWrites()
			ali.recoveryOnly.Store(true)
			latest := alipanCopyJournal(t, f.journal)
			blank := t.TempDir()
			for _, tc := range []struct{ name, journal, want string }{{"current", latest, "verified"}, {"older matching identity", alipanStaleJournal, "unknown"}, {"empty", blank, "unknown"}} {
				func() {
					recoveredPath := stageOwnedColdCopy(t, enrolledState)
					g, e := core.Open(recoveredPath)
					if e != nil {
						t.Fatal(e)
					}
					defer g.Close()
					r := New(g, "owned-fixture-token", "127.0.0.1:16666", nil)
					app := startHTTPS(r)
					defer app.Close()
					r.host, r.origin, r.requireTLS = app.Listener.Addr().String(), app.URL, true
					r.static = staticassets.New(assets)
					provider, e := cloudstorage.NewAlipanOwnedQRRecoveryReference(ali.api.URL, ali.content.URL, app.URL+"/api/cloud-storage/alipan-reference/oauth/callback", ali.api.URL, "owned-client", "owned-resource", "approved-folder", tc.journal, f.identity, ali.api.Client().Transport)
					if e != nil {
						t.Fatal(e)
					}
					r.regionalStorage = map[string]regionalStorageProvider{"alipan-reference": provider}
					before := ali.calls.Load()
					call("Page.navigate", map[string]any{"url": app.URL + "/cloud-storage"})
					wait(tc.name+" isolated restored page", func() bool {
						return js(`location.origin===`+strconv.Quote(app.URL)+`&&!!document.querySelector("#workspace")`) == true
					})
					got := js(`(async()=>{const prior=await fetch("/api/state");if(prior.status!==401)return "old-session:"+prior.status;await fetch("/api/auth/mode");const l=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});if(!l.ok)return "login:"+l.status;const state=await(await fetch("/api/state")).json();const h={"X-Happy-Session":state.sessionStamp,"Content-Type":"application/json"};if(!state.services.some(x=>x.name==="alipan-cold-marker"&&x.enabled===false&&x.listen==="127.0.0.1:28081"&&x.target==="127.0.0.1:28082"))return "missing-rule";const prefix="/api/cloud-storage/alipan-reference/";const s=await(await fetch(prefix+"status",{headers:h})).json();if(s.connected||s.authorized||s.alipanWrite||!s.alipanRecovery)return "grant";const job=await fetch(prefix+"pair-schedule/status",{headers:h});if(job.status!==404)return "job:"+job.status;const parent=` + strconv.Quote(alipanTarget) + `;const ls=await(await fetch("/api/files/folders?parent="+parent,{headers:h})).json();const f=ls.items.find(x=>x.name==="交付清单.txt");if(!f)return "missing-file";const b=await(await fetch("/api/files/folders/download",{method:"POST",headers:h,body:JSON.stringify({parent,fileId:f.id,revision:f.revision,sha256:f.sha256})})).arrayBuffer();return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",b)),d=>d.toString(16).padStart(2,"0")).join("")})()`)
					if got != fmt.Sprintf("%x", sha256.Sum256(ali.data["Report"])) || ali.calls.Load() != before {
						t.Fatalf("%s recovery did not retain local state or started provider activity: %v", tc.name, got)
					}
					if alipanPreset {
						paused := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const r=await fetch("/api/cloud-storage/alipan-reference/pair-preset",{headers:{"X-Happy-Session":sessionStamp}});const {preset}=await r.json();return r.status===200&&preset.local.id===` + strconv.Quote(alipanSavedLocal) + `&&preset.remote==="approved-folder / 交付文档 / 归档"})()`)
						if paused != true || before != ali.calls.Load() {
							t.Fatal("readonly archive did not retain local Ali settings without contacting provider", paused)
						}
					}
					call("Page.reload", map[string]any{})
					aliButton := func(label string) {
						p := `[...document.querySelectorAll("#provider-alipan-reference button")].find(x=>x.textContent===` + strconv.Quote(label) + `)`
						wait(tc.name+" "+label, func() bool { return js("!!("+p+")") == true })
						js("(" + p + ").click()")
					}
					aliButton("使用隔离扫码授权")
					wait(tc.name+" QR ready", func() bool {
						return js(`!!document.querySelector("#provider-alipan-reference a[href$='/owned-reference/qr-card']")`) == true
					})
					aliButton("检查扫码结果")
					aliButton("浏览目录")
					wait(tc.name+" non-listed remote file", func() bool {
						return js(`(()=>{const p=document.querySelector("#provider-alipan-reference");return !!p?.querySelector("li")&&!p.querySelector("ul").textContent.includes("lost.bin")})()`) == true
					})
					before = ali.calls.Load()
					refused := js(`(async()=>{const x=await(await fetch("/api/state")).json();const h={"X-Happy-Session":x.sessionStamp,"Content-Type":"application/json"};const base="/api/cloud-storage/alipan-reference/";let s=[];for(const dest of ["write/preview","write/commit","pair/preview","pair/commit","pair-schedule/start"]){s.push((await fetch(base+dest,{method:"POST",headers:h,body:JSON.stringify({name:"lost.bin"})})).status)}const p=document.querySelector("#provider-alipan-reference");return s.every(v=>v===404)&&!p.querySelector("[data-alipan-open],[data-action=alipan-pair-open],[data-schedule-choose]")})()`)
					if refused != true || before != ali.calls.Load() {
						t.Fatalf("%s recovery allowed or contacted provider from write routes: %v", tc.name, refused)
					}
					bodies := ali.transfers.Load()
					aliButton("核对阿里云盘上传结果")
					wait(tc.name+" original receipt entry", func() bool { return js(`!!document.querySelector("[data-alipan-check-name]")`) == true })
					js(`document.querySelector("[data-alipan-check-name]").value="lost.bin";document.querySelector("[data-alipan-check-submit]").click()`)
					wait(tc.name+" receipt "+tc.want, func() bool {
						return js(`document.querySelector("[data-alipan-result]")?.dataset.alipanResult===`+strconv.Quote(tc.want)) == true
					})
					var wantedBodies int32
					if tc.want == "verified" {
						wantedBodies = 1
					}
					if ali.transfers.Load()-bodies != wantedBodies || snapshotWrites() != beforeWrites {
						t.Fatalf("%s recovery replayed upload or guessed receipt", tc.name)
					}
					aliButton("断开连接")
					wait(tc.name+" no old authorization", func() bool {
						return js(`[...document.querySelectorAll("#provider-alipan-reference button")].some(x=>x.textContent==="使用隔离扫码授权")`) == true
					})
				}()
			}
			ali.recoveryOnly.Store(false)
			t.Log("Alipan native independent cold stage: original admin, disabled rule and imported bytes preserved; restored connection and scheduler idle; fresh read-only QR recovered original exact receipt only with the current private journal, older matching identity and empty stayed unknown, zero provider mutations")
		}
		if baiduPreset {
			// The first independently restored copy has no write profile or
			// original journal mounted. Inspect the local saved pair without
			// obtaining any OAuth grant, then use a separate exact restore for
			// the existing fresh-owner/writer recovery tests below.
			func() {
				readOnlyState := stageOwnedColdCopy(t, enrolledState)
				readOnlyStore, err := core.Open(readOnlyState)
				if err != nil {
					t.Fatal(err)
				}
				defer readOnlyStore.Close()
				safe := New(readOnlyStore, "owned-fixture-token", "127.0.0.1:16666", nil)
				view := startHTTPS(safe)
				defer view.Close()
				safe.host, safe.origin, safe.requireTLS = view.Listener.Addr().String(), view.URL, true
				safe.static = staticassets.New(assets)
				if baiduRelay {
					dir, err := os.MkdirTemp("", "happy-baidu-relay.")
					if err != nil {
						t.Fatal(err)
					}
					defer os.RemoveAll(dir)
					relayContext, stop := context.WithCancel(context.Background())
					relayDone := make(chan error, 1)
					if baiduRelayBinary == "" {
						go func() { relayDone <- cloudstorage.RunBaiduCallbackRelay(relayContext, dir, loopback) }()
					} else {
						if !filepath.IsAbs(baiduRelayBinary) {
							t.Fatal("use an absolute path to the built owned relay helper")
						}
						child := exec.CommandContext(relayContext, baiduRelayBinary, "baidu-callback-relay", dir, loopback)
						child.Cancel = func() error { return child.Process.Signal(syscall.SIGTERM) }
						child.WaitDelay = 3 * time.Second
						if err := child.Start(); err != nil {
							stop()
							t.Fatal(err)
						}
						go func() {
							err := child.Wait()
							if child.ProcessState != nil && child.ProcessState.Success() {
								err = nil
							}
							relayDone <- err
						}()
					}
					defer func() {
						stop()
						select {
						case err := <-relayDone:
							if err != nil {
								t.Error("callback relay:", err)
							}
						case <-time.After(5 * time.Second):
							t.Error("callback relay did not stop")
						}
					}()
					wait("host loopback relay running", func() bool {
						callback, _ := url.Parse(loopback)
						conn, err := net.DialTimeout("tcp", callback.Host, 100*time.Millisecond)
						if err != nil {
							return false
						}
						conn.Close()
						return true
					})
					if err := safe.ConfigureRegionalBaiduRelayedDirectory("ownedBaidu", "owned-baidu-secret", "/approved", loopback, dir, transport); err != nil {
						t.Fatal(err)
					}
				} else if err := safe.ConfigureRegionalBaiduDirectory("ownedBaidu", "owned-baidu-secret", "/approved", loopback, transport); err != nil {
					t.Fatal(err)
				}
				startCalls, startWrites := calls.Load(), baiduFillWrites.Load()
				call("Page.navigate", map[string]any{"url": view.URL + "/cloud-storage"})
				wait("separate read-only recovery origin", func() bool {
					return js(`location.origin===`+strconv.Quote(view.URL)+`&&!!document.querySelector("#workspace")`) == true
				})
				verdict := js(`(async()=>{await fetch("/api/auth/mode");
					const base="/api/cloud-storage/baidu/";
					const anonymous=await fetch(base+"pair-preset");
					if(anonymous.status!==401||(await anonymous.text()).includes("百度定时双向样本"))return "unauthorized pair visibility";
					const l=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});
					if(!l.ok)return "owner "+l.status;
					const {session}=await(await fetch("/api/account/me")).json(), h={"X-Happy-Session":session.stamp,"Content-Type":"application/json"};
					const result=await fetch(base+"pair-preset",{headers:h});
					if(!result.ok)return "pair "+result.status;
					const {preset}=await result.json(), status=await(await fetch(base+"status",{headers:h})).json();
					if(!preset?.id||preset.local.name!=="百度定时双向样本"||status.connected||status.baiduScheduleUpload)return "not paused";
					for(const route of ["pair-preset/save","pair-preset/forget","pair-schedule/start","upload/preview","verify-file","verify-files"]){
						const denied=await fetch(base+route,{method:"POST",headers:h,body:JSON.stringify({id:preset.id})});
						if(denied.status!==404)return route+" "+denied.status;
					}
					return "paused and protected";
				})()`)
				if verdict != "paused and protected" {
					t.Fatal("read-only saved pair gate:", verdict)
				}
				call("Page.reload", map[string]any{})
				wait("readonly paused pair and no write controls", func() bool {
					return js(`(()=>{const pane=document.querySelector("#provider-baidu"),pair=pane?.querySelector("[data-schedule-direction=pair]");
						return !!pair?.querySelector("[data-baidu-preset-read-only]") &&
						pair.querySelector("[data-baidu-preset-paused]")?.textContent.includes("百度定时双向样本 ↔ /approved") &&
						!pair.querySelector("[data-baidu-preset-use],[data-baidu-preset-forget],[data-schedule-choose],[data-schedule-stop]") &&
						!pane.querySelector("[data-action=baidu-pair-open],[data-action=baidu-fill-open]");})()`) == true
				})
				local, _ := js(ownedBaiduScheduleSnapshotJS(baiduPairTarget)).(map[string]any)
				if local["baidu.txt"] != "kept local namesake" || calls.Load() != startCalls || baiduFillWrites.Load() != startWrites {
					t.Fatal("read-only visible preset altered data or contacted the provider", local)
				}
				t.Log("Baidu read-only independent cold archive: retained owner, files and visible paused pair with no journal or grant; no edit/start controls and mutation routes and verification without a grant all refused, zero provider contact")
				ctrl := func(label string) {
					t.Helper()
					x := `[...document.querySelectorAll("#provider-baidu button")].find(b=>!b.hidden&&!b.disabled&&b.textContent===` + strconv.Quote(label) + `)`
					wait(label, func() bool { return js("!!("+x+")") == true })
					js("(" + x + ").click()")
				}
				authorizeVerify := func() {
					ctrl("准备目录授权")
					var authorization string
					wait("read-only Baidu fresh approval", func() bool {
						authorization, _ = js(`document.querySelector("#provider-baidu a[target=_blank]")?.href`).(string)
						return strings.HasPrefix(authorization, "https://pan.baidu.com/")
					})
					approval, err := url.Parse(authorization)
					if err != nil || approval.Host != "pan.baidu.com" {
						t.Fatal("invalid read-only consent link", err)
					}
					call("Page.navigate", map[string]any{"url": strings.Replace(peer.URL, "127.0.0.1", "localhost", 1) + "/owned/baidu-dir?" + approval.RawQuery})
					wait("owned read-only consent", func() bool { return js(`!!document.querySelector("#approve")`) == true })
					js(`document.querySelector("#approve").click()`)
					wait("received read-only authorization", func() bool { return js(`document.body.innerText.includes("Authorization was received")`) == true })
					call("Page.navigate", map[string]any{"url": view.URL + "/cloud-storage"})
					ctrl("授权后完成连接")
					ctrl("核对网盘上的同名文件")
				}
				presetWrong.Store(true)
				authorizeVerify()
				rejectedAt := calls.Load()
				js(`(()=>{const d=new DataTransfer();d.items.add(new File([` + strconv.Quote(bBytes) + `],"baidu.txt"));
					const field=document.querySelector("[data-baidu-verify-file-input]");field.files=d.files;
					field.dispatchEvent(new Event("change",{bubbles:true}));})()`)
				ctrl("只读核对")
				wait("wrong original account shown with no verdict", func() bool {
					return js(`!!document.querySelector("[data-baidu-verify-account-unverified]")&&!document.querySelector("[data-baidu-verify-row]")`) == true
				})
				if calls.Load() != rejectedAt+1 || baiduFillWrites.Load() != startWrites {
					t.Fatal("wrong account reached the directory or produced a write", calls.Load()-rejectedAt)
				}
				ctrl("断开连接")
				presetWrong.Store(false)
				authorizeVerify()
				js(`(async()=>{const original=window.fetch.bind(window);window.ownedVerifyPayloads=[];
					const {session}=await(await fetch("/api/account/me")).json();
					const {baiduDirectoryGrant}=await(await fetch("/api/cloud-storage/baidu/status",{headers:{"X-Happy-Session":session.stamp}})).json();
					window.ownedBatchMatches=grant=>/^[A-Za-z0-9_-]{43}$/.test(grant)&&grant===baiduDirectoryGrant;
					window.fetch=(url,init)=>{if(url==="/api/cloud-storage/baidu/verify-file"){
						const body=JSON.parse(init.body);window.ownedVerifyPayloads.push([Object.keys(body).sort().join(","),body.name,body.size,body.sha256,/^[A-Za-z0-9_-]{43}$/.test(baiduDirectoryGrant)&&body.grant===baiduDirectoryGrant]);
					}return original(url,init);};})()`)
				for _, item := range []struct{ name, value, want string }{
					{"baidu.txt", bBytes, "equal"},
					{"baidu.txt", strings.Repeat("x", len(bBytes)), "conflict"},
					{"not-visible-in-the-owned-view.txt", bBytes, "not-visible"},
					{"baidu.txt", bBytes, "unverified"},
				} {
					verifyDrift.Store(item.want == "unverified")
					js(`(()=>{const f=new File([` + strconv.Quote(item.value) + `],` + strconv.Quote(item.name) + `);
					  const d=new DataTransfer();d.items.add(f);
					  const field=document.querySelector("[data-baidu-verify-file-input]");field.files=d.files;
					  field.dispatchEvent(new Event("change",{bubbles:true}));})()`)
					ctrl("只读核对")
					wait("read-only exact file verdict "+item.want, func() bool {
						return js(`document.querySelector("[data-baidu-verify-file-result]")?.dataset.baiduVerifyFileResult===`+strconv.Quote(item.want)) == true
					})
				}
				verifyDrift.Store(false)
				if verifyPages.Load() != 2 {
					t.Fatal("changed roster witness did not reach the second listing", verifyPages.Load())
				}
				if js(`window.ownedVerifyPayloads.length===4&&window.ownedVerifyPayloads.every(x=>x[4]&&x[0]==="grant,name,sha256,size"&&Number.isSafeInteger(x[2])&&/^[0-9a-f]{64}$/.test(x[3]))`) != true {
					t.Fatal("the verifier sent content or omitted the digest")
				}
				js(`(()=>{const original=window.fetch.bind(window);window.ownedBatchPayloads=[];
					window.fetch=(url,init)=>{if(url==="/api/cloud-storage/baidu/verify-files"){
						const body=JSON.parse(init.body);window.ownedBatchPayloads.push(body);
					}return original(url,init);};
					const putFiles=()=>{
						const d=new DataTransfer();
						d.items.add(new File([` + strconv.Quote(bBytes) + `],"baidu.txt"));
						d.items.add(new File(["original"],"not-visible-batch.txt"));
						const picker=document.querySelector("[data-baidu-verify-file-input]");picker.files=d.files;
						picker.dispatchEvent(new Event("change",{bubbles:true}));
					};
					window.ownedVerifySelectBatch=putFiles;
					putFiles();
				})()`)
				ctrl("只读核对")
				checkBatch := func(title, want string) {
					t.Helper()
					wait(title, func() bool {
						return js(`[...document.querySelectorAll("[data-baidu-verify-row]")].map(el=>el.dataset.baiduVerifyRow).join(",")===`+strconv.Quote(want)) == true
					})
				}
				checkBatch("completed batch with different verdicts", "equal,not-visible")
				verifyPages.Store(0)
				verifyDrift.Store(true)
				js(`window.ownedVerifySelectBatch()`)
				ctrl("只读核对")
				checkBatch("whole batch withheld after roster change", "unverified,unverified")
				verifyDrift.Store(false)
				if verifyPages.Load() != 2 || js(`window.ownedBatchPayloads.length===2&&window.ownedBatchPayloads.every(body=>
					Object.keys(body).sort().join(",")==="files,grant"&&window.ownedBatchMatches(body.grant)&&body.files.length===2&&body.files.every(f=>
					Object.keys(f).sort().join(",")==="name,sha256,size"&&/^[0-9a-f]{64}$/.test(f.sha256)))`) != true {
					t.Fatal("batch payload or shared roster witness did not match")
				}
				if baiduFillWrites.Load() != startWrites ||
					js(`!!document.querySelector("#provider-baidu [data-baidu-preset-use], #provider-baidu [data-action=baidu-pair-open]")`) != false {
					t.Fatal("read-only verifier wrote or unlocked the writer")
				}

				if os.Getenv("HAPPY_TEST_BAIDU_RECOVERY_REVOKED") == "1" {
					selectFile := func() {
						js(`(()=>{const d=new DataTransfer();d.items.add(new File([` + strconv.Quote(bBytes) + `],"baidu.txt"));
                          const f=document.querySelector("[data-baidu-verify-file-input]");f.files=d.files;
                          f.dispatchEvent(new Event("change",{bubbles:true}));})()`)
						ctrl("只读核对")
					}
					ready := `[...document.querySelectorAll("#provider-baidu button")].some(x=>x.textContent==="准备目录授权")`
					baiduBrowseRevoked.Store(true)
					before := calls.Load()
					selectFile()
					wait("revoked cold recovery returns no verdict and requests fresh consent", func() bool {
						return js(ready) == true &&
							js(`document.querySelector("#feedback")?.textContent.includes("百度网盘授权已失效") && !document.querySelector("[data-baidu-verify-row],[data-baidu-verify-file-open]")`) == true
					})
					if calls.Load() != before+2 || baiduFillWrites.Load() != startWrites {
						t.Fatal("rejected recovery reached beyond account and roster, or wrote", calls.Load()-before)
					}
					oldDocument := js(`performance.timeOrigin`)
					call("Page.reload", map[string]any{"ignoreCache": true})
					wait("cold recovery reload does not restore the rejected grant", func() bool {
						return js(`performance.timeOrigin`) != oldDocument && js(ready) == true
					})
					if calls.Load() != before+2 {
						t.Fatal("reload replayed rejected recovery authorization")
					}
					baiduBrowseRevoked.Store(false)
					authorizeVerify()
					selectFile()
					wait("explicit fresh cold recovery grant returns exact verdict", func() bool {
						return js(`document.querySelector("[data-baidu-verify-row]")?.dataset.baiduVerifyRow`) == "equal"
					})
					if baiduFillWrites.Load() != startWrites {
						t.Fatal("read-only recovery produced a write")
					}
					t.Log("Baidu cold recovery: definite expiry stopped at the rejected roster, removed stale browser verdicts, did not retry after reload, fresh explicit grant restored exact read-only verification")
				}
				ctrl("断开连接")
				wait("read-only verifier disappears on disconnect", func() bool { return js(`!document.querySelector("[data-baidu-verify-file-open]")`) == true })
				if baiduRelay {
					callback, _ := url.Parse(loopback)
					c := &http.Client{Timeout: time.Second}
					res, err := c.Get(callback.String() + "?state=inactive")
					if err != nil || res.StatusCode != 503 {
						t.Fatalf("inactive relay did not refuse: %v", err)
					}
					res.Body.Close()
					t.Log("Host Chromium used fixed IPv4 loopback through its private Unix socket; callback relay refused after disconnect.")
				}
				beforeLocales = calls.Load()
				t.Log("Baidu cold read-only verification with fresh consent: wrong account with same directory refused before listing, original reauthorization accepted; owned Chromium distinguished exact match, same-length different bytes, unseen name and changed roster; write routes remained off and no upstream mutation")
			}()
		}
		reopenedState := enrolledState
		if officialAlipan || official115 || quarkCold || quarkProcessEnabled || ref115Write || baiduPreset || alipanPreset || alipanProfile || baiduColdManual {
			reopenedState = stageOwnedColdCopy(t, enrolledState)
		}
		if quarkCold {
			quark.verifyQuarkCopiedJournalRefused(t)
		}
		again, e := core.Open(reopenedState)
		if e != nil {
			t.Fatal(e)
		}
		defer again.Close()
		fresh := New(again, "owned-fixture-token", "127.0.0.1:16666", nil)
		replacement := startHTTPS(fresh)
		defer replacement.Close()
		fresh.host, fresh.origin, fresh.requireTLS = replacement.Listener.Addr().String(), replacement.URL, true
		fresh.static = staticassets.New(assets)
		var coldOfficial115 *official115OwnedFixture
		var coldAlipanOpen *ownedAlipanOpen
		if officialAlipan {
			coldAlipanOpen = configureOwnedAlipanOpen(t, fresh)
		}
		if official115 {
			coldOfficial115 = configureOwnedOfficial115(t, fresh)
		}
		if ref115Write || alipanWrite || baiduPreset {
			fresh.storageScheduleInterval = 4 * time.Second
		}
		if quarkEnabled && os.Getenv("HAPPY_TEST_QUARK_TIMED_PAIR") == "1" {
			fresh.storageScheduleInterval = 4 * time.Second
		}
		if baiduFill || baiduColdManual {
			if e := configureBaiduWriter(fresh); e != nil {
				t.Fatal(e)
			}
		} else if baiduDirectory {
			if e := fresh.ConfigureRegionalBaiduDirectory("ownedBaidu", "owned-baidu-secret", "/approved", loopback, transport); e != nil {
				t.Fatal(e)
			}
		} else if e := fresh.ConfigureRegionalStorage("baidu", "ownedBaidu", "owned-baidu-secret", "/approved", transport); e != nil {
			t.Fatal(e)
		}
		call("Page.navigate", map[string]any{"url": replacement.URL + "/cloud-storage"})
		wait("restarted management TLS", func() bool {
			return js(`document.querySelector("#workspace")!==null && location.origin===`+strconv.Quote(replacement.URL)) == true
		})

		if baiduColdManual {
			const coldZone = `#provider-baidu`
			coldClick := func(label string) {
				t.Helper()
				if js(`(()=>{const b=[...document.querySelectorAll("#provider-baidu button")].find(b=>b.textContent===`+strconv.Quote(label)+`&&!b.disabled);if(!b)return false;b.click();return true})()`) != true {
					t.Fatalf("missing enabled cold Baidu control: %s", label)
				}
			}
			login := js(`(async()=>{await fetch("/api/auth/mode");return (await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})})).status})()`)
			if login != float64(200) {
				t.Fatal("cold owner login failed", login)
			}
			js(`localStorage.setItem("happy.preferences",JSON.stringify({locale:"zh-Hans"}))`)
			call("Page.reload", map[string]any{})
			wait("cold disconnected Baidu workspace", func() bool {
				return js(`(()=>{const p=document.querySelector("#provider-baidu");return !!p&&!p.querySelector("[data-baidu-manual-recovery],[data-action=baidu-upload-confirm]")&&[...p.querySelectorAll("button")].some(b=>b.textContent==="准备目录授权")})()`) == true
			})
			before := calls.Load()
			if before != beforeLocales || baiduWrites.Load() != 11 {
				t.Fatal("cold load contacted provider or restored a write")
			}
			begin := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json();const r=await fetch("/api/cloud-storage/baidu/begin",{method:"POST",headers:{"X-Happy-Session":session.stamp,"Content-Type":"application/json"},body:"{}"});return r.ok?(await r.json()).url:r.status})()`)
			addr, ok := begin.(string)
			if !ok {
				t.Fatal("fresh Baidu directory authorization did not start", begin)
			}
			u, err := url.Parse(addr)
			if err != nil || u.Host != "pan.baidu.com" {
				t.Fatal("unexpected Baidu authorization destination")
			}
			call("Page.navigate", map[string]any{"url": strings.Replace(peer.URL, "127.0.0.1", "localhost", 1) + "/owned/baidu-dir?" + u.RawQuery})
			wait("independent fresh operator consent", func() bool { return js(`!!document.querySelector("#approve")`) == true })
			js(`document.querySelector("#approve").click()`)
			wait("fresh loopback receipt", func() bool { return js(`document.body?.innerText.includes("Authorization was received")`) == true })
			call("Page.navigate", map[string]any{"url": replacement.URL + "/cloud-storage"})
			wait("new management workspace", func() bool {
				return js(`location.origin===`+strconv.Quote(replacement.URL)+` && !!document.querySelector("#provider-baidu")`) == true
			})
			wait("explicit local confirmation after restart", func() bool {
				return js(`!!document.querySelector("#provider-baidu [data-baidu-directory-finish]")`) == true
			})
			coldClick("授权后完成连接")
			wait("fresh manual control after separate approval", func() bool {
				return js(`[...document.querySelectorAll("#provider-baidu button")].some(b=>b.textContent==="上传到百度网盘")`) == true
			})
			grant := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();return (await(await fetch("/api/cloud-storage/baidu/status",{headers:{"X-Happy-Session":sessionStamp}})).json()).baiduDirectoryGrant})()`)
			freshGrant, ok := grant.(string)
			if !ok || len(freshGrant) != 43 || freshGrant == baiduOriginalManualGrant {
				t.Fatal("fresh grant did not replace prior grant")
			}
			call("Page.reload", map[string]any{})
			wait("cold browser exposes a fresh manual write control", func() bool {
				return js(`[...document.querySelectorAll("#provider-baidu button")].some(b=>b.textContent==="上传到百度网盘")`) == true
			})
			before = calls.Load()
			stale := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp,"Content-Type":"application/json"};const body=JSON.stringify({grant:` + strconv.Quote(baiduOriginalManualGrant) + `,name:"unknown.txt",sha256:` + strconv.Quote(fmt.Sprintf("%x", sha256.Sum256([]byte(uploadBytes)))) + `,size:` + strconv.Itoa(len(uploadBytes)) + `});return (await fetch("/api/cloud-storage/baidu/verify-file",{method:"POST",headers:h,body})).status})()`)
			if stale != float64(412) || calls.Load() != before {
				t.Fatal("original grant reused after reopening or reached provider", stale)
			}
			coldClick("上传到百度网盘")
			js(`(()=>{const i=document.querySelector(` + strconv.Quote(coldZone+` input[type=file]`) + `);const dt=new DataTransfer();dt.items.add(new File(["w".repeat(` + strconv.Itoa(uploadPartSize) + `),` + strconv.Quote(uploadBytes[uploadPartSize:]) + `],"unknown.txt"));i.files=dt.files})()`)
			coldClick("预览上传")
			wait("fresh write requires explicit review", func() bool {
				return js(`!!document.querySelector("#provider-baidu [data-action=baidu-upload-confirm]")`) == true
			})
			if calls.Load() != before {
				t.Fatal("cold preview contacted provider")
			}
			coldClick("确认上传到此目录")
			wait("manual cold journal fence keeps prior exact name reserved", func() bool {
				return js(`document.querySelector("#provider-baidu .regional-import")?.textContent.includes("该文件名有此前的上传记录")&&!document.querySelector("#provider-baidu [data-action=baidu-upload-confirm]")`) == true
			})
			if calls.Load() != before || baiduWrites.Load() != 11 {
				t.Fatal("manual cold duplicate reached provider or replayed mutation", calls.Load()-before, baiduWrites.Load())
			}
			t.Log("Baidu manual upload: cold archive and owner login restored neither old approval nor grant; fresh explicit authorization could not give the old grant read authority or replay the retained uncertain filename; no provider request on either denial")
		}

		if officialAlipan {
			cold := js(`(async()=>{
	await fetch("/api/auth/mode");
	const login=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});
	if(!login.ok)return login.status;
	const {sessionStamp}=await(await fetch("/api/state")).json();
	const headers={"X-Happy-Session":sessionStamp,"Content-Type":"application/json"};
	const status=await(await fetch("/api/cloud-storage/alipan-open/status",{headers})).json();
	const file=await fetch("/api/cloud-storage/alipan-open/download",{method:"POST",headers,body:` + strconv.Quote(officialAlipanFixture.reviewed) + `});
	return status.connected+":"+file.status
})()`)
			snapshot, _ := js(ownedBaiduScheduleSnapshotJS("root")).(map[string]any)
			if cold != "false:409" || snapshot[alipanOpenFile] != alipanOpenBody || coldAlipanOpen.calls.Load() != 0 {
				t.Fatal("Alipan restore lost data or restored a grant", cold, snapshot)
			}
			t.Log("Alipan independent restore kept imported data only; authorization and provider requests stayed off")
		}
		if official115 {
			cold := js(`(async()=>{
    await fetch("/api/auth/mode");
    const login=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});
    if(!login.ok)return login.status;
    const {sessionStamp}=await(await fetch("/api/state")).json();
    const headers={"X-Happy-Session":sessionStamp,"Content-Type":"application/json"};
    const status=await(await fetch("/api/cloud-storage/115-open/status",{headers})).json();
    const file=await fetch("/api/cloud-storage/115-open/download",{method:"POST",headers,body:JSON.stringify({id:"51"})});
    return status.connected+":"+file.status
   })()`)
			snapshot, _ := js(ownedBaiduScheduleSnapshotJS("root")).(map[string]any)
			if cold != "false:409" || snapshot[test115OfficialFile] != test115OfficialBody || coldOfficial115.calls.Load() != 0 {
				t.Fatal("115 independent restore revived authorization or lost imported bytes", cold, snapshot)
			}
			if id := official115Fixture.scheduledTarget; id != "" {
				saved, _ := js(ownedBaiduScheduleSnapshotJS(id)).(map[string]any)
				state := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const r=await fetch("/api/cloud-storage/115-open/schedule/status",{headers:{"X-Happy-Session":sessionStamp}});return (await r.json()).state})()`)
				if saved[test115ScheduledFile] != test115ScheduledBody || state != "idle" || coldOfficial115.calls.Load() != 0 {
					t.Fatal("cold restore lost scheduled import or revived job", saved, state)
				}
			}
			t.Log("115 independent restored state retained exact imported bytes without restoring grants or requesting provider")
		}
		if quarkProcessEnabled {
			quarkProcess.checkRestart(t, fresh, js, wait)
		} else if quarkEnabled {
			quark.checkBrowserRestart(t, fresh, js, wait, quarkTarget)
			if quarkCold {
				if got := js(`(async()=>{const s=await(await fetch("/api/state")).json();return s.services.some(x=>x.name==="quark-cold-marker"&&x.enabled===false&&x.listen==="127.0.0.1:28085"&&x.target==="127.0.0.1:28086")})()`); got != true {
					t.Fatal("independent Quark cold state lost the personal setting", got)
				}
				before := quark.calls.Load()
				restored, _ := js(ownedBaiduScheduleSnapshotJS(quark.writer.timedPairLocal)).(map[string]any)
				if restored[ownedQuarkTimedNewName] != ownedQuarkTimedNewBytes || restored[ownedQuarkTimedFailName] != nil || quark.calls.Load() != before {
					t.Fatal("cold stage revived blocked body or lost completed import", restored)
				}
				t.Log("Quark supported cold-state archive: independent state preserved the owner, disabled rule, exact successful bytes; blocked scheduled read cancelled and was not restored")
			}
			if quark.writer != nil {
				quark.writer.checkWriteBrowser(t, js, wait, true)
				if os.Getenv("HAPPY_TEST_QUARK_PAIR") == "1" {
					before := quark.calls.Load()
					if x := ownedQuarkCommitPriorPairJS(js, quark.writer.pendingPair); x != float64(409) || quark.calls.Load() != before {
						t.Fatal("paired review from prior gateway had authority", x)
					}
					t.Log("Quark owned manual paired flow: unconfirmed old pair rejected on fresh consent with no provider calls")
				}
				if os.Getenv("HAPPY_TEST_QUARK_OUTBOUND") == "1" {
					quark.writer.checkOutboundBrowser(t, js, wait, true)
				}
				if os.Getenv("HAPPY_TEST_QUARK_TIMED_PAIR") == "1" {
					quark.checkTimedPairBrowser(t, js, wait, true)
				}
			}
		}
		if ref115Enabled {
			if ref115Write {
				copied := ref115.writeState.journal
				copied.Directory = alipanCopyJournal(t, copied.Directory)
				beforeAPI, beforeBody := ref115.apiCalls.Load(), ref115.byteCalls.Load()
				beforeAlloc, beforeStage, beforePublish := ref115.writeState.allocations.Load(), ref115.writeState.stages.Load(), ref115.writeState.publishes.Load()
				if e := fresh.configure115Reference(strings.Replace(ref115.api.URL, "127.0.0.1", "localhost", 1), ref115.content.URL, owned115Folder, ref115.api.Client().Transport, copied); e != cloudstorage.Err115AttemptReserved {
					t.Fatal("old copy enabled writes on independent cold archive", e)
				}
				if _, ok := fresh.regionalStorage[cloudstorage.Reference115Provider]; ok || ref115.apiCalls.Load() != beforeAPI || ref115.byteCalls.Load() != beforeBody || ref115.writeState.allocations.Load() != beforeAlloc || ref115.writeState.stages.Load() != beforeStage || ref115.writeState.publishes.Load() != beforePublish {
					t.Fatal("rejected 115 copy changed capabilities or dispatched provider I/O")
				}
				t.Log("115 independent staged archive: copied full journal and matching marker did not activate writes or contact reference service")
			}
			ref115.attach(t, fresh)
			got := js(`(async()=>{await fetch("/api/auth/mode");const l=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});if(!l.ok)return l.status;const me=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":me.session.stamp};const status=await(await fetch("/api/cloud-storage/115-reference/status",{headers:h})).json();const failure=await fetch("/api/cloud-storage/115-reference/list",{headers:h});const write=await fetch("/api/cloud-storage/115-reference/upload/commit",{method:"POST",headers:{...h,"Content-Type":"application/json"},body:"{}"});return [status.connected,failure.status,write.status].join(":")})()`)
			if got != "false:409:404" || ref115.apiCalls.Load() != refMetaAtEnd || ref115.byteCalls.Load() != refBodyAtEnd {
				t.Fatal("115 reference cold restart revived provider traffic or write capability", got)
			}
			gotLocal, _ := json.Marshal(js(ownedBaiduScheduleSnapshotJS("root")))
			wantLocal, _ := json.Marshal(map[string]string{owned115Second: owned115SecondBytes})
			if string(gotLocal) != string(wantLocal) || ref115.apiCalls.Load() != refMetaAtEnd || ref115.byteCalls.Load() != refBodyAtEnd {
				t.Fatal("115 local copy lost or provoked provider I/O", string(gotLocal))
			}
			t.Log("115 reference: original owner and exact local copy survived; new gateway did not revive a grant or provider traffic")
			if ref115Write {
				if ref115Preset {
					call("Page.reload", map[string]any{})
					wait("archived 115 setting visible without connected account", func() bool {
						return js(`(()=>{const box=document.querySelector("#provider-115-reference [data-baidu-preset]");return !!box?.querySelector("[data-baidu-preset-paused]")&&!box.querySelector("[data-baidu-preset-use]")})()`) == true
					})
					if ref115.apiCalls.Load() != refMetaAtEnd {
						t.Fatal("displaying paused 115 settings contacted provider")
					}
				}
				idle := js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const r=await fetch("/api/cloud-storage/115-reference/pair-schedule/status",{headers:{"X-Happy-Session":me.session.stamp}});return r.ok?(await r.json()).state:r.status})()`)
				if idle != "idle" || ref115.apiCalls.Load() != refMetaAtEnd {
					t.Fatal("115 scheduler resumed on cold start", idle)
				}
				call("Page.reload", map[string]any{})
				freshConnect := func(n int32) {
					t.Helper()
					wait("115 fixture fresh approval button", func() bool {
						return js(`[...document.querySelectorAll("#provider-115-reference button")].some(b=>b.textContent==="授权自建测试目录")`) == true
					})
					js(`[...document.querySelectorAll("#provider-115-reference button")].find(b=>b.textContent==="授权自建测试目录").click()`)
					wait("115 new consent after reboot", func() bool { return js(`!!document.querySelector("#approve-115")`) == true })
					js(`document.querySelector("#approve-115").click()`)
					wait("115 test writer entry after consent", func() bool {
						return ref115.exchanges.Load() == n && js(`!!document.querySelector("#provider-115-reference [data-reference115-open]")`) == true
					})
				}
				if ref115Preset {
					ref115.wrongAccount.Store(true)
					freshConnect(4)
					before := ref115.apiCalls.Load()
					got := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const headers={"X-Happy-Session":sessionStamp,"Content-Type":"application/json"};const prefix="/api/cloud-storage/115-reference/";const {preset}=await(await fetch(prefix+"pair-preset",{headers})).json();if(!preset||preset.local.id!==` + strconv.Quote(saved115Folder) + `||Object.keys(preset).sort().join(",")!=="id,local,remote")return "invalid preset";const f=await(await fetch("/api/files/folders?parent="+preset.local.id,{headers})).json();const body={confirm:true,remoteFolder:preset.remote,localSource:{parent:preset.local.id,parentRevision:f.current.revision,version:f.version,generation:f.generation}};const codes=[];for(const id of [undefined,preset.id])codes.push((await fetch(prefix+"pair-schedule/start",{method:"POST",headers,body:JSON.stringify({...body,presetId:id})})).status);return codes.join(":")})()`)
					if got != "409:409" || before != ref115.apiCalls.Load() {
						t.Fatal("wrong 115 account or omitted saved choice was admitted", got)
					}
					js(`[...document.querySelectorAll("#provider-115-reference button")].find(x=>x.textContent==="断开连接").click()`)
					ref115.wrongAccount.Store(false)
					ref115.rotateBearer.Store(true)
					freshConnect(5)
				} else {
					freshConnect(4)
				}
				runRefWrite("write", owned115Lost, owned115LostData, "unknown")
				runRefWrite("check", owned115Lost, "", "unknown")
				writing := ref115.writeState
				bodyBefore := ref115.byteCalls.Load()
				writing.unrelated.Store(true)
				writing.lock.Lock()
				for _, a := range writing.attempts {
					if a.Name == owned115Lost {
						writing.publish(a)
					}
				}
				writing.lock.Unlock()
				runRefWrite("check", owned115Lost, "", "unknown")
				if ref115.byteCalls.Load() != bodyBefore {
					t.Fatal("mismatched attempt was read")
				}
				writing.unrelated.Store(false)
				runRefWrite("check", owned115Lost, "", "verified")
				if writing.allocations.Load() != 3 || writing.stages.Load() != 3 || writing.publishes.Load() != 2 || ref115.byteCalls.Load() != bodyBefore+1 {
					t.Fatal("restart or reconciliation repeated write")
				}
				t.Log("115 owned write: restart and fresh approval never replayed allocation/transfer/publication; stale identity stayed unresolved; trustworthy delay resolution performed exact readback")
				pairID := saved115Folder
				if !ref115Preset {
					made := js(ownedStageFilesJS(pair115Folder, [][]string{{owned115First, "local original with the same name"}, {owned115Pair, owned115PairData}}))
					var ok bool
					pairID, ok = made.(string)
					if !ok || !folderIDWire.MatchString(pairID) {
						t.Fatal("115 pair staging", made)
					}
				}
				pairClick := func(sel string) {
					t.Helper()
					q := strconv.Quote("#provider-115-reference " + sel)
					wait(sel, func() bool { return js(`!!document.querySelector(`+q+`)`) == true })
					js(`document.querySelector(` + q + `).click()`)
				}
				pairState := func(state, steps string) {
					t.Helper()
					wait("115 pair "+state, func() bool {
						return js(`document.querySelector("#provider-115-reference [data-pair-state]")?.dataset.pairState===`+strconv.Quote(state)+`&&[...document.querySelectorAll("#provider-115-reference [data-pair-result]")].map(x=>x.dataset.pairDirection+":"+x.dataset.pairResult).sort().join(",")===`+strconv.Quote(steps)) == true
					})
				}
				pairClick("[data-action='115-pair-open']")
				pairClick("[data-pair-folder='" + pairID + "']")
				pairClick("[data-pair-preview]")
				pairState("preview", "import:planned,import:planned,import:planned,import:planned,upload:planned")
				if writing.allocations.Load() != 3 {
					t.Fatal("115 pair preview mutated")
				}
				pairClick("[data-pair-confirm]")
				pairState("complete", "import:verified,import:verified,import:verified,import:verified,upload:verified")
				var pairSnapshot map[string]any
				// This is a read-only local snapshot. The media guard can be
				// briefly busy immediately after the completed pair.
				wait("115 completed pair local snapshot", func() bool {
					var ok bool
					pairSnapshot, ok = js(ownedBaiduScheduleSnapshotJS(pairID)).(map[string]any)
					return ok
				})
				gotPair, _ := json.Marshal(pairSnapshot)
				wantPair, _ := json.Marshal(map[string]string{owned115First: "local original with the same name", owned115Pair: owned115PairData, owned115Second: owned115SecondBytes, owned115Good: owned115GoodData, owned115Race: owned115RaceData, owned115Lost: owned115LostData})
				if string(gotPair) != string(wantPair) || writing.allocations.Load() != 4 || writing.stages.Load() != 4 || writing.publishes.Load() != 3 {
					t.Fatal("115 pair bytes or mutation count mismatch", string(gotPair))
				}
				pairClick("[data-action='115-pair-open']")
				pairClick("[data-pair-folder='" + pairID + "']")
				pairClick("[data-pair-preview]")
				pairState("preview", "")
				if writing.allocations.Load() != 4 || writing.stages.Load() != 4 || writing.publishes.Load() != 3 {
					t.Fatal("completed 115 pair repeated writes")
				}
				t.Log("115 owned pair: both directions reached verified bytes, kept same-name original and repeated with zero changes")
				const timedZone = "[data-schedule-direction=pair]"
				timedCheck := func(state string, round, up, down int) {
					t.Helper()
					wait(fmt.Sprintf("115 schedule %s round %d up %d down %d", state, round, up, down), func() bool {
						return js(`(()=>{const p=document.querySelector("#provider-115-reference [data-schedule-direction=pair] [data-schedule-receipt]");return !!p&&p.dataset.state===`+strconv.Quote(state)+`&& Number(p.dataset.rounds)>=`+strconv.Itoa(round)+`&&Number(p.dataset.uploaded)===`+strconv.Itoa(up)+`&&Number(p.dataset.imported)===`+strconv.Itoa(down)+`})()`) == true
					})
				}
				selectTimed := func() {
					if ref115Preset {
						pairClick(timedZone + " [data-baidu-preset-use]")
						if ref115.writeState.allocations.Load() != 4 {
							t.Fatal("selecting saved 115 pair started without confirmation")
						}
					} else {
						pairClick(timedZone + " [data-schedule-choose]")
						wait("115 schedule local selection", func() bool {
							return js(`[...document.querySelectorAll("#provider-115-reference [data-schedule-direction=pair] button")].some(x=>x.textContent===`+strconv.Quote(pair115Folder)+`)`) == true
						})
						js(`[...document.querySelectorAll("#provider-115-reference [data-schedule-direction=pair] button")].find(x=>x.textContent===` + strconv.Quote(pair115Folder) + `).click()`)
					}
				}
				if !ref115TimedUnknown {
					selectTimed()
					pairClick(timedZone + " [data-schedule-start]")
					timedCheck("complete", 1, 0, 0)
				}
				writing.expireTimedResult.Store(ref115TimedExpiry)
				writing.loseTimedPublishReply.Store(ref115TimedLostReply)
				stageTimed := js(`(async()=>{const parent=` + strconv.Quote(pairID) + `;const name=` + strconv.Quote(owned115TimedLocal) + `;const data=` + strconv.Quote(owned115TimedLocalData) + `;const {sessionStamp}=await(await fetch("/api/state")).json();const headers={"X-Happy-Session":sessionStamp};const f=await(await fetch("/api/files/folders?parent="+parent,{headers})).json();const token=btoa(JSON.stringify({parent,name,parentRevision:f.current.revision,version:f.version,generation:f.generation})).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");return (await fetch("/api/files/folders/upload",{method:"POST",headers:{...headers,"Content-Type":"application/octet-stream","X-Happy-Folder-Upload":token},body:data})).status})()`)
				if stageTimed != float64(201) {
					t.Fatal("between-round 115 local addition", stageTimed)
				}
				writing.lock.Lock()
				writing.attempts["external-115-attempt"] = owned115WriteAction{ID: "external-115-attempt", Folder: owned115Folder, Name: owned115TimedRemote}
				writing.objects["external-115-attempt"] = owned115TimedRemoteData
				writing.published["External115"] = "external-115-attempt"
				writing.lock.Unlock()
				if ref115TimedUnknown {
					selectTimed()
					pairClick(timedZone + " [data-schedule-start]")
					const timedStatus = `(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp};const route="/api/cloud-storage/115-reference/";const status=await(await fetch(route+"pair-schedule/status",{headers:h})).json();const grant=await(await fetch(route+"status",{headers:h})).json();return [status.state,status.active,status.rounds,status.uploaded,status.imported,grant.connected===true,status.pairRows?.map(x=>x.direction+":"+x.name+":"+x.state).join(",")].join("|")})()`
					wait("owned 115 published but did not complete verification", func() bool {
						return writing.expiredTimedResults.Load()+writing.lostTimedPublishReplies.Load() == 1
					})
					wait("owned 115 timed receipt becomes terminal", func() bool { return strings.Contains(fmt.Sprint(js(timedStatus)), "|false|1|") })
					state, connected := "pair-stopped", "true"
					if ref115TimedExpiry {
						state, connected = "auth-failed", "false"
					}
					want := state + "|false|1|0|0|" + connected + "|upload:" + owned115TimedLocal + ":unknown,import:" + owned115TimedRemote + ":not-started"
					if got := js(timedStatus); got != want {
						t.Fatalf("committed 115 write did not preserve the exact receipt and authorization state: got %v; want %s", got, want)
					}
					committed := false
					for _, id := range writing.ids() {
						name, data, found := writing.extraFile(id)
						committed = committed || (found && name == owned115TimedLocal && data == owned115TimedLocalData)
					}
					if !committed || writing.allocations.Load() != 5 || writing.stages.Load() != 5 || writing.publishes.Load() != 4 {
						t.Fatal("owned 115 published bytes or mutation counts were not exact")
					}
					if snapshot, ok := js(ownedBaiduScheduleSnapshotJS(pairID)).(map[string]any); !ok || snapshot[owned115TimedRemote] != nil {
						t.Fatal("owned 115 imported a later item without completed write verification", snapshot)
					}
					stop115 := ref115.apiCalls.Load()
					time.Sleep(4300 * time.Millisecond) // exceed the fixture's next scheduled round
					if js(timedStatus) != want || ref115.apiCalls.Load() != stop115 || writing.allocations.Load() != 5 || writing.stages.Load() != 5 || writing.publishes.Load() != 4 {
						t.Fatal("owned 115 retried or discarded the unknown receipt")
					}
					t.Logf("115 scheduled unknown result: exact bytes committed once; state %s, connected %s; unknown receipt survived a full interval, later import not started", state, connected)
				} else {
					timedCheck("complete", 2, 1, 1)
					timedCheck("complete", 3, 0, 0)
					gotTimed := js(ownedBaiduScheduleSnapshotJS(pairID))
					localMap, ok := gotTimed.(map[string]any)
					if !ok || localMap[owned115TimedRemote] != owned115TimedRemoteData || writing.allocations.Load() != 5 || writing.stages.Load() != 5 || writing.publishes.Load() != 4 {
						t.Fatal("115 scheduled pair did not converge", gotTimed)
					}
					js(`[...document.querySelectorAll("#provider-115-reference button")].find(x=>x.textContent==="断开连接").click()`)
					wait("115 timed pair disconnected", func() bool {
						return js(`[...document.querySelectorAll("#provider-115-reference button")].some(x=>x.textContent==="授权自建测试目录")`) == true
					})
					stop115 := ref115.apiCalls.Load()
					time.Sleep(4300 * time.Millisecond)
					if ref115.apiCalls.Load() != stop115 {
						t.Fatal("115 repeated after disconnect")
					}
					if ref115Preset {
						pairClick(timedZone + " [data-baidu-preset-forget]")
						wait("115 forgotten preset absent", func() bool {
							return js(`!document.querySelector("#provider-115-reference [data-baidu-preset-paused]")`) == true
						})
						if ref115.apiCalls.Load() != stop115 || writing.allocations.Load() != 5 {
							t.Fatal("forget of 115 pair performed provider work")
						}
						t.Log("115 saved pair: cold archive showed paused settings, cloned journal and wrong synthetic account refused, original account with rotated grant plus explicit confirmation copied only missing files, no replay, forget had no provider calls")
					}
					t.Log("115 owned scheduled pair: later additions copied both ways, exact local bytes retained, next no-op, no provider calls after live disconnect")
				}

			}

		}
		if baiduSchedule {
			out := js(`(async()=>{await fetch("/api/auth/mode");const login=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});if(!login.ok)return login.status;const me=await(await fetch("/api/account/me")).json();const s=await(await fetch("/api/cloud-storage/baidu/schedule/status",{headers:{"X-Happy-Session":me.session.stamp}})).json();return s.state})()`)
			if out != "idle" || calls.Load() != beforeLocales {
				t.Fatal("schedule reboot retained grant", out)
			}
			got, _ := json.Marshal(js(ownedBaiduScheduleSnapshotJS(baiduScheduleTarget)))
			want, _ := json.Marshal(map[string]string{"baidu.txt": "synthetic existing namesake", "scheduled-new.txt": bExtra})
			if string(got) != string(want) || calls.Load() != beforeLocales {
				t.Fatal("restored download bytes", string(got))
			}
			t.Log("Baidu scheduled: new Gateway opened existing local files byte-for-byte and never resumed provider requests")
		}
		if baiduImport {
			out := js(`(async()=>{await fetch("/api/auth/mode");const login=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});if(!login.ok)return login.status;const me=await(await fetch("/api/account/me")).json();const headers={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};const parent=` + strconv.Quote(importedTarget) + `;const dir=await(await fetch("/api/files/folders?parent="+parent,{headers})).json();if(dir.items?.length!==1)return "bad list";const f=dir.items[0];const content=await (await fetch("/api/files/folders/download",{method:"POST",headers,body:JSON.stringify({parent,fileId:f.id,revision:f.revision,sha256:f.sha256})})).text();const batch=await(await fetch("/api/files/folders?parent="+` + strconv.Quote(batchTarget) + `,{headers})).json();const refused=await fetch("/api/cloud-storage/baidu/list",{headers});return {name:f.name,content,refused:refused.status,batchCount:batch.items?.length}})()`)
			want := map[string]any{"name": "附录.txt", "content": bExtra, "refused": float64(409), "batchCount": float64(2)}
			got, _ := json.Marshal(out)
			expected, _ := json.Marshal(want)
			if string(got) != string(expected) || calls.Load() != beforeLocales {
				t.Fatalf("restarted Happy did not retain only local bytes/no grant: %s", got)
			}
			t.Log("Baidu: original owner logged into a newly opened Gateway/HTTPS server and read the persistent stored bytes; prior grant made zero requests")
		}

		if dropboxImport {
			out := js(`(async()=>{await fetch("/api/auth/mode");const l=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});if(!l.ok)return l.status;const me=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};const parent=` + strconv.Quote(dropboxTarget) + `;const listing=await(await fetch("/api/files/folders?parent="+parent,{headers:h})).json();let out={};for(const f of listing.items){out[f.name]=await(await fetch("/api/files/folders/download",{method:"POST",headers:h,body:JSON.stringify({parent,fileId:f.id,revision:f.revision,sha256:f.sha256})})).text()}return out})()`)
			want, _ := json.Marshal(map[string]string{"dropbox.txt": dBytes, "second.txt": dStable})
			got, _ := json.Marshal(out)
			if string(got) != string(want) || calls.Load() != beforeLocales {
				t.Fatal("Dropbox native bytes after restart", string(got), calls.Load()-beforeLocales)
			}
			t.Log("Dropbox import: original owner read both exact files after reopened gateway, no provider calls")
		}
		if alipanReference {
			if alipanWrite {
				f := ali.writeFixture
				snapshot := alipanCopyJournal(t, f.journal)
				beforeAPI, beforeBody := ali.calls.Load(), ali.transfers.Load()
				cb := fresh.origin + "/api/cloud-storage/alipan-reference/oauth/callback"
				c, e := cloudstorage.NewAlipanOwnedQRWriteReference(ali.api.URL, ali.content.URL, cb, ali.api.URL, f.parts.URL, "owned-client", "owned-resource", "approved-folder", snapshot, f.identity, f.fingerprint, ali.api.Client().Transport)
				if e == nil || c != nil || ali.calls.Load() != beforeAPI || ali.transfers.Load() != beforeBody {
					t.Fatal("matching copied journal activated Alipan writer or caused provider I/O", e)
				}
				t.Log("Alipan writer: copied private journal refused before provider connection; original retained journal subsequently allowed fresh QR")
			}
			if alipanProfile || alipanNativeWrite {
				ali.profileData = filepath.Dir(reopenedState)
			}
			ali.attachProfile(t, fresh, alipanQR)
			before := ali.calls.Load()
			outcome := js(`(async()=>{let me=await fetch("/api/account/me");if(!me.ok){await fetch("/api/auth/mode");let l=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});if(!l.ok)return l.status;me=await fetch("/api/account/me");}const saved=await me.json();const h={"X-Happy-Session":saved.session.stamp,"Content-Type":"application/json"};const s=await(await fetch("/api/cloud-storage/alipan-reference/status",{headers:h})).json();const b=await fetch("/api/cloud-storage/alipan-reference/download",{method:"POST",headers:h,body:JSON.stringify({id:"Report"})});return String(s.connected)+":"+b.status})()`)
			if outcome != "false:409" || ali.calls.Load() != before {
				t.Fatal("restarted reference accessed provider", outcome)
			}
			restarted := js(`(async()=>{let me=await fetch("/api/account/me");if(!me.ok)return me.status;const {session}=await me.json();const h={"X-Happy-Session":session.stamp,"Content-Type":"application/json"};const parent=` + strconv.Quote(alipanTarget) + `;const ls=await(await fetch("/api/files/folders?parent="+parent,{headers:h})).json();const f=ls.items?.[0];if(ls.items?.length!==1||f.name!=="交付清单.txt")return "folder mismatch";const r=await fetch("/api/files/folders/download",{method:"POST",headers:h,body:JSON.stringify({parent,fileId:f.id,revision:f.revision,sha256:f.sha256})});const bytes=await r.arrayBuffer();return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),v=>v.toString(16).padStart(2,"0")).join("")})()`)
			if restarted != fmt.Sprintf("%x", sha256.Sum256(ali.data["Report"])) || ali.calls.Load() != before {
				t.Fatal("Alipan reference local bytes after restart", restarted)
			}

			t.Log("Alipan reference: disconnected, then gateway restarted and owner reauthenticated; zero continued provider API or content calls")
			if alipanWrite {
				call("Page.navigate", map[string]any{"url": replacement.URL + "/cloud-storage"})
				f := ali.writeFixture
				aliBtn := func(label string) {
					path := `[...document.querySelectorAll("#provider-alipan-reference button")].find(x=>x.textContent===` + strconv.Quote(label) + `)`
					wait(label, func() bool { return js("!!("+path+")") == true })
					js("(" + path + ").click()")
				}
				freshQR := func() {
					t.Helper()
					aliBtn("使用隔离扫码授权")
					wait("fresh QR", func() bool {
						return js(`!!document.querySelector("#provider-alipan-reference a[href$='/owned-reference/qr-card']")`) == true
					})
					aliBtn("检查扫码结果")
					wait("fresh QR authorized", func() bool {
						return js(`[...document.querySelectorAll("#provider-alipan-reference button")].some(b=>b.textContent==="浏览目录")`) == true
					})
				}
				if alipanPreset {
					scope := `#provider-alipan-reference [data-schedule-direction=pair]`
					before := ali.calls.Load()
					wait("cold Ali preset is paused without QR", func() bool {
						return js(`!!document.querySelector("`+scope+` [data-baidu-preset-paused]")&&!document.querySelector("`+scope+` [data-baidu-preset-use]")`) == true
					})
					idle := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp};const pre="/api/cloud-storage/alipan-reference/";const v=await(await fetch(pre+"pair-schedule/status",{headers:h})).json();const {preset}=await(await fetch(pre+"pair-preset",{headers:h})).json();return v.state==="idle"&&preset.local.id===` + strconv.Quote(alipanSavedLocal) + `&&preset.remote==="approved-folder / 交付文档 / 归档"&&Object.keys(preset).sort().join(",")==="id,local,remote"})()`)
					if idle != true || before != ali.calls.Load() {
						t.Fatal("cold Ali revived job or leaked provider authority", idle)
					}
					ali.childFolders.Store(true)
					ali.childPairControls.Store(true)
					use := func() {
						wait("original visible path offers saved preference", func() bool { return js(`!!document.querySelector("`+scope+` [data-baidu-preset-use]")`) == true })
						alipanClick("[data-baidu-preset-use]")
						alipanClick(`[data-schedule-direction=pair] [data-schedule-start]`)
					}
					refused := func() {
						t.Helper()
						wait("saved Ali pair refused", func() bool {
							return js(`document.querySelector("#feedback").textContent.includes("无法使用已保存配对")`) == true
						})
						if f.childCreated.Load() != 2 || f.childPut.Load() != 2 || f.created.Load() != 7 {
							t.Fatal("nonmatching Ali pairing wrote")
						}
					}
					if alipanConsecutive {
						// Keep this one document open through an expired grant,
						// wrong account, and explicitly confirmed correct grant.
						js(`window.happySameAliDocument="owned-continuation-marker"`)
						ali.qrFixtureTTL.Store(14)
						freshQR()
						ali.qrFixtureTTL.Store(0)
						openAlipanGrandchild()
						stageRemote := func(id, name, text string) {
							f.mu.Lock()
							f.files[id] = &alipanFixtureUpload{id: id, name: name, parent: "grandchild-folder", size: len(text), data: []byte(text)}
							f.mu.Unlock()
						}
						stageLocal := func(name, text string) {
							t.Helper()
							got := js(`(async()=>{const parent=` + strconv.Quote(alipanSavedLocal) + `;const name=` + strconv.Quote(name) + `;const data=` + strconv.Quote(text) + `;const {sessionStamp}=await(await fetch("/api/state")).json();const headers={"X-Happy-Session":sessionStamp};const f=await(await fetch("/api/files/folders?parent="+parent,{headers})).json();const exact=btoa(JSON.stringify({parent,name,parentRevision:f.current.revision,version:f.version,generation:f.generation})).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");return(await fetch("/api/files/folders/upload",{method:"POST",headers:{...headers,"Content-Type":"application/octet-stream","X-Happy-Folder-Upload":exact},body:data})).status})()`)
							if got != float64(201) {
								t.Fatal("consecutive-window local staging failed", got)
							}
						}
						status := func() any {
							return js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const s=await(await fetch("/api/cloud-storage/alipan-reference/pair-schedule/status",{headers:{"X-Happy-Session":sessionStamp}})).json();return !!s.active+":"+s.totalUploaded+":"+s.totalImported})()`)
						}
						nextConsent := func() bool {
							return js(`[...document.querySelectorAll("#provider-alipan-reference button")].some(b=>b.textContent==="使用隔离扫码授权") && !!document.querySelector("`+scope+` [data-baidu-preset-paused]") && !document.querySelector("`+scope+` [data-baidu-preset-use]")`) == true
						}
						mutations := func() [4]int32 {
							return [4]int32{f.created.Load(), f.childCreated.Load(), f.childPut.Load(), f.childComplete.Load()}
						}
						stageRemote("consecutive-one", "first-remote.txt", "exact first grant remote bytes")
						use()
						wait("first real authorization copied exactly one file each way", func() bool {
							return status() == "true:1:1"
						})
						wait("expired connection exposes fresh QR without reload or losing saved pair", nextConsent)
						expiredCalls := ali.calls.Load()
						first := mutations()
						if first != [4]int32{7, 3, 3, 3} || status() != "false:1:1" {
							t.Fatal("initial window was not properly delimited", first, status())
						}
						stageRemote("consecutive-two", "second-remote.txt", "exact new remote bytes")
						stageLocal("child-second-local.txt", "exact new local bytes")
						time.Sleep(3300 * time.Millisecond)
						if expiredCalls != ali.calls.Load() || first != mutations() {
							t.Fatal("job or authorization restarted without consent")
						}
						ali.accountDrift.Store(true)
						aliBtn("使用隔离扫码授权")
						wait("wrong synthetic account QR", func() bool {
							return js(`!!document.querySelector("#provider-alipan-reference a[href$='/owned-reference/qr-card']")`) == true
						})
						aliBtn("检查扫码结果")
						wait("wrong QR was refused and saved pair remained paused", nextConsent)
						ali.accountDrift.Store(false)
						if first != mutations() {
							t.Fatal("another account wrote to saved pair")
						}
						freshQR()
						openAlipanGrandchild()
						wait("new valid grant offers original saved pair", func() bool {
							return js(`!!document.querySelector("`+scope+` [data-baidu-preset-use]")`) == true
						})
						alipanClick("[data-baidu-preset-use]")
						wait("second window awaiting explicit confirmation", func() bool {
							return js(`!!document.querySelector("`+scope+` [data-schedule-start]")`) == true
						})
						if first != mutations() || status() != "false:1:1" {
							t.Fatal("scanning or merely selecting started a new synchronization")
						}
						alipanClick(`[data-schedule-direction=pair] [data-schedule-start]`)
						wait("new explicit job completed exactly one addition each way", func() bool {
							return status() == "true:1:1" && mutations() == [4]int32{7, 4, 4, 4}
						})
						local, _ := js(ownedBaiduScheduleSnapshotJS(alipanSavedLocal)).(map[string]any)
						remote, _ := ali.file("child-file-4")
						if local["first-remote.txt"] != "exact first grant remote bytes" || local["second-remote.txt"] != "exact new remote bytes" ||
							local["子目录样例.txt"] != "keep local namesake in cold pair" || string(remote) != "exact new local bytes" ||
							f.parent("child-file-4") != "grandchild-folder" || js(`window.happySameAliDocument`) != "owned-continuation-marker" {
							t.Fatal("consecutive window rewrote prior data, used another folder, or reloaded", local)
						}
						aliBtn("断开连接")
						wait("disconnected original view retained saved pair", nextConsent)
						last := ali.calls.Load()
						time.Sleep(4400 * time.Millisecond)
						if last != ali.calls.Load() || mutations() != [4]int32{7, 4, 4, 4} {
							t.Fatal("late old/new work replayed after disconnect")
						}
						t.Log("Alipan consecutive owned grants in the same Chromium document: automatic local expired-state refresh, paused saved pair, foreign account denied, fresh QR alone did not start, explicit original pair added exact new files on each side without replay.")
						return
					}
					// Same directory on a different synthetic account.
					if !alipanNativeWrite {
						ali.accountDrift.Store(true)
						freshQR()
						openAlipanGrandchild()
						use()
						refused()
						aliBtn("断开连接")
						ali.accountDrift.Store(false)
					}

					freshQR()
					// That very same display path may now point at different directory ids.
					ali.childMoved.Store(true)
					openAlipanGrandchild()
					wait("same-name replacement actually browsed", func() bool {
						return js(`document.querySelector("#provider-alipan-reference > ul").textContent.includes("替代文件.txt")`) == true
					})
					use()
					refused()
					ali.childMoved.Store(false)
					openAlipanGrandchild()
					if omit := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp,"Content-Type":"application/json"},parent=` + strconv.Quote(alipanSavedLocal) + `;const f=await(await fetch("/api/files/folders?parent="+parent,{headers:h})).json();return(await fetch("/api/cloud-storage/alipan-reference/pair-schedule/start",{method:"POST",headers:h,body:JSON.stringify({confirm:true,remoteFolder:"approved-folder",localSource:{parent,parentRevision:f.current.revision,version:f.version,generation:f.generation}})})).status})()`); omit != float64(409) {
						t.Fatal("omitting saved pair permitted other target", omit)
					}
					const freshName = "只补新的文件.txt"
					const freshBytes = "authorized original child exact cold-restore payload"
					f.mu.Lock()
					f.files["preset-fresh-owned"] = &alipanFixtureUpload{id: "preset-fresh-owned", name: freshName, parent: "grandchild-folder", size: len(freshBytes), data: []byte(freshBytes)}
					f.mu.Unlock()
					use()
					wait("Ali original pair copied missing files in both directions and next round stayed unchanged", func() bool {
						return js(`(()=>{const x=document.querySelector("`+scope+` [data-schedule-receipt]");return x?.dataset.state==="complete"&&x.dataset.totalImported==="1"&&x.dataset.totalUploaded==="1"&&Number(x.dataset.rounds)>=2&&x.dataset.imported==="0"&&x.dataset.uploaded==="0"})()`) == true
					})
					m, _ := js(ownedBaiduScheduleSnapshotJS(alipanSavedLocal)).(map[string]any)
					remoteBytes, _ := ali.file("child-file-3")
					if m[freshName] != freshBytes || m["子目录样例.txt"] != "keep local namesake in cold pair" || len(m) != 4 || f.childCreated.Load() != 3 || f.childPut.Load() != 3 || f.childComplete.Load() != 3 || f.created.Load() != 7 || string(remoteBytes) != alipanPresetOutBytes || f.parent("child-file-3") != "grandchild-folder" {
						t.Fatal("Ali saved pair copied wrong bytes, replaced namesake, or replayed writes", m)
					}
					alipanClick(`[data-schedule-direction=pair] [data-schedule-stop]`)
					wait("saved Ali pair stopped", func() bool {
						return js(`document.querySelector("`+scope+` [data-schedule-receipt]")?.dataset.state==="stopped"`) == true
					})
					f.mu.Lock()
					delete(f.files, "preset-fresh-owned")
					delete(f.files, "child-file-3") // separate legacy fixture scenarios below
					alipanPresetWrites = 1
					f.mu.Unlock()
					aliBtn("断开连接")
					before = ali.calls.Load()
					alipanClick("[data-baidu-preset-forget]")
					wait("forgotten Ali pairing", func() bool { return js(`!document.querySelector("`+scope+` [data-baidu-preset-paused]")`) == true })
					if before != ali.calls.Load() {
						t.Fatal("forget sent provider calls")
					}
					ali.childPairControls.Store(false)
					if alipanNativeWrite {
						t.Log("Native owned writer: saved original child stayed paused under cold recovery; replacement refused; explicit confirmation moved one exact missing file each way, then no-op; namesakes kept and no old replay")
					} else {
						t.Log("Alipan saved child verified: independent archive shows a paused record; wrong synthetic account and same-name replacement were refused; new QR for original child transferred exactly one missing file each way, next round was a no-op, kept namesakes, and never replayed old attempts; forget was local")
					}
				}
				freshQR()
				ali.childFolders.Store(true)
				openAlipanGrandchild()
				alipanPreviewUpload("child-race.bin", childRaceBytes, 1, true)
				alipanClick("[data-alipan-confirm]")
				alipanUploadState("previously uncertain child retry", "unknown")
				alipanClick("[data-alipan-child-check]")
				wait("child receipt entry", func() bool { return js(`!!document.querySelector("[data-alipan-check-name]")`) == true })
				js(`(()=>{document.querySelector("[data-alipan-check-name]").value="child-race.bin";document.querySelector("[data-alipan-check-submit]").click()})()`)
				alipanUploadState("original child receipt", "verified")
				if f.childCreated.Load() != 2+alipanPresetWrites || f.childPut.Load() != 2+alipanPresetWrites || f.childComplete.Load() != 2+alipanPresetWrites || f.created.Load() != 7 || f.put.Load() != 5 || f.complete.Load() != 2 {
					t.Fatal("fresh gateway replayed or cleaned up the previous child write")
				}
				ali.childFolders.Store(false)
				aliBtn("浏览目录")
				wait("root upload restored", func() bool { return js(`document.querySelector("[data-alipan-open]")?.hidden===false`) == true })
				t.Log("Alipan child receipt recovered after fresh gateway and QR: hidden same name remained fenced, original bytes verified read-only, zero replay or cleanup")
				retained := f.journal + ".original"
				if e := os.Rename(f.journal, retained); e != nil {
					t.Fatal(e)
				}
				if e := os.Mkdir(f.journal, 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(filepath.Join(f.journal, "alipan-journal.identity"), []byte(f.identity+"\n"), 0600); e != nil {
					t.Fatal(e)
				}
				pinBefore := ali.calls.Load()
				rejected := js(`(async()=>{const me=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};const prefix="/api/cloud-storage/alipan-reference/";const s=await(await fetch(prefix+"status",{headers:h})).json();const v=await fetch(prefix+"write/preview",{method:"POST",headers:h,body:"{}"});return [s.connected,s.alipanWrite===true,v.status].join(":")})()`)
				if rejected != "true:false:404" || ali.calls.Load() != pinBefore {
					t.Fatal("live copy revived writer or removed read grant", rejected)
				}
				if e := os.RemoveAll(f.journal); e != nil {
					t.Fatal(e)
				}
				if e := os.Rename(retained, f.journal); e != nil {
					t.Fatal(e)
				}
				t.Log("Alipan live replacement retained reading but rejected writes with no provider calls")

				runAlipanUpload("lost.bin", "verified-owned-part", 250000, "unknown")
				if f.created.Load() != 7 || f.put.Load() != 5 || f.complete.Load() != 2 {
					t.Fatal("unknown upload replayed after gateway reopened and new grant")
				}
				aliBtn("浏览目录")
				wait("visible allocated namesake without durable identity", func() bool {
					return js(`[...document.querySelectorAll("#provider-alipan-reference>ul li span")].some(x=>x.textContent==="missing-binding.txt")`) == true
				})
				checkUpload := func(name, want string) {
					t.Helper()
					js(`document.querySelector("#provider-alipan-reference [data-alipan-check]").click()`)
					wait("read-only upload check entry", func() bool { return js(`!!document.querySelector("[data-alipan-check-name]")`) == true })
					js(`(()=>{document.querySelector("[data-alipan-check-name]").value=` + strconv.Quote(name) + `;document.querySelector("[data-alipan-check-submit]").click()})()`)
					wait(name+" "+want, func() bool {
						label := "原上传结果仍不明，未重传"
						if want == "verified" {
							label = "原上传已核对"
						}
						return js(`(()=>{const r=document.querySelector("[data-alipan-result]");return r?.getAttribute("data-alipan-result")===`+strconv.Quote(want)+`&&r.textContent.startsWith(`+strconv.Quote(label)+`)})()`) == true
					})
				}
				apiBefore, transferBefore := ali.calls.Load(), ali.transfers.Load()
				checkUpload("missing-binding.txt", "unknown")
				if ali.calls.Load() != apiBefore || ali.transfers.Load() != transferBefore {
					t.Fatal("unbound namesake was used for verification")
				}
				f.hideMissing.Store(true)
				ali.accountDrift.Store(true)
				checkUpload("lost.bin", "unknown")
				if ali.transfers.Load() != transferBefore {
					t.Fatal("changed account caused body read")
				}
				ali.accountDrift.Store(false)
				ali.moveDuringLostRead.Store(true)
				checkUpload("lost.bin", "unknown")
				if !ali.moved.Load() || ali.transfers.Load() != transferBefore+1 {
					t.Fatal("test failed to move the file during the first authorized read")
				}
				ali.moved.Store(false)
				checkUpload("lost.bin", "verified")
				if ali.transfers.Load() != transferBefore+2 || f.created.Load() != 7 || f.put.Load() != 5 || f.complete.Load() != 2 {
					t.Fatal("verification wrote to provider or failed to read back original identity")
				}
				t.Log("Alipan read-only check: exact namesake with missing returned identity stayed unknown with no provider calls; changed account did not fetch bytes; a move during readback stayed unknown; original stable allocation and exact bytes verified with no write")
				const pairFolder = "阿里云盘双向补齐样本"
				const localOriginal = "keep the local namesake"
				const localExistingNew = "keep this other local namesake"
				const localNew = "local-only bytes for the round"
				made := js(ownedStageFilesJS(pairFolder, [][]string{{"交付清单.txt", localOriginal}, {"pair-only.txt", localNew}, {"new.bin", localExistingNew}}))
				pairID, ok := made.(string)
				if !ok || !folderIDWire.MatchString(pairID) {
					t.Fatal("Alipan pair staging", made)
				}
				pairClick := func(sel string) {
					t.Helper()
					q := strconv.Quote("#provider-alipan-reference " + sel)
					wait(sel, func() bool { return js(`!!document.querySelector(`+q+`)`) == true })
					js(`document.querySelector(` + q + `).click()`)
				}
				pairState := func(state, steps string) {
					t.Helper()
					wait("Alipan pair "+state, func() bool {
						return js(`document.querySelector("#provider-alipan-reference [data-pair-state]")?.dataset.pairState===`+strconv.Quote(state)+`&&[...document.querySelectorAll("#provider-alipan-reference [data-pair-result]")].map(x=>x.dataset.pairDirection+":"+x.dataset.pairResult).sort().join(",")===`+strconv.Quote(steps)) == true
					})
				}
				openPair := func() {
					pairClick("[data-action='alipan-pair-open']")
					pairClick("[data-pair-folder='" + pairID + "']")
					pairClick("[data-pair-preview]")
				}
				openPair()
				pairState("preview", "import:planned,import:planned,import:planned,upload:planned")
				if f.created.Load() != 7 {
					t.Fatal("preview mutated fixture")
				}
				pairClick("[data-pair-confirm]")
				pairState("complete", "import:verified,import:verified,import:verified,upload:verified")
				local := js(`(async()=>{const parent=` + strconv.Quote(pairID) + `;const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp};const listing=await(await fetch("/api/files/folders?parent="+parent,{headers:h})).json();const sums={};for(const f of listing.items){const r=await fetch("/api/files/folders/download",{method:"POST",headers:{...h,"Content-Type":"application/json"},body:JSON.stringify({parent,fileId:f.id,revision:f.revision,sha256:f.sha256})});if(!r.ok)return r.status;const b=await r.arrayBuffer();sums[f.name]=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",b)),x=>x.toString(16).padStart(2,"0")).join("")}return sums})()`)
				sums, ok := local.(map[string]any)
				wantBytes := map[string]string{"交付清单.txt": localOriginal, "pair-only.txt": localNew, "会议记录.txt": string(ali.data["Notes"]),
					"new.bin": localExistingNew, "raced.txt": "existing contender", "rapid.txt": "rapid known bytes"}
				if !ok || len(sums) != len(wantBytes) {
					t.Fatal("incorrect paired workspace snapshot", local)
				}
				for name, data := range wantBytes {
					if sums[name] != fmt.Sprintf("%x", sha256.Sum256([]byte(data))) {
						t.Fatal("incorrect paired workspace bytes", name)
					}
				}

				uploaded, _ := ali.file("file-8")
				if string(uploaded) != localNew || f.created.Load() != 8 || f.put.Load() != 6 || f.complete.Load() != 3 {
					t.Fatal("incorrect verified pair upload")
				}
				openPair()
				pairState("preview", "")
				if f.created.Load() != 8 || f.put.Load() != 6 || f.complete.Load() != 3 {
					t.Fatal("repeated pair changed existing files")
				}
				t.Log("Alipan owned two-way fill: real browser approved one upload and three imports, exact snapshots, local same-name original kept, repeated plan empty")
				const timed = "[data-schedule-direction=pair]"
				waitTimed := func(round, up, down int) {
					t.Helper()
					wait(fmt.Sprintf("Alipan timed %d %d %d", round, up, down), func() bool {
						return js(`(()=>{const r=document.querySelector("#provider-alipan-reference [data-schedule-direction=pair] [data-schedule-receipt]");return r?.dataset.state==="complete"&& +r.dataset.rounds>=`+strconv.Itoa(round)+`&& +r.dataset.uploaded===`+strconv.Itoa(up)+`&& +r.dataset.imported===`+strconv.Itoa(down)+`})()`) == true
					})
				}
				pairClick(timed + " [data-schedule-choose]")
				timedButton := `[...document.querySelectorAll("#provider-alipan-reference [data-schedule-direction=pair] button")].find(x=>x.textContent===` + strconv.Quote(pairFolder) + `)`
				wait("timed Alipan same local folder", func() bool { return js("!!("+timedButton+")") == true })
				js("(" + timedButton + ").click()")
				pairClick(timed + " [data-schedule-start]")
				waitTimed(1, 0, 0)
				const timedLocal = "added-by-Happy.txt"
				const timedData = "independent Happy bytes after timed round one"
				const timedRemoteName = "added-by-provider.txt"
				const timedRemoteData = "independent provider bytes after timed round one"
				staged := js(`(async()=>{const parent=` + strconv.Quote(pairID) + `;const name=` + strconv.Quote(timedLocal) + `;const data=` + strconv.Quote(timedData) + `;const {sessionStamp}=await(await fetch("/api/state")).json();const headers={"X-Happy-Session":sessionStamp};const f=await(await fetch("/api/files/folders?parent="+parent,{headers})).json();const token=btoa(JSON.stringify({parent,name,parentRevision:f.current.revision,version:f.version,generation:f.generation})).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");return (await fetch("/api/files/folders/upload",{method:"POST",headers:{...headers,"Content-Type":"application/octet-stream","X-Happy-Folder-Upload":token},body:data})).status})()`)
				if staged != float64(201) {
					t.Fatal("Alipan timed independent addition", staged)
				}
				f.mu.Lock()
				f.files["external-later"] = &alipanFixtureUpload{id: "external-later", name: timedRemoteName, size: len(timedRemoteData), data: []byte(timedRemoteData)}
				f.mu.Unlock()
				waitTimed(2, 1, 1)
				waitTimed(3, 0, 0)
				uploaded, _ = ali.file("file-9")
				gotTimed := js(`(async()=>{const id=` + strconv.Quote(pairID) + `;const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp};const f=await(await fetch("/api/files/folders?parent="+id,{headers:h})).json();const i=f.items.find(x=>x.name===` + strconv.Quote(timedRemoteName) + `);return await(await fetch("/api/files/folders/download",{method:"POST",headers:{...h,"Content-Type":"application/json"},body:JSON.stringify({parent:id,fileId:i.id,revision:i.revision,sha256:i.sha256})})).text()})()`)
				if gotTimed != timedRemoteData || string(uploaded) != timedData || f.created.Load() != 9 || f.put.Load() != 7 || f.complete.Load() != 4 {
					t.Fatal("Alipan timed pair did not converge to exact bytes")
				}

				t.Log("Alipan child pair: confirmed root pair passed three rounds before selecting child")
				pairClick(timed + " [data-schedule-stop]")
				wait("root schedule stopped", func() bool {
					return js(`document.querySelector("#provider-alipan-reference [data-schedule-direction=pair] [data-schedule-receipt]")?.dataset.state==="stopped"`) == true
				})
				ali.childFolders.Store(true)
				ali.childPairControls.Store(true)
				openAlipanGrandchild()
				t.Log("Alipan child pair: opened original child")
				const childPairName = "子目录同步样本"
				const childSameLocal = "keep local duplicate"
				const childManual = "manual outbound verified only at original selected child"
				childLocal, ok := js(ownedStageFilesJS(childPairName, [][]string{{"子目录样例.txt", childSameLocal}, {"child-manual.bin", childManual}})).(string)
				if !ok || !folderIDWire.MatchString(childLocal) {
					t.Fatal("child local fixture not initialized")
				}
				openChildPair := func() {
					pairClick("[data-action='alipan-child-pair-open']")
					pairClick("[data-pair-folder='" + childLocal + "']")
					pairClick("[data-pair-preview]")
				}
				readChildLocal := func() any {
					return js(ownedBaiduScheduleSnapshotJS(childLocal))
				}
				beforeChildWrite := f.childCreated.Load()
				openChildPair()
				pairState("preview", "import:planned,upload:planned")
				if f.childCreated.Load() != beforeChildWrite {
					t.Fatal("child preview wrote")
				}
				pairClick("[data-pair-confirm]")
				pairState("complete", "import:verified,upload:verified")
				t.Log("Alipan child pair: manual child pair observed")
				manualID := fmt.Sprintf("child-file-%d", 3+alipanPresetWrites)
				manual, _ := ali.file(manualID)
				snapshot, _ := readChildLocal().(map[string]any)
				if string(manual) != childManual || f.parent(manualID) != "grandchild-folder" || snapshot["child-good.bin"] != "exact selected child payload" ||
					snapshot["子目录样例.txt"] != childSameLocal || string(ali.data["Nested"]) == childSameLocal {
					t.Fatal("child manual pair wrote wrong location, lost exact bytes or replaced namesake", snapshot)
				}
				openChildPair()
				pairState("preview", "")
				childPicker := `[...document.querySelectorAll("#provider-alipan-reference [data-schedule-direction=pair] button")].find(x=>x.textContent===` + strconv.Quote(childPairName) + `)`
				pairClick(timed + " [data-schedule-choose]")
				t.Log("Alipan child pair: opening timed child pair")
				wait("child schedule exact local folder", func() bool { return js("!!("+childPicker+")") == true })
				cadenceStart := time.Now()
				alipanProof := os.Getenv("HAPPY_TEST_ALIPAN_PAIR_PROOF") == "1"
				alipanPairReceipt := alipanProof || os.Getenv("HAPPY_TEST_ALIPAN_PAIR_RECEIPT") == "1"
				alipanLocalBusy := os.Getenv("HAPPY_TEST_ALIPAN_PAIR_LOCAL_BUSY") == "1"
				if alipanWallCadence {
					fresh.storageScheduleInterval = 0
					wallCadenceArmed = true
					t.Log("Alipan owned wall-clock cadence started", cadenceStart.UTC().Format(time.RFC3339))
				} else if alipanPairReceipt || alipanLocalBusy {
					fresh.storageScheduleInterval = 8 * time.Second // Allow browser staging and the real local admission overlap.
				}
				stageChild := func(name, data string) {
					t.Helper()
					result := js(`(async()=>{const parent=` + strconv.Quote(childLocal) + `;const name=` + strconv.Quote(name) + `, data=` + strconv.Quote(data) + `;const {sessionStamp}=await(await fetch("/api/state")).json();const headers={"X-Happy-Session":sessionStamp};const f=await(await fetch("/api/files/folders?parent="+parent,{headers})).json();const token=btoa(JSON.stringify({parent,name,parentRevision:f.current.revision,version:f.version,generation:f.generation})).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");return (await fetch("/api/files/folders/upload",{method:"POST",headers:{...headers,"Content-Type":"application/octet-stream","X-Happy-Folder-Upload":token},body:data})).status})()`)
					if result != float64(201) {
						t.Fatal("child local staging", result)
					}
				}
				if alipanPairReceipt {
					const clean = "child-01-roster-verified.bin"
					held, payload := "child-02-roster-uncertain.bin", "staged once with a wrong part receipt"
					completed := int32(1)
					if alipanProof {
						held, payload = "child-02-proof-lost.bin", "owned bytes with a lost complete response"
						completed = 2
					}
					const pending = "child-03-roster-pending.bin"
					const inbound = "child-inbound-pending.bin"
					c, p, f0, v := f.childCreated.Load(), f.childPut.Load(), f.childComplete.Load(), f.roster.Load()
					stageChild(clean, "confirmed before the next upload stopped the round")
					stageChild(held, payload)
					stageChild(pending, "must remain queued and untouched")
					f.mu.Lock()
					f.files["pending-child-inbound"] = &alipanFixtureUpload{id: "pending-child-inbound", name: inbound, parent: "grandchild-folder", data: []byte(inbound)}
					f.mu.Unlock()
					js("(" + childPicker + ").click()")
					pairClick(timed + " [data-schedule-start]")
					want := clean + ":upload:verified," + held + ":upload:unknown," + pending + ":upload:not-started," + inbound + ":import:not-started"
					receiptQ := "#provider-alipan-reference [data-schedule-direction=pair] [data-schedule-receipt]"
					rowsQ := "#provider-alipan-reference [data-alipan-timed-pair-rows] li"
					wait("Alipan stopped with named receipts and completed changes retained", func() bool {
						return js(`(()=>{const r=document.querySelector(`+strconv.Quote(receiptQ)+`);return r?.dataset.state==="alipan-upload-unknown"&& +r.dataset.totalUploaded===1&& +r.dataset.totalImported===0&& r.textContent.includes("不会自动重传")&&[...document.querySelectorAll(`+strconv.Quote(rowsQ)+`)].map(x=>x.textContent.split(" · ")[0]+":"+x.dataset.direction+":"+x.dataset.outcome).join(",")===`+strconv.Quote(want)+`})()`) == true
					})
					snapshot, _ = readChildLocal().(map[string]any)
					good, _ := ali.file(fmt.Sprintf("child-file-%d", c+1))
					if f.childCreated.Load() != c+2 || f.childPut.Load() != p+2 || f.childComplete.Load() != f0+completed || f.roster.Load() != v+2 ||
						string(good) != "confirmed before the next upload stopped the round" || snapshot[inbound] != nil || snapshot["child-good.bin"] != "exact selected child payload" {
						t.Fatal("stopped round lost a confirmed transfer or touched another file", snapshot)
					}
					callsAfterStop := ali.calls.Load()
					time.Sleep(8500 * time.Millisecond)
					if ali.calls.Load() != callsAfterStop || f.childComplete.Load() != f0+completed {
						t.Fatal("stopped round resumed or finalized a held upload")
					}
					if alipanProof {
						ali.checkHeldSchedule(t, js, wait, held)
						if f.childCreated.Load() != c+2 || f.childPut.Load() != p+2 || f.childComplete.Load() != f0+2 || f.roster.Load() != v+2 {
							t.Fatal("checking the original receipt retried a write")
						}
					}
					t.Log("Alipan real Chromium timed pair: retained earlier verified transfers, identified the uncertain upload and untouched later steps, stopped without another provider call")
					return
				}
				js("(" + childPicker + ").click()")
				pairClick(timed + " [data-schedule-start]")
				waitTimed(1, 0, 0)
				if receipt := js(`(()=>{const r=document.querySelector("#provider-alipan-reference [data-schedule-direction=pair] [data-schedule-receipt]");return !!r?.dataset.windowEnds&&Date.parse(r.dataset.windowEnds)>Date.now()&&r.textContent.includes("到期不会自动续跑")})()`); receipt != true {
					t.Fatal("active isolated Ali job did not announce its finite authorization window", receipt)
				}
				t.Log("Alipan child pair: timed child initial pass with visible authorization deadline")
				aliBtn("浏览目录")
				alipanClick(`[data-action=alipan-folder-open][aria-label="打开子目录 相邻目录"]`)
				wait("sibling actually browsed", func() bool {
					return js(`document.querySelector("#provider-alipan-reference > ul").textContent.includes("相邻文件.txt")`) == true
				})
				t.Log("Alipan child pair: viewed sibling without changing scheduled pair")
				const childTimedData = "later local appendix intended for original child"
				const childRemoteData = "later provider appendix from original child"

				stageChild("child-timed.bin", childTimedData)
				f.mu.Lock()
				f.files["child-external"] = &alipanFixtureUpload{id: "child-external", name: "child-external.bin", parent: "grandchild-folder", size: len(childRemoteData), data: []byte(childRemoteData)}
				f.mu.Unlock()
				waitTimed(2, 1, 1)
				roundTwo := time.Now()
				if alipanWallCadence {
					if roundTwo.Sub(cadenceStart) < storageScheduleInterval {
						t.Fatal("second round started before default five-minute interval")
					}
					t.Log("Alipan real second round completed", roundTwo.Sub(cadenceStart))
				}
				waitTimed(3, 0, 0)
				if alipanWallCadence && time.Since(roundTwo)+2*time.Second < storageScheduleInterval {
					t.Fatal("third round started before the next five-minute interval")
				}
				t.Log("Alipan child pair: timed child passes with sibling view")
				timedID := fmt.Sprintf("child-file-%d", 4+alipanPresetWrites)
				timedChild, _ := ali.file(timedID)
				snapshot, _ = readChildLocal().(map[string]any)
				if string(timedChild) != childTimedData || f.parent(timedID) != "grandchild-folder" || snapshot["child-external.bin"] != childRemoteData ||
					f.created.Load() != 9 || f.childCreated.Load() != 4+alipanPresetWrites {
					t.Fatal("sibling navigation retargeted job or copied wrong bytes", snapshot)
				}

				if alipanWallCadence {
					wallCadenceArmed = false
					status := `(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp};const b="/api/cloud-storage/alipan-reference/";const c=await(await fetch(b+"status",{headers:h})).json();const s=await(await fetch(b+"pair-schedule/status",{headers:h})).json();return [!!c.connected,s.state,!!s.active,s.rounds].join(":")})()`
					if got := js(status); got != "true:complete:false:3" {
						t.Fatal("expected no next round beyond grant expiry", got)
					}
					wait("finished window notice", func() bool {
						return js(`document.querySelector("#provider-alipan-reference [data-schedule-direction=pair] [data-schedule-receipt]")?.textContent.includes("本次授权窗口内的同步已结束，不会自动续跑")`) == true
					})
					beforeAPI, beforeBody := ali.calls.Load(), ali.transfers.Load()
					expiry := time.Unix(ali.wallQRExpiresAt.Load(), 0)
					pause := time.Until(expiry.Add(2 * time.Second))
					if pause < 0 || pause > 4*time.Minute {
						t.Fatal("unexpected remaining synthetic grant duration", pause)
					}
					t.Log("Alipan real third round was a no-op; awaiting actual grant expiry", expiry.UTC().Format(time.RFC3339))
					select {
					case <-time.After(pause):
					case <-t.Context().Done():
						t.Fatal("wall clock acceptance interrupted")
					}
					if got := js(status); got != "false:complete:false:3" {
						t.Fatal("expired grant remained usable or another round ran", got)
					}
					if got := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();return (await fetch("/api/cloud-storage/alipan-reference/list",{headers:{"X-Happy-Session":sessionStamp}})).status})()`); got != float64(409) {
						t.Fatal("expiry did not block browser list", got)
					}
					if beforeAPI != ali.calls.Load() || beforeBody != ali.transfers.Load() {
						t.Fatal("grant expiry or expiry probe contacted provider")
					}
					replacement.Close()
					again.Close()
					copyPath := stageOwnedColdCopy(t, reopenedState)
					copyGateway, err := core.Open(copyPath)
					if err != nil {
						t.Fatal(err)
					}
					defer copyGateway.Close()
					copyHandler := New(copyGateway, "owned-fixture-token", "127.0.0.1:16666", nil)
					copyApp := startHTTPS(copyHandler)
					defer copyApp.Close()
					copyHandler.host, copyHandler.origin, copyHandler.requireTLS = copyApp.Listener.Addr().String(), copyApp.URL, true
					copyHandler.static = staticassets.New(assets)
					ali.profileData = filepath.Dir(copyPath)
					ali.attachProfile(t, copyHandler, true)
					call("Page.navigate", map[string]any{"url": copyApp.URL + "/cloud-storage"})
					wait("cold browser after wall-clock expiry", func() bool {
						return js(`location.origin===`+strconv.Quote(copyApp.URL)+`&&!!document.querySelector("#workspace")`) == true
					})
					if got := js(`(async()=>{await fetch("/api/auth/mode");return (await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})})).status})()`); got != float64(200) {
						t.Fatal("original owner unable to access cold restore", got)
					}
					if got := js(status); got != "false:idle:false:0" {
						t.Fatal("cold restore resumed expired authorization or job", got)
					}
					restored, _ := readChildLocal().(map[string]any)
					if restored["child-external.bin"] != childRemoteData || restored["子目录样例.txt"] != childSameLocal || beforeAPI != ali.calls.Load() || beforeBody != ali.transfers.Load() {
						t.Fatal("cold restore changed bytes or contacted provider", restored)
					}
					t.Log("Alipan default-cadence real Chromium passed: three rounds across ten minutes, exact add-only pair and no-op; expiry blocks further calls, cold restore preserves files without reviving grant or job.")
					return
				}
				controlBefore, bytesBefore, rootBefore := ali.childControlVisits.Load(), ali.transfers.Load(), f.created.Load()
				if alipanLocalBusy {
					var next time.Time
					var owner core.Principal
					for until := time.Now().Add(2 * time.Second); time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
						fresh.storageScheduleMu.Lock()
						job := fresh.storageSchedule
						if job != nil && job.status.Active && job.status.Next != nil && time.Until(*job.status.Next) >= 450*time.Millisecond {
							next, owner = *job.status.Next, job.owner
						}
						fresh.storageScheduleMu.Unlock()
						if !next.IsZero() {
							break
						}
					}
					if next.IsZero() {
						t.Fatal("no future paired round available for a controlled local-admission overlap")
					}
					// Hold the real local admission gate until the next round
					// starts. Only the original scheduled role may proceed after
					// release; the selected child has already moved by then.
					if err := fresh.gateway.WithEnrolledFolderMedia(t.Context(), owner, func(*fb.FolderMedia, fb.Access) error {
						ali.childMoved.Store(true)
						timer := time.NewTimer(time.Until(next.Add(150 * time.Millisecond)))
						defer timer.Stop()
						select {
						case <-timer.C:
							return nil
						case <-t.Context().Done():
							return t.Context().Err()
						}
					}); err != nil {
						t.Fatal("could not hold owned folder admission", err)
					}
				} else {
					ali.childMoved.Store(true)
				}
				scheduleStatus := `document.querySelector("#provider-alipan-reference [data-schedule-direction=pair] [data-schedule-receipt]")`
				wait("visible scope stopped with prior cumulative proof", func() bool {
					return js(`(()=>{const r=`+scheduleStatus+`;return r?.dataset.state==="alipan-scope-stopped"&& +r.dataset.totalUploaded===1&& +r.dataset.totalImported===1&& +r.dataset.rounds>=3&&r.textContent.includes("原目录已移出授权范围")})()`) == true
				})
				t.Log("Alipan child pair: scope stopped with totals")
				snapshot, _ = readChildLocal().(map[string]any)
				if ali.childControlVisits.Load() != controlBefore || ali.transfers.Load() != bytesBefore || f.created.Load() != rootBefore ||
					f.childCreated.Load() != 4+alipanPresetWrites || snapshot["替代文件.txt"] != nil || snapshot["相邻文件.txt"] != nil {
					t.Fatal("stopped schedule touched replacement, sibling or root", snapshot)
				}
				openAlipanGrandchild()
				wait("replacement with same visible path is independently reachable", func() bool {
					return js(`document.querySelector("#provider-alipan-reference > ul").textContent.includes("替代文件.txt")`) == true
				})
				pairClick("[data-action='alipan-child-pair-open']")
				pairClick("[data-pair-folder='" + alipanTarget + "']")
				pairClick("[data-pair-preview]")
				pairState("preview", "import:planned,upload:planned")
				if ali.transfers.Load() != bytesBefore || f.childCreated.Load() != 4+alipanPresetWrites || f.created.Load() != rootBefore {
					t.Fatal("new same-breadcrumb preview caused a write or resumed old job")
				}
				t.Log("Alipan explicit child manual and timed pair: exact both directions, protected names, no-op repetition, sibling navigation did not retarget, same-path new folder required separate preview, old job stopped with no transfers and retained completed counts")
				aliBtn("断开连接")
				wait("Alipan live disconnect", func() bool {
					return js(`[...document.querySelectorAll("#provider-alipan-reference button")].some(x=>x.textContent==="使用隔离扫码授权")`) == true
				})
				stopped := ali.calls.Load()
				time.Sleep(4300 * time.Millisecond)
				if ali.calls.Load() != stopped {
					t.Fatal("Alipan called provider after live disconnect")
				}
				t.Log("Alipan owned timed pair: later files traveled both ways, next round no-op and live disconnect stopped all calls")
				t.Log("Alipan unknown completion persists after gateway restart and fresh QR approval: zero replay of create, parts or complete even while committed file is not listed")
				if !baiduSchedule && !baiduCompare && !googleUpload && !googleImport {
					aliBtn("使用隔离扫码授权")
					wait("new QR for shutdown", func() bool {
						return js(`!!document.querySelector("#provider-alipan-reference a[href$='/owned-reference/qr-card']")`) == true
					})
					aliBtn("检查扫码结果")
					openAlipanGrandchild()
					pause := &alipanOwnedSchedulePause{entered: make(chan struct{}), cancelled: make(chan struct{})}
					beforeWrites := [4]int32{f.created.Load(), f.childCreated.Load(), f.put.Load(), f.childPut.Load()}
					beforeBodies := ali.transfers.Load()
					pairClick(timed + " [data-schedule-choose]")
					wait("shutdown schedule original local folder", func() bool { return js("!!("+childPicker+")") == true })
					js("(" + childPicker + ").click()")
					ali.schedulePause.Store(pause)
					pairClick(timed + " [data-schedule-start]")
					select {
					case <-pause.entered:
					case <-time.After(8 * time.Second):
						t.Fatal("active browser-started schedule did not enter its remote read")
					}
					ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
					defer cancel()
					if err := fresh.DrainStorageSchedules(ctx); err != nil {
						t.Fatal("drain did not join the active scheduled worker", err)
					}
					select {
					case <-pause.cancelled:
					case <-ctx.Done():
						t.Fatal("provider read was not cancelled")
					}
					if got := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const base="/api/cloud-storage/alipan-reference/pair-schedule/";const h={"X-Happy-Session":sessionStamp,"Content-Type":"application/json"};const before=await(await fetch(base+"status",{headers:h})).json();const rejected=await fetch(base+"start",{method:"POST",headers:h,body:"{}"});return [before.state,before.active,before.rounds,rejected.status].join(":")})()`); got != "stopped:false:0:503" {
						t.Fatal("shutdown allowed a replacement schedule or claimed completed work", got)
					}
					stoppedCalls := ali.calls.Load()
					replacement.Close()
					again.Close()
					copyPath := stageOwnedColdCopy(t, reopenedState)
					copyGateway, err := core.Open(copyPath)
					if err != nil {
						t.Fatal(err)
					}
					defer copyGateway.Close()
					copyHandler := New(copyGateway, "owned-fixture-token", "127.0.0.1:16666", nil)
					copyApp := startHTTPS(copyHandler)
					defer copyApp.Close()
					copyHandler.host, copyHandler.origin, copyHandler.requireTLS = copyApp.Listener.Addr().String(), copyApp.URL, true
					copyHandler.static = staticassets.New(assets)
					if alipanNativeWrite {
						ali.profileData = filepath.Dir(copyPath)
					}
					ali.attachProfile(t, copyHandler, true)
					call("Page.navigate", map[string]any{"url": copyApp.URL + "/cloud-storage"})
					wait("independent native cold copy after active schedule", func() bool {
						return js(`location.origin===`+strconv.Quote(copyApp.URL)+`&&!!document.querySelector("#workspace")`) == true
					})
					if got := js(`(async()=>{await fetch("/api/auth/mode");const l=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});if(!l.ok)return l.status;const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp};const b="/api/cloud-storage/alipan-reference/";const c=await(await fetch(b+"status",{headers:h})).json();const s=await(await fetch(b+"pair-schedule/status",{headers:h})).json();return [c.connected,c.alipanWrite,s.state,s.active].join(":")})()`); got != "false:true:idle:false" {
						t.Fatal("independent owned gateway revived a grant or scheduled job", got)
					}
					snapshot, _ = readChildLocal().(map[string]any)
					if [4]int32{f.created.Load(), f.childCreated.Load(), f.put.Load(), f.childPut.Load()} != beforeWrites || ali.transfers.Load() != beforeBodies || ali.calls.Load() != stoppedCalls || snapshot["child-external.bin"] != childRemoteData || snapshot["替代文件.txt"] != nil {
						t.Fatal("drained or restored schedule mutated data or lost prior bytes", snapshot)
					}
					t.Log("Alipan active schedule: shutdown cancelled and joined a blocked roster read, locked admission, preserved existing bytes; independent cold copy had no revived grant or job and made zero provider calls")
				}
			}
		}

		if baiduCompare {
			got := js(`(async()=>{let me=await fetch("/api/account/me");if(!me.ok){await fetch("/api/auth/mode");await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});me=await fetch("/api/account/me");}const {session}=await me.json();return (await fetch("/api/cloud-storage/baidu/compare",{method:"POST",headers:{"X-Happy-Session":session.stamp,"Content-Type":"application/json"},body:JSON.stringify({folder:` + strconv.Quote(baiduCompareTarget) + `})})).status})()`)
			if got != float64(404) || calls.Load() != beforeLocales {
				t.Fatal("restarting comparison retained the old grant", got)
			}
			t.Log("Baidu comparison: disconnected and restarted, zero requests until separately reconnecting")
		}
		if googleUpload {
			if e := fresh.ConfigureRegionalGooglePickerUpload("owned.apps.googleusercontent.com", "owned-google-secret", "GoogleFolder", "1234567890", "synthetic-browser-key", googleJournal, transport); e != nil {
				t.Fatal(e)
			}
			result := js(`(async()=>{let me=await fetch("/api/account/me");if(!me.ok){await fetch("/api/auth/mode");await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});me=await fetch("/api/account/me");}const {session}=await me.json();return (await fetch("/api/cloud-storage/google/upload/check",{method:"POST",headers:{"X-Happy-Session":session.stamp,"Content-Type":"application/json"},body:JSON.stringify({name:"新文件.txt"})})).status})()`)
			if result != float64(404) || calls.Load() != beforeLocales || googleWrites.Load() != 1 {
				t.Fatal("Google write profile survived disconnect/restart", result)
			}
			t.Log("Google consent not revived after restart, no further vendor calls or writes")
		}
		if googleImport {
			if e := fresh.ConfigureRegionalGooglePicker("owned.apps.googleusercontent.com", "owned-google-secret", "", "1234567890", "synthetic-browser-key", transport); e != nil {
				t.Fatal(e)
			}
			reopened := js(`(async()=>{let r=await fetch("/api/account/me");if(!r.ok){await fetch("/api/auth/mode");const l=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});if(!l.ok)return l.status;r=await fetch("/api/account/me");}
              const me=await r.json();const headers={"X-Happy-Session":me.session.stamp,"Content-Type":"application/json"};const parent=` + strconv.Quote(googleTarget) + `;
              const items=(await(await fetch("/api/files/folders?parent="+parent,{headers})).json()).items;
              const f=items?.[0];if(items?.length!==1||f.name!=="google.txt")return "unexpected file";
              const bytes=await(await fetch("/api/files/folders/download",{method:"POST",headers,body:JSON.stringify({parent,fileId:f.id,revision:f.revision,sha256:f.sha256})})).text();
              const status=(await fetch("/api/cloud-storage/google/list",{headers})).status; return {bytes,status};})()`)
			want, _ := json.Marshal(map[string]any{"bytes": gBytes, "status": 409})
			actual, _ := json.Marshal(reopened)
			if string(want) != string(actual) || calls.Load() != beforeLocales {
				t.Fatalf("Google restart lost bytes/retained auth: %s", actual)
			}
			t.Log("Google local copy survived reopened gateway and fresh owner login; no vendor calls from expired Picker grant")
		}

		if baiduTimedPair {
			got := js(`(async()=>{await fetch("/api/auth/mode");const login=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});if(!login.ok)return login.status;const {session}=await(await fetch("/api/account/me")).json();const response=await fetch("/api/cloud-storage/baidu/pair-schedule/status",{headers:{"X-Happy-Session":session.stamp}});return response.ok?(await response.json()).state:response.status})()`)
			if got != "idle" || calls.Load() != beforeLocales {
				t.Fatal("cold start retained pair schedule", got)
			}
			local, _ := json.Marshal(js(ownedBaiduScheduleSnapshotJS(baiduPairTarget)))
			want, _ := json.Marshal(map[string]string{"baidu.txt": "kept local namesake", "z-inbound.txt": pairSecond, fillNewName: fillNewPayload, "附录.txt": bExtra, "later-remote.txt": pairLater})
			if string(local) != string(want) {
				t.Fatal("cold start lost pair files", string(local))
			}
			t.Log("Scheduled pair did not resume after disconnect or cold restart")

			if baiduPreset {
				click := func(label string) {
					t.Helper()
					expr := `[...document.querySelectorAll("#provider-baidu button")].find(b=>!b.hidden&&!b.disabled&&b.textContent===` + strconv.Quote(label) + `)`
					wait(label, func() bool { return js("!!("+expr+")") == true })
					js("(" + expr + ").click()")
				}
				call("Page.reload", map[string]any{})
				wait("paused preset after independent cold stage", func() bool {
					return js(`document.querySelector("[data-baidu-preset-paused]")?.textContent.includes("百度定时双向样本 ↔ /approved") && !document.querySelector("[data-baidu-preset-use]")`) == true
				})
				if calls.Load() != beforeLocales {
					t.Fatal("cold preset display called provider")
				}
				click("准备目录授权")
				var auth string
				wait("fresh Baidu directory consent link", func() bool {
					auth, _ = js(`document.querySelector("#provider-baidu a[target=_blank]")?.href`).(string)
					return strings.HasPrefix(auth, "https://pan.baidu.com/")
				})
				callback, e := url.Parse(auth)
				if e != nil || callback.Host != "pan.baidu.com" {
					t.Fatal("missing new directory approval", e)
				}
				call("Page.navigate", map[string]any{"url": strings.Replace(peer.URL, "127.0.0.1", "localhost", 1) + "/owned/baidu-dir?" + callback.RawQuery})
				wait("new synthetic approval", func() bool { return js(`!!document.querySelector("#approve")`) == true })
				js(`document.querySelector("#approve").click()`)
				wait("new approval locally received", func() bool { return js(`document.body.innerText.includes("Authorization was received")`) == true })
				call("Page.navigate", map[string]any{"url": replacement.URL + "/cloud-storage"})
				click("授权后完成连接")
				wait("fresh connected directory", func() bool {
					return js(`[...document.querySelectorAll("#provider-baidu button")].some(b=>b.textContent==="浏览目录")`) == true
				})
				probe := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":session.stamp};const r=await fetch("/api/cloud-storage/baidu/pair-preset",{headers:h});const j=await r.json();return [r.status,!!j.preset]})()`)
				check, _ := json.Marshal(probe)
				if string(check) != `[200,true]` {
					t.Fatal("connected gateway did not return the saved preset locally", string(check))
				}
				wait("preset ready to use after new consent", func() bool { return js(`!!document.querySelector("[data-baidu-preset-use]")`) == true })
				const zone = `#provider-baidu [data-schedule-direction=pair]`
				snapshotPairFolder := func(label, id string) map[string]any {
					t.Helper()
					var snapshot map[string]any
					// A local read may see an in-process catalog write lock.
					// Do not treat an HTTP status as an observed byte map.
					wait(label, func() bool {
						snapshot, _ = js(ownedBaiduScheduleSnapshotJS(id)).(map[string]any)
						return snapshot != nil
					})
					return snapshot
				}
				// Editing the saved local folder must never arm either direction
				// or silently bind the preset to a different Netdisk account.
				presetRead := func() string {
					t.Helper()
					got, _ := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json();const r=await fetch("/api/cloud-storage/baidu/pair-preset",{headers:{"X-Happy-Session":session.stamp}});const {preset}=await r.json();return preset?.id+":"+preset?.local.name+":"+preset?.remote})()`).(string)
					return got
				}
				savedBefore := presetRead()
				grantSnapshot := func() string {
					t.Helper()
					value, _ := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json();const st=await(await fetch("/api/cloud-storage/baidu/status",{headers:{"X-Happy-Session":session.stamp}})).json();return st.connected&&st.folder==="/approved"&&/^[A-Za-z0-9_-]{43}$/.test(st.baiduDirectoryGrant)?st.baiduDirectoryGrant:""})()`).(string)
					return value
				}
				grantBefore := grantSnapshot()
				if grantBefore == "" {
					t.Fatal("current directory grant not established")
				}
				editBefore := calls.Load()
				editWrites := baiduFillWrites.Load()
				editChoose := func(name string) {
					t.Helper()
					click("更改已保存配对的本地目录")
					click(name)
					wait("editing is separated from starting sync", func() bool {
						return js(`(()=>{const edit=document.querySelector(`+strconv.Quote(zone+" [data-schedule-target]")+`);return !!edit?.querySelector("[data-baidu-preset-apply-edit]")&&!edit.querySelector("[data-schedule-start]")})()`) == true
					})
				}
				editChoose("百度定时双向失败样本")
				if calls.Load() != editBefore || baiduFillWrites.Load() != editWrites {
					t.Fatal("looking at alternative local folders accessed Netdisk")
				}
				presetWrong.Store(true)
				click("保存本地目录更改（不启动）")
				wait("wrong same-path account cannot change the saved pair", func() bool {
					return js(`document.querySelector("[data-baidu-preset-edit-denied]")?.textContent.includes("核对网盘账号和原目录")`) == true
				})
				if presetRead() != savedBefore || calls.Load() != editBefore+1 || baiduFillWrites.Load() != editWrites {
					t.Fatal("editing a same-path preset under the wrong account was not a no-transfer refusal")
				}
				presetWrong.Store(false)
				click("保存本地目录更改（不启动）")
				wait("new local folder saved without arming", func() bool {
					return js(`(()=>{const panel=document.querySelector(`+strconv.Quote(zone)+`);return panel?.querySelector("[data-baidu-preset-paused]")?.textContent.includes("百度定时双向失败样本 ↔ /approved")&&panel?.querySelector("[data-schedule-receipt]")?.dataset.state==="idle"&&panel?.querySelector("[data-schedule-stop]")?.hidden===true})()`) == true
				})
				changedPair := presetRead()
				if changedPair == savedBefore || !strings.HasSuffix(changedPair, ":百度定时双向失败样本:/approved") || calls.Load() != editBefore+2 || baiduFillWrites.Load() != editWrites {
					t.Fatal("saved local folder edit changed remote scope or dispatched transfers", changedPair)
				}
				// Supply a valid current lease review so only the retired preset
				// and its previous local selection can cause the refusal.
				lease := sha256.Sum256([]byte(grantBefore))
				reviewed := fmt.Sprintf("%x", sha256.Sum256(append([]byte("happy:baidu:saved-pair-start:v1\x00"), lease[:]...)))
				oldStart := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json(),headers={"X-Happy-Session":session.stamp,"Content-Type":"application/json"};
					const url="/api/cloud-storage/baidu/pair-schedule", f=await(await fetch("/api/files/folders?parent="+` + strconv.Quote(baiduPairTarget) + `,{headers})).json();
					const localSource={parent:f.current.id,parentRevision:f.current.revision,version:f.version,generation:f.generation};
					const r=await fetch(url+"/start",{headers,method:"POST",body:JSON.stringify({presetId:` + strconv.Quote(strings.SplitN(savedBefore, ":", 2)[0]) + `,reviewedGrant:` + strconv.Quote(reviewed) + `,confirm:true,remoteFolder:"/approved",localSource})});
					const job=await(await fetch(url+"/status",{headers})).json(), failure=await r.json();return r.status+":"+job.state+":"+failure.code;
				})()`)
				if oldStart != "409:idle:baidu_preset_unavailable" || calls.Load() != editBefore+2 || baiduFillWrites.Load() != editWrites {
					t.Fatal("retired preset was not rejected locally", oldStart, calls.Load()-editBefore)
				}
				call("Page.reload", map[string]any{})
				wait("saved alternate local folder survives page reload without arming", func() bool {
					return js(`(()=>{const p=document.querySelector(`+strconv.Quote(zone)+`);return p?.querySelector("[data-baidu-preset-paused]")?.textContent.includes("百度定时双向失败样本 ↔ /approved")&&p?.querySelector("[data-schedule-receipt]")?.dataset.state==="idle"})()`) == true
				})
				const editedFolder = "百度新同步目录"
				oldLocal, _ := json.Marshal(snapshotPairFolder("exact original local folder is readable", baiduPairTarget))
				editedID, _ := js(ownedStageFilesJS(editedFolder, [][]string{
					{"baidu.txt", "new folder local namesake"}, {"z-inbound.txt", pairSecond},
					{fillNewName, fillNewPayload}, {"附录.txt", bExtra}, {"later-remote.txt", pairLater},
				})).(string)
				if !folderIDWire.MatchString(editedID) || editedID == baiduPairTarget || editedID == baiduPairUncertainTarget {
					t.Fatal("could not stage distinct new local folder")
				}
				editChoose(editedFolder)
				click("保存本地目录更改（不启动）")
				wait("new local folder deliberately saved but not running", func() bool {
					return js(`document.querySelector("[data-baidu-preset-paused]")?.textContent.includes("百度新同步目录 ↔ /approved")`) == true
				})
				if grantSnapshot() != grantBefore || calls.Load() != editBefore+3 || baiduFillWrites.Load() != editWrites {
					t.Fatal("editing the paused preset changed the grant or started transfers")
				}
				t.Log("Baidu saved-pair edit: actual browser saved a distinct new local folder; a wrong same-path account was refused and editing ran no transfers")
				added := js(`(async()=>{const parent=` + strconv.Quote(editedID) + `;const name=` + strconv.Quote(presetOutFile) + `;const data=` + strconv.Quote(presetOutBytes) + `;const {session}=await(await fetch("/api/account/me")).json();const headers={"X-Happy-Session":session.stamp};const f=await(await fetch("/api/files/folders?parent="+parent,{headers})).json();const token=btoa(JSON.stringify({parent,name,parentRevision:f.current.revision,version:f.version,generation:f.generation})).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");return (await fetch("/api/files/folders/upload",{method:"POST",headers:{...headers,"Content-Type":"application/octet-stream","X-Happy-Folder-Upload":token},body:data})).status})()`)
				if added != float64(201) {
					t.Fatal("could not save new local file in restored pair", added)
				}
				presetNew.Store(true)
				before := calls.Load()
				click("使用已保存配对")
				if calls.Load() != before {
					t.Fatal("showing the already saved pair reached provider")
				}
				wait("explicit start review names exactly the replacement folder and scope", func() bool {
					return js(`(()=>{const pick=document.querySelector(`+strconv.Quote(zone+" [data-schedule-target]")+`);return pick?.firstElementChild?.textContent==="百度新同步目录 ↔ /approved"&&!!pick.querySelector("[data-schedule-start]:enabled")})()`) == true
				})
				presetWrong.Store(true)
				click("启动定时双向补齐")
				wait("wrong Baidu account retires the old start confirmation", func() bool {
					return js(`(()=>{const p=document.querySelector(`+strconv.Quote(zone)+`);
						return p?.querySelector("[data-baidu-saved-start-notice]")?.textContent.includes("这次启动未获准。请刷新页面，重新核对账号和原目录后手动确认。")&&
							p.querySelector("[data-schedule-receipt]")?.dataset.state==="idle"&&p.querySelector("[data-schedule-stop]")?.hidden===true&&
							!p.querySelector("[data-schedule-start]")})()`) == true
				})
				if calls.Load() != before+1 || baiduFillWrites.Load() != 4 {
					t.Fatal("same path on wrong account dispatched mutation or listing")
				}
				presetWrong.Store(false)
				call("Page.reload", map[string]any{})
				wait("fresh saved pair review after denied start", func() bool {
					return js(`(()=>{const p=document.querySelector(`+strconv.Quote(zone)+`);
						return !!p?.querySelector("[data-baidu-preset-use]")&&!p.querySelector("[data-schedule-start], [data-baidu-saved-start-notice]")&&
							p.querySelector("[data-schedule-receipt]")?.dataset.state==="idle"})()`) == true
				})
				click("使用已保存配对")
				wait("review the exact edited folder again before retry", func() bool {
					return js(`(()=>{const pick=document.querySelector(`+strconv.Quote(zone+" [data-schedule-target]")+`);return pick?.firstElementChild?.textContent==="百度新同步目录 ↔ /approved"&&!!pick.querySelector("[data-schedule-start]:enabled")})()`) == true
				})
				if grantSnapshot() != grantBefore || calls.Load() != before+1 || baiduFillWrites.Load() != 4 {
					t.Fatal("refresh or review after a refused start changed grant or contacted provider")
				}
				click("启动定时双向补齐")
				wait("exactly one fresh upload and one fresh import", func() bool {
					return js(`(()=>{const r=document.querySelector(`+strconv.Quote(zone+" [data-schedule-receipt]")+`);return r?.dataset.state==="complete"&&+r.dataset.imported===1&&+r.dataset.uploaded===1})()`) == true
				})
				if js(`!!document.querySelector("#provider-baidu [data-baidu-saved-start-notice]")||[...document.querySelectorAll("#feedback, #provider-baidu [data-baidu-preset-denied]")].some(node=>node.textContent.includes("核对网盘账号和原目录"))`) != false {
					t.Fatal("a successful, exact saved-pair retry still shows the previous account denial")
				}
				wait("next cold pair round does not repeat mutations", func() bool {
					return js(`(()=>{const r=document.querySelector(`+strconv.Quote(zone+" [data-schedule-receipt]")+`);return r?.dataset.state==="complete"&&+r.dataset.rounds>=2&&+r.dataset.imported===0&&+r.dataset.uploaded===0})()`) == true
				})
				wait("active pair keeps saved configuration but hides paused controls", func() bool {
					return js(`(()=>{const p=document.querySelector(`+strconv.Quote(zone)+`);return !!p?.querySelector("[data-schedule-stop]:not([hidden])")&&!p.querySelector("[data-baidu-preset-paused], [data-baidu-preset-use], [data-baidu-preset-edit], [data-baidu-preset-forget]")})()`) == true
				})
				lockedBefore, ok := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":session.stamp};const base="/api/cloud-storage/baidu/pair-preset";const {preset}=await(await fetch(base,{headers:h})).json();if(!preset?.id)return false;const wrong=await fetch(base+"/forget",{method:"POST",headers:{...h,"Content-Type":"application/json"},body:JSON.stringify({id:preset.id})});const after=await(await fetch(base,{headers:h})).json();return wrong.status===409&&JSON.stringify(after.preset)===JSON.stringify(preset)})()`).(bool)
				if !ok || !lockedBefore {
					t.Fatal("the active saved pair accepted forget or changed its original local configuration")
				}
				stopEdited := func() {
					t.Helper()
					click("停止定时双向补齐")
					wait("edited pair is stopped", func() bool {
						return js(`(()=>{const p=document.querySelector(`+strconv.Quote(zone)+`);return p?.querySelector("[data-schedule-receipt]")?.dataset.state==="stopped"&&p?.querySelector("[data-schedule-stop]")?.hidden===true})()`) == true
					})
				}
				stopEdited()
				wait("stopped pair again allows explicit use and forget", func() bool {
					return js(`(()=>{const p=document.querySelector(`+strconv.Quote(zone)+`);return !!p?.querySelector("[data-baidu-preset-paused]")&&!!p.querySelector("[data-baidu-preset-use]")&&!!p.querySelector("[data-baidu-preset-forget]")})()`) == true
				})
				firstLocal, _ := json.Marshal(snapshotPairFolder("edited local folder read after stop", editedID))
				click("使用已保存配对")
				click("启动定时双向补齐")
				wait("explicit restart of edited exact pair does not repeat completed bytes", func() bool {
					return js(`(()=>{const r=document.querySelector(`+strconv.Quote(zone+" [data-schedule-receipt]")+`);return r?.dataset.state==="complete"&&+r.dataset.rounds>=1&&+r.dataset.imported===0&&+r.dataset.uploaded===0})()`) == true
				})
				if !baiduSyncRelay && os.Getenv("HAPPY_TEST_BAIDU_NATIVE_ACCOUNT_DRIFT") == "1" {
					beforeDriftLocal, _ := json.Marshal(snapshotPairFolder("edited local folder before native account drift", editedID))
					beforeDriftCalls, beforeDriftWrites := calls.Load(), baiduFillWrites.Load()
					presetWrong.Store(true)
					t.Cleanup(func() { presetWrong.Store(false) })
					wait("native saved pair stops on verified wrong account", func() bool {
						return js(`(()=>{const p=document.querySelector(`+strconv.Quote(zone)+`),r=p?.querySelector("[data-schedule-receipt]");return !!r&&r.dataset.state==="pair-account-changed"&&p.querySelector("[data-schedule-stop]")?.hidden===true&&r.textContent.includes("网盘账号与保存配对时不同")&&r.textContent.includes("连接原账号")&&r.textContent.includes("手动启动")&&!p.querySelector("[data-baidu-scheduled-check]")})()`) == true
					})
					afterDriftLocal, _ := json.Marshal(snapshotPairFolder("edited local folder after native account drift", editedID))
					if calls.Load() != beforeDriftCalls+1 || baiduFillWrites.Load() != beforeDriftWrites || string(afterDriftLocal) != string(beforeDriftLocal) {
						t.Fatal("wrong account did more than one identity lookup, or changed files")
					}
					oldGrant, retainedPreset := grantSnapshot(), presetRead()
					if oldGrant == "" || oldGrant != grantBefore || !strings.HasSuffix(retainedPreset, ":百度新同步目录:/approved") {
						t.Fatal("native reconnect fixture lost the exact original saved pair/grant")
					}
					beforeReconnect, beforeExchange := calls.Load(), directoryExchanges.Load()
					click("断开连接")
					wait("disconnect retains paused pair but removes grant and Start", func() bool {
						return grantSnapshot() == "" && presetRead() == retainedPreset && js(`(()=>{const p=document.querySelector(`+strconv.Quote(zone)+`);return !!p?.querySelector("[data-baidu-preset-paused]")&&!p.querySelector("[data-baidu-preset-use], [data-schedule-start], [data-baidu-scheduled-check]")})()`) == true
					})
					presetWrong.Store(false)
					click("准备目录授权")
					var again string
					wait("new owned original-account authorization link", func() bool {
						again, _ = js(`document.querySelector("#provider-baidu a[target=_blank]")?.href`).(string)
						return strings.HasPrefix(again, "https://pan.baidu.com/")
					})
					u, e := url.Parse(again)
					if e != nil || u.Host != "pan.baidu.com" || u.Path != "/union/oauth/authorize" {
						t.Fatal("bad fixture consent URL", e)
					}
					call("Page.navigate", map[string]any{"url": strings.Replace(peer.URL, "127.0.0.1", "localhost", 1) + "/owned/baidu-dir?" + u.RawQuery})
					wait("owned callback approval control", func() bool { return js(`!!document.querySelector("#approve")`) == true })
					js(`document.querySelector("#approve").click()`)
					wait("original-account callback reached local relay", func() bool { return js(`document.body.innerText.includes("Authorization was received")`) == true })
					if calls.Load() != beforeReconnect || directoryExchanges.Load() != beforeExchange {
						t.Fatal("callback exchanged credentials or contacted provider prior to explicit Finish")
					}
					call("Page.navigate", map[string]any{"url": replacement.URL + "/cloud-storage"})
					click("授权后完成连接")
					var newGrant string
					wait("replacement grant shows same paused pair and no live action", func() bool {
						newGrant = grantSnapshot()
						return newGrant != "" && newGrant != oldGrant && presetRead() == retainedPreset && js(`(()=>{const p=document.querySelector(`+strconv.Quote(zone)+`),r=p?.querySelector("[data-schedule-receipt]");return r?.dataset.state==="pair-account-changed"&&!!p.querySelector("[data-baidu-preset-use]")&&p.querySelector("[data-schedule-stop]")?.hidden===true&&!p.querySelector("[data-schedule-start], [data-baidu-scheduled-check]")})()`) == true
					})
					if calls.Load() != beforeReconnect+1 || directoryExchanges.Load() != beforeExchange+1 || baiduFillWrites.Load() != beforeDriftWrites {
						t.Fatal("reauthorization did more than one exchange before manual restart")
					}
					wait("old mismatch receipt is clearly historical after fresh grant", func() bool {
						return js(`document.querySelector(`+strconv.Quote(zone+" [data-schedule-receipt]")+`)?.textContent.includes("上次同步")`) == true
					})
					grantBefore = newGrant
					click("使用已保存配对")
					if calls.Load() != beforeReconnect+1 || baiduFillWrites.Load() != beforeDriftWrites {
						t.Fatal("reviewing saved pair triggered provider work before Start")
					}
					click("启动定时双向补齐")
					wait("explicit correct-account recovery is a first-round no-op", func() bool {
						return js(`(()=>{const p=document.querySelector(`+strconv.Quote(zone)+`),r=p?.querySelector("[data-schedule-receipt]");return r?.dataset.state==="complete"&&+r.dataset.rounds>=1&&+r.dataset.uploaded===0&&+r.dataset.imported===0&&p.querySelector("[data-schedule-stop]")?.hidden===false&&!r.textContent.includes("网盘账号与保存配对时不同")})()`) == true
					})
					if baiduFillWrites.Load() != beforeDriftWrites {
						t.Fatal("explicit correct-account recovery replayed a write")
					}
					t.Log("native Baidu stopped on wrong account without transfer; explicit correct-account start was a no-op")
				}
				stopEdited()
				newFolder := snapshotPairFolder("edited local folder read after second stop", editedID)
				endedLocal, _ := json.Marshal(newFolder)
				endedOld, _ := json.Marshal(snapshotPairFolder("exact original local folder is readable", baiduPairTarget))
				wantNew, _ := json.Marshal(map[string]string{
					"baidu.txt": "new folder local namesake", "z-inbound.txt": pairSecond,
					fillNewName: fillNewPayload, "附录.txt": bExtra, "later-remote.txt": pairLater,
					presetFile: presetBytes, presetOutFile: presetOutBytes,
				})
				stateMu.Lock()
				freshRemote, originalRemote, unknownRemote := presetOutStored, fillStored, fillLost
				stateMu.Unlock()
				if string(wantNew) != string(endedLocal) || string(firstLocal) != string(endedLocal) ||
					string(oldLocal) != string(endedOld) || grantSnapshot() != grantBefore ||
					freshRemote != presetOutBytes || originalRemote != fillNewPayload || unknownRemote != fillNewPayload || baiduFillWrites.Load() != 7 {
					t.Fatal("edited pair changed old folder, grant, namesake or repeated provider mutation", newFolder, baiduFillWrites.Load())
				}
				t.Log("Baidu edited-pair live browser: explicit start synced one new file each way only in the replacement local folder, original folder and current grant unchanged; second round and explicit stop/restart repeated no transfers")
				idleCalls := calls.Load()
				click("移除已保存配对")
				wait("saved pair removed", func() bool { return js(`!document.querySelector("[data-baidu-preset-paused]")`) == true })
				if calls.Load() != idleCalls {
					t.Fatal("forget caused provider I/O")
				}
				// The provider deliberately still omits the first uncertain name.
				// With a fresh grant and a separately cold-staged gateway, the
				// original journal must stop the same pair before any mutation.
				uncertainBefore := snapshotPairFolder("exact cold uncertain local folder is readable", baiduPairUncertainTarget)
				if uncertainBefore[fillUnknownName] != fillNewPayload || uncertainBefore["附录.txt"] != nil {
					t.Fatal("the cold fixture did not retain the original pending upload and missing import")
				}
				wait("cold pair folder picker", func() bool {
					return js(`document.querySelector(`+strconv.Quote(zone+" [data-schedule-choose]")+`)?.hidden===false`) == true
				})
				js(`document.querySelector(` + strconv.Quote(zone+" [data-schedule-choose]") + `).click()`)
				click("百度定时双向失败样本")
				wait("exact failed folder selected for fresh admission", func() bool {
					return js(`(()=>{const pick=document.querySelector(`+strconv.Quote(zone+" [data-schedule-target]")+`);return pick?.firstElementChild?.textContent==="百度定时双向失败样本 ↔ /approved"&&!!pick.querySelector("[data-baidu-schedule-review]:enabled")})()`) == true
				})
				readsBefore := calls.Load()
				js(`document.querySelector(` + strconv.Quote(zone+" [data-baidu-schedule-review]") + `).click()`)
				wait("account and directory reviewed", func() bool {
					return js(`!!document.querySelector(`+strconv.Quote(zone+" [data-schedule-start]:enabled")+`)`) == true
				})
				js(`document.querySelector(` + strconv.Quote(zone+" [data-schedule-start]") + `).click()`)
				wait("cold scheduled pair is fenced on the exact uncertain name", func() bool {
					return js(`(()=>{const panel=document.querySelector(`+strconv.Quote(zone)+`),r=panel?.querySelector("[data-schedule-receipt]"),rows=panel?.querySelector("[data-regional-timed-pair-rows]");
						const named=(direction,outcome,name)=>Array.from(rows?.querySelectorAll("li")||[]).some(row=>row.dataset.direction===direction&&row.dataset.outcome===outcome&&row.textContent.startsWith(name+" · "));
						return r?.dataset.state==="check-remote"&&+r.dataset.rounds===1&&+r.dataset.uploaded===0&&+r.dataset.imported===0&&panel?.querySelector("[data-schedule-stop]")?.hidden===true&&named("upload","unknown",`+strconv.Quote(fillUnknownName)+`)&&named("import","not-started","附录.txt")})()`) == true
				})
				if js(`document.querySelector("#feedback")?.textContent.includes("核对网盘账号和原目录")`) != false {
					t.Fatal("the new recovery status was contradicted by a retired saved-pair denial")
				}
				beforeJSON, _ := json.Marshal(uncertainBefore)
				afterJSON, _ := json.Marshal(snapshotPairFolder("uncertain folder is readable", baiduPairUncertainTarget))
				if calls.Load() <= readsBefore || baiduFillWrites.Load() != 7 || string(beforeJSON) != string(afterJSON) {
					t.Fatal("cold pair skipped the fresh roster or replayed/changed an uncertain transfer", baiduFillWrites.Load())
				}
				t.Log("Baidu cold scheduled uncertainty: explicit fresh grant and start re-read the owned roster; exact original journal fenced the same absent name before all provider writes or local imports")
				action := zone + " [data-baidu-scheduled-check]"
				wait("same-name read-only action directly on fenced scheduled pair", func() bool {
					return js(`!!document.querySelector(`+strconv.Quote(action)+`)`) == true
				})
				beforeCheck := calls.Load()
				beforeRevisionWrites := baiduFillWrites.Load()
				wrongRevision := js(`(async()=>{
					const {session}=await(await fetch("/api/account/me")).json();
					const headers={"X-Happy-Session":session.stamp,"Content-Type":"application/json"};
					const base="/api/cloud-storage/baidu/";
					const status=await fetch(base+"pair-schedule/status",{headers});
					const check=await status.json(), authority=await(await fetch(base+"status",{headers})).json();
					const rev=check.checkUploadReceiptRevision, grant=authority.baiduDirectoryGrant;
					if(!status.ok||check.active||check.state!=="check-remote"||
					   check.checkUploadName!==` + strconv.Quote(fillUnknownName) + `||
					   typeof rev!=="string"||!/^[a-f0-9]{48}$/.test(rev)||
					   typeof grant!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(grant))return false;
					window.ownedBaiduExpectedReceipt=rev;
					const revision=(rev[0]==="0"?"1":"0")+rev.slice(1);
					const r=await fetch(base+"verify-pair-receipt",{method:"POST",headers,body:JSON.stringify({
						name:` + strconv.Quote(fillUnknownName) + `,sha256:` + strconv.Quote(fmt.Sprintf("%x", sha256.Sum256([]byte(fillNewPayload)))) + `,
						size:` + strconv.Itoa(len(fillNewPayload)) + `,grant,receiptRevision:revision
					})});
					return r.status===412;
				})()`)
				if wrongRevision != true || calls.Load() != beforeCheck || baiduFillWrites.Load() != beforeRevisionWrites {
					t.Fatal("an unrelated receipt revision was not refused before any owned provider request")
				}
				js(`(()=>{const fetchOriginal=window.fetch.bind(window);window.scheduledVerify=[];window.fetch=(url,init)=>{
					if(url==="/api/cloud-storage/baidu/verify-pair-receipt"){const b=JSON.parse(init.body);window.scheduledVerify.push({
						fields:Object.keys(b).sort().join(","),name:b.name,sha256:b.sha256,size:b.size,scoped:/^[A-Za-z0-9_-]{43}$/.test(b.grant),receiptRevisionExact:b.receiptRevision===window.ownedBaiduExpectedReceipt});
					}
					return fetchOriginal(url,init)
				};})()`)
				js(`document.querySelector(` + strconv.Quote(action) + `).click()`)
				pickCheckFile := func(name, content string) {
					t.Helper()
					js(`(()=>{const input=document.querySelector("[data-baidu-scheduled-verifier] input[type=file]"),d=new DataTransfer();d.items.add(new File([` + strconv.Quote(content) + `],` + strconv.Quote(name) + `));input.files=d.files;input.dispatchEvent(new Event("change",{bubbles:true}));document.querySelector("[data-baidu-scheduled-verifier] [data-baidu-verify-file-run]").click()})()`)
				}
				pickCheckFile("unrelated.txt", fillNewPayload)
				wait("wrong filename is refused before reading Netdisk", func() bool {
					return js(`!!document.querySelector("[data-baidu-scheduled-verifier] [data-baidu-manual-recovery-mismatch]")`) == true
				})
				if calls.Load() != beforeCheck {
					t.Fatal("opening the verifier or rejecting a different name caused provider I/O")
				}
				pickCheckFile(fillUnknownName, strings.Repeat("X", len(fillNewPayload)))
				wait("wrong bytes under the exact name are refused before reading Netdisk", func() bool {
					return js(`window.scheduledVerify.length===1&&!!document.querySelector("[data-baidu-scheduled-verifier] [data-baidu-manual-recovery-mismatch]")`) == true
				})
				if calls.Load() != beforeCheck {
					t.Fatal("different bytes under the original name caused provider I/O")
				}
				pickCheckFile(fillUnknownName, fillNewPayload)
				wait("fresh read-only authorized roster reports original name not visible", func() bool {
					return js(`document.querySelector("[data-baidu-scheduled-verifier] [data-baidu-verify-file-result]")?.dataset.baiduVerifyFileResult==="not-visible"`) == true
				})
				if calls.Load() < beforeCheck+2 || baiduFillWrites.Load() != 7 {
					t.Fatal("explicit comparison did not read the two rosters or performed a write")
				}
				if js(`(()=>{const rows=window.scheduledVerify;return rows.length===2&&rows[0].sha256!==rows[1].sha256&&rows.every(r=>r.fields==="grant,name,receiptRevision,sha256,size"&&r.scoped&&r.receiptRevisionExact&&r.name===`+strconv.Quote(fillUnknownName)+`&&r.size===`+strconv.Itoa(len(fillNewPayload))+`&&/^[0-9a-f]{64}$/.test(r.sha256))})()`) != true {
					t.Fatal("comparison did not send exactly the two selected digests, lacked exact grant or included file contents")
				}
				finalJSON, _ := json.Marshal(snapshotPairFolder("uncertain folder is readable", baiduPairUncertainTarget))
				if string(beforeJSON) != string(finalJSON) {
					t.Fatal("read-only comparison changed local folder")
				}
				t.Log("Baidu exact scheduled receipt directly launches an explicit same-name read-only comparison; wrong names never reach provider and no writes are replayed")
				originalGrant := grantSnapshot()
				if originalGrant == "" {
					t.Fatal("missing original pair grant")
				}
				click("断开连接")
				click("准备目录授权")
				var samePathApproval string
				wait("explicit same-path replacement approval", func() bool {
					samePathApproval, _ = js(`document.querySelector("#provider-baidu a[target=_blank]")?.href`).(string)
					return strings.HasPrefix(samePathApproval, "https://pan.baidu.com/")
				})
				newConsent, e := url.Parse(samePathApproval)
				if e != nil || newConsent.Host != "pan.baidu.com" {
					t.Fatal("expected owned replacement consent")
				}
				call("Page.navigate", map[string]any{"url": strings.Replace(peer.URL, "127.0.0.1", "localhost", 1) + "/owned/baidu-dir?" + newConsent.RawQuery})
				wait("replacement consent button", func() bool { return js(`!!document.querySelector("#approve")`) == true })
				js(`document.querySelector("#approve").click()`)
				wait("replacement approval received", func() bool { return js(`document.body.innerText.includes("Authorization was received")`) == true })
				call("Page.navigate", map[string]any{"url": replacement.URL + "/cloud-storage"})
				click("授权后完成连接")
				wait("new grant and old terminal receipt rendered together", func() bool {
					g := grantSnapshot()
					return g != "" && g != originalGrant &&
						js(`document.querySelector(`+strconv.Quote(zone+" [data-schedule-receipt]")+`)?.dataset.state==="check-remote"`) == true
				})
				noProvider := calls.Load()
				receipt := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json();const headers={"X-Happy-Session":session.stamp};
					for(let i=0;i<2;i++){
						const r=await fetch("/api/cloud-storage/baidu/pair-schedule/status",{headers});const st=await r.json();
						if(!r.ok||st.active||st.presetLocked||st.state!=="check-remote"||st.checkUploadName||st.checkUploadReceiptRevision||
							!st.pairRows?.some(row=>row.state==="unknown"&&row.direction==="upload"&&row.name===` + strconv.Quote(fillUnknownName) + `))return false;
					}
					return !document.querySelector(` + strconv.Quote(action) + `);
				})()`)
				stillLocal, _ := json.Marshal(snapshotPairFolder("uncertain folder is readable", baiduPairUncertainTarget))
				if receipt != true || calls.Load() != noProvider || baiduFillWrites.Load() != 7 || string(beforeJSON) != string(stillLocal) {
					t.Fatal("replacement grant inherited old pair action, lost history, or caused a transfer")
				}
				t.Log("Baidu terminal pair keeps history without inheriting a comparison action across a same-path grant replacement")
				const changedFolder = "百度同名但内容不同"
				changedBytes := strings.Repeat("X", len(fillNewPayload))
				if changedBytes == fillNewPayload {
					t.Fatal("bad changed-file fixture")
				}
				changedID, _ := js(ownedStageFilesJS(changedFolder, [][]string{{fillUnknownName, changedBytes}})).(string)
				if !folderIDWire.MatchString(changedID) {
					t.Fatal("could not stage a different same-name file")
				}
				changedBefore, _ := json.Marshal(snapshotPairFolder("changed-name local fixture is readable", changedID))
				providersBefore := calls.Load()
				dispatched := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json(),headers={"X-Happy-Session":session.stamp,"Content-Type":"application/json"};
					const parent=` + strconv.Quote(changedID) + `;
					const listing=await fetch("/api/files/folders?parent="+parent,{headers}),f=await listing.json(),localObservation=listing.headers.get("X-Happy-Folder-Observation");
					const localSource={parent,parentRevision:f.current.revision,version:f.version,generation:f.generation};
					const status=await(await fetch("/api/cloud-storage/baidu/status",{headers})).json();
					const reviewedGrant=await (` + baiduDirectReviewJS + `)(status.baiduDirectoryGrant,"pair");
					const request={confirm:true,remoteFolder:"/approved",localSource,reviewedGrant};
					const review=await fetch("/api/cloud-storage/baidu/pair-schedule/review",{headers,method:"POST",body:JSON.stringify({...request,localObservation})});
					if(!review.ok)return "review"+review.status;
					const {accountReview}=await review.json();
					const r=await fetch("/api/cloud-storage/baidu/pair-schedule/start",{headers,method:"POST",body:JSON.stringify({...request,accountReview})});
					return r.status;
				})()`)
				if dispatched != float64(200) {
					t.Fatal("the approved changed local roster did not reach the safety fence", dispatched)
				}
				var stoppedPair any
				wait("changed-byte pair reaches local durable reservation stop", func() bool {
					stoppedPair = js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json();
						return await(await fetch("/api/cloud-storage/baidu/pair-schedule/status",{headers:{"X-Happy-Session":session.stamp}})).json();
					})()`)
					st, _ := stoppedPair.(map[string]any)
					return st["active"] == false && st["rounds"] == float64(1) &&
						st["state"] == "pair-local-record-unverified" &&
						st["uploaded"] == float64(0) && st["imported"] == float64(0)
				})
				changedAfter, _ := json.Marshal(snapshotPairFolder("changed-name local fixture is readable", changedID))
				checked, _ := json.Marshal(stoppedPair)
				if !strings.Contains(string(checked), `"state":"pair-local-record-unverified"`) ||
					strings.Contains(string(checked), `"checkUploadName"`) || strings.Contains(string(checked), `"checkUploadReceiptRevision"`) ||
					!strings.Contains(string(checked), `"direction":"upload","name":`+strconv.Quote(fillUnknownName)+`,"state":"not-started"`) ||
					string(changedBefore) != string(changedAfter) || baiduFillWrites.Load() != 7 || calls.Load() <= providersBefore {
					t.Fatal("different same-name bytes acquired an uncertain-write action or changed transferred data")
				}
				t.Log("Baidu changed same-name bytes are stopped as not-started before replay or imports; old reservation is not reinterpreted")
				click("断开连接")
				t.Log("Baidu preset exact Chromium: independent cold archive kept paused pair; wrong account same path refused; correct fresh approval and confirmation moved one fresh exact file in each direction; namesake unchanged, next round made no mutations, old attempts not replayed, forgetting generated no provider calls")
			}
		}
		if baiduPair && !baiduTimedPair {
			got := js(`(async()=>{await fetch("/api/auth/mode");const login=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});if(!login.ok)return login.status;const {session}=await(await fetch("/api/account/me")).json();const r=await fetch("/api/cloud-storage/baidu/status",{headers:{"X-Happy-Session":session.stamp}});return (await r.json()).connected})()`)
			local, _ := json.Marshal(js(ownedBaiduScheduleSnapshotJS(baiduPairTarget)))
			want, _ := json.Marshal(map[string]string{"baidu.txt": "kept local namesake", "z-inbound.txt": pairSecond, fillNewName: fillNewPayload, "附录.txt": bExtra})
			if got != false || string(local) != string(want) || calls.Load() != beforeLocales {
				t.Fatal("pair restart revived grant or lost bytes", got, string(local))
			}
			t.Log("Baidu pair: restarted gateway read all local bytes and made zero vendor calls")
		}
		if baiduFill && !baiduPair && !baiduDeviceBatch {
			if baiduTimedUpload {
				idle := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":session.stamp};const r=await fetch("/api/cloud-storage/baidu/upload-schedule/status",{headers:h});return r.ok?(await r.json()).state:r.status})()`)
				if idle != "idle" || calls.Load() != beforeLocales {
					t.Fatal("restart retained outbound schedule", idle)
				}
			}
			id := strconv.Quote(baiduFillUnknownTarget)
			check := js(`(async()=>{await fetch("/api/auth/mode");let me=await fetch("/api/account/me");if(!me.ok){const l=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});if(!l.ok)return l.status;me=await fetch("/api/account/me")}const {session}=await me.json();const h={"X-Happy-Session":session.stamp,"Content-Type":"application/json"};const r=await fetch("/api/cloud-storage/baidu/fill/preview",{method:"POST",headers:h,body:JSON.stringify({folder:` + id + `})});return r.status})()`)
			// The writer is still configured, but its authorization is gone.
			// Only a disabled writer (not this fixture) reports unavailable.
			if check != float64(409) || calls.Load() != beforeLocales {
				t.Fatal("Baidu cold start used stale grant", check)
			}
			begin := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json();const r=await fetch("/api/cloud-storage/baidu/begin",{method:"POST",headers:{"X-Happy-Session":session.stamp,"Content-Type":"application/json"},body:"{}"});return r.ok?(await r.json()).url:r.status})()`)
			auth, ok := begin.(string)
			if !ok {
				t.Fatalf("fresh Baidu authorization not initiated: %v", begin)
			}
			u, e := url.Parse(auth)
			if e != nil || u.Host != "pan.baidu.com" {
				t.Fatal("wrong Baidu authorization in restarted workspace")
			}
			call("Page.navigate", map[string]any{"url": strings.Replace(peer.URL, "127.0.0.1", "localhost", 1) + "/owned/baidu-dir?" + u.RawQuery})
			wait("fresh directory consent", func() bool { return js(`!!document.querySelector("#approve")`) == true })
			js(`document.querySelector("#approve")?.click()`)
			wait("fresh loopback receipt", func() bool { return js(`document.body?.innerText.includes("Authorization was received")`) == true })
			call("Page.navigate", map[string]any{"url": replacement.URL + "/cloud-storage"})
			wait("new management connection", func() bool {
				return js(`location.origin===`+strconv.Quote(replacement.URL)+` && !!document.querySelector("#provider-baidu")`) == true
			})
			if baiduTimedUpload {
				out := js(`(async()=>{
					const {session}=await(await fetch("/api/account/me")).json();
					const h={"X-Happy-Session":session.stamp,"Content-Type":"application/json"};
					const send=(a,b)=>fetch("/api/cloud-storage/baidu/"+a,{method:"POST",headers:h,body:JSON.stringify(b)});
					const pending=await(await fetch("/api/cloud-storage/baidu/status",{headers:h})).json();
					if(!pending.ready||!pending.baiduDirectoryReview)return "missing fresh review";
					const a=await send("directory/finish",{review:pending.baiduDirectoryReview});
					if(!a.ok)return "finish"+a.status;
					const reviewedGrant=await (` + baiduDirectReviewJS + `)((await a.json()).baiduDirectoryGrant,"upload");
					const listing=await fetch("/api/files/folders?parent="+` + id + `,{headers:h}),f=await listing.json(),localObservation=listing.headers.get("X-Happy-Folder-Observation");
					const localSource={parent:f.current.id,parentRevision:f.current.revision,version:f.version,generation:f.generation};
					const request={confirm:false,remoteFolder:"/approved",localSource,reviewedGrant};
					const refusal=await send("upload-schedule/start",request);
					if(refusal.status!==400)return "confirm"+refusal.status;
					const review=await send("upload-schedule/review",{...request,confirm:true,localObservation});
					if(!review.ok)return "review"+review.status;
					const {accountReview}=await review.json();
					return (await send("upload-schedule/start",{...request,confirm:true,accountReview})).status;
				})()`)
				if out != float64(200) {
					t.Fatal("fresh approved scheduled write could not verify fence", out)
				}
				wait("fresh grant blocked durable precreate record", func() bool {
					return js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json();const r=await fetch("/api/cloud-storage/baidu/upload-schedule/status",{headers:{"X-Happy-Session":session.stamp}});return (await r.json()).state})()`) == "check-prior"
				})
				if baiduFillWrites.Load() != wantAfterUnknown {
					t.Fatal("restart replayed timed upload")
				}
				t.Log("Baidu scheduled upload: restart idle; new approval and explicit restart cannot replay old unknown write")
			} else {
				freshResult := js(`(async()=>{const {session}=await(await fetch("/api/account/me")).json();const h={"X-Happy-Session":session.stamp,"Content-Type":"application/json"};const send=(a,b)=>fetch("/api/cloud-storage/baidu/"+a,{method:"POST",headers:h,body:JSON.stringify(b)});const status=await fetch("/api/cloud-storage/baidu/status",{headers:{"X-Happy-Session":session.stamp}});if(!status.ok)return "status"+status.status;const {baiduDirectoryReview:review}=await status.json();if(!review)return "missing-confirmation";const a=await send("directory/finish",{review});if(!a.ok)return "finish"+a.status;const p=await send("fill/preview",{folder:` + id + `});if(!p.ok)return "preview"+p.status;const d=await p.json();const r=await send("fill/commit",{folder:` + id + `,review:d.review,confirm:true});if(!r.ok)return "commit"+r.status;return (await r.json()).rows.map(x=>x.result).sort().join(",")})()`)
				if freshResult != "not-attempted,reserved" || baiduFillWrites.Load() != wantAfterUnknown {
					t.Fatal("restart repeated or failed to fence unknown write", freshResult)
				}
				t.Log("Baidu one-way fill: restart did not retain grant, and a new approved directory connection cannot replay the original uncertain write")
			}
			if baiduLifecycle {
				if earlyWrite != "" {
					t.Logf("Baidu precreate %s: committed bytes at precreate, no part/create, and no repeat after new grant", earlyWrite)
				}
				wantExchanges := int32(4)
				if timedUploadGrantLoss {
					wantExchanges++ // the explicitly approved same-path replacement
				}
				if directoryExchanges.Load() != wantExchanges || scheduleContent.Load() != 1 {
					t.Fatal("Baidu lifecycle exchanged an unexpected grant", directoryExchanges.Load(), wantExchanges)
				}
				t.Log("Baidu accountless end-to-end: one owned profile and actual browser verified import, approved write, disconnection, restart, and fresh authorization without replay")
			}
		}
	}

	wantCallbacks := int32(3)
	if fillEnabled {
		wantCallbacks = 4
	}
	if baiduDirectory {
		wantCallbacks--
	}
	if ref115Enabled {
		wantCallbacks += 2
	}
	if ref115Write {
		wantCallbacks++
	}
	if official115 && !official115Fixture.deviceMode {
		wantCallbacks++
	}
	if officialAlipan && !officialAlipanFixture.managedQR {
		wantCallbacks++
	}
	if crossSiteCallbacks.Load() != wantCallbacks {
		t.Fatalf("cross-site callbacks: got %d want %d", crossSiteCallbacks.Load(), wantCallbacks)
	}
	t.Logf("owned Chromium wrote all three exact files; total provider API calls: %d; zero after each disconnection", calls.Load())
}

const ownedGooglePickerScript = `"use strict";
window.gapi={load:(name, options)=>{if(name==="picker")options.callback();else options.onerror()}};
class View {
 setIncludeFolders(value){this.include=value;return this}
 setSelectFolderEnabled(value){this.folders=value;return this}
 setParent(value){this.parent=value;return this}
}
class Builder {
 addView(value){this.view=value;return this}
 setAppId(v){this.app=v;return this}
 setDeveloperKey(v){this.key=v;return this}
 setOrigin(v){this.origin=v;return this}
 setOAuthToken(v){this.token=v;return this}
 setMaxItems(v){this.max=v;return this}
 enableFeature(v){this.feature=v;return this}
 setCallback(v){this.cb=v;return this}
 build(){return this}
 setVisible(value){
  if(!value||this.token!=="only-google-token"||this.app!=="1234567890"||this.key!=="synthetic-browser-key"||this.origin!==location.origin||this.view.include!==this.view.folders)throw Error();
  const folder=this.view.folders;
  if(folder ? this.max!==1 : this.max!==8||this.view.parent!=="GoogleFolder"||this.feature!=="multi") throw Error();
  for(const d of document.querySelectorAll(".fixture-choice")) d.remove();
  const btn=(sid, id)=>{
   const b=document.createElement("button");
   b.id=sid;b.className="fixture-choice";b.textContent=id;
   b.onclick=()=>{for(const x of document.querySelectorAll(".fixture-choice"))x.disabled=true;this.cb({action:"picked",documents:[{id}]})};
   document.body.append(b);
  };
  btn("pickInside",folder?"GoogleFolder":"GoogleFile");
  if(!folder) btn("pickOutside","NeighborFile");
 }
}
window.google={picker:{ViewId:{DOCS:"docs"},DocsView:View,PickerBuilder:Builder,Feature:{MULTISELECT_ENABLED:"multi"},Action:{PICKED:"picked",CANCEL:"cancel"},Response:{ACTION:"action",DOCUMENTS:"documents"},Document:{ID:"id"}}};
`

func ownedStageFilesJS(folder string, rows [][]string) string {
	raw, err := json.Marshal(rows)
	if err != nil {
		panic(err)
	}
	return `(async()=>{
 const {sessionStamp}=await (await fetch("/api/state")).json();
 const headers={"X-Happy-Session":sessionStamp};
 const root=await(await fetch("/api/files/folders?parent=root",{headers})).json();
 if(!root.current)return "local-root-unavailable";
 const made=await fetch("/api/files/folders/create",{method:"POST",headers:{...headers,"Content-Type":"application/json"},body:JSON.stringify({parent:"root",name:` + strconv.Quote(folder) + `,parentRevision:root.current.revision,version:root.version,generation:root.generation})});
 if(!made.ok)return "folder-create-"+made.status;
 const parent=(await made.json()).id;
 for(const [name,data] of ` + string(raw) + `){
  const listing=await(await fetch("/api/files/folders?parent="+parent,{headers})).json();
  const meta=JSON.stringify({parent,name,parentRevision:listing.current.revision,version:listing.version,generation:listing.generation});
  const arg=btoa(Array.from(new TextEncoder().encode(meta), v=>String.fromCharCode(v)).join("")).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
  const result=await fetch("/api/files/folders/upload",{method:"POST",headers:{...headers,"Content-Type":"application/octet-stream","X-Happy-Folder-Upload":arg},body:new TextEncoder().encode(data)});
  if(result.status!==201)return "file-stage-"+result.status;
  await result.json();
 }
 return parent;
})()`
}

func regionalEnrolledFiles(t *testing.T) (*Server, string) {
	t.Helper()
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	dir = filepath.Join(dir, "local")
	if e = os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "state.json")
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned Dropbox Web fixture","license":"CC0","entries":["owned blocked password"]}`))
	if e != nil {
		t.Fatal(e)
	}
	const pass = "synthetic enrolled server fixture"
	local, e := core.OpenLocalIdentity(path, policy)
	if e != nil {
		t.Fatal(e)
	}
	i, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "fixture-owner", DisplayName: "Dropbox browser fixture"}, pass)
	if e != nil {
		local.Close()
		t.Fatal(e)
	}
	if _, e = local.Execute(i.ID, true); e != nil {
		local.Close()
		t.Fatal(e)
	}
	local.Close()
	input := filepath.Join(dir, "private-owner.json")
	if e = os.WriteFile(input, []byte(`{"username":"fixture-owner","password":"synthetic enrolled server fixture"}`), 0600); e != nil {
		t.Fatal(e)
	}
	local, e = core.OpenLocalIdentity(path, nil)
	if e != nil {
		t.Fatal(e)
	}
	e = local.EnrollOwnedFolders(t.Context(), input, func(core.LocalFolderEnrollmentPlan) bool { return true })
	local.Close()
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(input); e != nil {
		t.Fatal(e)
	}
	g, e := core.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	return New(g, "owned-fixture-token", "127.0.0.1:16666", nil), path
}

func verifyRegionalBrowserZIP(t *testing.T, pathname string, expected map[string]string) {
	t.Helper()
	z, err := zip.OpenReader(pathname)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	entries := map[string][]byte{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		r.Close()
		if err != nil || filepath.Base(f.Name) != f.Name {
			t.Fatal("invalid ZIP member", f.Name, err)
		}
		entries[f.Name] = data
	}
	var manifest struct {
		Schema string
		Files  []struct {
			Path, OriginalName, SHA256 string
			Bytes                      int64
		}
	}
	if len(entries) != len(expected)+1 || json.Unmarshal(entries["manifest.json"], &manifest) != nil ||
		manifest.Schema != "happy-cloud-export-v1" || len(manifest.Files) != len(expected) {
		t.Fatal("unexpected archive metadata")
	}
	seen := map[string]bool{}
	for _, f := range manifest.Files {
		data, ok := entries[f.Path]
		want, wanted := expected[f.OriginalName]
		if seen[f.OriginalName] || !ok || !wanted || string(data) != want || f.SHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) || f.Bytes != int64(len(want)) {
			t.Fatalf("wrong provider bytes or manifest: %+v", f)
		}
		seen[f.OriginalName] = true
	}
}

func ownedBaiduScheduleSnapshotJS(parent string) string {
	return `(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp,"Content-Type":"application/json"};const parent=` + strconv.Quote(parent) + `;const dir=await(await fetch("/api/files/folders?parent="+parent,{headers:h})).json();const out={};for(const f of dir.items){const r=await fetch("/api/files/folders/download",{method:"POST",headers:h,body:JSON.stringify({parent,fileId:f.id,revision:f.revision,sha256:f.sha256})});if(!r.ok)return r.status;out[f.name]=await r.text();}return out})()`
}
