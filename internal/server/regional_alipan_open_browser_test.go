package server

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

const alipanOpenAPIHost = "openapi.alipan.com"
const alipanOpenBodyHost = "files-alipan.example"
const alipanOpenFile = "alipan-open.txt"
const alipanOpenBody = "owned alipan personal exact bytes"
const alipanOpenFolder = "owned-folder"
const alipanOpenDrive = "owned-drive"
const alipanOpenAccount = "owned-account"

type alipanOpenTransport struct {
	dst       string
	transport http.RoundTripper
}

func (a alipanOpenTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != alipanOpenAPIHost && r.URL.Host != alipanOpenBodyHost {
		return nil, fmt.Errorf("not an owned Alipan origin")
	}
	out := r.Clone(r.Context())
	out.Host = r.URL.Host
	out.URL.Host = a.dst
	return a.transport.RoundTrip(out)
}

type alipanReadBarrier struct{ started, resume chan struct{} }

type ownedAlipanOpen struct {
	bodyBarrier                                                                        atomic.Pointer[alipanReadBarrier]
	reviewed                                                                           string
	links                                                                              atomic.Int32
	rosterMode, rosterReads                                                            atomic.Int32
	replaced                                                                           atomic.Bool
	calls, bytes, exchanges                                                            atomic.Int32
	wrongAccount, wrongScope, badPage, badBody, badOrigin, missingHash, movedAfterBody atomic.Bool
	mu                                                                                 sync.Mutex
	challenges                                                                         map[string]string
	callback                                                                           string
	managedQR                                                                          bool
	qrStarts, qrState                                                                  atomic.Int32
	qrSID, qrChallenge                                                                 string
}

func (f *ownedAlipanOpen) consent(t *testing.T, r *http.Request, w http.ResponseWriter) {
	q := r.URL.Query()
	if q.Get("redirect_uri") != f.callback || q.Get("scope") != "user:base,file:all:read" || q.Get("client_id") != "owned-alipan" ||
		q.Get("response_type") != "code" || len(q.Get("state")) != 43 || len(q.Get("code_challenge")) != 43 || q.Get("code_challenge_method") != "S256" || len(q) != 7 {
		t.Error("bad Alipan consent wire")
		w.WriteHeader(400)
		return
	}
	code := "owned-" + q.Get("state")[:12]
	f.mu.Lock()
	f.challenges[code] = q.Get("code_challenge")
	f.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	params := url.Values{"state": {q.Get("state")}, "code": {code}}
	fmt.Fprintf(w, `<!doctype html><a id="owned-alipan-open-approve" href="%s">Approve isolated personal drive</a>`, html.EscapeString(f.callback+"?"+params.Encode()))
}
func configureOwnedAlipanOpen(t *testing.T, s *Server) *ownedAlipanOpen {
	t.Helper()
	f := &ownedAlipanOpen{challenges: map[string]string{}, managedQR: os.Getenv("HAPPY_TEST_ALIPAN_MANAGED_QR") == "1", callback: s.origin + "/api/cloud-storage/alipan-open/oauth/callback"}
	hash := fmt.Sprintf("%x", sha1.Sum([]byte(alipanOpenBody)))
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		response := func(v any) { w.Header().Set("Content-Type", "application/json"); _ = json.NewEncoder(w).Encode(v) }
		fail := func() { t.Errorf("unexpected owned Alipan request %s %s", r.Method, r.URL.Path); w.WriteHeader(400) }
		if r.Header.Get("Cookie") != "" {
			fail()
			return
		}
		if r.Host == alipanOpenBodyHost {
			if r.Method != "GET" || r.URL.Path != "/exact" || r.URL.Query().Get("signature") != "owned" || r.Header.Get("Authorization") != "" || r.Header.Get("Referer") != "" || r.Header.Get("Accept-Encoding") != "identity" {
				fail()
				return
			}
			f.bytes.Add(1)
			body := alipanOpenBody
			if f.badBody.Load() {
				body = "!" + body[1:]
			}
			if f.movedAfterBody.Load() {
				f.badPage.Store(true)
			}
			if barrier := f.bodyBarrier.Swap(nil); barrier != nil {
				w.Header().Set("Content-Length", fmt.Sprint(len(body)))
				io.WriteString(w, body[:1])
				if err := http.NewResponseController(w).Flush(); err != nil {
					t.Error(err)
					return
				}
				close(barrier.started)
				<-barrier.resume
				io.WriteString(w, body[1:])
				return
			}
			io.WriteString(w, body)
			return
		}
		if r.Host != alipanOpenAPIHost {
			fail()
			return
		}
		var in map[string]any
		if r.ContentLength > 0 && json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&in) != nil {
			fail()
			return
		}
		if f.managedQR && r.URL.Path == "/oauth/authorize/qrcode" {
			challenge, _ := in["code_challenge"].(string)
			decoded, err := base64.RawURLEncoding.DecodeString(challenge)
			scopes, _ := in["scopes"].([]any)
			if r.Method != "POST" || len(in) != 4 || in["client_id"] != "owned-alipan" ||
				in["code_challenge_method"] != "S256" || err != nil || len(decoded) != 32 ||
				len(scopes) != 2 || scopes[0] != "user:base" || scopes[1] != "file:all:read" || r.Header.Get("Authorization") != "" {
				fail()
				return
			}
			f.mu.Lock()
			f.qrSID, f.qrChallenge = fmt.Sprintf("owned-qr-%d", f.qrStarts.Add(1)), challenge
			sid := f.qrSID
			f.mu.Unlock()
			response(map[string]any{"sid": sid, "qrCodeUrl": "https://www.alipan.com/o/qr?sid=" + sid})
			return
		}
		if f.managedQR {
			f.mu.Lock()
			sid, challenge := f.qrSID, f.qrChallenge
			f.mu.Unlock()
			if sid != "" && r.URL.Path == "/oauth/qrcode/"+sid+"/status" {
				if r.Method != "GET" || r.Header.Get("Authorization") != "" || r.URL.RawQuery != "" {
					fail()
					return
				}
				status, code := "WaitLogin", ""
				switch f.qrState.Load() {
				case 1:
					status = "ScanSuccess"
				case 2:
					status, code = "LoginSuccess", "owned-code-"+sid
					f.mu.Lock()
					f.challenges[code] = challenge
					f.mu.Unlock()
				}
				info := map[string]string{"status": status}
				if code != "" {
					info["authCode"] = code
				}
				response(info)
				return
			}
		}
		if r.URL.Path == "/oauth/access_token" {
			code, _ := in["code"].(string)
			verifier, _ := in["code_verifier"].(string)
			sum := sha256.Sum256([]byte(verifier))
			f.mu.Lock()
			challenge := f.challenges[code]
			delete(f.challenges, code)
			f.mu.Unlock()
			credentialOK := len(in) == 5 && in["client_secret"] == "owned-alipan-secret"
			if f.managedQR {
				_, secret := in["client_secret"]
				credentialOK = len(in) == 4 && !secret
			}
			if r.Method != "POST" || !credentialOK || in["client_id"] != "owned-alipan" || in["grant_type"] != "authorization_code" ||
				r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || challenge == "" || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
				fail()
				return
			}
			f.exchanges.Add(1)
			response(map[string]any{"token_type": "Bearer", "access_token": "owned-alipan-token", "expires_in": 7200, "refresh_token": "must-not-retain"})
			return
		}
		if r.Header.Get("Authorization") != "Bearer owned-alipan-token" {
			fail()
			return
		}
		account := alipanOpenAccount
		if f.wrongAccount.Load() {
			account = "other-account"
		}
		file := func() map[string]any {
			parent := alipanOpenFolder
			if f.badPage.Load() {
				parent = "other-folder"
			}
			h := hash
			if f.replaced.Load() {
				h = fmt.Sprintf("%x", sha1.Sum([]byte("same size timestamp and ID")))
			}
			if f.missingHash.Load() {
				h = ""
			}
			return map[string]any{"drive_id": alipanOpenDrive, "file_id": "owned-file", "parent_file_id": parent, "type": "file", "name": alipanOpenFile, "size": len(alipanOpenBody), "content_hash": h, "updated_at": "2026-12-06T00:00:00.000Z"}
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/oauth/users/scopes":
			scopes := []map[string]string{{"scope": "user:base"}, {"scope": "file:all:read"}}
			if f.wrongScope.Load() {
				scopes = append(scopes, map[string]string{"scope": "file:all:write"})
			}
			response(map[string]any{"id": account, "scopes": scopes})
		case r.Method == "POST" && r.URL.Path == "/adrive/v1.0/user/getDriveInfo":
			response(map[string]any{"user_id": account, "default_drive_id": alipanOpenDrive})
		case r.Method == "POST" && r.URL.Path == "/adrive/v1.0/openFile/list":
			if in["drive_id"] != alipanOpenDrive || in["parent_file_id"] != alipanOpenFolder {
				fail()
				return
			}
			child := map[string]any{"drive_id": alipanOpenDrive, "file_id": "owned-child", "parent_file_id": alipanOpenFolder, "type": "folder", "name": "second-page-anchor"}
			mode := f.rosterMode.Load()
			switch in["marker"] {
			case nil:
				if mode != 0 && f.rosterReads.Add(1)%2 == 0 {
					row := file()
					if mode == 2 {
						row["updated_at"] = "2026-12-07T00:00:00.000Z"
					}
					response(map[string]any{"items": []any{row}, "next_marker": "owned-reversed"})
					return
				}
				response(map[string]any{"items": []any{child}, "next_marker": "owned-next"})
			case "owned-next":
				response(map[string]any{"items": []any{file()}, "next_marker": ""})
			case "owned-reversed":
				if mode == 4 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if mode == 3 {
					child = file()
				}
				response(map[string]any{"items": []any{child}, "next_marker": ""})
			default:
				fail()
			}
		case r.Method == "POST" && r.URL.Path == "/adrive/v1.0/openFile/get":
			if in["drive_id"] != alipanOpenDrive {
				fail()
				return
			}
			switch in["file_id"] {
			case alipanOpenFolder:
				response(map[string]any{"drive_id": alipanOpenDrive, "file_id": alipanOpenFolder, "parent_file_id": "root", "type": "folder", "name": "approved"})
			case "owned-file":
				response(file())
			default:
				fail()
			}
		case r.Method == "POST" && r.URL.Path == "/adrive/v1.0/openFile/getDownloadUrl":
			f.links.Add(1)
			if in["drive_id"] != alipanOpenDrive || in["file_id"] != "owned-file" || in["expire_sec"] != float64(120) {
				fail()
				return
			}
			host := alipanOpenBodyHost
			if f.badOrigin.Load() {
				host = "foreign.invalid"
			}
			response(map[string]any{"url": "https://" + host + "/exact?signature=owned", "expiration": time.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339Nano), "method": "GET"})
		default:
			fail()
		}
	}))
	t.Cleanup(peer.Close)
	dst, _ := url.Parse(peer.URL)
	transport := alipanOpenTransport{dst.Host, peer.Client().Transport}
	if f.managedQR {
		s.officialAlipanSettings.audited = transport
		return f
	}
	if err := s.ConfigureRegionalOfficialAlipan("owned-alipan", "owned-alipan-secret", alipanOpenAccount, alipanOpenDrive, alipanOpenFolder, "https://"+alipanOpenBodyHost, transport); err != nil {
		t.Fatal(err)
	}
	return f
}

func runOwnedAlipanOpen(t *testing.T, f *ownedAlipanOpen, dir string, js func(string) any, wait func(string, func() bool)) {
	t.Helper()
	click := func(label string) {
		q := fmt.Sprintf(`[...document.querySelectorAll("#provider-alipan-open button")].find(x=>x.textContent===%q)`, label)
		wait(label, func() bool { return js(`!!(`+q+`)`) == true })
		js(`(` + q + `).click()`)
	}
	if f.managedQR {
		click("配置阿里云盘扫码接入")
		const settings = "#provider-alipan-open [data-official-alipan-setup-"
		read := func(field string) string { return fmt.Sprintf("document.querySelector(%q)", settings+field+"]") }
		wait("standard Happy owner settings fields", func() bool { return js("!!"+read("app")) == true })
		for name, value := range map[string]string{"app": "owned-alipan", "account": alipanOpenAccount, "drive": alipanOpenDrive, "folder": alipanOpenFolder, "origin": "https://" + alipanOpenBodyHost} {
			js(fmt.Sprintf("%s.value=%q", read(name), value))
		}
		click("核对阿里云盘设置")
		click("保存阿里云盘扫码设置")
		wait("QR action ready without calling provider", func() bool {
			return js(`!!document.querySelector('#provider-alipan-open [data-action="alipan-open-device-start"]')`) == true
		})
		if f.calls.Load() != 0 {
			t.Fatal("profile setup contacted Alipan")
		}
	}
	approve := func() {
		if f.managedQR {
			click("扫码授权阿里云盘")
			wait("rendered local Alipan QR", func() bool {
				return js(`(()=>{const q=document.querySelector("#provider-alipan-open img");return !!q&&q.complete&&q.naturalWidth>=240&&q.src.startsWith("data:image/png;base64,")&&location.pathname==="/cloud-storage"})()`) == true
			})
			js(`document.querySelector('#provider-alipan-open [data-action="alipan-open-device-cancel"]').click()`)
			wait("Alipan cancels only the current QR", func() bool {
				return js(`!!document.querySelector('#provider-alipan-open [data-action="alipan-open-device-start"]')`) == true
			})
			if f.exchanges.Load() != 0 {
				t.Fatal("cancel exchanged an Alipan token")
			}
			f.qrState.Store(1)
			click("扫码授权阿里云盘")
			wait("Alipan awaits provider confirmation", func() bool {
				return js(`document.querySelector('#provider-alipan-open [data-action="alipan-open-device-status"]')?.innerText.includes("确认")===true`) == true
			})
			if f.exchanges.Load() != 0 {
				t.Fatal("scanned but unconfirmed code exchanged")
			}
			f.qrState.Store(2)
			return
		}
		click("前往官方授权")
		wait("owned Alipan authorization page", func() bool { return js(`!!document.querySelector("#owned-alipan-open-approve")`) == true })
		js(`document.querySelector("#owned-alipan-open-approve").click()`)
	}
	approve()
	click("浏览目录")
	wait("two complete Alipan pages", func() bool {
		return js(`(()=>{const p=document.querySelector("#provider-alipan-open");return p.innerText.includes("alipan-open.txt")&&p.innerText.includes("second-page-anchor")})()`) == true
	})
	if f.exchanges.Load() != 1 {
		t.Fatal("Alipan authorization code exchanged more than once")
	}
	route := func(name, body string) any {
		return js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const args=` + body + `;const headers={"X-Happy-Session":sessionStamp};if(args)headers["Content-Type"]="application/json";return (await fetch("/api/cloud-storage/alipan-open/` + name + `",args?{method:"POST",headers,body:JSON.stringify(args)}:{headers})).status})()`)
	}
	selected, ok := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const {entries}=await(await fetch("/api/cloud-storage/alipan-open/list",{headers:{"X-Happy-Session":sessionStamp}})).json();return JSON.stringify(entries.find(row=>row.id==="owned-file"))})()`).(string)
	if !ok || selected == "" {
		t.Fatal("missing reviewed Alipan file")
	}
	f.reviewed = selected
	beforeCalls := f.calls.Load()
	if got := route("download", `{id:"owned-file"}`); got != float64(400) || f.calls.Load() != beforeCalls {
		t.Fatal("ID-only read accepted", got)
	}
	f.replaced.Store(true)
	if got := route("download", selected); got != float64(409) || f.links.Load() != 0 || f.bytes.Load() != 0 {
		t.Fatal("changed Alipan file reached link lookup", got)
	}
	f.replaced.Store(false)
	for _, flag := range []*atomic.Bool{&f.wrongAccount, &f.wrongScope, &f.badPage, &f.badOrigin, &f.missingHash, &f.badBody, &f.movedAfterBody} {
		flag.Store(true)
		start := f.bytes.Load()
		if got := route("download", selected); got != float64(409) {
			t.Fatal("invalid Alipan bytes escaped", got)
		}
		want := int32(0)
		if flag == &f.badBody || flag == &f.movedAfterBody {
			want = 1
		}
		if f.bytes.Load() != start+want {
			t.Fatal("Alipan contacted an unauthorized or unverified bytes source")
		}
		flag.Store(false)
		f.badPage.Store(false)
	}
	if got := route("download", `({...(`+selected+`),id:"foreign-file"})`); got != float64(409) {
		t.Fatal("out-of-scope file accepted", got)
	}
	js(`document.querySelector('[data-action="alipan-open-download"]').click()`)
	wait("real browser reads exact bytes", func() bool {
		b, e := os.ReadFile(filepath.Join(dir, alipanOpenFile))
		return e == nil && string(b) == alipanOpenBody
	})
	for attempt := 0; attempt < 2; attempt++ {
		before := f.bytes.Load()
		js(`document.querySelector('[data-action="alipan-open-import-choose"]').click()`)
		click("确认存入此文件夹")
		if attempt == 0 {
			wait("exact local Alipan import", func() bool {
				m, _ := js(ownedBaiduScheduleSnapshotJS("root")).(map[string]any)
				return m[alipanOpenFile] == alipanOpenBody
			})
		} else {
			time.Sleep(350 * time.Millisecond)
			if f.bytes.Load() != before {
				t.Fatal("same-name import contacted provider")
			}
		}
	}
	// The real panel can start only after a fresh local folder selection.
	scope := `#provider-alipan-open [data-schedule-direction="inbound"]`
	destination, ok := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();
		const headers={"X-Happy-Session":sessionStamp,"Content-Type":"application/json"};
		const root=await(await fetch("/api/files/folders?parent=root",{headers})).json();
		const res=await fetch("/api/files/folders/create",{method:"POST",headers,body:JSON.stringify({
			parent:"root",parentRevision:root.current.revision,version:root.version,generation:root.generation,name:"owned timed Alipan"})});
		return res.status===201?(await res.json()).id:"";})()`).(string)
	if !ok || !folderIDWire.MatchString(destination) {
		t.Fatal("schedule destination", destination)
	}
	choose := fmt.Sprintf(`document.querySelector(%q)`, scope+" [data-schedule-choose]")
	wait("official Alipan timed import choice", func() bool { return js(`!!(`+choose+`)&&!(`+choose+`).hidden`) == true })
	beforeSchedule := f.bytes.Load()
	js(`(` + choose + `).click()`)
	click("owned timed Alipan")
	click("确认启动定时导入")
	receipt := fmt.Sprintf(`document.querySelector(%q)`, scope+" [data-schedule-receipt]")
	wait("explicit official Alipan timed import receipt", func() bool {
		return js(`(()=>{const r=`+receipt+`;return r?.dataset.state==="complete"&&r.dataset.totalCopied==="1"})()`) == true
	})
	fresh, _ := js(ownedBaiduScheduleSnapshotJS(destination)).(map[string]any)
	if fresh[alipanOpenFile] != alipanOpenBody || f.bytes.Load() != beforeSchedule+1 {
		t.Fatal("browser timed import did not publish the exact approved file once", fresh)
	}
	click("停止定时导入")
	wait("reviewed official Alipan stop", func() bool { return js(`(`+receipt+`)?.dataset.state==="stopped"`) == true })
	for _, r := range []string{"write/preview", "pair/preview", "upload-schedule/status"} {
		if code := route(r, `{}`); code != float64(404) {
			t.Fatal("out-of-scope mutation route", r, code)
		}
	}
	click("断开连接")
	start := f.calls.Load()
	if got := route("download", selected); got != float64(409) || f.calls.Load() != start {
		t.Fatal("disconnected Alipan contacted provider", got)
	}
	t.Log("official Alipan UI via actual Chromium and owned HTTPS: account/scope/pagination, exact download, explicit timed and manual import, duplicate denied, no provider requests after disconnect")
}

// Both management and file transfer use owned TLS peers. No external account.
func TestOfficialAlipanPinnedDownloadHTTPS(t *testing.T) {
	const base = "/api/cloud-storage/alipan-open/"
	const pinned = "download-pinned"
	s, c, _ := deviceHTTPSFixture(t, false)
	f := configureOwnedAlipanOpen(t, s)
	if c.call(t, "/api/auth/mode", nil).status != 200 || c.call(t, "/api/login", map[string]string{"username": "fixture-owner", "password": "synthetic enrolled server fixture"}).status != 200 {
		t.Fatal("owner login")
	}
	c.refresh(t)
	call := func(action string, in any, status int) []byte {
		t.Helper()
		w := c.call(t, base+action, in)
		if w.tls == 0 || w.status != status {
			t.Fatalf("%s: want HTTPS %d, got %d", action, status, w.status)
		}
		return w.body
	}
	review := func(revision string) cloudstorage.AlipanImportReview {
		return cloudstorage.AlipanImportReview{Folder: alipanOpenFolder, Revision: revision}
	}
	var previous string
	connect := func() (string, cloudstorage.Entry) {
		t.Helper()
		var start cloudstorage.BrowserStart
		if json.Unmarshal(call("begin", struct{}{}, 200), &start) != nil || start.Folder != alipanOpenFolder {
			t.Fatal("challenge")
		}
		u, err := url.Parse(start.URL)
		if err != nil || u.Host != alipanOpenAPIHost || len(u.Query().Get("state")) != 43 {
			t.Fatal("consent")
		}
		state := u.Query().Get("state")
		if previous != "" {
			call("disconnect", struct{}{}, 412)
			call("disconnect", review(previous), 412)
			var pending cloudstorage.BrowserStatus
			if json.Unmarshal(call("status", nil, 200), &pending) != nil || !pending.Awaiting || pending.Connected {
				t.Fatal("stale disconnect canceled pending approval")
			}
		}
		f.consent(t, httptest.NewRequest(http.MethodGet, start.URL, nil), httptest.NewRecorder())
		call("complete", map[string]string{"state": state, "code": "owned-" + state[:12]}, 200)
		var st cloudstorage.BrowserStatus
		if json.Unmarshal(call("status", nil, 200), &st) != nil || !st.Connected || st.Folder != alipanOpenFolder || len(st.OfficialAlipanReadRevision) != 64 {
			t.Fatal("grant")
		}
		var cat cloudstorage.Catalog
		if json.Unmarshal(call("list", nil, 200), &cat) != nil {
			t.Fatal("catalog")
		}
		for _, row := range cat.Entries {
			if row.ID == "owned-file" && row.Name == alipanOpenFile && row.Version != "" {
				return st.OfficialAlipanReadRevision, row
			}
		}
		t.Fatal("missing reviewed binary")
		return "", cloudstorage.Entry{}
	}
	old, row := connect()
	previous = old
	call("disconnect", review(old), 200)
	fresh, same := connect()
	priorCalls := f.calls.Load()
	call("disconnect", review(old), 412)
	call("disconnect", cloudstorage.AlipanImportReview{Folder: "other", Revision: fresh}, 412)
	call("disconnect", map[string]string{"folder": alipanOpenFolder, "revision": fresh, "extra": "unexpected"}, 400)

	stale := c.call(t, base+"disconnect", struct{}{})
	var snapshot cloudstorage.BrowserStatus
	if json.Unmarshal(call("status", nil, 200), &snapshot) != nil || stale.status != 412 || !snapshot.Connected || snapshot.OfficialAlipanReadRevision != fresh {
		t.Fatal("stale disconnect", stale.status, "replacement connected", snapshot.Connected, "replacement intact", snapshot.OfficialAlipanReadRevision == fresh)
	}
	if f.calls.Load() != priorCalls {
		t.Fatal("rejected disconnect reached provider")
	}
	if old == fresh || row != same {
		t.Fatal("expected identical listing with different authorization")
	}

	// Each complete read is valid, but a different row may lead its first page.
	f.rosterMode.Store(1)
	t.Run("list-pins-original-authorization", func(t *testing.T) {
		list := func(folders, revisions []string, want int) []byte {
			t.Helper()
			req, err := http.NewRequest(http.MethodGet, c.origin+base+"list", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Happy-Session", c.stamp)
			for _, value := range folders {
				req.Header.Add("X-Happy-Alipan-Folder", value)
			}
			for _, value := range revisions {
				req.Header.Add("X-Happy-Alipan-Read-Revision", value)
			}
			resp, err := c.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
			if err != nil || resp.TLS == nil || resp.StatusCode != want || resp.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("list returned %v with %v; want HTTPS %d no-store", resp.StatusCode, err, want)
			}
			return data
		}
		before := f.calls.Load()
		list([]string{alipanOpenFolder}, nil, http.StatusBadRequest)
		list(nil, []string{fresh}, http.StatusBadRequest)
		list([]string{alipanOpenFolder, alipanOpenFolder}, []string{fresh}, http.StatusBadRequest)
		list([]string{alipanOpenFolder}, []string{fresh, fresh}, http.StatusBadRequest)
		denied := list([]string{alipanOpenFolder}, []string{old}, http.StatusConflict)
		var failure map[string]any
		if json.Unmarshal(denied, &failure) != nil || len(failure) != 1 || failure["code"] != "cloud_storage_operation_refused" {
			t.Fatal("stale authorization leaked a roster")
		}
		list([]string{"other-folder"}, []string{fresh}, http.StatusConflict)
		if f.calls.Load() != before {
			t.Fatal("refused list contacted the replacement authorization")
		}
		var cat cloudstorage.Catalog
		if json.Unmarshal(list([]string{alipanOpenFolder}, []string{fresh}, http.StatusOK), &cat) != nil ||
			cat.Coverage != cloudstorage.AuthorizedSubset || len(cat.Entries) != 2 || cat.Entries[0] != row || cat.Entries[1].ID != "owned-child" || f.rosterReads.Load() != 2 || f.calls.Load() <= before {
			t.Fatal("current approved roster did not return both pages in the second scan's order")
		}
	})
	wire := func(revision string) map[string]any {
		return map[string]any{"folder": alipanOpenFolder, "readRevision": revision, "selected": row}
	}
	request := func(revision string) *http.Request {
		t.Helper()
		body, err := json.Marshal(wire(revision))
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest("POST", c.origin+base+pinned, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", c.origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("X-Happy-Session", c.stamp)
		return req
	}
	check := func(req *http.Request, want int) bool {
		resp, err := c.client.Do(req)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if err != nil || resp.TLS == nil || resp.StatusCode != want {
			return false
		}
		h := resp.Header
		if want == 200 {
			return string(data) == alipanOpenBody && h.Get("X-Happy-Alipan-ID") == row.ID && h.Get("X-Happy-Alipan-Version") == row.Version && h.Get("X-Happy-Alipan-Name") == url.PathEscape(row.Name) && h.Get("Content-Disposition") != "" && h.Get("X-Happy-SHA256") == fmt.Sprintf("%x", sha256.Sum256(data))
		}
		var problem map[string]string
		return json.Unmarshal(data, &problem) == nil && len(problem) == 1 && problem["code"] == "cloud_storage_operation_refused" && h.Get("Content-Disposition") == "" && h.Get("X-Happy-Alipan-ID") == "" && h.Get("X-Happy-Alipan-Name") == "" && h.Get("X-Happy-Alipan-Version") == "" && h.Get("X-Happy-SHA256") == ""
	}
	before := f.calls.Load()
	call(pinned, row, 400)
	call("download", wire(fresh), 400)
	call("download-reviewed", row, 404)
	wrong := wire(fresh)
	wrong["folder"] = "other"
	call(pinned, wrong, 409)
	if !check(request(old), 409) || !check(request(""), 409) || f.calls.Load() != before {
		t.Fatal("stale authorization reached provider or returned an attachment")
	}
	if !check(request(fresh), 200) || string(call("download", row, 200)) != alipanOpenBody || f.bytes.Load() != 2 {
		t.Fatal("fresh or legacy body")
	}
	links, reads := f.links.Load(), f.bytes.Load()
	for i, name := range []string{"changed-version", "duplicate-id", "second-page-failed"} {
		t.Run(name, func(t *testing.T) {
			f.rosterMode.Store(int32(i + 2))
			if !check(request(fresh), 409) || f.links.Load() != links || f.bytes.Load() != reads {
				t.Fatal("unverified roster reached signed link or byte host")
			}
		})
	}
	f.rosterMode.Store(1)
	barrier := &alipanReadBarrier{make(chan struct{}), make(chan struct{})}
	defer close(barrier.resume)
	f.bodyBarrier.Store(barrier)
	req := request(fresh)
	done := make(chan bool, 1)
	go func() { done <- check(req, 409) }()
	select {
	case <-barrier.started:
	case <-done:
		t.Fatal("transfer ended before owned first byte")
	case <-time.After(5 * time.Second):
		t.Fatal("missing provider byte")
	}
	call("disconnect", review(fresh), 200)
	select {
	case ok := <-done:
		if !ok || f.bytes.Load() != 3 {
			t.Fatal("revoked transfer escaped or retried")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("disconnect did not cancel transfer")
	}
}
