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
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

const test115OfficialFolder = "9007199254740993"
const test115OfficialFile = "one-115.txt"
const test115OfficialBody = "owned official-contract 115 exact bytes"
const test115OfficialBytesOrigin = "https://files115.example"
const test115ScheduledFile = "next-115.txt"
const test115ScheduledBody = "new file on later 115 round"

type official115FixtureTransport struct {
	dst       string
	transport http.RoundTripper
}

func (t official115FixtureTransport) RoundTrip(in *http.Request) (*http.Response, error) {
	switch in.URL.Host {
	case "passportapi.115.com", "qrcodeapi.115.com", "proapi.115.com", "files115.example":
	default:
		return nil, fmt.Errorf("unapproved owned origin")
	}
	r := in.Clone(in.Context())
	r.Host = in.URL.Host
	r.URL.Host = t.dst
	return t.transport.RoundTrip(r)
}

type official115BodyBarrier struct{ started, resume chan struct{} }
type official115OwnedFixture struct {
	bodyBarrier                               atomic.Pointer[official115BodyBarrier]
	calls, exchanges, bytes                   atomic.Int32
	deviceMode                                bool
	managedSetup                              bool
	deviceStarts, devicePolls                 atomic.Int32
	deviceState                               atomic.Int32
	deviceDropToken                           atomic.Bool
	deviceMu                                  sync.Mutex
	deviceChallenge, deviceUID                string
	deviceRequests                            []string
	denyPage, badLink, badBody, moveAfterBody atomic.Bool
	callback                                  string
	unauthorized                              atomic.Int32
	scheduleNew                               atomic.Bool
	scheduledTarget                           string
}

func (f *official115OwnedFixture) consent(t *testing.T, r *http.Request, w http.ResponseWriter) {
	q := r.URL.Query()
	if q.Get("client_id") != "owned115" || q.Get("response_type") != "code" || q.Get("redirect_uri") != f.callback || len(q.Get("state")) != 43 || len(q) != 4 {
		t.Error("invalid official 115 authorization wire")
		http.Error(w, "invalid", 400)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	params := url.Values{"state": {q.Get("state")}, "code": {"owned-code"}}
	fmt.Fprintf(w, `<!doctype html><a id="owned115-approve" href="%s">Approve isolated 115 directory profile</a>`, html.EscapeString(f.callback+"?"+params.Encode()))
}
func configureOwnedOfficial115(t *testing.T, s *Server) *official115OwnedFixture {
	t.Helper()
	f := &official115OwnedFixture{deviceMode: os.Getenv("HAPPY_TEST_115_OFFICIAL_DEVICE") == "1", managedSetup: os.Getenv("HAPPY_TEST_115_MANAGED_SETUP") == "1", callback: s.origin + "/api/cloud-storage/115-open/oauth/callback"}
	digest := fmt.Sprintf("%x", sha1.Sum([]byte(test115OfficialBody)))
	newerDigest := fmt.Sprintf("%x", sha1.Sum([]byte(test115ScheduledBody)))
	encode := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		if f.deviceMode {
			f.deviceMu.Lock()
			f.deviceRequests = append(f.deviceRequests, r.Method+" "+r.URL.Path)
			f.deviceMu.Unlock()
		}
		if r.Header.Get("Accept-Encoding") != "identity" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected byte request headers")
			w.WriteHeader(400)
			return
		}
		if f.deviceMode && r.Host == "passportapi.115.com" && r.Method == "POST" && r.URL.Path == "/open/authDeviceCode" {
			r.ParseForm()
			challenge, err := base64.RawURLEncoding.DecodeString(r.Form.Get("code_challenge"))
			if err != nil || len(challenge) != 32 || r.Form.Get("client_id") != "owned115" || r.Form.Get("code_challenge_method") != "sha256" || len(r.Form) != 3 || r.Header.Get("Authorization") != "" {
				t.Error("invalid official 115 device request")
				w.WriteHeader(400)
				return
			}
			f.deviceMu.Lock()
			f.deviceUID = "owned-device-" + strconv.Itoa(int(f.deviceStarts.Add(1)))
			f.deviceChallenge = r.Form.Get("code_challenge")
			uid := f.deviceUID
			f.deviceMu.Unlock()
			encode(w, map[string]any{"state": 1, "code": 0, "data": map[string]any{"uid": uid, "qrcode": "https://owned.invalid/never-navigate/" + uid, "time": 1234, "sign": "owned-sign"}})
			return
		}
		if f.deviceMode && r.Host == "qrcodeapi.115.com" && r.Method == "GET" && r.URL.Path == "/get/status/" {
			q := r.URL.Query()
			f.deviceMu.Lock()
			uid := f.deviceUID
			f.deviceMu.Unlock()
			if len(q) != 3 || q.Get("uid") != uid || q.Get("time") != "1234" || q.Get("sign") != "owned-sign" || r.Header.Get("Authorization") != "" {
				t.Error("invalid official 115 device poll")
				w.WriteHeader(400)
				return
			}
			f.devicePolls.Add(1)
			switch v := f.deviceState.Load(); v {
			case -1:
				encode(w, map[string]any{"state": 0, "code": 9, "data": nil})
			case 0:
				encode(w, map[string]any{"state": 1, "code": 0, "data": nil})
			default:
				encode(w, map[string]any{"state": 1, "code": 0, "data": map[string]int32{"status": v}})
			}
			return
		}
		if f.deviceMode && r.Host == "passportapi.115.com" && r.Method == "POST" && r.URL.Path == "/open/deviceCodeToToken" {
			r.ParseForm()
			sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			f.deviceMu.Lock()
			uid, challenge := f.deviceUID, f.deviceChallenge
			f.deviceMu.Unlock()
			if len(r.Form) != 2 || r.Form.Get("uid") != uid || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge || f.deviceState.Load() != 2 || r.Header.Get("Authorization") != "" {
				t.Error("invalid 115 PKCE token exchange")
				w.WriteHeader(400)
				return
			}
			f.exchanges.Add(1)
			if f.deviceDropToken.Load() {
				if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
					c.Close()
					return
				}
				w.WriteHeader(503)
				return
			}
			io.WriteString(w, `{"state":1,"code":0,"data":{"access_token":"owned-115-token","refresh_token":"unused","expires_in":7200}}`)
			return
		}
		if r.Host == "passportapi.115.com" && r.Method == "POST" && r.URL.Path == "/open/authCodeToToken" {
			r.ParseForm()
			if r.Form.Get("client_id") != "owned115" || r.Form.Get("client_secret") != "owned-secret" || r.Form.Get("grant_type") != "authorization_code" ||
				r.Form.Get("code") != "owned-code" || r.Form.Get("redirect_uri") != f.callback || r.Header.Get("Authorization") != "" {
				t.Error("invalid official token exchange")
				w.WriteHeader(400)
				return
			}
			f.exchanges.Add(1)
			io.WriteString(w, `{"state":1,"code":0,"data":{"access_token":"owned-115-token","refresh_token":"unused","expires_in":7200}}`)
			return
		}
		if r.Host == "files115.example" && r.Method == "GET" && (r.URL.Path == "/owned-body" || r.URL.Path == "/scheduled-body") && r.URL.Query().Get("signature") == "synthetic" {
			if r.Header.Get("Authorization") != "" || r.Header.Get("Referer") != "" {
				t.Error("credential leaked to separate byte origin")
				w.WriteHeader(400)
				return
			}
			f.bytes.Add(1)
			if f.unauthorized.Load() == 4 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if barrier := f.bodyBarrier.Swap(nil); barrier != nil {
				io.WriteString(w, test115OfficialBody[:1])
				if err := http.NewResponseController(w).Flush(); err != nil {
					t.Error(err)
					return
				}
				close(barrier.started)
				<-barrier.resume
				io.WriteString(w, test115OfficialBody[1:])
				return
			}
			if r.URL.Path == "/scheduled-body" {
				io.WriteString(w, test115ScheduledBody)
				return
			}
			if f.moveAfterBody.Load() {
				f.denyPage.Store(true)
			}
			if f.badBody.Load() {
				io.WriteString(w, "!"+test115OfficialBody[1:])
				return
			}
			io.WriteString(w, test115OfficialBody)
			return
		}
		if r.Host != "proapi.115.com" || r.Header.Get("Authorization") != "Bearer owned-115-token" {
			t.Error("invalid metadata origin or credentials")
			w.WriteHeader(400)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/open/ufile/files":
			if phase := f.unauthorized.Load(); phase == 1 || phase == 3 && f.bytes.Load() > 0 {
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			q := r.URL.Query()
			if q.Get("cid") != test115OfficialFolder || q.Get("cur") != "1" {
				t.Error("out-of-scope listing")
				w.WriteHeader(400)
				return
			}
			offset, err := strconv.Atoi(q.Get("offset"))
			if err != nil || offset < 0 || offset > 2 || (offset == 2 && !f.scheduleNew.Load()) {
				t.Error("wrong page")
				w.WriteHeader(400)
				return
			}
			row := map[string]any{"fid": "51", "pid": test115OfficialFolder, "aid": "1", "fc": "1", "fta": "1", "fn": test115OfficialFile, "pc": "owned-pick", "fs": len(test115OfficialBody), "sha1": digest, "upt": 20}
			if offset == 1 {
				row = map[string]any{"fid": "52", "pid": test115OfficialFolder, "aid": "1", "fc": "0", "fn": "subfolder", "upt": 22}
				if f.denyPage.Load() {
					if f.managedSetup {
						row = map[string]any{"fid": "99", "pid": "7", "aid": "1", "fc": "1", "fta": "1", "fn": test115OfficialFile, "pc": "foreign-pick", "fs": len(test115OfficialBody), "sha1": digest, "upt": 20}
					} else {
						row["pid"] = "7"
					}
				}
			}
			count := 2
			if f.scheduleNew.Load() {
				count = 3
			}
			if offset == 2 {
				row = map[string]any{"fid": "53", "pid": test115OfficialFolder, "aid": "1", "fc": "1", "fta": "1", "fn": test115ScheduledFile, "pc": "scheduled-pick", "fs": len(test115ScheduledBody), "sha1": newerDigest, "upt": 23}
			}
			encode(w, map[string]any{"state": true, "code": 0, "cid": json.Number(test115OfficialFolder), "cur": 1, "offset": offset, "limit": 1, "count": count, "data": []any{row}})
		case r.Method == "POST" && r.URL.Path == "/open/ufile/downurl":
			if f.unauthorized.Load() == 2 {
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.ParseMultipartForm(1024) != nil || (r.FormValue("pick_code") != "owned-pick" && r.FormValue("pick_code") != "scheduled-pick") {
				t.Error("wrong pick code")
				w.WriteHeader(400)
				return
			}
			if r.FormValue("pick_code") == "scheduled-pick" {
				encode(w, map[string]any{"state": true, "code": 0, "data": map[string]any{"53": map[string]any{"file_name": test115ScheduledFile, "file_size": len(test115ScheduledBody), "pick_code": "scheduled-pick", "sha1": newerDigest, "url": map[string]string{"url": test115OfficialBytesOrigin + "/scheduled-body?signature=synthetic"}}}})
				return
			}
			next := test115OfficialBytesOrigin + "/owned-body?signature=synthetic"
			if f.badLink.Load() {
				next = "https://foreign.invalid/owned-body?signature=synthetic"
			}
			encode(w, map[string]any{"state": true, "code": 0, "data": map[string]any{"51": map[string]any{
				"file_name": test115OfficialFile, "file_size": len(test115OfficialBody), "pick_code": "owned-pick", "sha1": digest, "url": map[string]string{"url": next}}}})
		default:
			t.Error("unapproved official 115 request")
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(peer.Close)
	dst, _ := url.Parse(peer.URL)
	transport := official115FixtureTransport{dst.Host, peer.Client().Transport}
	if f.managedSetup {
		if !f.deviceMode {
			t.Fatal("managed 115 fixture requires the device flow")
		}
		s.official115Settings.audited = transport
		return f
	}
	var e error
	if f.deviceMode {
		e = s.ConfigureRegionalOfficial115Device("owned115", test115OfficialFolder, test115OfficialBytesOrigin, transport)
	} else {
		e = s.ConfigureRegionalOfficial115("owned115", "owned-secret", test115OfficialFolder, test115OfficialBytesOrigin, transport)
	}
	if e != nil {
		t.Fatal(e)
	}
	return f
}

func runOwnedOfficial115Browser(t *testing.T, f *official115OwnedFixture, dir string, js func(string) any, wait func(string, func() bool)) {
	t.Helper()
	const pane = "#provider-115-open"
	click := func(k string) {
		q := `[...document.querySelectorAll("` + pane + ` button")].find(x=>x.textContent===` + strconv.Quote(k) + `)`
		wait(k, func() bool { return js(`!!(`+q+`)`) == true })
		js(`(` + q + `).click()`)
	}
	if f.managedSetup {
		const selector = "#provider-115-open [data-official115-setup-"
		deviceOffer := `!!document.querySelector(` + strconv.Quote(`#provider-115-open [data-action="115-device-start"]`) + `)`
		wait("unconfigured 115 available without settings environment", func() bool {
			return js(`!!document.querySelector(`+strconv.Quote(selector+`open]`)+`)`) == true
		})
		if f.calls.Load() != 0 || js(deviceOffer) == true {
			t.Fatal("first-open enabled device authorization before setup")
		}
		click("配置 115 扫码接入")
		wait("reviewable first-use fields", func() bool { return js(`!!document.querySelector(`+strconv.Quote(selector+`app]`)+`)`) == true })
		for key, value := range map[string]string{"app": "owned115", "folder": test115OfficialFolder, "origin": test115OfficialBytesOrigin} {
			js(`document.querySelector(` + strconv.Quote(selector+key+`]`) + `).value=` + strconv.Quote(value))
		}
		click("核对设置")
		wait("exact selected 115 settings reviewed before save", func() bool {
			return js(`document.querySelector("#provider-115-open").innerText.includes(`+strconv.Quote(test115OfficialFolder)+`)`) == true
		})
		click("保存扫码设置")
		wait("configured device offer without a provider call", func() bool {
			return js(deviceOffer) == true
		})
		if f.calls.Load() != 0 {
			t.Fatal("saving settings contacted 115 before an explicit QR request")
		}
	}
	connectLabel := "前往官方授权"
	expectExchanges := int32(1)
	if f.deviceMode {
		connectLabel = "用 115 App 扫码授权"
		expectedQR := func() bool {
			return js(`(()=>{const x=document.querySelector("#provider-115-open .official115Device img");return !!x&&x.complete&&x.naturalWidth>=240&&x.src.startsWith("data:image/png;base64,")&&location.pathname==="/cloud-storage"})()`) == true
		}
		click(connectLabel)
		wait("local QR image rendered by Chromium", expectedQR)
		wait("115 began first status poll", func() bool { return f.devicePolls.Load() > 0 })
		js(`document.querySelector('[data-action="115-device-cancel"]').click()`)
		wait("owner canceled before approval", func() bool { return js(`!!document.querySelector('[data-action="115-device-start"]')`) == true })
		f.deviceState.Store(2)
		calls := f.calls.Load()
		time.Sleep(2500 * time.Millisecond)
		if f.exchanges.Load() != 0 || f.calls.Load() != calls {
			t.Fatal("canceled 115 device resumed polling or exchanged a token")
		}
		f.deviceState.Store(-1)
		click(connectLabel)
		wait("expired QR never exchanges", func() bool {
			return js(`!!document.querySelector('[data-action="115-device-start"]')`) == true && f.deviceStarts.Load() == 2
		})
		if f.exchanges.Load() != 0 {
			t.Fatal("expired 115 QR exchanged a token")
		}
		f.deviceState.Store(2)
		f.deviceDropToken.Store(true)
		click(connectLabel)
		wait("ambiguous token receipt consumed attempt", func() bool {
			return js(`!!document.querySelector('[data-action="115-device-start"]')`) == true && f.exchanges.Load() == 1
		})
		calls = f.calls.Load()
		time.Sleep(2500 * time.Millisecond)
		if f.exchanges.Load() != 1 || f.calls.Load() != calls {
			f.deviceMu.Lock()
			trace := append([]string(nil), f.deviceRequests...)
			f.deviceMu.Unlock()
			t.Fatalf("uncertain 115 exchange made another provider call: was=%d now=%d starts=%d polls=%d exchanges=%d trace=%v",
				calls, f.calls.Load(), f.deviceStarts.Load(), f.devicePolls.Load(), f.exchanges.Load(), trace)
		}
		f.deviceDropToken.Store(false)
		f.deviceState.Store(1)
		click(connectLabel)
		wait("local QR image rendered on fresh attempt", expectedQR)
		wait("scan requires confirmation in 115 app", func() bool {
			return js(`document.querySelector('[data-action="115-device-status"]')?.innerText.includes("已扫码")`) == true
		})
		if f.exchanges.Load() != 1 {
			t.Fatal("scan without approval exchanged a token")
		}
		f.deviceState.Store(2)
		expectExchanges = 2
	} else {
		click(connectLabel)
		wait("user approves owned official 115 screen", func() bool { return js(`!!document.querySelector("#owned115-approve")`) == true })
		js(`document.querySelector("#owned115-approve").click()`)
	}
	wait("official 115 connected after explicit approval", func() bool {
		return js(`[...document.querySelectorAll("#provider-115-open button")].some(x=>x.textContent==="浏览目录")`) == true
	})
	if f.exchanges.Load() != expectExchanges {
		t.Fatal("unexpected number of grants")
	}
	const readonly = `(async(action,input)=>{const {sessionStamp}=await(await fetch("/api/state")).json();const headers={"X-Happy-Session":sessionStamp};if(input)headers["Content-Type"]="application/json";const result=await fetch("/api/cloud-storage/115-open/"+action,input?{method:"POST",headers,body:JSON.stringify(input)}:{headers});return [result.status,await result.text()]})`
	status := func(a string, input string) any {
		return js(`(async()=>{const result=await ` + readonly + `(` + strconv.Quote(a) + `,` + input + `);return result[0]})()`)
	}
	f.denyPage.Store(true)
	if got := status("list", "null"); got != float64(409) {
		t.Fatal("foreign row should withhold the whole listing", got)
	}
	f.denyPage.Store(false)
	if f.managedSetup {
		seen := f.bytes.Load()
		if got := status("download", `{id:"99"}`); got != float64(409) || f.bytes.Load() != seen {
			t.Fatal("namesake from a different folder reached the bytes endpoint", got)
		}
	}
	click("浏览目录")
	wait("both complete verified pages shown", func() bool {
		return js(`document.querySelector("#provider-115-open").innerText.includes("one-115.txt")&&document.querySelector("#provider-115-open").innerText.includes("subfolder")`) == true
	})
	first := f.bytes.Load()
	for _, invalid := range []string{`{id:"51"}`, `{id:"51",name:"one-115.txt",kind:"binary",bytes:1}`, `{id:"51",name:"one-115.txt",kind:"binary",version:"old"}`} {
		if got := status("download-reviewed", invalid); got != float64(400) || f.bytes.Load() != first {
			t.Fatal("incomplete review fell back to ID-only", got)
		}
	}
	stale := fmt.Sprintf(`{id:"51",name:"one-115.txt",kind:"binary",bytes:%d,version:"%x:20"}`, len(test115OfficialBody), sha1.Sum([]byte("replaced")))
	if got := status("download-reviewed", stale); got != float64(409) || f.bytes.Load() != first {
		t.Fatal("stale 115 version downloaded", got)
	}
	if got := status("download", `{id:"52"}`); got != float64(409) || f.bytes.Load() != first {
		t.Fatal("folder downloaded", got)
	}
	f.badLink.Store(true)
	if got := status("download", `{id:"51"}`); got != float64(409) || f.bytes.Load() != first {
		t.Fatal("off-origin content requested", got)
	}
	f.badLink.Store(false)
	f.badBody.Store(true)
	if got := status("download", `{id:"51"}`); got != float64(409) || f.bytes.Load() != first+1 {
		t.Fatal("corrupted bytes escaped", got)
	}
	f.badBody.Store(false)
	f.moveAfterBody.Store(true)
	if got := status("download", `{id:"51"}`); got != float64(409) || f.bytes.Load() != first+2 {
		t.Fatal("moved file delivered after bytes began", got)
	}
	f.moveAfterBody.Store(false)
	f.denyPage.Store(false)
	js(`document.querySelector('[data-action="115-open-download"]').click()`)
	wait("exact official 115 bytes from real browser download", func() bool {
		data, err := os.ReadFile(filepath.Join(dir, test115OfficialFile))
		return err == nil && string(data) == test115OfficialBody
	})
	if f.bytes.Load() != first+3 {
		t.Fatal("download re-requested data")
	}
	js(`document.querySelector('[data-action="115-open-import-choose"]').click()`)
	wait("real browser offers local import confirmation", func() bool {
		return js(`[...document.querySelectorAll("#provider-115-open button")].some(b=>b.textContent==="确认存入此文件夹")`) == true
	})
	click("确认存入此文件夹")
	wait("115 import appears as the exact local item", func() bool {
		snapshot, _ := js(ownedBaiduScheduleSnapshotJS("root")).(map[string]any)
		return snapshot[test115OfficialFile] == test115OfficialBody
	})
	if f.bytes.Load() != first+4 {
		t.Fatal("import re-read file contents")
	}
	if got := status("write/preview", `{}`); got != float64(404) {
		t.Fatal("real 115 unexpectedly enabled writes", got)
	}
	if os.Getenv("HAPPY_TEST_115_OFFICIAL_SCHEDULE") == "1" {
		const folder = "115 定时导入样本"
		got := js(ownedStageFilesJS(folder, [][]string{{test115OfficialFile, "keep this existing local file"}}))
		id, ok := got.(string)
		if !ok || !folderIDWire.MatchString(id) {
			t.Fatal("failed to create a schedule target", got)
		}
		f.scheduledTarget = id
		before := f.calls.Load()
		checked := js(`(async()=>{
			const read=` + readonly + `;
			const [code,body]=await read("status",null);
			const state=JSON.parse(body);
			if(code!==200||!/^[0-9a-f]{64}$/.test(state.official115ReadRevision))return false;
			const {sessionStamp}=await(await fetch("/api/state")).json();
			const directory=await(await fetch("/api/files/folders?parent="+` + strconv.Quote(id) + `,{headers:{"X-Happy-Session":sessionStamp}})).json();
			const request={sourceFolder:state.folder,destination:{parent:directory.current.id,parentRevision:directory.current.revision,version:directory.version,generation:directory.generation},confirm:true};
			for(const r of [request,{...request,readRevision:"0".repeat(64)}]){
				const [status,reason]=await read("schedule/start",r);
				if(status!==409||JSON.parse(reason).code!=="official115_review_changed")return false;
			}
			return true;
		})()`)
		if checked != true || f.calls.Load() != before {
			t.Fatal("unreviewed scheduled read was not refused locally")
		}
		click("选择本机目录")
		click(folder)
		js(`(()=>{const fetch0=window.fetch.bind(window);window.scheduleTrace=null;window.fetch=async(path,opts)=>{const r=await fetch0(path,opts);if(path==="/api/cloud-storage/115-open/schedule/start"){window.scheduleTrace={status:r.status,req:opts.body,body:await r.clone().text()}}return r}})()`)
		click("确认启动定时导入")
		wait("official schedule start response", func() bool { return js(`!!window.scheduleTrace`) == true })
		if x := js(`window.scheduleTrace`); x == nil || x.(map[string]any)["status"] != float64(200) {
			t.Fatal("official schedule start failed", x)
		}
		receipt := func(state string, rounds, copied int) func() bool {
			sel := strconv.Quote(pane + ` [data-schedule-direction="inbound"] [data-schedule-receipt]`)
			return func() bool {
				return js(`(()=>{const x=document.querySelector(`+sel+`);return !!x&&x.dataset.state===`+strconv.Quote(state)+`&&Number(x.dataset.rounds)>=`+strconv.Itoa(rounds)+`&&Number(x.dataset.copied)===`+strconv.Itoa(copied)+`})()`) == true
			}
		}
		start := f.bytes.Load()
		ready := receipt("complete", 1, 0)
		for cutoff := time.Now().Add(6500 * time.Millisecond); time.Now().Before(cutoff) && !ready(); {
			time.Sleep(150 * time.Millisecond)
		}
		if !ready() {
			t.Fatal("115 scoped schedule state", js(`(async()=>{const state=await `+readonly+`("schedule/status",null);return {start:window.scheduleTrace,status:state,html:document.querySelector("#provider-115-open [data-schedule-direction=inbound]").innerHTML}})()`))
		}
		if f.bytes.Load() != start {
			t.Fatal("same name was downloaded")
		}
		f.scheduleNew.Store(true)
		wait("115 second scheduled round imports the new file", receipt("complete", 2, 1))
		wait("115 repeat round is a no-op", receipt("complete", 3, 0))
		exact, _ := js(ownedBaiduScheduleSnapshotJS(id)).(map[string]any)
		if f.bytes.Load() != start+1 || exact[test115OfficialFile] != "keep this existing local file" || exact[test115ScheduledFile] != test115ScheduledBody {
			t.Fatal("115 scheduled import altered namesake, replayed data, or lost exact bytes", exact)
		}
		t.Log("115 browser started explicit read-only schedule; second round imported one exact byte sequence, existing namesake held; repeat made no new byte request")
	}
	click("断开连接")
	wait("115 disconnect visible", func() bool {
		return js(`[...document.querySelectorAll("#provider-115-open button")].some(x=>x.textContent===`+strconv.Quote(connectLabel)+`)`) == true
	})
	calls := f.calls.Load()
	if got := status("download", `{id:"51"}`); got != float64(409) || f.calls.Load() != calls {
		t.Fatal("disconnected 115 made provider calls", got)
	}
	if f.scheduledTarget != "" {
		time.Sleep(4500 * time.Millisecond)
		if f.calls.Load() != calls {
			t.Fatal("scheduled read revived after disconnect")
		}
	}
	if f.deviceMode {
		t.Log("115 device via actual Chromium: rendered local QR, no browser callback, canceled/expired attempts and ambiguous exchange never replayed")
	}
	t.Log("official 115 contract via actual Chromium, owned HTTPS only: complete direct pages, exact download/import, wrong origin and checksum refused, no provider calls after disconnect")
}

// The bytes below are served only by configureOwnedOfficial115's TLS peer.
// Switching grants preserves the account, folder, object and provider bytes.
func TestOfficial115PinnedDownloadHTTPS(t *testing.T) {
	for _, device := range []bool{false, true} {
		t.Run(fmt.Sprintf("device=%t", device), func(t *testing.T) {
			t.Setenv("HAPPY_TEST_115_OFFICIAL_DEVICE", map[bool]string{false: "0", true: "1"}[device])
			const base = "/api/cloud-storage/115-open/"
			const pinned = "download-pinned"
			const legacy = "download-reviewed"
			s, c, _ := deviceHTTPSFixture(t, false)
			f := configureOwnedOfficial115(t, s)
			if c.call(t, "/api/auth/mode", nil).status != 200 || c.call(t, "/api/login", map[string]string{"username": "fixture-owner", "password": "synthetic enrolled server fixture"}).status != 200 {
				t.Fatal("login")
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
			var canceled string
			if device {
				var first cloudstorage.BrowserStart
				if json.Unmarshal(call("begin", struct{}{}, 200), &first) != nil || len(first.Handle) != 43 {
					t.Fatal("device challenge")
				}
				canceled = first.Handle
				call("disconnect", map[string]string{"handle": canceled}, 200)
				call("disconnect", map[string]string{"handle": canceled}, 412)
			}
			connect := func() string {
				t.Helper()
				var start cloudstorage.BrowserStart
				if json.Unmarshal(call("begin", struct{}{}, 200), &start) != nil || start.Folder != test115OfficialFolder {
					t.Fatal("challenge")
				}
				if device {
					call("disconnect", map[string]string{"handle": canceled}, 412)
					call("disconnect", struct{}{}, 412)
					f.deviceState.Store(2)
					call("device/poll", map[string]string{"handle": start.Handle}, 200)
					call("disconnect", map[string]string{"handle": start.Handle}, 412)
				} else {
					u, err := url.Parse(start.URL)
					if err != nil || u.Host != "passportapi.115.com" {
						t.Fatal("approval")
					}
					call("complete", map[string]string{"state": u.Query().Get("state"), "code": "owned-code"}, 200)
				}
				var status cloudstorage.BrowserStatus
				if json.Unmarshal(call("status", nil, 200), &status) != nil || !status.Connected || status.Official115Device != device || len(status.Official115ReadRevision) != 64 {
					t.Fatal("review status")
				}
				return status.Official115ReadRevision
			}
			old := connect()
			var catalog cloudstorage.Catalog
			if json.Unmarshal(call("list", nil, 200), &catalog) != nil || len(catalog.Entries) != 2 {
				t.Fatal("directory listing")
			}
			var selected cloudstorage.Entry
			for _, e := range catalog.Entries {
				if e.Name == test115OfficialFile {
					selected = e
				}
			}
			if selected.ID != "51" || selected.Version == "" {
				t.Fatal("selected entry")
			}
			wire := func(revision string) map[string]any {
				return map[string]any{"folder": test115OfficialFolder, "readRevision": revision, "selected": selected}
			}
			call("disconnect", map[string]string{"readRevision": old}, 200)
			fresh := connect()
			if old == fresh {
				t.Fatal("same revision after reconnect")
			}
			before := f.calls.Load()
			call(pinned, selected, 400)
			call(legacy, wire(fresh), 400)
			call(pinned, wire(old), 409)
			call(pinned, wire(""), 409)
			wrong := wire(fresh)
			wrong["folder"] = "12"
			call(pinned, wrong, 409)
			if f.calls.Load() != before {
				t.Fatal("stale review reached provider")
			}
			for _, route := range []string{pinned, legacy} {
				var payload any = selected
				if route == pinned {
					payload = wire(fresh)
				}
				if string(call(route, payload, 200)) != test115OfficialBody {
					t.Fatal("wrong bytes")
				}
			}
			if f.bytes.Load() != 2 {
				t.Fatal("unexpected body count")
			}
			// Stop the grant after the first byte at the provider. Do not release
			// a partial or completed body to the management client.
			blocked := &official115BodyBarrier{started: make(chan struct{}), resume: make(chan struct{})}
			f.bodyBarrier.Store(blocked)
			defer close(blocked.resume)
			raw, err := json.Marshal(wire(fresh))
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequest("POST", c.origin+base+pinned, bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("Origin", c.origin)
			req.Header.Set("X-Happy-Session", c.stamp)
			done := make(chan bool, 1)
			go func() {
				resp, err := c.client.Do(req)
				if err != nil {
					done <- false
					return
				}
				defer resp.Body.Close()
				var problem struct {
					Code string `json:"code"`
				}
				done <- resp.TLS != nil && resp.StatusCode == 409 && resp.Header.Get("X-Happy-115-ID") == "" && json.NewDecoder(resp.Body).Decode(&problem) == nil && problem.Code == "cloud_storage_operation_refused"
			}()
			select {
			case <-blocked.started:
			case <-done:
				t.Fatal("download ended before first provider byte")
			case <-time.After(5 * time.Second):
				t.Fatal("provider did not send a byte")
			}
			call("disconnect", map[string]string{"readRevision": fresh}, 200)
			select {
			case ok := <-done:
				if !ok || f.bytes.Load() != 3 {
					t.Fatal("revoked body was not refused")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("grant retirement did not abort the in-flight read")
			}
		})
	}
}
