package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/staticassets"
	"happy.local/happy/web"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestRegionalOneWayUploadSchedules drives both one-way scheduled upload
// tasks through the real workspace in a real browser against the sample
// services: the local file is uploaded, the remote-only files are not
// imported, the next round is a no-op and Stop ends the task.
func TestRegionalOneWayUploadSchedules(t *testing.T) {
	if os.Getenv("HAPPY_TEST_ONE_WAY_UPLOAD") != "1" {
		t.Skip("set HAPPY_TEST_ONE_WAY_UPLOAD=1 and HAPPY_REGIONAL_CHROMIUM")
	}
	bin := os.Getenv("HAPPY_REGIONAL_CHROMIUM")
	if bin == "" {
		t.Fatal("missing local Chromium")
	}
	s, enrolledState := regionalEnrolledFiles(t)
	s.storageScheduleInterval = 4 * time.Second
	assets, e := fs.Sub(web.Assets, "dist")
	if e != nil {
		t.Fatal(e)
	}
	s.static = staticassets.New(assets)
	startHTTPS := newOwnedRegionalHTTPS(t, true)
	app := startHTTPS(http.HandlerFunc(s.ServeHTTP))
	defer app.Close()
	s.host = app.Listener.Addr().String()
	s.origin = app.URL
	s.requireTLS = true
	ref := start115BrowserFixture(t, app.URL, startHTTPS, true)
	ref.attach(t, s)
	ali := newAlipanBrowserFixture(t, app.URL, true)
	ali.profileData = filepath.Dir(enrolledState)
	ali.nativeWriter = true
	ali.attachProfile(t, s, true)
	profile := t.TempDir()
	sig := sha256.Sum256(app.Certificate().RawSubjectPublicKeyInfo)
	pins := base64.StdEncoding.EncodeToString(sig[:]) // the application and the 115 sample service share one key
	extra := sha256.Sum256(ali.api.Certificate().RawSubjectPublicKeyInfo)
	pins += "," + base64.StdEncoding.EncodeToString(extra[:])
	maps := "MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1"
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
	go func() { _ = cmd.Wait(); close(browserExited) }()
	defer func() {
		select {
		case <-browserExited:
			return
		case <-time.After(3 * time.Second):
		}
		_ = cmd.Process.Kill()
		<-browserExited
	}()
	var port string
	wait := func(desc string, check func() bool) {
		t.Helper()
		for until := time.Now().Add(30 * time.Second); time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
			if check() {
				return
			}
		}
		t.Fatalf("did not observe %s", desc)
	}
	wait("Chromium debugging port", func() bool {
		b, e := os.ReadFile(filepath.Join(profile, "DevToolsActivePort"))
		if e != nil {
			return false
		}
		port = strings.Split(string(b), "\n")[0]
		return port != ""
	})
	ws := regionalBrowserDial(t, port)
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
	call("Page.navigate", map[string]any{"url": app.URL + "/cloud-storage"})
	wait("Happy workspace", func() bool { return js(`!!document.querySelector("#workspace")`) == true })
	if status := js(`(async()=>{await fetch("/api/auth/mode");return (await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})})).status;})()`); status != float64(200) {
		t.Fatalf("real browser owner login: %v", status)
	}
	// The first page was drawn for a signed-out visitor; draw it again for the owner.
	call("Page.navigate", map[string]any{"url": app.URL + "/cloud-storage"})
	wait("owner workspace", func() bool {
		return js(`!!document.querySelector("#workspace")&&!!document.querySelector("#provider-115-reference")`) == true
	})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := s.DrainStorageSchedules(ctx); err != nil {
			t.Error(err)
		}
	}()
	snapshot := func(parent string) map[string]any {
		t.Helper()
		got, ok := js(ownedBaiduScheduleSnapshotJS(parent)).(map[string]any)
		if !ok {
			t.Fatal("local snapshot unavailable", parent)
		}
		return got
	}
	stage := func(folder, name, data string) string {
		t.Helper()
		made, ok := js(ownedStageFilesJS(folder, [][]string{{name, data}})).(string)
		if !ok || !folderIDWire.MatchString(made) {
			t.Fatal("local staging", made)
		}
		return made
	}
	click := func(selector string) {
		t.Helper()
		wait(selector, func() bool { return js(`!!document.querySelector(`+strconv.Quote(selector)+`)`) == true })
		js(`document.querySelector(` + strconv.Quote(selector) + `).click()`)
	}
	status := func(route string) map[string]any {
		t.Helper()
		got, _ := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();return await(await fetch("/api/cloud-storage/` + route + `",{headers:{"X-Happy-Session":sessionStamp}})).json();})()`).(map[string]any)
		return got
	}
	// complete waits for the one-way receipt: the uploaded count, never an
	// import, and only upload rows below it.
	complete := func(zone, route string, rounds, uploaded int) {
		t.Helper()
		// The receipt must show the uploaded count and never an import, and
		// every row below it must be an upload row.
		check := `(()=>{const zone=` + strconv.Quote(zone) + `;const p=document.querySelector(zone+" [data-schedule-receipt]");
			if(!p)return "no receipt element";
			if(p.dataset.state!=="complete"||Number(p.dataset.rounds)<` + strconv.Itoa(rounds) + `||Number(p.dataset.uploaded)!==` + strconv.Itoa(uploaded) + `||Number(p.dataset.imported)!==0)
				return "receipt "+JSON.stringify({...p.dataset});
			const rows=[...document.querySelectorAll(zone+" [data-regional-timed-pair-rows] li,"+zone+" [data-alipan-timed-pair-rows] li")];
			return rows.every(x=>x.dataset.direction==="upload")?"ok":"rows "+rows.map(x=>x.dataset.direction).join(",");})()`
		last := ""
		for until := time.Now().Add(30 * time.Second); time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
			if last = fmt.Sprint(js(check)); last == "ok" {
				return
			}
		}
		t.Fatalf("one-way receipt %s did not reach round %d with %d uploads; last: %s", zone, rounds, uploaded, last)
	}
	// 115: the test folder holds two remote-only files; the local folder holds one file.
	// The write fixture admits mutations only for its own sample names.
	const oneWayLocal, oneWayBytes = owned115Pair, "local bytes for the one-way scheduled upload"
	const refPane = "#provider-115-reference"
	const refRoute = "115-reference/upload-schedule/status"
	authorize115 := func() {
		t.Helper()
		button := `[...document.querySelectorAll("#provider-115-reference button")].find(b=>b.textContent==="授权自建测试目录")`
		wait("115 authorization entry", func() bool { return js(`!!(`+button+`)`) == true })
		js(`(` + button + `).click()`)
		wait("115 consent", func() bool { return js(`!!document.querySelector("#approve-115")`) == true })
		js(`document.querySelector("#approve-115").click()`)
		wait("115 test writer entry", func() bool {
			return js(`!!document.querySelector("#provider-115-reference [data-reference115-open]")`) == true
		})
	}
	authorize115()
	local115 := stage("one-way-115", oneWayLocal, oneWayBytes)
	writing := ref.writeState
	allocations, stages, publishes := writing.allocations.Load(), writing.stages.Load(), writing.publishes.Load()
	const refZone = refPane + " [data-schedule-direction=outbound]"
	click(refZone + " [data-schedule-choose]")
	picker := `[...document.querySelectorAll(` + strconv.Quote(refZone+" button") + `)].find(x=>x.textContent==="one-way-115")`
	wait("115 local folder listed", func() bool { return js(`!!(`+picker+`)`) == true })
	js(`(` + picker + `).click()`)
	click(refZone + " [data-schedule-start]")
	complete(refZone, refRoute, 1, 1)
	if got := snapshot(local115); len(got) != 1 || got[oneWayLocal] != oneWayBytes {
		t.Fatal("115 one-way round changed the local folder", got)
	}
	if writing.allocations.Load() != allocations+1 || writing.stages.Load() != stages+1 || writing.publishes.Load() != publishes+1 {
		t.Fatal("115 one-way round did not upload exactly once", writing.allocations.Load(), writing.stages.Load(), writing.publishes.Load())
	}
	// The next round is a no-op: nothing uploaded, nothing imported, one name kept.
	complete(refZone, refRoute, 2, 0)
	if writing.allocations.Load() != allocations+1 || len(snapshot(local115)) != 1 {
		t.Fatal("115 second one-way round uploaded again or imported")
	}
	if got := status(refRoute); got["source"] != "one-way-115" || got["destination"] != owned115Folder || got["totalUploaded"] != float64(1) || got["totalImported"] != float64(0) {
		t.Fatal("115 one-way task is not bound to the chosen folders", got["source"], got["destination"], got["totalUploaded"], got["totalImported"])
	}
	click(refZone + " [data-schedule-stop]")
	wait("115 one-way task stopped", func() bool {
		got := status(refRoute)
		return got["active"] == false && got["state"] == "stopped"
	})
	if heading := js(`document.querySelector(` + strconv.Quote(refZone+` h3`) + `)?.textContent`); heading == nil || !strings.Contains(fmt.Sprint(heading), "115") {
		t.Fatal("115 one-way panel lost its own heading", heading)
	}
	t.Log("115 one-way scheduled upload: one local file uploaded once, two remote-only files not imported, next round a no-op, Stop ended the task")

	// Aliyun Drive: the test folder holds remote-only files; the local folder holds one file.
	aliBtn := func(label string) {
		t.Helper()
		path := `[...document.querySelectorAll("#provider-alipan-reference button")].find(x=>x.textContent===` + strconv.Quote(label) + `)`
		wait(label, func() bool { return js(`!!(`+path+`)`) == true })
		js(`(` + path + `).click()`)
	}
	const aliPane = "#provider-alipan-reference"
	aliStart := func() {
		aliBtn("使用隔离扫码授权")
		wait("QR link", func() bool {
			return js(`!!document.querySelector("#provider-alipan-reference a[href$='/owned-reference/qr-card']")`) == true
		})
	}
	// The sample service never approves its first QR session; cancel it and use the next.
	aliStart()
	aliBtn("检查扫码结果")
	wait("wait for scan", func() bool { return js(`document.getElementById("feedback").textContent==="等待扫码"`) == true })
	aliBtn("取消")
	wait("first QR canceled", func() bool {
		return js(`[...document.querySelectorAll("#provider-alipan-reference button")].some(x=>x.textContent==="使用隔离扫码授权")`) == true
	})
	aliStart()
	wait("second QR session", func() bool { return ali.qrStarted.Load() == 2 })
	ali.qrScanned.Store(true)
	aliBtn("检查扫码结果")
	wait("scan needs confirmation", func() bool {
		return js(`document.getElementById("feedback").textContent==="已扫码，请确认授权"`) == true
	})
	ali.qrApproved.Store(true)
	time.Sleep(2100 * time.Millisecond) // bounded by the QR adapter's minimum polling interval
	aliBtn("检查扫码结果")
	wait("Alipan authorized", func() bool {
		return js(`[...document.querySelectorAll("#provider-alipan-reference button")].some(x=>x.textContent==="浏览目录")`) == true
	})
	const aliRoute = "alipan-reference/upload-schedule/status"
	localAli := stage("one-way-alipan", oneWayLocal, oneWayBytes)
	fixture := ali.writeFixture
	created, transfers := fixture.created.Load(), ali.transfers.Load()
	const aliZone = aliPane + " [data-schedule-direction=outbound]"
	click(aliZone + " [data-schedule-choose]")
	picker = `[...document.querySelectorAll(` + strconv.Quote(aliZone+" button") + `)].find(x=>x.textContent==="one-way-alipan")`
	wait("Alipan local folder listed", func() bool { return js(`!!(`+picker+`)`) == true })
	js(`(` + picker + `).click()`)
	click(aliZone + " [data-schedule-start]")
	complete(aliZone, aliRoute, 1, 1)
	if got := snapshot(localAli); len(got) != 1 || got[oneWayLocal] != oneWayBytes {
		t.Fatal("Alipan one-way round changed the local folder", got)
	}
	// The round reads its own upload back once and never fetches a remote-only file.
	if fixture.created.Load() < created+1 || ali.transfers.Load()-transfers > 1 {
		t.Fatal("Alipan one-way round did not upload, or read more than its own upload back", created, fixture.created.Load(), transfers, ali.transfers.Load())
	}
	complete(aliZone, aliRoute, 2, 0)
	if got := snapshot(localAli); len(got) != 1 {
		t.Fatal("Alipan second one-way round imported", got)
	}
	if got := status(aliRoute); got["totalUploaded"] != float64(1) || got["totalImported"] != float64(0) {
		t.Fatal("Alipan one-way task totals are not one upload and no import", got["totalUploaded"], got["totalImported"])
	}
	click(aliZone + " [data-schedule-stop]")
	wait("Alipan one-way task stopped", func() bool {
		got := status(aliRoute)
		return got["active"] == false && got["state"] == "stopped"
	})
	t.Log("Aliyun Drive one-way scheduled upload: one local file uploaded, remote-only files not imported, next round a no-op, Stop ended the task")
}
