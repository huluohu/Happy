package server

import (
	"bytes"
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

	"github.com/gorilla/websocket"
)

// TestRegionalOwnedAlipanChildSchedule is an independent, local-only run.
// The full multi-provider test still runs its own cold and root scenarios.
func TestRegionalOwnedAlipanChildSchedule(t *testing.T) {
	if os.Getenv("HAPPY_TEST_ALIPAN_CHILD_ONLY") != "1" {
		t.Skip("set HAPPY_TEST_ALIPAN_CHILD_ONLY=1 and HAPPY_REGIONAL_CHROMIUM")
	}
	for _, item := range os.Environ() {
		key, value, _ := strings.Cut(item, "=")
		if strings.HasPrefix(key, "HAPPY_TEST_") && key != "HAPPY_TEST_ALIPAN_CHILD_ONLY" && value != "" {
			t.Fatal("incompatible scenario", key)
		}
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
	app := newOwnedRegionalHTTPS(t, true)(http.HandlerFunc(s.ServeHTTP))
	defer app.Close()
	s.host = app.Listener.Addr().String()
	s.origin = app.URL
	s.requireTLS = true
	profile := t.TempDir()
	sig := sha256.Sum256(app.Certificate().RawSubjectPublicKeyInfo)
	pins := base64.StdEncoding.EncodeToString(sig[:])
	ali := newAlipanBrowserFixture(t, app.URL, true)
	ali.profileData = filepath.Dir(enrolledState)
	ali.nativeWriter = true
	ali.attachProfile(t, s, true)
	extra := sha256.Sum256(ali.api.Certificate().RawSubjectPublicKeyInfo)
	pins += "," + base64.StdEncoding.EncodeToString(extra[:])
	maps := "MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1"
	cmd := exec.Command(bin, "--no-proxy-server", "--disable-background-networking", "--disable-dev-shm-usage", "--remote-debugging-port=0", "--user-data-dir="+profile, "--host-resolver-rules="+maps, "--ignore-certificate-errors-spki-list="+pins, "about:blank")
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
	var browserProbe func() any
	wait := func(desc string, check func() bool) {
		t.Helper()
		budget := 22 * time.Second
		poll := 50 * time.Millisecond
		for until := time.Now().Add(budget); time.Now().Before(until); time.Sleep(poll) {
			if check() {
				return
			}
		}
		if browserProbe != nil {
			t.Logf("browser state: %v", browserProbe())
		}
		t.Fatalf("did not observe %s", desc)
	}
	var port string
	wait("Chromium debugging port", func() bool {
		b, e := os.ReadFile(filepath.Join(profile, "DevToolsActivePort"))
		if e != nil {
			return false
		}
		port = strings.Split(string(b), "\n")[0]
		return port != ""
	})
	res, e := http.Get("http://127.0.0.1:" + port + "/json/list")
	if e != nil {
		t.Fatal(e)
	}
	var tabs []struct {
		ID string `json:"id"`
		WS string `json:"webSocketDebuggerUrl"`
	}
	e = json.NewDecoder(res.Body).Decode(&tabs)
	res.Body.Close()
	if e != nil || len(tabs) == 0 || tabs[0].WS == "" {
		t.Fatal("Chromium tab", e)
	}
	ws, _, e := websocket.DefaultDialer.Dial(tabs[0].WS, nil)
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
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := s.DrainStorageSchedules(ctx); err != nil {
			t.Error(err)
		}
	}()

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
	buttons := `[...document.querySelectorAll("#provider-alipan-reference button")]`
	click := func(name string, index int) {
		t.Helper()
		selector := buttons + ".filter(x=>x.textContent===" + strconv.Quote(name) + ")[" + strconv.Itoa(index) + "]"
		wait(name, func() bool { return js("!!("+selector+")") == true })
		js("(" + selector + ")?.click()")
	}
	const buttonText = "使用隔离扫码授权"
	click(buttonText, 0)
	wait("QR safe link and disclosure", func() bool {
		scope := "模拟账号级读写权限"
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
	f := ali.writeFixture
	assertCounts := func(n int32) {
		t.Helper()
		if f.created.Load() != 0 || f.put.Load() != 0 || f.complete.Load() != 0 ||
			f.childCreated.Load() != n || f.childPut.Load() != n || f.childComplete.Load() != n {
			t.Fatal("unexpected child or root mutations", n)
		}
	}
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
		f.childComplete.Load() != 2 || f.created.Load() != 0 || f.put.Load() != 0 || f.complete.Load() != 0 {
		t.Fatal("in-flight case did not commit once to original child or changed root")
	}
	ali.childMoved.Store(false)
	aliBtn("断开连接")
	wait("Alipan live disconnect", func() bool {
		return js(`[...document.querySelectorAll("#provider-alipan-reference button")].some(x=>x.textContent==="使用隔离扫码授权")`) == true
	})
	// A new QR must bind the same owner. No bytes may leave the fixture
	// and the previous uncertain attempt must survive a refused account.
	beforeTransfers := ali.transfers.Load()
	ali.accountDrift.Store(true)
	aliBtn("使用隔离扫码授权")
	wait("wrong synthetic account QR", func() bool {
		return js(`!!document.querySelector("#provider-alipan-reference a[href$='/owned-reference/qr-card']")`) == true
	})
	aliBtn("检查扫码结果")
	wait("wrong account refused", func() bool {
		return ali.exchanges.Load() == 2 && js(`(()=>{const b=[...document.querySelectorAll("#provider-alipan-reference button")];return b.some(x=>x.textContent==="使用隔离扫码授权")&&!b.some(x=>x.textContent==="浏览目录")})()`) == true
	})
	ali.accountDrift.Store(false)
	if ali.transfers.Load() != beforeTransfers {
		t.Fatal("wrong owner fetched media")
	}
	assertCounts(2)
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
	if ali.exchanges.Load() != 3 || ali.transfers.Load() != beforeTransfers+1 || f.parent("child-file-2") != "grandchild-folder" {
		t.Fatal("receipt did not verify only the original hidden object")
	}
	assertCounts(2)
	alipanTarget, ok := js(ownedStageFilesJS("替代目录独立预览", [][]string{{"child-preview.bin", "never send"}})).(string)
	if !ok || !folderIDWire.MatchString(alipanTarget) {
		t.Fatal("no replacement control directory")
	}
	pairClick := alipanClick
	pairState := func(state, steps string) {
		t.Helper()
		wait("Alipan pair "+state, func() bool {
			return js(`document.querySelector("#provider-alipan-reference [data-pair-state]")?.dataset.pairState===`+strconv.Quote(state)+`&&[...document.querySelectorAll("#provider-alipan-reference [data-pair-result]")].map(x=>x.dataset.pairDirection+":"+x.dataset.pairResult).sort().join(",")===`+strconv.Quote(steps)) == true
		})
	}
	const timed = "[data-schedule-direction=pair]"
	waitTimed := func(round, up, down int) {
		t.Helper()
		wait(fmt.Sprintf("Alipan timed %d %d %d", round, up, down), func() bool {
			return js(`(()=>{const r=document.querySelector("#provider-alipan-reference [data-schedule-direction=pair] [data-schedule-receipt]");return r?.dataset.state==="complete"&& +r.dataset.rounds>=`+strconv.Itoa(round)+`&& +r.dataset.uploaded===`+strconv.Itoa(up)+`&& +r.dataset.imported===`+strconv.Itoa(down)+`})()`) == true
		})
	}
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
	const manualID = "child-file-3"
	manual, _ := ali.file(manualID)
	snapshot, _ := readChildLocal().(map[string]any)
	if string(manual) != childManual || f.parent(manualID) != "grandchild-folder" || snapshot["child-good.bin"] != "exact selected child payload" ||
		snapshot["子目录样例.txt"] != childSameLocal || string(ali.data["Nested"]) == childSameLocal {
		t.Fatal("child manual pair wrote wrong location, lost exact bytes or replaced namesake", snapshot)
	}
	assertCounts(3)
	openChildPair()
	pairState("preview", "")
	childPicker := `[...document.querySelectorAll("#provider-alipan-reference [data-schedule-direction=pair] button")].find(x=>x.textContent===` + strconv.Quote(childPairName) + `)`
	pairClick(timed + " [data-schedule-choose]")
	t.Log("Alipan child pair: opening timed child pair")
	wait("child schedule exact local folder", func() bool { return js("!!("+childPicker+")") == true })
	stageChild := func(name, data string) {
		t.Helper()
		result := js(`(async()=>{const parent=` + strconv.Quote(childLocal) + `;const name=` + strconv.Quote(name) + `, data=` + strconv.Quote(data) + `;const {sessionStamp}=await(await fetch("/api/state")).json();const headers={"X-Happy-Session":sessionStamp};const f=await(await fetch("/api/files/folders?parent="+parent,{headers})).json();const token=btoa(JSON.stringify({parent,name,parentRevision:f.current.revision,version:f.version,generation:f.generation})).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");return (await fetch("/api/files/folders/upload",{method:"POST",headers:{...headers,"Content-Type":"application/octet-stream","X-Happy-Folder-Upload":token},body:data})).status})()`)
		if result != float64(201) {
			t.Fatal("child local staging", result)
		}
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
	waitTimed(3, 0, 0)
	t.Log("Alipan child pair: timed child passes with sibling view")
	const timedID = "child-file-4"
	timedChild, _ := ali.file(timedID)
	snapshot, _ = readChildLocal().(map[string]any)
	if string(timedChild) != childTimedData || f.parent(timedID) != "grandchild-folder" || snapshot["child-external.bin"] != childRemoteData ||
		f.created.Load() != 0 || f.childCreated.Load() != 4 {
		t.Fatal("sibling navigation retargeted job or copied wrong bytes", snapshot)
	}
	assertCounts(4)
	controlBefore, bytesBefore, rootBefore := ali.childControlVisits.Load(), ali.transfers.Load(), f.created.Load()
	ali.childMoved.Store(true)
	scheduleStatus := `document.querySelector("#provider-alipan-reference [data-schedule-direction=pair] [data-schedule-receipt]")`
	wait("visible scope stopped with prior cumulative proof", func() bool {
		return js(`(()=>{const r=`+scheduleStatus+`;return r?.dataset.state==="alipan-scope-stopped"&& +r.dataset.totalUploaded===1&& +r.dataset.totalImported===1&& +r.dataset.rounds>=3&&r.textContent.includes("原目录已移出授权范围")})()`) == true
	})
	t.Log("Alipan child pair: scope stopped with totals")
	snapshot, _ = readChildLocal().(map[string]any)
	if ali.childControlVisits.Load() != controlBefore || ali.transfers.Load() != bytesBefore || f.created.Load() != rootBefore ||
		f.childCreated.Load() != 4 || snapshot["替代文件.txt"] != nil || snapshot["相邻文件.txt"] != nil {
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
	if ali.transfers.Load() != bytesBefore || f.childCreated.Load() != 4 || f.created.Load() != rootBefore {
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
	assertCounts(4)
	if ali.unlistedVisits.Load() != 0 {
		t.Fatal("unlisted provider visited")
	}
}
