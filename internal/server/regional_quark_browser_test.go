package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

const (
	ownedQuarkTimedNewID     = "owned-timed-pair-new"
	ownedQuarkTimedNewName   = "z-timed-pair-new.txt"
	ownedQuarkTimedNewBytes  = "owned first timed pair inbound bytes"
	ownedQuarkTimedFailID    = "owned-timed-pair-fail"
	ownedQuarkTimedFailName  = "z-timed-pair-fail.txt"
	ownedQuarkTimedFailBytes = "owned retry-eligible inbound only bytes"
	ownedQuarkFolder         = "owned-qk-dir"
	ownedQuarkFile           = "fixture-doc-Q"
	ownedQuarkName           = "夸克交付样例.txt"
	ownedQuarkBytes          = "Quark 固定目录精确字节\n"
	ownedQuarkPrompt         = "synthetic-unrelated-message-9ab43"
	ownedQuarkChat           = "synthetic-chat-session-3f971"
	ownedQuarkLocal          = "synthetic-local-workspace-67fed"
	ownedQuarkLaterID        = "fixture-doc-later"
	ownedQuarkLaterName      = "定时新增.txt"
	ownedQuarkLaterBytes     = "scheduled owned quark later bytes"
	ownedQuarkAfterID        = "fixture-doc-after"
	ownedQuarkAfterName      = "显式重开后导入.txt"
	ownedQuarkAfterBytes     = "scheduled after manual approval"
)

type ownedQuarkBrowserFixture struct {
	writer                        *ownedQuarkWriterFixture
	schedulePhase                 atomic.Int32
	scheduleLocal                 string // browser-test cursor, never sent to the provider
	calls, transfers, failedLater atomic.Int32
	mode                          atomic.Int32
	paused, cancelled             chan struct{}
	stale                         string
	scratch                       string
}

func newOwnedQuarkBrowserFixture(t *testing.T) *ownedQuarkBrowserFixture {
	t.Helper()
	old := t.TempDir()
	stale := filepath.Join(old, "old-result.jsonl")
	if e := os.WriteFile(stale, []byte(ownedQuarkRow(ownedQuarkFile, ownedQuarkName, len(ownedQuarkBytes))), 0600); e != nil {
		t.Fatal(e)
	}
	scratch := filepath.Join(t.TempDir(), ownedQuarkLocal)
	if e := os.Mkdir(scratch, 0700); e != nil {
		t.Fatal(e)
	}
	return &ownedQuarkBrowserFixture{stale: stale, scratch: scratch, paused: make(chan struct{}), cancelled: make(chan struct{})}
}
func ownedQuarkRow(id, name string, n int) string {
	return fmt.Sprintf("{\"fid\":%q,\"parent_fid\":%q,\"filename\":%q,\"file_type\":\"1\",\"size\":%d}\n", id, ownedQuarkFolder, name, n)
}
func ownedQuarkCatalogue(path string, n int) []byte {
	return []byte(fmt.Sprintf("{\"action\":\"browse\",\"type\":\"result\",\"code\":0,\"data\":{\"total\":%d,\"file_list\":[{\"fid\":\"not-a-selection\"}]}}\n{\"action\":\"browse\",\"type\":\"artifact\",\"code\":0,\"data\":{\"file_path\":%q,\"count\":%d,\"format\":\"jsonl\"}}\n", n, path, n))
}
func (f *ownedQuarkBrowserFixture) attach(t *testing.T, s *Server) {
	t.Helper()
	allowed := map[string][32]byte{
		ownedQuarkFile:        sha256.Sum256([]byte(ownedQuarkBytes)),
		ownedQuarkLaterID:     sha256.Sum256([]byte(ownedQuarkLaterBytes)),
		ownedQuarkAfterID:     sha256.Sum256([]byte(ownedQuarkAfterBytes)),
		ownedQuarkTimedNewID:  sha256.Sum256([]byte(ownedQuarkTimedNewBytes)),
		ownedQuarkTimedFailID: sha256.Sum256([]byte(ownedQuarkTimedFailBytes)),
	}
	run := func(ctx context.Context, operation, id string, stage *os.Root) (string, []byte, error) {
		f.calls.Add(1)
		if _, known := allowed[id]; (operation != "browse" || id != ownedQuarkFolder) && (operation != "download" || !known) {
			t.Errorf("non-allowlisted fixture operation: %q", operation)
			return "", nil, errors.New("fixture rejects extra data")
		}
		fields := operation + " " + id
		for _, v := range []string{ownedQuarkPrompt, ownedQuarkChat, ownedQuarkLocal, "X-Happy-Session", "Cookie"} {
			if strings.Contains(fields, v) {
				t.Error("synthetic canary reached storage boundary")
			}
		}
		if operation == "browse" {
			bucket := "catalogue"
			if mode := f.mode.Load(); mode == 1 || mode == 2 {
				f.failedLater.Add(1)
				// The prior JSONL remains valid on disk. A failure returns no usable
				// new artifact. Even an apparent success referring outside its new
				// staging directory must fail.
				if mode == 1 {
					return bucket, ownedQuarkCatalogue(f.stale, 1), errors.New("owned second page failed")
				}
				return bucket, ownedQuarkCatalogue(f.stale, 1), nil
			}
			if e := stage.Mkdir(bucket, 0700); e != nil {
				return "", nil, e
			}
			var rows strings.Builder
			rows.WriteString(ownedQuarkRow(ownedQuarkFile, ownedQuarkName, len(ownedQuarkBytes)))
			for i := 1; i <= 202; i++ {
				rows.WriteString(ownedQuarkRow(fmt.Sprintf("fixture-unverified-%03d", i), fmt.Sprintf("只列出 %03d.txt", i), i))
			}
			count := 203
			if f.schedulePhase.Load() >= 1 {
				rows.WriteString(ownedQuarkRow(ownedQuarkLaterID, ownedQuarkLaterName, len(ownedQuarkLaterBytes)))
				count++
			}
			if f.schedulePhase.Load() >= 2 {
				rows.WriteString(ownedQuarkRow(ownedQuarkAfterID, ownedQuarkAfterName, len(ownedQuarkAfterBytes)))
				count++
			}
			if f.writer != nil && f.writer.outboundRoster.Load() {
				f.writer.mu.Lock()
				if a, ok := f.writer.files["batch-fid"]; ok {
					id := "batch-fid"
					if f.writer.outboundDrift.Load() {
						id = "replacement-fid"
					}
					rows.WriteString(ownedQuarkRow(id, a.Name, a.Size))
					count++
				}
				f.writer.mu.Unlock()
			}
			if f.writer != nil && f.writer.pairRoster.Load() {
				f.writer.mu.Lock()
				if a, ok := f.writer.files["pair-fid"]; ok {
					rows.WriteString(ownedQuarkRow("pair-fid", a.Name, a.Size))
					count++
				}
				f.writer.mu.Unlock()
			}
			if f.writer != nil && f.writer.pairDrift.Load() {
				rows.WriteString(ownedQuarkRow("extra-pair-roster-change", "Pair roster changed.txt", 1))
				count++
			}
			if w := f.writer; w != nil && w.timedPairPhase.Load() > 0 {
				w.mu.Lock()
				for _, id := range []string{"timed-pair-anchor-fid", "timed-pair-next-fid", "timed-pair-partial-fid"} {
					if id == "timed-pair-anchor-fid" && w.timedPairHide.Load() {
						continue
					}
					if a, ok := w.files[id]; ok {
						rows.WriteString(ownedQuarkRow(id, a.Name, a.Size))
						count++
					}
				}
				w.mu.Unlock()
				if w.timedPairPhase.Load() >= 2 {
					rows.WriteString(ownedQuarkRow(ownedQuarkTimedNewID, ownedQuarkTimedNewName, len(ownedQuarkTimedNewBytes)))
					count++
				}
				if w.timedPairPhase.Load() >= 3 {
					rows.WriteString(ownedQuarkRow(ownedQuarkTimedFailID, ownedQuarkTimedFailName, len(ownedQuarkTimedFailBytes)))
					count++
				}
			}
			const rel = "catalogue/result.jsonl"
			if e := stage.WriteFile(rel, []byte(rows.String()), 0600); e != nil {
				return "", nil, e
			}
			return bucket, ownedQuarkCatalogue(filepath.Join(stage.Name(), rel), count), nil
		}
		f.transfers.Add(1)
		if f.mode.Load() == 4 {
			close(f.paused)
			<-ctx.Done()
			close(f.cancelled)
			return "", nil, ctx.Err()
		}
		if err := stage.Mkdir("download", 0700); err != nil {
			return "", nil, err
		}
		name, data := ownedQuarkName, ownedQuarkBytes
		switch id {
		case ownedQuarkLaterID:
			name, data = ownedQuarkLaterName, ownedQuarkLaterBytes
		case ownedQuarkAfterID:
			name, data = ownedQuarkAfterName, ownedQuarkAfterBytes
		case ownedQuarkTimedNewID:
			name, data = ownedQuarkTimedNewName, ownedQuarkTimedNewBytes
		case ownedQuarkTimedFailID:
			if f.writer != nil {
				if pause := f.writer.timedPairPause.Swap(nil); pause != nil {
					close(pause.entered)
					<-ctx.Done()
					close(pause.cancelled)
					return "", nil, ctx.Err()
				}
			}
			if f.writer != nil && f.writer.timedPairFail.Load() {
				return "", nil, errors.New("owned inbound body failed after outbound")
			}
			name, data = ownedQuarkTimedFailName, ownedQuarkTimedFailBytes
		}
		rel := filepath.Join("download", name)
		if f.mode.Load() == 3 {
			data = "x" + data[1:]
		}
		if err := stage.WriteFile(rel, []byte(data), 0600); err != nil {
			return "", nil, err
		}
		result, err := json.Marshal(map[string]any{"action": "download", "type": "result", "code": 0, "data": map[string]string{"fileName": name, "filePath": filepath.Join(stage.Name(), rel)}})
		return "", result, err
	}
	var c *cloudstorage.QuarkOwnedBrowser
	var e error
	if f.writer != nil {
		w := f.writer
		c, e = cloudstorage.NewQuarkOwnedWriteBrowser(ownedQuarkFolder, "隔离交付目录", f.scratch, allowed, run, w.dir, w.identity, "owned-quark-test", w.pinned, w.peer(t))
	} else {
		c, e = cloudstorage.NewQuarkOwnedBrowser(ownedQuarkFolder, "隔离交付目录", f.scratch, allowed, run)
	}
	if e != nil {
		t.Fatal(e)
	}
	if s.regionalStorage == nil {
		s.regionalStorage = map[string]regionalStorageProvider{}
	}
	s.regionalStorage[cloudstorage.QuarkOwnedProvider] = c
}

func (quark *ownedQuarkBrowserFixture) checkBrowserFlow(t *testing.T, js func(string) any, wait func(string, func() bool), download string) string {
	t.Helper()
	const qp = "#provider-quark-reference"
	qclick := func(action string) {
		t.Helper()
		sel := strconv.Quote(qp + " [data-action=" + action + "]")
		wait(action, func() bool { return js(`!!document.querySelector(`+sel+`)`) == true })
		js(`document.querySelector(` + sel + `).click()`)
	}
	qcount := func() bool {
		return js(`document.querySelectorAll("#provider-quark-reference > ul li").length===203&&document.querySelectorAll("[data-action=quark-reference-download]").length===1&&document.querySelectorAll("[data-action=quark-reference-import-choose]").length===1`) == true
	}
	qerror := func() bool {
		return js(`document.querySelector("#provider-quark-reference ul").childElementCount===0&&document.body.textContent.includes("旧结果不可用")`) == true
	}
	readId := func() string {
		t.Helper()
		out := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const r=await fetch("/api/cloud-storage/quark-reference/list",{headers:{"X-Happy-Session":sessionStamp}});if(!r.ok)return r.status;const rows=(await r.json()).entries;return rows.filter(x=>x.id).map(x=>x.id).join(" ")})()`)
		id, ok := out.(string)
		if !ok || !strings.HasPrefix(id, "quark-view.") || len(id) != 43 {
			t.Fatal("missing opaque Quark handle", out)
		}
		return id
	}
	direct := func(id string) any {
		return js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();return (await fetch("/api/cloud-storage/quark-reference/download",{method:"POST",headers:{"X-Happy-Session":sessionStamp,"Content-Type":"application/json"},body:JSON.stringify({id:` + strconv.Quote(id) + `})})).status})()`)
	}
	wait("Quark status available", func() bool {
		return js(`!document.querySelector("#provider-quark-reference").hidden&&!!document.querySelector("[data-action=quark-owned-consent]")`) == true
	})
	if quark.calls.Load() != 0 || direct(ownedQuarkFile) != float64(409) {
		t.Fatal("Quark touched provider before explicit consent")
	}
	js(`(()=>{const previous=window.fetch;window.fetch=(input,init={})=>{if(typeof input==="string"&&input.startsWith("/api/cloud-storage/quark-reference/")){const headers=new Headers(init.headers);headers.set("X-Quark-Owned-Prompt",` + strconv.Quote(ownedQuarkPrompt) + `);headers.set("X-Quark-Owned-Chat",` + strconv.Quote(ownedQuarkChat) + `);headers.set("X-Quark-Owned-Workspace",` + strconv.Quote(ownedQuarkLocal) + `);return previous(input,{...init,headers})}return previous(input,init)}})()`)
	qclick("quark-owned-consent")
	qclick("quark-reference-browse")
	wait("203 independently validated Quark rows", qcount)
	qclick("quark-reference-download")
	path := filepath.Join(download, ownedQuarkName)
	wait("verified Chromium Quark download", func() bool { data, e := os.ReadFile(path); return e == nil && string(data) == ownedQuarkBytes })
	if quark.transfers.Load() != 1 {
		t.Fatal("unexpected Quark byte traffic")
	}
	makeFolder := func(label string) string {
		t.Helper()
		id, ok := js(ownedStageFilesJS(label, [][]string{})).(string)
		if !ok || !folderIDWire.MatchString(id) {
			t.Fatal("Quark local workspace missing", id)
		}
		return id
	}
	const local = "夸克导入验收"
	const cancelLocal = "夸克断开验收"
	quarkTarget := makeFolder(local)
	cancelTarget := makeFolder(cancelLocal)
	openImport := func(label string) {
		t.Helper()
		qclick("quark-reference-import-choose")
		b := `[...document.querySelectorAll("#provider-quark-reference .regional-import button")].find(x=>x.textContent===` + strconv.Quote(label) + `)`
		wait(label, func() bool { return js("!!("+b+")") == true })
		js("(" + b + ").click()")
	}
	confirm := func(want string) {
		t.Helper()
		qclick("quark-reference-import-confirm")
		wait(want, func() bool {
			return js(`document.querySelector("#provider-quark-reference .regional-import").textContent.includes(`+strconv.Quote(want)+`)`) == true
		})
	}
	before := quark.calls.Load()
	openImport(local)
	if quark.calls.Load() != before {
		t.Fatal("Quark import preview contacted provider")
	}
	confirm("已核对并保存")
	readLocal := func(path string) map[string]any {
		v, _ := js(ownedBaiduScheduleSnapshotJS(path)).(map[string]any)
		return v
	}
	if data := readLocal(quarkTarget); data[ownedQuarkName] != ownedQuarkBytes || quark.transfers.Load() != 2 {
		t.Fatal("Quark import wrong exact bytes", data)
	}
	before = quark.calls.Load()
	openImport(local)
	confirm("未收到成功回执")
	if data := readLocal(quarkTarget); data[ownedQuarkName] != ownedQuarkBytes || quark.calls.Load() != before {
		t.Fatal("Quark duplicate contacted provider or replaced local bytes", data)
	}
	staleHandle := readId()
	for _, mode := range []int32{1, 2} {
		quark.mode.Store(mode)
		qclick("quark-reference-browse")
		wait("stale Quark artifact refused", func() bool { return quark.failedLater.Load() == mode && qerror() })
		before = quark.calls.Load()
		invalidImport := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp,"Content-Type":"application/json"};const parent=` + strconv.Quote(cancelTarget) + `;const f=await(await fetch("/api/files/folders?parent="+parent,{headers:h})).json();return (await fetch("/api/cloud-storage/quark-reference/import",{method:"POST",headers:h,body:JSON.stringify({selected:{id:` + strconv.Quote(staleHandle) + `,name:` + strconv.Quote(ownedQuarkName) + `,kind:"binary",bytes:` + strconv.Itoa(len(ownedQuarkBytes)) + `},destination:{parent,name:` + strconv.Quote(ownedQuarkName) + `,parentRevision:f.current.revision,version:f.version,generation:f.generation},confirm:true})})).status})()`)
		downloadStatus, local := direct(staleHandle), readLocal(cancelTarget)
		if downloadStatus != float64(409) || invalidImport != float64(409) || quark.calls.Load() != before || len(local) != 0 {
			t.Fatalf("stale Quark selection mode %d: download=%v import=%v runner calls=%d→%d local=%v", mode, downloadStatus, invalidImport, before, quark.calls.Load(), local)
		}
	}
	if _, e := os.Stat(quark.stale); e != nil || quark.failedLater.Load() != 2 {
		t.Fatal("stale-artifact scenario was not exercised", e)
	}
	quark.mode.Store(0)
	qclick("quark-reference-browse")
	wait("explicit Quark refresh restores only new entries", qcount)
	freshHandle := readId()
	if staleHandle == freshHandle || direct(staleHandle) != float64(409) || direct(ownedQuarkFile) != float64(409) {
		t.Fatal("Quark reused opaque authority or accepted raw provider ID")
	}
	quark.mode.Store(3)
	if direct(freshHandle) != float64(409) {
		t.Fatal("same-length modified bytes accepted")
	}
	quark.mode.Store(0)
	qclick("quark-reference-browse")
	wait("Quark relisted after digest mismatch", qcount)
	quark.mode.Store(4)
	openImport(cancelLocal)
	qclick("quark-reference-import-confirm")
	select {
	case <-quark.paused:
	case <-time.After(8 * time.Second):
		t.Fatal("Quark import never reached held byte read")
	}
	dis := `[...document.querySelectorAll("#provider-quark-reference button")].find(x=>x.textContent==="断开连接")`
	js("(" + dis + ").click()")
	select {
	case <-quark.cancelled:
	case <-time.After(8 * time.Second):
		t.Fatal("disconnect did not cancel Quark read")
	}
	wait("Quark disconnected", func() bool { return js(`!!document.querySelector("[data-action=quark-owned-consent]")`) == true })
	before = quark.calls.Load()
	if direct(freshHandle) != float64(409) || quark.calls.Load() != before || len(readLocal(cancelTarget)) != 0 {
		t.Fatal("Quark disconnect allowed egress or a local file")
	}
	quark.mode.Store(0)
	qclick("quark-owned-consent") // Leave this grant active across the separate gateway restart.
	wait("fresh Quark in-memory consent", func() bool { return js(`!!document.querySelector("[data-action=quark-reference-browse]")`) == true })
	t.Log("Quark owned browser: complete 203-row roster, exact byte download and local import; duplicate unchanged; stale prior artifact and opaque selection refused after later-page failure; same-length altered bytes rejected; disconnect cancelled active import before local write; only structured allowlisted operation and identifier reached owned runner")
	return quarkTarget
}

func (quark *ownedQuarkBrowserFixture) checkBrowserRestart(t *testing.T, fresh *Server, js func(string) any, wait func(string, func() bool), quarkTarget string) {
	t.Helper()
	// Before any explicit fixture configuration, the standard server knows no
	// provider profile and owns no consent. That is the production default.
	before := quark.calls.Load()
	available := js(`(async()=>{await fetch("/api/auth/mode");const l=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});if(!l.ok)return l.status;const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp};const s=await(await fetch("/api/cloud-storage/quark-reference/status",{headers:h})).json();return s.available})()`)
	if available != false || quark.calls.Load() != before {
		t.Fatal("Quark was enabled on default runtime", available)
	}
	quark.attach(t, fresh)
	got := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp};const p="/api/cloud-storage/quark-reference/";const s=await(await fetch(p+"status",{headers:h})).json();const r=await fetch(p+"list",{headers:h});const j=await(await fetch(p+"schedule/status",{headers:h})).json();return [s.connected,r.status,j.state,j.active].join(":")})()`)
	local, _ := js(ownedBaiduScheduleSnapshotJS(quarkTarget)).(map[string]any)
	if got != "false:409:idle:false" || local[ownedQuarkName] != ownedQuarkBytes || quark.calls.Load() != before {
		t.Fatal("Quark cold gateway revived old consent or lost data", got, local)
	}
	if quark.scheduleLocal != "" {
		read, _ := js(ownedBaiduScheduleSnapshotJS(quark.scheduleLocal)).(map[string]any)
		if read[ownedQuarkLaterName] != ownedQuarkLaterBytes || read[ownedQuarkAfterName] != ownedQuarkAfterBytes {
			t.Fatal("scheduled import bytes did not survive restart", read)
		}
	}
	wait("all Quark scoped staging directories released", func() bool { rows, e := os.ReadDir(quark.scratch); return e == nil && len(rows) == 0 })
	t.Log("Quark fresh gateway: exact imported bytes survived, grant absent, zero owned provider calls and no retained staged artefacts")
}

func (quark *ownedQuarkBrowserFixture) checkScheduledBrowser(t *testing.T, js func(string) any, wait func(string, func() bool)) {
	t.Helper()
	const label = "夸克定时导入"
	const existing = "existing owned local namesake"
	home, ok := js(ownedStageFilesJS(label, [][]string{{ownedQuarkName, existing}})).(string)
	if !ok || !folderIDWire.MatchString(home) {
		t.Fatal("stage local copy")
	}
	quark.scheduleLocal = home
	const sel = `#provider-quark-reference [data-schedule-direction=inbound] `
	click := func(s string) {
		p := strconv.Quote(sel + s)
		wait(s, func() bool { return js(`!!document.querySelector(`+p+`)`) == true })
		js(`document.querySelector(` + p + `).click()`)
	}
	button := `[...document.querySelectorAll("#provider-quark-reference [data-schedule-direction=inbound] button")].find(x=>x.textContent===` + strconv.Quote(label) + `)`
	start := func() {
		t.Helper()
		click("[data-schedule-choose]:not([hidden])")
		wait("scheduled destination folder", func() bool { return js("!!("+button+")") == true })
		js("(" + button + ").click()")
		click("[data-schedule-start]")
	}
	status := func(want string, round, copied int) {
		t.Helper()
		wait(want, func() bool {
			return js(`(()=>{const p=document.querySelector(`+strconv.Quote(sel+"[data-schedule-receipt]")+`);return p?.dataset.state===`+strconv.Quote(want)+`&&+p.dataset.rounds>=`+strconv.Itoa(round)+`&&(`+strconv.Itoa(copied)+`<0||+p.dataset.copied===`+strconv.Itoa(copied)+`)})()`) == true
		})
	}
	snapshot := func() map[string]any { r, _ := js(ownedBaiduScheduleSnapshotJS(home)).(map[string]any); return r }
	bodies := quark.transfers.Load()
	start()
	status("complete", 1, 0)
	if quark.transfers.Load() != bodies || snapshot()[ownedQuarkName] != existing {
		t.Fatal("first Quark round overwrote the original")
	}
	quark.schedulePhase.Store(1)
	status("complete", 2, 1)
	status("complete", 3, 0)
	if quark.transfers.Load() != bodies+1 || snapshot()[ownedQuarkLaterName] != ownedQuarkLaterBytes {
		t.Fatal("later verified file was not imported once", snapshot())
	}
	quark.mode.Store(1)
	quark.schedulePhase.Store(2)
	status("check-remote-roster", 3, 0)
	before := quark.calls.Load()
	quark.mode.Store(0)
	time.Sleep(2600 * time.Millisecond)
	if quark.calls.Load() != before || quark.transfers.Load() != bodies+1 || len(snapshot()) != 2 {
		t.Fatal("Quark scheduled a retry after a failed roster")
	}
	start()
	status("complete", 1, 1)
	click("[data-schedule-stop]:not([hidden])")
	status("stopped", 1, -1)
	before = quark.calls.Load()
	time.Sleep(2600 * time.Millisecond)
	got := snapshot()
	if quark.calls.Load() != before || quark.transfers.Load() != bodies+2 || got[ownedQuarkName] != existing || got[ownedQuarkAfterName] != ownedQuarkAfterBytes {
		t.Fatal("stop failed or changed verified local contents", got)
	}
	start()
	status("complete", 1, 0)
	disconnect := `[...document.querySelectorAll("#provider-quark-reference button")].find(x=>x.textContent==="断开连接")`
	js("(" + disconnect + ").click()")
	wait("Quark schedule disconnected", func() bool { return js(`!!document.querySelector("[data-action=quark-owned-consent]")`) == true })
	before = quark.calls.Load()
	time.Sleep(2600 * time.Millisecond)
	if quark.calls.Load() != before || quark.transfers.Load() != bodies+2 {
		t.Fatal("Quark schedule contacted provider after disconnect")
	}
	js(`document.querySelector("[data-action=quark-owned-consent]").click()`)
	start()
	status("complete", 1, 0)
	// Leave the job armed through the old server's actual drain before
	// opening the separately initialized management gateway.
	t.Log("Quark scheduled owned import: later exact file imported once without touching local namesake; next round no transfer; failed later page stopped before import and did not retry; explicit restart imported remaining file, manual stop and disconnect stayed idle")
}
