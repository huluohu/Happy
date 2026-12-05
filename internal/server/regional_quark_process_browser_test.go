package server

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

const processFolder = "owned-process-dir"
const processGood = "只读进程验收.txt"
const processPayload = "Quark owned subprocess exact delivery bytes\n"
const processLabel = "独立只读测试目录"

type ownedQuarkProcessBrowserFixture struct {
	exe, scratch     string
	digest           [32]byte
	image            []byte
	localFolder      string
	supervisor       string
	supervisorDigest [32]byte
	supervisorImage  []byte
}

func newOwnedQuarkProcessBrowserFixture(t *testing.T) *ownedQuarkProcessBrowserFixture {
	t.Helper()
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("owned read subprocess needs Linux")
	}
	exe := filepath.Join(t.TempDir(), "owned-test-reader")
	guarded := os.Getenv("HAPPY_TEST_QUARK_PROCESS_CONFINED") == "1"
	args := []string{"build", "-trimpath", "-buildvcs=false"}
	if guarded {
		args = append(args, "-ldflags", "-X main.requireSupervisor=yes")
	}
	args = append(args, "-o", exe, "./testdata/quark_owned_process")
	start := exec.Command("go", args...)
	start.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, e := start.CombinedOutput(); e != nil {
		t.Fatalf("compile owned reader: %v %s", e, out)
	}
	image, e := os.ReadFile(exe)
	if e != nil {
		t.Fatal(e)
	}
	scratch := t.TempDir()
	if e := os.Chmod(scratch, 0700); e != nil {
		t.Fatal(e)
	}
	// Unrelated synthetic parent items are never passed to the known child.
	t.Setenv("HAPPY_OWNED_PROVIDER_AUTH_CANARY", "synthetic-happy-session-canary")
	t.Setenv("HAPPY_OWNED_PROVIDER_PROMPT_CANARY", "synthetic-chat-prompt-canary")
	t.Setenv("HTTP_PROXY", "http://unusable-unrelated-canary.invalid:1")
	f := &ownedQuarkProcessBrowserFixture{exe: exe, scratch: scratch, digest: sha256.Sum256(image), image: image}
	if guarded {
		f.supervisor = filepath.Join(t.TempDir(), "owned-reader-supervisor")
		cc := exec.Command("cc", "-static", "-O2", "-Wall", "-Wextra", "-Werror", "-o", f.supervisor, "./testdata/quark_owned_process_supervisor/main.c")
		if out, e := cc.CombinedOutput(); e != nil {
			t.Fatalf("compile owned supervisor: %v %s", e, out)
		}
		src, e := os.ReadFile(f.supervisor)
		if e != nil {
			t.Fatal(e)
		}
		f.supervisorDigest, f.supervisorImage = sha256.Sum256(src), src
		if e := os.WriteFile(filepath.Join(f.scratch, "owned-outside-read"), []byte("owned synthetic do-not-read canary"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	return f
}

func (f *ownedQuarkProcessBrowserFixture) attach(t *testing.T, s *Server) {
	t.Helper()
	keys := map[string][32]byte{
		"owned-process-good":           sha256.Sum256([]byte(processPayload)),
		"owned-process-bad":            sha256.Sum256([]byte("independent expected bytes")),
		"owned-process-hold":           sha256.Sum256([]byte("inactive held payload")),
		"owned-process-overflow":       sha256.Sum256([]byte("truncated deliberately")),
		"owned-process-large-artifact": sha256.Sum256([]byte("invalid oversized payload")),
	}
	var names map[string]string
	if f.supervisor != "" {
		names = map[string]string{"owned-process-good": processGood, "owned-process-bad": "摘要不符.txt", "owned-process-hold": "断开测试.txt", "owned-process-overflow": "输出超限.txt", "owned-process-large-artifact": "文件超限.txt"}
	}
	q, e := cloudstorage.NewQuarkOwnedProcessReadBrowser(processFolder, processLabel, f.scratch, keys, cloudstorage.QuarkOwnedProcessSpec{Executable: f.exe, SHA256: f.digest, Supervisor: f.supervisor, SupervisorSHA256: f.supervisorDigest, FileNames: names})
	if e != nil {
		t.Fatal(e)
	}
	if s.regionalStorage == nil {
		s.regionalStorage = map[string]regionalStorageProvider{}
	}
	s.regionalStorage[cloudstorage.QuarkOwnedProvider] = q
}
func (f *ownedQuarkProcessBrowserFixture) clean() bool {
	entries, e := os.ReadDir(f.scratch)
	if e != nil {
		return false
	}
	if f.supervisor == "" {
		return len(entries) == 0
	}
	if len(entries) != 1 || entries[0].Name() != "owned-outside-read" {
		return false
	}
	canary, e := os.ReadFile(filepath.Join(f.scratch, "owned-outside-read"))
	return e == nil && string(canary) == "owned synthetic do-not-read canary"
}
func (f *ownedQuarkProcessBrowserFixture) checkBrowserFlow(t *testing.T, js func(string) any, wait func(string, func() bool), download string) {
	t.Helper()
	const pane = "#provider-quark-reference "
	click := func(sel string) {
		q := strconv.Quote(pane + sel)
		wait(sel, func() bool { return js(`!!document.querySelector(`+q+`)`) == true })
		js(`document.querySelector(` + q + `).click()`)
	}
	status := func(id string) any {
		return js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();return (await fetch("/api/cloud-storage/quark-reference/download",{method:"POST",headers:{"X-Happy-Session":sessionStamp,"Content-Type":"application/json"},body:JSON.stringify({id:` + strconv.Quote(id) + `})})).status})()`)
	}
	handles := func() map[string]any {
		r, _ := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const r=await fetch("/api/cloud-storage/quark-reference/list",{headers:{"X-Happy-Session":sessionStamp}});if(!r.ok)return r.status;return Object.fromEntries((await r.json()).entries.map(x=>[x.name,x.id]))})()`).(map[string]any)
		return r
	}
	wait("owned process consent available", func() bool {
		return js(`!!document.querySelector("#provider-quark-reference [data-action=quark-owned-consent]")`) == true
	})
	if status("owned-process-good") != float64(409) || !f.clean() {
		t.Fatal("unapproved read ran or staged the process")
	}
	js(`(()=>{const previous=window.fetch;window.fetch=(input,init={})=>{if(typeof input==="string"&&input.startsWith("/api/cloud-storage/quark-reference/")){const headers=new Headers(init.headers);headers.set("X-Owned-Private-Canary","synthetic-auth-chat-and-workspace");return previous(input,{...init,headers})}return previous(input,init)}})()`)
	click("[data-action=quark-owned-consent]")
	click("[data-action=quark-reference-browse]")
	wait("five exact directory rows from subprocess", func() bool {
		return js(`document.querySelectorAll("#provider-quark-reference > ul li").length===5`) == true
	})
	disallowed := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const prefix="/api/cloud-storage/quark-reference/";const h={"X-Happy-Session":sessionStamp,"Content-Type":"application/json"};const s=await(await fetch(prefix+"status",{headers:h})).json();const results=[];for(const path of ["write/preview","pair/preview","pair-schedule/start","upload-schedule/start"]){results.push((await fetch(prefix+path,{method:"POST",headers:h,body:"{}"})).status)}return !s.quarkOwnedWrite&&results.every(x=>x===404)})()`)
	if disallowed != true || status("owned-process-good") != float64(409) {
		t.Fatal("subprocess profile gained unreviewed read or writes", disallowed)
	}
	names := handles()
	good, _ := names[processGood].(string)
	bad, _ := names["摘要不符.txt"].(string)
	if good == "" || bad == "" {
		t.Fatal("owned rows did not mint browser handles", names)
	}
	if status(bad) != float64(409) {
		t.Fatal("process output replaced the independently expected content")
	}
	click("[data-action=quark-reference-browse]")
	wait("directory after rejecting tampered download", func() bool {
		return js(`document.querySelectorAll("#provider-quark-reference > ul li").length===5`) == true
	})
	// Use the actual browser download button, not only a held HTTP receipt.
	p := `[...document.querySelectorAll("#provider-quark-reference > ul li")].find(x=>x.textContent.includes(` + strconv.Quote(processGood) + `)).querySelector("[data-action=quark-reference-download]")`
	js("(" + p + ").click()")
	path := filepath.Join(download, processGood)
	wait("exact subprocess file on downloaded disk", func() bool { b, e := os.ReadFile(path); return e == nil && string(b) == processPayload })
	const local = "进程只读验收导入"
	id, ok := js(ownedStageFilesJS(local, [][]string{})).(string)
	if !ok || !folderIDWire.MatchString(id) {
		t.Fatal("cannot enroll local subprocess fixture destination", id)
	}
	f.localFolder = id
	row := `[...document.querySelectorAll("#provider-quark-reference > ul li")].find(x=>x.textContent.includes(` + strconv.Quote(processGood) + `)).querySelector("[data-action=quark-reference-import-choose]")`
	js("(" + row + ").click()")
	target := `[...document.querySelectorAll("#provider-quark-reference .regional-import button")].find(x=>x.textContent===` + strconv.Quote(local) + `)`
	wait("local-only import target", func() bool { return js("!!("+target+")") == true })
	js("(" + target + ").click()")
	click("[data-action=quark-reference-import-confirm]")
	wait("actual UI confirms local import from process", func() bool {
		data, _ := js(ownedBaiduScheduleSnapshotJS(f.localFolder)).(map[string]any)
		return data[processGood] == processPayload
	})
	oversized, _ := handles()["输出超限.txt"].(string)
	if oversized == "" || status(oversized) != float64(409) {
		t.Fatal("oversized output was accepted or the file was not scoped")
	}
	wait("oversized child reaped and private stage removed", f.clean)
	if f.supervisor != "" {
		large, _ := handles()["文件超限.txt"].(string)
		if large == "" || status(large) != float64(409) {
			t.Fatal("oversized artifact passed the byte cap")
		}
		wait("oversized artifact and worker removed", f.clean)
	}

	// Changing a single enrolled inode after consent is rejected. Retain
	// the original image independently rather than trusting the pathname.
	if e := os.WriteFile(f.exe, []byte("untrusted replacement"), 0700); e != nil {
		t.Fatal(e)
	}
	click("[data-action=quark-reference-browse]")
	wait("replacement executable refused", func() bool {
		return js(`document.querySelector("#provider-quark-reference > ul")?.childElementCount===0&&document.body.textContent.includes("旧结果不可用")`) == true
	})
	if e := os.WriteFile(f.exe, f.image, 0700); e != nil {
		t.Fatal(e)
	}
	if f.supervisor != "" {
		if e := os.WriteFile(f.supervisor, []byte("untrusted supervisor replacement"), 0700); e != nil {
			t.Fatal(e)
		}
		raw := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();return (await fetch("/api/cloud-storage/quark-reference/list",{headers:{"X-Happy-Session":sessionStamp}})).status})()`)
		if raw != float64(409) || !f.clean() {
			t.Fatal("replacement supervisor allowed a fallback or stage leak", raw)
		}
		if e := os.WriteFile(f.supervisor, f.supervisorImage, 0700); e != nil {
			t.Fatal(e)
		}
	}
	click("[data-action=quark-reference-browse]")
	wait("pinned file can be browsed after restoring exact bytes", func() bool {
		return js(`document.querySelectorAll("#provider-quark-reference > ul li").length===5`) == true
	})
	names = handles()
	hold, _ := names["断开测试.txt"].(string)
	if hold == "" {
		t.Fatal("held file handle missing")
	}
	js(`(()=>{void (async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();return fetch("/api/cloud-storage/quark-reference/download",{method:"POST",headers:{"X-Happy-Session":sessionStamp,"Content-Type":"application/json"},body:JSON.stringify({id:` + strconv.Quote(hold) + `})})})();return true})()`)
	wait("independent reader has entered work", func() bool {
		if f.supervisor != "" {
			x, _ := filepath.Glob(filepath.Join(f.scratch, "*", "download", "断开测试.txt"))
			if len(x) != 1 {
				return false
			}
			b, _ := os.ReadFile(x[0])
			return string(b) == "started\n"
		}
		x, _ := filepath.Glob(filepath.Join(f.scratch, "*", "owned-child-entered"))
		return len(x) == 1
	})
	p = `[...document.querySelectorAll("#provider-quark-reference button")].find(x=>x.textContent==="断开连接")`
	at := time.Now()
	js("(" + p + ").click()")
	wait("held child reaped and private stage removed after disconnect", f.clean)
	if time.Since(at) > 4*time.Second || status(hold) != float64(409) {
		t.Fatal("revoke did not stop the owned subprocess promptly")
	}
	click("[data-action=quark-owned-consent]")
	t.Log("Quark read subprocess: real browser granted narrow read only; exact file downloaded, digest mismatch and replaced executable refused; disconnect reaped blocked child and cleaned stage")
}

func (f *ownedQuarkProcessBrowserFixture) checkRestart(t *testing.T, s *Server, js func(string) any, wait func(string, func() bool)) {
	t.Helper()
	live := func(script string) any { return js(fmt.Sprintf(`(async()=>{%s})()`, script)) }
	if got := live(`await fetch("/api/auth/mode");const l=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"fixture-owner",password:"synthetic enrolled server fixture"})});if(!l.ok)return l.status;const {sessionStamp}=await(await fetch("/api/state")).json();return (await(await fetch("/api/cloud-storage/quark-reference/status",{headers:{"X-Happy-Session":sessionStamp}})).json()).available`); got != false {
		t.Fatal("default restart registered owned process", got)
	}
	f.attach(t, s)
	if got := live(`const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp};const p="/api/cloud-storage/quark-reference/";const view=await(await fetch(p+"status",{headers:h})).json();const list=await fetch(p+"list",{headers:h});return [view.available,view.connected,list.status].join(":")`); got != "true:false:409" || !f.clean() {
		t.Fatal("restart reused read permission", got)
	}
	wait("fresh subprocess stage remains empty", f.clean)
	if f.supervisor != "" {
		t.Log("Quark confined reader: kernel policy refused actual opens/creates outside the stage, and actual IPv4/IPv6/Unix socket creation")
	}
	data, _ := js(ownedBaiduScheduleSnapshotJS(f.localFolder)).(map[string]any)
	if data[processGood] != processPayload || !f.clean() {
		t.Fatal("independent cold copy lost local bytes or launched the process", data)
	}
	t.Log("Quark read subprocess cold archive: exact imported bytes retained, default profile absent; fresh explicit fixture still requires consent")
}
