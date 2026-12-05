package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

const quarkReviewedBytes = "Scoped synthetic upload\n"
const quarkRivalBytes = "Different bytes from a competing writer\n"

type ownedQuarkTimedPause struct{ entered, cancelled chan struct{} }

type ownedQuarkWriterFixture struct {
	timedPairPause               atomic.Pointer[ownedQuarkTimedPause]
	timedPairDrain               *ownedQuarkTimedPause
	dir, identity, remote        string
	pinned                       os.FileInfo
	outboundRoster               atomic.Bool
	pairRoster                   atomic.Bool
	pairDrift                    atomic.Bool
	timedPairPhase               atomic.Int32
	timedPairLocal               string
	timedPairHide, timedPairFail atomic.Bool
	pendingPair                  string
	outboundDrift                atomic.Bool
	mu                           sync.Mutex
	creates, reads               int
	files                        map[string]cloudstorage.QuarkOwnedUploadIntent
}

func newOwnedQuarkWriterFixture(t *testing.T) *ownedQuarkWriterFixture {
	t.Helper()
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	id := strings.Repeat("b", 64)
	if e := os.WriteFile(filepath.Join(d, "quark-journal.identity"), []byte(id+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	s, e := os.Stat(d)
	if e != nil {
		t.Fatal(e)
	}
	return &ownedQuarkWriterFixture{dir: d, identity: id, remote: t.TempDir(), pinned: s, files: map[string]cloudstorage.QuarkOwnedUploadIntent{}}
}
func (w *ownedQuarkWriterFixture) stats() (int, int, int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.creates, w.reads, len(w.files)
}
func (w *ownedQuarkWriterFixture) putAbsent(name, content string) error {
	f, e := os.OpenFile(filepath.Join(w.remote, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, write := f.WriteString(content)
	return errors.Join(write, f.Close())
}
func (w *ownedQuarkWriterFixture) peer(t *testing.T) cloudstorage.QuarkOwnedWriteFixture {
	return cloudstorage.QuarkOwnedWriteFixture{
		CreateOnly: func(ctx context.Context, s cloudstorage.QuarkOwnedUploadStage, a cloudstorage.QuarkOwnedUploadIntent, record string, data []byte) (cloudstorage.QuarkOwnedUploadReply, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.creates++
			if ctx.Err() != nil || a.Folder != ownedQuarkFolder || a.Size != len(quarkReviewedBytes) || a.Digest != fmt.Sprintf("%x", sha256.Sum256([]byte(quarkReviewedBytes))) ||
				(s == "preflight" && record != "") || (s != "preflight" && record != "test-transfer-record") {
				t.Errorf("misbound scoped upload: %s %s", s, a.Name)
				return cloudstorage.QuarkOwnedUploadReply{}, errors.New("wrong intent")
			}
			r := cloudstorage.QuarkOwnedUploadReply{Folder: a.Folder, Name: a.Name}
			switch {
			case a.Name == "race.txt" && s == "update-hash":
				// A competing name appears inside the atomic create step,
				// after the complete read-only catalogue was collected.
				if e := w.putAbsent(a.Name, quarkRivalBytes); e != nil {
					return r, e
				}
				if e := w.putAbsent(a.Name, quarkReviewedBytes); !errors.Is(e, os.ErrExist) {
					t.Error("atomic namesake check failed")
					return r, errors.New("atomic namesake check failed")
				}
				r.State = "kept"
			case a.Name == "x-batch-lost.txt" && s == "preflight":
				if e := w.putAbsent(a.Name, quarkReviewedBytes); e != nil {
					return r, e
				}
				w.files["batch-lost-hidden-fid"] = a
				return cloudstorage.QuarkOwnedUploadReply{}, errors.New("lost batch response")
			case strings.HasPrefix(a.Name, "a-timed-pair-") && s == "transfer" && string(data) == quarkReviewedBytes:
				id := strings.TrimSuffix(strings.TrimPrefix(a.Name, "a-"), ".txt") + "-fid"
				if e := w.putAbsent(a.Name, string(data)); e != nil {
					return r, e
				}
				w.files[id] = a
				r.State, r.File = "created-fid", id
			case a.Name == "a-pair-out.txt" && s == "transfer" && string(data) == quarkReviewedBytes:
				if e := w.putAbsent(a.Name, string(data)); e != nil {
					return r, e
				}
				w.files["pair-fid"] = a
				r.State, r.File = "created-fid", "pair-fid"
			case a.Name == "a-batch-good.txt" && s == "transfer" && string(data) == quarkReviewedBytes:
				if e := w.putAbsent(a.Name, string(data)); e != nil {
					return r, e
				}
				w.files["batch-fid"] = a
				r.State, r.File = "created-fid", "batch-fid"
			case a.Name == "z-after-lost.txt":
				t.Error("schedule started a later file after ambiguous creation")
				return r, errors.New("unexpected later write")
			case a.Name == "lost.txt" && s == "preflight":
				if e := w.putAbsent(a.Name, quarkReviewedBytes); e != nil {
					return r, e
				}
				w.files["owned-lost-fid"] = a
				return cloudstorage.QuarkOwnedUploadReply{}, errors.New("owned lost response")
			case a.Name == "verified.txt" && s == "transfer" && string(data) == quarkReviewedBytes:
				if e := w.putAbsent(a.Name, string(data)); e != nil {
					return r, e
				}
				w.files["owned-verified-fid"] = a
				r.State, r.File = "created-fid", "owned-verified-fid"
			case s == "preflight" || s == "update-hash":
				r.State, r.Record = "continue", "test-transfer-record"
			default:
				t.Errorf("unexpected phase: %s %s", s, a.Name)
				return r, errors.New("unexpected")
			}
			return r, nil
		},
		ReadExact: func(_ context.Context, folder, file string) (cloudstorage.QuarkOwnedUploadReadback, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.reads++
			a, ok := w.files[file]
			if !ok || (file != "owned-verified-fid" && file != "batch-fid" && file != "pair-fid" && !strings.HasPrefix(file, "timed-pair-")) || folder != ownedQuarkFolder {
				t.Errorf("queried unbound FID")
				return cloudstorage.QuarkOwnedUploadReadback{}, errors.New("wrong file")
			}
			b, e := os.ReadFile(filepath.Join(w.remote, a.Name))
			if e != nil {
				return cloudstorage.QuarkOwnedUploadReadback{}, e
			}
			return cloudstorage.QuarkOwnedUploadReadback{Folder: folder, Download: cloudstorage.Download{Entry: cloudstorage.Entry{ID: file, Name: a.Name, Kind: cloudstorage.KindBinary, Bytes: int64(a.Size)}, Data: b, SHA256: a.Digest}}, nil
		},
	}
}
func (w *ownedQuarkWriterFixture) checkWriteBrowser(t *testing.T, js func(string) any, wait func(string, func() bool), restarted bool) {
	t.Helper()
	click := func(sel string) {
		q := strconv.Quote(sel)
		wait(sel, func() bool { return js(`!!document.querySelector(`+q+`)`) == true })
		js(`document.querySelector(` + q + `).click()`)
	}
	result := func(s string) {
		wait("Quark write status "+s, func() bool { return js(`!!document.querySelector('[data-quark-owned-result="`+s+`"]')`) == true })
	}
	upload := func(name, want string) {
		t.Helper()
		click("[data-quark-owned-open]")
		js(`(()=>{const d=new DataTransfer();d.items.add(new File([` + strconv.Quote(quarkReviewedBytes) + `],` + strconv.Quote(name) + `));document.querySelector("[data-quark-owned-upload]").files=d.files})()`)
		before, _, _ := w.stats()
		click("[data-quark-owned-preview]")
		pl := strconv.Quote(name + " → 隔离交付目录")
		wait("exact confirm destination", func() bool {
			return js(`!!document.querySelector("[data-quark-owned-confirm]")&&document.querySelector("#provider-quark-reference").textContent.includes(`+pl+`)`) == true
		})
		after, _, _ := w.stats()
		if before != after {
			t.Fatal("preview dispatched a mutation")
		}
		click("[data-quark-owned-confirm]")
		result(want)
	}
	check := func(name, want string) {
		click("[data-quark-owned-check]")
		js(`document.querySelector("[data-quark-owned-check-name]").value=` + strconv.Quote(name))
		click("[data-quark-owned-check-submit]")
		result(want)
	}
	if restarted {
		before, beforeRead, beforeN := w.stats()
		js(`localStorage.setItem("happy.preferences",JSON.stringify({locale:"zh-Hans"}));location.reload()`)
		click("[data-action=quark-owned-consent]")
		upload("lost.txt", "unknown")
		check("lost.txt", "unknown")
		check("verified.txt", "verified")
		if creates, reads, n := w.stats(); creates != before || reads != beforeRead+1 || n != beforeN {
			t.Fatal("restart resent bytes or guessed an FID", creates, reads, n)
		}
		t.Log("Quark isolated after fresh gateway: explicit reconsent, lost response remains unknown with no resend; previously bound FID verified by read only")
		return
	}
	upload("verified.txt", "verified")
	upload("race.txt", "kept")
	upload("lost.txt", "unknown")
	if creates, reads, n := w.stats(); creates != 6 || reads != 1 || n != 2 {
		t.Fatal("incorrect write traffic", creates, reads, n)
	}
	for name, want := range map[string]string{"verified.txt": quarkReviewedBytes, "lost.txt": quarkReviewedBytes, "race.txt": quarkRivalBytes} {
		body, e := os.ReadFile(filepath.Join(w.remote, name))
		if e != nil || string(body) != want {
			t.Fatalf("disk-backed outcome %s: %q %v", name, body, e)
		}
	}
	t.Log("Quark isolated Chromium upload: actual preview and confirmation, byte-verified creation, atomic same-name keep, and an ambiguous early commit")
}

func (w *ownedQuarkWriterFixture) checkOutboundBrowser(t *testing.T, js func(string) any, wait func(string, func() bool), afterRestart bool) {
	t.Helper()
	const scope = "#provider-quark-reference [data-schedule-direction=outbound] "
	const inbound = "#provider-quark-reference [data-schedule-direction=inbound] "
	const initial = "Quark isolated outbound"
	const failing = "Quark owned uncertain outbound"
	click := func(sel string) {
		q := strconv.Quote(sel)
		wait(sel, func() bool { return js(`!!document.querySelector(`+q+`)`) == true })
		js(`document.querySelector(` + q + `).click()`)
	}
	state := func(want string, round, copied int) {
		q := strconv.Quote(scope + "[data-schedule-receipt]")
		wait(want, func() bool {
			return js(`(()=>{const p=document.querySelector(`+q+`);return p?.dataset.state===`+strconv.Quote(want)+`&&+p.dataset.rounds>=`+strconv.Itoa(round)+`&&+p.dataset.copied===`+strconv.Itoa(copied)+`})()`) == true
		})
	}
	start := func(folder string) {
		t.Helper()
		click(scope + "[data-schedule-choose]:not([hidden])")
		label := strconv.Quote(folder)
		q := strconv.Quote(scope + "[data-schedule-target] button")
		b := `[...document.querySelectorAll(` + q + `)].find(x=>x.textContent===` + label + `)`
		wait("selected source "+folder, func() bool { return js(`!!(`+b+`)`) == true })
		js(`(` + b + `).click()`)
		line := strconv.Quote(folder + " → 隔离交付目录")
		q = strconv.Quote(scope + "[data-schedule-target] p")
		wait("confirmed outbound direction", func() bool { return js(`document.querySelector(`+q+`)?.textContent===`+line) == true })
		click(scope + "[data-schedule-start]")
	}
	if afterRestart {
		state("idle", 0, 0)
		before, reads, n := w.stats()
		start(failing)
		state("check-remote", 1, 0)
		if a, b, c := w.stats(); a != before || b != reads || c != n {
			t.Fatal("fresh schedule retried an unknown create")
		}
		t.Log("Quark outbound fresh gateway: explicit new schedule saw durable ambiguity and issued no create or readback")
		return
	}
	click(inbound + "[data-schedule-stop]:not([hidden])")
	w.outboundRoster.Store(true)
	for _, stage := range []struct {
		name string
		rows [][]string
	}{
		{initial, [][]string{{"a-batch-good.txt", quarkReviewedBytes}, {ownedQuarkName, "different local bytes"}}},
		{failing, [][]string{{"a-batch-good.txt", quarkReviewedBytes}, {"x-batch-lost.txt", quarkReviewedBytes}, {"z-after-lost.txt", quarkReviewedBytes}}},
	} {
		if id, ok := js(ownedStageFilesJS(stage.name, stage.rows)).(string); !ok || !folderIDWire.MatchString(id) {
			t.Fatal("could not stage actual enrolled local source", id)
		}
	}
	before, read0, files0 := w.stats()
	start(initial)
	state("complete", 1, 1)
	if a, b, c := w.stats(); a != before+3 || b != read0+1 || c != files0+1 {
		t.Fatal("incorrect first round effects", a, b, c)
	}
	state("complete", 2, 0)
	if a, b, c := w.stats(); a != before+3 || b != read0+1 || c != files0+1 {
		t.Fatal("stable round did not stay write- and body-free", a, b, c)
	}
	click(scope + "[data-schedule-stop]:not([hidden])")
	state("stopped", 2, 0)
	w.outboundDrift.Store(true)
	start(initial)
	state("check-remote", 1, 0)
	if a, b, c := w.stats(); a != before+3 || b != read0+1 || c != files0+1 {
		t.Fatal("same name with replacement FID triggered provider activity")
	}
	w.outboundDrift.Store(false)
	start(failing)
	state("check-remote", 1, 0)
	onRows := strconv.Quote(scope + "[data-quark-outbound-rows] li")
	wait("current round's verified, uncertain and not-started receipt", func() bool {
		return js(`[...document.querySelectorAll(`+onRows+`)].map(x=>x.dataset.outcome).join(":")`) == "kept:unknown:not-started"
	})
	time.Sleep(2800 * time.Millisecond)
	if a, b, c := w.stats(); a != before+4 || b != read0+1 || c != files0+2 {
		t.Fatal("ambiguous batch retried or processed later files", a, b, c)
	}
	raw, e := os.ReadFile(filepath.Join(w.remote, "x-batch-lost.txt"))
	if e != nil || string(raw) != quarkReviewedBytes {
		t.Fatal("fixture failed to commit before losing receipt")
	}
	if _, e := os.Lstat(filepath.Join(w.remote, "z-after-lost.txt")); !os.IsNotExist(e) {
		t.Fatal("later file unexpectedly published", e)
	}
	t.Log("Quark outbound through Chromium: explicit local-to-isolated approval, copied and verified new bytes, unchanged round had no mutations or body reads, same-name retained, hidden lost receipt stopped later writes")
}

func (f *ownedQuarkBrowserFixture) checkPairedBrowser(t *testing.T, js func(string) any, wait func(string, func() bool)) {
	t.Helper()
	w := f.writer
	const pane = "#provider-quark-reference "
	const folder = "夸克双向隔离验收"
	const clash = "只列出 001.txt"
	const clashBytes = "Local original stays intact"
	w.pairRoster.Store(true)
	local, ok := js(ownedStageFilesJS(folder, [][]string{{"a-pair-out.txt", quarkReviewedBytes}, {clash, clashBytes}})).(string)
	if !ok || !folderIDWire.MatchString(local) {
		t.Fatal("could not stage owned pair", local)
	}
	click := func(sel string) {
		q := strconv.Quote(pane + sel)
		wait(sel, func() bool { return js(`!!document.querySelector(`+q+`)`) == true })
		js(`document.querySelector(` + q + `).click()`)
	}
	open := func() {
		click("[data-action=quark-owned-pair-open]")
		click("[data-pair-folder=" + local + "]")
		click("[data-pair-preview]")
	}
	writes, reads, begin := w.stats()
	in := f.transfers.Load()
	open()
	clickReady := strconv.Quote(pane + "[data-pair-confirm]")
	wait("pair review visible", func() bool { return js(`!!document.querySelector(`+clickReady+`)`) == true })
	if a, b, c := w.stats(); a != writes || b != reads || c != begin || f.transfers.Load() != in {
		t.Fatal("preview mutated or read file bodies")
	}
	click("[data-pair-confirm]")
	wait("both directions verified", func() bool {
		return js(`document.querySelectorAll("#provider-quark-reference [data-pair-result=verified]").length===2&&!!document.querySelector("#provider-quark-reference [data-pair-result=conflict]")`) == true
	})
	h, _ := js(ownedBaiduScheduleSnapshotJS(local)).(map[string]any)
	if h[ownedQuarkName] != ownedQuarkBytes || h[clash] != clashBytes || h["a-pair-out.txt"] != quarkReviewedBytes {
		t.Fatal("incorrect paired local records", h)
	}
	if a, b, c := w.stats(); a != writes+3 || b != reads+1 || c != begin+1 || f.transfers.Load() != in+1 {
		t.Fatal("incorrect paired effects", a, b, c)
	}
	open()
	wait("repeat pair preview has no transfer", func() bool {
		return js(`!!document.querySelector("#provider-quark-reference [data-pair-state=preview]")&&!document.querySelector("#provider-quark-reference [data-pair-confirm]")&&!document.querySelector("#provider-quark-reference [data-pair-result=planned]")`) == true
	})
	if a, b, c := w.stats(); a != writes+3 || b != reads+1 || c != begin+1 || f.transfers.Load() != in+1 {
		t.Fatal("repeat pair read a body or wrote")
	}
	changed, ok := js(ownedStageFilesJS("夸克待确认目录", [][]string{{"never-dispatch-from-old-review.txt", quarkReviewedBytes}})).(string)
	if !ok || !folderIDWire.MatchString(changed) {
		t.Fatal("could not stage pending draft")
	}
	const prepare = `(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp,"Content-Type":"application/json"};const f=await(await fetch("/api/files/folders?parent="+ID,{headers:h})).json();const local={parent:f.current.id,parentRevision:f.current.revision,version:f.version,generation:f.generation};const {review}=await(await fetch("/api/cloud-storage/quark-reference/pair/preview",{method:"POST",headers:h,body:JSON.stringify({local,remote:"隔离交付目录",confirm:false})})).json();return JSON.stringify({local,remote:"隔离交付目录",review,confirm:true});})()`
	draft := func() string {
		got, ok := js(strings.Replace(prepare, "ID", strconv.Quote(changed), 1)).(string)
		if !ok || !strings.Contains(got, `"review":`) {
			t.Fatal("no pending reviewed pair", got)
		}
		return got
	}
	stale := draft()
	w.pairDrift.Store(true)
	if x := ownedQuarkCommitPairJS(js, stale); x != float64(409) {
		t.Fatal("changed roster did not invalidate one-shot review", x)
	}
	w.pairDrift.Store(false)
	if x := ownedQuarkCommitPairJS(js, stale); x != float64(409) {
		t.Fatal("consumed review was reusable", x)
	}
	w.pendingPair = draft()
	if a, b, c := w.stats(); a != writes+3 || b != reads+1 || c != begin+1 || f.transfers.Load() != in+1 {
		t.Fatal("a stale or unconfirmed draft reached provider bodies")
	}
	t.Log("Quark owned manual paired flow: exact new bytes each way, same-name originals preserved, next preview no action or file body, changed roster invalidated a one-use review")
}

func ownedQuarkCommitPairJS(js func(string) any, body string) any {
	return js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp,"Content-Type":"application/json"};return (await fetch("/api/cloud-storage/quark-reference/pair/commit",{method:"POST",headers:h,body:` + strconv.Quote(body) + `})).status})()`)
}

func ownedQuarkCommitPriorPairJS(js func(string) any, body string) any {
	return js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const h={"X-Happy-Session":sessionStamp,"Content-Type":"application/json"};const prior=JSON.parse(` + strconv.Quote(body) + `);const f=await(await fetch("/api/files/folders?parent="+prior.local.parent,{headers:h})).json();if(!f.current)return "missing-source";prior.local={parent:f.current.id,parentRevision:f.current.revision,version:f.version,generation:f.generation};return (await fetch("/api/cloud-storage/quark-reference/pair/commit",{method:"POST",headers:h,body:JSON.stringify(prior)})).status})()`)
}
