package server

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func (f *ownedQuarkBrowserFixture) checkTimedPairBrowser(t *testing.T, js func(string) any, wait func(string, func() bool), cold bool) {
	t.Helper()
	w := f.writer
	const pane = "#provider-quark-reference [data-schedule-direction=pair] "
	const localLabel = "夸克定时双向隔离"
	const anchor = "a-timed-pair-anchor.txt"
	const next = "a-timed-pair-next.txt"
	const partial = "a-timed-pair-partial.txt"
	const localNamesake = "Already-owned local namesake, different remote content"
	click := func(sel string) {
		q := strconv.Quote(sel)
		wait(sel, func() bool { return js(`!!document.querySelector(`+q+`)`) == true })
		js(`document.querySelector(` + q + `).click()`)
	}
	start := func() {
		click(pane + "[data-schedule-choose]:not([hidden])")
		q := strconv.Quote(pane + "[data-schedule-target] button")
		b := `[...document.querySelectorAll(` + q + `)].find(x=>x.textContent===` + strconv.Quote(localLabel) + `)`
		wait("selected timed pair local folder", func() bool { return js(`!!(`+b+`)`) == true })
		js(`(` + b + `).click()`)
		line := strconv.Quote(localLabel + " ↔ 隔离交付目录")
		q = strconv.Quote(pane + "[data-schedule-target] p")
		wait("timed pair arrow points both ways", func() bool { return js(`document.querySelector(`+q+`)?.textContent===`+line) == true })
		click(pane + "[data-schedule-start]")
	}
	status := func(state string, up, down, minRounds int) {
		q := strconv.Quote(pane + "[data-schedule-receipt]")
		expr := fmt.Sprintf(`(()=>{const e=document.querySelector(%s);return e?.dataset.state===%q&&+e.dataset.totalUploaded===%d&&+e.dataset.totalImported===%d&&+e.dataset.rounds>=%d})()`, q, state, up, down, minRounds)
		wait(fmt.Sprintf("%s timed pair: uploaded %d, imported %d, at least %d rounds", state, up, down, minRounds), func() bool { return js(expr) == true })
	}
	row := func(name, state string) bool {
		q := strconv.Quote(pane + "[data-quark-timed-pair-rows] li")
		return js(`[...document.querySelectorAll(`+q+`)].some(x=>x.dataset.outcome===`+strconv.Quote(state)+`&&x.textContent.startsWith(`+strconv.Quote(name+" · ")+`))`) == true
	}
	if cold {
		status("idle", 0, 0, 0)
		creates, reads, files := w.stats()
		bodies := f.transfers.Load()
		start()
		status("complete", 0, 1, 1)
		if a, b, c := w.stats(); a != creates || b != reads || c != files || f.transfers.Load() != bodies+1 {
			t.Fatal("fresh approval did not transfer only the pending import", a, b, c)
		}
		if os.Getenv("HAPPY_TEST_QUARK_COLD_PAIR") == "1" {
			status("complete", 0, 1, 2)
			if a, b, c := w.stats(); a != creates || b != reads || c != files || f.transfers.Load() != bodies+1 {
				t.Fatal("stable next round after independent restore repeated a body", a, b, c)
			}
		}
		js(`[...document.querySelectorAll("#provider-quark-reference button")].find(x=>x.textContent==="断开连接").click()`)
		wait("timed pair disconnected", func() bool { return js(`!!document.querySelector("[data-action=quark-owned-consent]")`) == true })
		before := f.calls.Load()
		time.Sleep(4400 * time.Millisecond)
		if f.calls.Load() != before || f.transfers.Load() != bodies+1 {
			t.Fatal("timed pair contacted its test provider after disconnect")
		}
		got, _ := js(ownedBaiduScheduleSnapshotJS(w.timedPairLocal)).(map[string]any)
		if got[ownedQuarkTimedFailName] != ownedQuarkTimedFailBytes || got[ownedQuarkName] != localNamesake {
			t.Fatal("pending inbound bytes missing or local namesake changed", got)
		}
		t.Log("Quark timed pair new gateway: no revived approval; explicit new job only imported the pending, exact file; disconnect cancelled later rounds")
		return
	}
	if os.Getenv("HAPPY_TEST_QUARK_OUTBOUND") != "1" {
		click("#provider-quark-reference [data-schedule-direction=inbound] [data-schedule-stop]:not([hidden])")
	}
	w.timedPairPhase.Store(1)
	id, ok := js(ownedStageFilesJS(localLabel, [][]string{
		{anchor, quarkReviewedBytes}, {ownedQuarkName, localNamesake},
		{ownedQuarkLaterName, ownedQuarkLaterBytes}, {ownedQuarkAfterName, ownedQuarkAfterBytes},
	})).(string)
	if !ok || !folderIDWire.MatchString(id) {
		t.Fatal("could not create enrolled timed pair", id)
	}
	w.timedPairLocal = id
	addLocal := func(name string) {
		out := js(`(async()=>{const {sessionStamp}=await(await fetch("/api/state")).json();const headers={"X-Happy-Session":sessionStamp};const parent=` + strconv.Quote(id) + `;const f=await(await fetch("/api/files/folders?parent="+parent,{headers})).json();const meta=JSON.stringify({parent,name:` + strconv.Quote(name) + `,parentRevision:f.current.revision,version:f.version,generation:f.generation});const arg=btoa(Array.from(new TextEncoder().encode(meta),v=>String.fromCharCode(v)).join("")).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");return (await fetch("/api/files/folders/upload",{method:"POST",headers:{...headers,"Content-Type":"application/octet-stream","X-Happy-Folder-Upload":arg},body:` + strconv.Quote(quarkReviewedBytes) + `})).status})()`)
		if out != float64(201) {
			t.Fatal("could not add a new local pair file", out)
		}
	}
	start()
	status("complete", 1, 0, 1)
	addLocal(next)
	w.timedPairPhase.Store(2)
	status("complete", 2, 1, 2)
	status("complete", 2, 1, 3)
	creates, reads, files := w.stats()
	bodies := f.transfers.Load()
	w.timedPairHide.Store(true)
	status("check-prior", 2, 1, 4)
	if !row(anchor, "check-prior") {
		t.Fatal("omitted prior FID not shown")
	}
	if a, b, c := w.stats(); a != creates || b != reads || c != files || f.transfers.Load() != bodies {
		t.Fatal("omitted known ID caused a create or body read", a, b, c)
	}
	// Independent truth witness by exact folder + FID. It is not a
	// provider call made by the timed job and must not inflate its counters.
	w.mu.Lock()
	known, ok := w.files["timed-pair-anchor-fid"]
	raw, e := os.ReadFile(filepath.Join(w.remote, known.Name))
	w.mu.Unlock()
	if !ok || known.Folder != ownedQuarkFolder || known.Name != anchor || e != nil || string(raw) != quarkReviewedBytes || fmt.Sprintf("%x", sha256.Sum256(raw)) != known.Digest {
		t.Fatal("fixture exact scoped lookup lost the omitted object", e)
	}
	w.timedPairHide.Store(false)
	addLocal(partial)
	w.timedPairPhase.Store(3)
	w.timedPairFail.Store(true)
	start()
	status("pair-stopped", 1, 0, 1)
	wait("separate partial result", func() bool { return row(partial, "verified") && row(ownedQuarkTimedFailName, "import-stopped") })
	time.Sleep(4400 * time.Millisecond)
	if a, b, c := w.stats(); a != creates+3 || b != reads+1 || c != files+1 || f.transfers.Load() != bodies+1 {
		t.Fatal("partial round retried or discarded a completed outbound", a, b, c)
	}
	w.timedPairFail.Store(false)
	if os.Getenv("HAPPY_TEST_QUARK_COLD_PAIR") == "1" {
		pause := &ownedQuarkTimedPause{make(chan struct{}), make(chan struct{})}
		w.timedPairDrain = pause
		w.timedPairPause.Store(pause)
		start()
		select {
		case <-pause.entered:
		case <-time.After(8 * time.Second):
			t.Fatal("could not witness an actual active pair at cold shutdown")
		}
	}
	t.Log("Quark timed pair: later bytes traveled both ways; missing verified FID stopped without repeat and retained totals; inbound failure preserved the completed outbound row")
}
