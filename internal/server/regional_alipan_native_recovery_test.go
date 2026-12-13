//go:build linux || darwin

package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

// No real account, upload origin or token comes from the environment. First
// create a genuinely committed object with a lost completion response. Start
// the reader independently from a new, explicitly pinned private profile.
func TestAlipanNativeReadOnlyReceipt(t *testing.T) {
	ctx := t.Context()
	const origin = "https://127.0.0.1:32179"
	const oldOwner, owner = "owner-before", "owner-after"
	a := newAlipanBrowserFixture(t, origin, true)
	f := a.writeFixture
	a.nativeWriter = true
	writerProfile := a.writeReadProfile(t, "owned-operator")
	data := filepath.Join(t.TempDir(), "data")
	if e := os.Mkdir(data, 0700); e != nil {
		t.Fatal(e)
	}
	writer, e := core.LoadAlipanOwnedWriteProfile(writerProfile, data, origin)
	if e != nil {
		t.Fatal(e)
	}
	begin := func(c *cloudstorage.BrowserConnection, user string) string {
		t.Helper()
		start, e := c.BeginAlipanQR(ctx, user)
		if e != nil {
			t.Fatal(e)
		}
		return start.Handle
	}
	approve := func(c *cloudstorage.BrowserConnection, user string) {
		t.Helper()
		handle := begin(c, user)
		a.qrApproved.Store(true)
		if state, e := c.PollAlipanQR(ctx, user, handle); e != nil || state != "LoginSuccess" {
			t.Fatal("owned authorization failed", state, e)
		}
	}
	begin(writer, oldOwner)
	writer.Disconnect(oldOwner)
	approve(writer, oldOwner)
	upload := func(name, contents string) string {
		t.Helper()
		body := []byte(contents)
		digest := fmt.Sprintf("%x", sha256.Sum256(body))
		nonce, e := writer.PrepareAlipanUpload(ctx, oldOwner, name, digest, len(body))
		if e != nil {
			t.Fatal(e)
		}
		reply, e := writer.CommitAlipanUpload(ctx, oldOwner, nonce, body, func() bool { return true })
		if e != nil || reply.State != "unknown" {
			t.Fatal("missing original uncertain upload", reply.State, e)
		}
		return digest
	}
	const name = "lost.bin"
	want := upload(name, "original isolated bytes")
	upload("missing-binding.txt", "same filename and exact bytes, no returned identity")
	writer.Disconnect(oldOwner)
	a.recoveryOnly.Store(true)
	a.qrApproved.Store(false)

	raw, e := os.ReadFile(writerProfile)
	var config map[string]any
	if e != nil || json.Unmarshal(raw, &config) != nil {
		t.Fatal("profile read")
	}
	delete(config, "uploadOrigin")
	config["mode"] = "owned-recovery-reference"
	save := func(profile map[string]any) string {
		t.Helper()
		path := filepath.Join(filepath.Dir(writerProfile), "reader.json")
		wire, e := json.Marshal(profile)
		if e != nil || os.WriteFile(path, wire, 0600) != nil {
			t.Fatal("reader profile")
		}
		return path
	}
	before, transfers := a.calls.Load(), a.transfers.Load()
	for _, key := range []string{"apiOrigin", "mediaOrigin", "qrOrigin", "accountId", "journalDirectory", "journalIdentity", "journalFingerprint"} {
		bad := maps.Clone(config)
		delete(bad, key)
		if c, err := core.LoadAlipanOwnedReadProfile(save(bad), data, origin); err == nil || c != nil {
			t.Fatal("missing recovery field accepted", key)
		}
	}
	for key, value := range map[string]string{
		"mode":               "owned-reference",
		"uploadOrigin":       f.parts.URL,
		"journalIdentity":    strings.Repeat("37", 32),
		"journalFingerprint": strings.Repeat("42", 32),
		"journalDirectory":   data,
	} {
		bad := maps.Clone(config)
		bad[key] = value
		if c, err := core.LoadAlipanOwnedReadProfile(save(bad), data, origin); err == nil || c != nil {
			t.Fatal("unsafe journal authority accepted", key)
		}
	}
	plain := maps.Clone(config)
	plain["mode"] = "owned-reference"
	for _, key := range []string{"journalDirectory", "journalIdentity", "journalFingerprint"} {
		delete(plain, key)
	}
	ordinary, e := core.LoadAlipanOwnedReadProfile(save(plain), data, origin)
	if e != nil || ordinary.Status(owner).AlipanRecovery || ordinary.Status(owner).AlipanWrite {
		t.Fatal("ordinary read profile changed")
	}
	path := save(config)
	if c, e := core.LoadAlipanOwnedWriteProfile(path, data, origin); e == nil || c != nil {
		t.Fatal("recovery profile accepted as writer")
	}
	s := &Server{origin: origin, requireTLS: true}
	if e := s.ConfigureAlipanOwnedReadProfile(path, data); e != nil {
		t.Fatal(e)
	}
	reader := s.regionalStorage["alipan-reference"].(*cloudstorage.BrowserConnection)
	st := reader.Status(owner)
	if !st.AlipanRecovery || st.AlipanWrite || st.Connected || st.Authorized || st.Awaiting {
		t.Fatal("boot installed a grant or failed to provide recovery")
	}
	if _, e := reader.CheckAlipanUpload(ctx, oldOwner, name); e == nil || a.calls.Load() != before {
		t.Fatal("boot contacted the provider or reused an old authorization")
	}
	a.accountDrift.Store(true)
	handle := begin(reader, owner)
	a.qrApproved.Store(true)
	if _, e := reader.PollAlipanQR(ctx, owner, handle); e == nil || reader.Status(owner).Connected {
		t.Fatal("accepted a different account on the same drive")
	}
	a.accountDrift.Store(false)
	approve(reader, owner)
	defer reader.Disconnect(owner)
	before = a.calls.Load()
	for _, route := range []string{"write/preview", "write/commit"} {
		w := httptest.NewRecorder()
		s.regionalAlipanUpload(w, httptest.NewRequest(http.MethodPost, "/", nil), core.Principal{Session: owner}, reader, route)
		if w.Code != http.StatusNotFound {
			t.Fatal("writer route exposed", route)
		}
	}
	if _, e := reader.PrepareAlipanUpload(ctx, owner, "new.bin", want, 23); e == nil {
		t.Fatal("writer created a review")
	}
	if _, e := reader.BindAlipanPairSchedule(ctx, owner, "approved-folder"); e == nil {
		t.Fatal("recovery created a schedule")
	}
	if _, e := reader.CheckAlipanUpload(ctx, oldOwner, name); e == nil {
		t.Fatal("different lease accepted")
	}
	if got, e := reader.CheckAlipanUpload(ctx, owner, "missing-binding.txt"); e != nil || got.State != "unknown" || got.SHA256 != "" {
		t.Fatal("guessed a namesake")
	}
	if a.calls.Load() != before || a.transfers.Load() != transfers {
		t.Fatal("fresh QR, rejected actions or missing binding initiated a file read")
	}
	got, e := reader.CheckAlipanUpload(ctx, owner, name)
	if e != nil || got.State != "verified" || got.Name != name || got.SHA256 != want || a.transfers.Load() != transfers+1 {
		t.Fatal("exact original file was not checked once", got.State, e)
	}

	// Replace the journal only while the reader is in the owned media
	// request. The successful body must not overrule lost journal identity.
	pause := &alipanProofReadPause{entered: make(chan struct{}), release: make(chan struct{})}
	a.proofPause.Store(pause)
	type observation struct {
		result cloudstorage.AlipanUploadReceipt
		err    error
	}
	done := make(chan observation, 1)
	go func() {
		out, err := reader.CheckAlipanUpload(ctx, owner, name)
		done <- observation{out, err}
	}()
	func() {
		defer close(pause.release)
		select {
		case <-pause.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("no original file read")
		}
		retained := f.journal + ".original"
		if os.Rename(f.journal, retained) != nil || os.Mkdir(f.journal, 0700) != nil {
			t.Fatal("substitution setup")
		}
		rows, e := os.ReadDir(retained)
		if e != nil {
			t.Fatal(e)
		}
		for _, row := range rows {
			b, err := os.ReadFile(filepath.Join(retained, row.Name()))
			if err != nil || os.WriteFile(filepath.Join(f.journal, row.Name()), b, 0600) != nil {
				t.Fatal("journal copy")
			}
		}
	}()
	select {
	case x := <-done:
		if x.err != nil || x.result.State != "unknown" || x.result.SHA256 != "" || a.transfers.Load() != transfers+2 {
			t.Fatal("stale journal produced a positive read")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("read did not finish")
	}
	before = a.calls.Load()
	if got, e := reader.CheckAlipanUpload(ctx, owner, name); e != nil || got.State != "unknown" || got.SHA256 != "" {
		t.Fatal("live reader accepted a replacement directory")
	}
	if c, e := core.LoadAlipanOwnedReadProfile(path, data, origin); e == nil || c != nil {
		t.Fatal("fresh reader accepted a replacement directory")
	}
	if a.calls.Load() != before || f.created.Load() != 2 || f.put.Load() != 1 || f.complete.Load() != 1 || f.childCreated.Load() != 0 {
		t.Fatal("recovery retried, wrote or contacted the provider after substitution")
	}
}
