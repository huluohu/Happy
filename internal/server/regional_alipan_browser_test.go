package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

type alipanOwnedSchedulePause struct {
	entered, cancelled chan struct{}
}

type alipanProofReadPause struct {
	entered, release chan struct{}
}

type alipanBrowserFixture struct {
	proofPause                                                     atomic.Pointer[alipanProofReadPause]
	nativeWriter                                                   bool
	profileData                                                    string
	profileFile                                                    string
	badMedia                                                       atomic.Bool
	bearerInLocator                                                atomic.Bool
	mediaRedirect                                                  atomic.Bool
	unlistedVisits                                                 atomic.Int32
	unlisted                                                       *httptest.Server
	schedulePause                                                  atomic.Pointer[alipanOwnedSchedulePause]
	wallQRExpiresAt                                                atomic.Int64
	qrFixtureTTL                                                   atomic.Int32
	api, content                                                   *httptest.Server
	calls, transfers, exchanges                                    atomic.Int32
	rejectDrive, moved                                             atomic.Bool
	moveDuringLostRead                                             atomic.Bool
	childFolders, childMoved, childWrongDrive, childMoveDuringRead atomic.Bool
	childPairControls                                              atomic.Bool
	childControlVisits                                             atomic.Int32
	accountDrift                                                   atomic.Bool
	qrScanned, qrApproved, recoveryOnly                            atomic.Bool
	scopesEntered                                                  chan struct{}
	qrStarted, qrPolled                                            atomic.Int32
	writeFixture                                                   *alipanUploadFixture
	data                                                           map[string][]byte
	names                                                          map[string]string
}

func newAlipanBrowserFixture(t *testing.T, origin string, enableWrite ...bool) *alipanBrowserFixture {
	t.Helper()
	a := &alipanBrowserFixture{data: map[string][]byte{
		"Report":             bytes.Repeat([]byte("授权目录交付检验\n"), 390000),
		"Notes":              []byte("independent notes after a second page\n"),
		"Nested":             []byte("owned nested bytes with independently known digest\n"),
		"SiblingControl":     []byte("keep sibling distinctive bytes"),
		"ReplacementControl": []byte("keep replacement distinctive bytes"),
	}, names: map[string]string{"Report": "交付清单.txt", "Notes": "会议记录.txt", "Nested": "子目录样例.txt", "SiblingControl": "相邻文件.txt", "ReplacementControl": "替代文件.txt"}}
	start := newOwnedRegionalHTTPS(t, len(enableWrite) > 0 && enableWrite[0] || os.Getenv("HAPPY_TEST_ALIPAN_PROFILE") == "1")
	if len(enableWrite) > 0 && enableWrite[0] {
		a.enableWrite(t, start)
	}
	a.unlisted = start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { a.unlistedVisits.Add(1); w.WriteHeader(403) }))
	t.Cleanup(a.unlisted.Close)
	a.content = start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.calls.Add(1)
		a.transfers.Add(1)

		id := strings.TrimPrefix(r.URL.Path, "/fixture/")
		b, ok := a.file(id)
		if !ok || r.Method != "GET" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.URL.RawQuery != "signed=isolated-approved" {
			t.Error("unexpected content egress")
			w.WriteHeader(403)
			return
		}
		if a.mediaRedirect.Load() {
			http.Redirect(w, r, a.unlisted.URL+"/redirected", http.StatusFound)
			return
		}
		if pause := a.proofPause.Swap(nil); pause != nil {
			close(pause.entered)
			select {
			case <-pause.release:
			case <-r.Context().Done():
				return
			}
		}
		if id == "Nested" && a.childMoveDuringRead.Swap(false) {
			a.childMoved.Store(true)
		}
		if id == "file-6" && a.moveDuringLostRead.Swap(false) {
			a.moved.Store(true)
		}
		w.Write(b)
	}))
	t.Cleanup(a.content.Close)
	var mu sync.Mutex
	challenge := ""
	qrChallenge := ""
	a.api = start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.calls.Add(1)
		q := r.URL.Query()
		target := origin + "/api/cloud-storage/alipan-reference/oauth/callback"
		switch r.URL.Path {
		case "/oauth/authorize/qrcode":
			var b struct {
				Client    string   `json:"client_id"`
				Scopes    []string `json:"scopes"`
				Method    string   `json:"code_challenge_method"`
				Challenge string   `json:"code_challenge"`
			}
			seq := a.qrStarted.Add(1)
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&b) != nil || b.Client != "owned-client" ||
				!slices.Equal(b.Scopes, a.scopeNames()) || b.Method != "S256" || len(b.Challenge) != 43 {
				t.Error("unexpected QR creation")
				w.WriteHeader(403)
				return
			}
			mu.Lock()
			qrChallenge = b.Challenge
			mu.Unlock()
			json.NewEncoder(w).Encode(map[string]string{"qrCodeUrl": "https://" + r.Host + "/owned-reference/qr-card", "sid": fmt.Sprintf("owned-sid-%d", seq)})
			return
		case "/oauth/qrcode/owned-sid-1/status", "/oauth/qrcode/owned-sid-2/status", "/oauth/qrcode/owned-sid-3/status",
			"/oauth/qrcode/owned-sid-4/status", "/oauth/qrcode/owned-sid-5/status", "/oauth/qrcode/owned-sid-6/status", "/oauth/qrcode/owned-sid-7/status", "/oauth/qrcode/owned-sid-8/status", "/oauth/qrcode/owned-sid-9/status":
			a.qrPolled.Add(1)
			if r.Method != "GET" || r.Header.Get("Authorization") != "" {
				t.Error("unexpected QR poll")
				w.WriteHeader(403)
				return
			}
			if a.qrApproved.Load() && r.URL.Path != "/oauth/qrcode/owned-sid-1/status" {
				io.WriteString(w, `{"status":"LoginSuccess","authCode":"owned-qr-authcode"}`)
			} else if a.qrScanned.Load() {
				io.WriteString(w, `{"status":"ScanSuccess"}`)
			} else {
				io.WriteString(w, `{"status":"WaitLogin"}`)
			}
			return
		case "/owned-reference/qr-card":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, `<!doctype html><title>隔离扫码二维码样例</title><p>自有测试数据，不连接真实账号</p>`)
			return
		case "/oauth/access_token":
			var b struct {
				Client   string `json:"client_id"`
				Kind     string `json:"grant_type"`
				Code     string `json:"code"`
				Verifier string `json:"code_verifier"`
			}
			mu.Lock()
			want := qrChallenge
			mu.Unlock()
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&b) != nil || b.Client != "owned-client" ||
				b.Kind != "authorization_code" || b.Code != "owned-qr-authcode" || !a.qrApproved.Load() || len(b.Verifier) != 43 {
				t.Error("unexpected QR exchange")
				w.WriteHeader(403)
				return
			}
			sum := sha256.Sum256([]byte(b.Verifier))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != want || (a.exchanges.Add(1) != 1 && a.writeFixture == nil) {
				t.Error("QR exchange PKCE/replay")
				w.WriteHeader(403)
				return
			}
			ttl := 600
			if a.nativeWriter && os.Getenv("HAPPY_TEST_ALIPAN_WALL_CADENCE") == "1" {
				ttl = 780
				a.wallQRExpiresAt.Store(time.Now().Add(time.Duration(ttl) * time.Second).Unix())
			}
			if selected := a.qrFixtureTTL.Load(); selected > 0 {
				ttl = int(selected)
			}
			fmt.Fprintf(w, `{"token_type":"Bearer","access_token":"alipan-owned-fixture-token","expires_in":%d}`, ttl)
			return
		case "/owned-reference/consent":
			if r.Method != "GET" || q.Get("code_challenge_method") != "S256" || len(q.Get("state")) != 43 ||
				q.Get("redirect_uri") != target || q.Get("scope") != "user:base,file:all:read" {
				t.Error("consent request")
				w.WriteHeader(403)
				return
			}
			mu.Lock()
			challenge = q.Get("code_challenge")
			mu.Unlock()
			out := url.Values{"state": {q.Get("state")}, "code": {"owned-alipan-reference"}}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, `<!doctype html><title>隔离授权样例</title><a id="approve-alipan" href="%s">允许固定目录</a>`, html.EscapeString(target+"?"+out.Encode()))
			return
		case "/owned-reference/exchange":
			if r.Method != "POST" || r.ParseForm() != nil {
				w.WriteHeader(403)
				return
			}
			key := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			mu.Lock()
			want := challenge
			mu.Unlock()
			if len(want) != 43 || base64.RawURLEncoding.EncodeToString(key[:]) != want ||
				r.PostForm.Get("redirect_uri") != target || r.PostForm.Get("code") != "owned-alipan-reference" {
				t.Error("exchange state, redirect or PKCE")
				w.WriteHeader(403)
				return
			}
			a.exchanges.Add(1)
			io.WriteString(w, `{"scope":"user:base,file:all:read","access_token":"alipan-owned-fixture-token","expires_in":600}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer alipan-owned-fixture-token" {
			t.Error("bearer scope")
			w.WriteHeader(403)
			return
		}
		if a.writeFixture != nil && a.writeFixture.metadata(w, r, func() { a.childMoved.Store(true) }) {
			return
		}
		var b struct {
			Drive  string `json:"drive_id"`
			Folder string `json:"parent_file_id"`
			ID     string `json:"file_id"`
			Marker string `json:"marker"`
		}
		if r.ContentLength > 0 && json.NewDecoder(r.Body).Decode(&b) != nil {
			t.Error("request JSON")
			w.WriteHeader(403)
			return
		}
		row := func(id string, parent string) map[string]any {
			data, _ := a.file(id)
			return map[string]any{"file_id": id, "name": a.fileName(id), "drive_id": "owned-resource", "parent_file_id": parent, "type": "file", "size": len(data), "updated_at": "2026-12-04T07:40:00Z", "content_hash": "vendor fixture only"}
		}
		writeOut := func(value any) { w.Header().Set("Content-Type", "application/json"); json.NewEncoder(w).Encode(value) }
		folderRow := func(id, name, parent string) map[string]any {
			drive := "owned-resource"
			if a.childWrongDrive.Load() {
				drive = "other-drive"
			}
			return map[string]any{"file_id": id, "name": name, "drive_id": drive, "parent_file_id": parent, "type": "folder"}
		}
		account := "owned-operator"
		if a.accountDrift.Load() {
			account = "another-operator"
		}
		switch r.URL.Path {
		case "/oauth/users/scopes":
			if a.scopesEntered != nil {
				close(a.scopesEntered)
				<-r.Context().Done()
				return
			}
			scopes := a.scopeNames()
			if a.writeFixture != nil && a.writeFixture.revoke.Load() {
				scopes = scopes[:2]
			}
			wire := make([]map[string]string, 0, len(scopes))
			for _, scope := range scopes {
				wire = append(wire, map[string]string{"scope": scope})
			}
			writeOut(map[string]any{"id": account, "scopes": wire})
		case "/adrive/v1.0/user/getDriveInfo":
			drive := "owned-resource"
			if a.rejectDrive.Load() {
				drive = "wrong-resource"
			}
			writeOut(map[string]any{"user_id": account, "default_drive_id": "owned-default", "resource_drive_id": drive})
		case "/adrive/v1.0/openFile/list":
			if b.Drive == "owned-resource" && a.childFolders.Load() {
				switch b.Folder {
				case "child-sibling":
					a.childControlVisits.Add(1)
					writeOut(map[string]any{"items": []any{row("SiblingControl", "child-sibling")}})
					return
				case "child-replacement":
					a.childControlVisits.Add(1)
					writeOut(map[string]any{"items": []any{folderRow("grandchild-replacement", "归档", "child-replacement")}})
					return
				case "grandchild-replacement":
					if pause := a.schedulePause.Swap(nil); pause != nil {
						close(pause.entered)
						<-r.Context().Done()
						close(pause.cancelled)
						return
					}
					a.childControlVisits.Add(1)
					writeOut(map[string]any{"items": []any{row("ReplacementControl", "grandchild-replacement")}})
					return
				case "child-folder":
					writeOut(map[string]any{"items": []any{folderRow("grandchild-folder", "归档", "child-folder")}})
					return
				case "grandchild-folder":
					items := []any{row("Nested", "grandchild-folder")}
					if a.writeFixture != nil {
						for _, id := range a.writeFixture.visibleIDs("grandchild-folder") {
							items = append(items, row(id, "grandchild-folder"))
						}
					}
					writeOut(map[string]any{"items": items})
					return
				}
			}
			if b.Drive != "owned-resource" || b.Folder != "approved-folder" {
				t.Error("listing escaped folder")
				w.WriteHeader(403)
				return
			}
			if b.Marker == "" {
				writeOut(map[string]any{"items": []any{row("Report", "approved-folder")}, "next_marker": "second"})
			} else if b.Marker == "second" {
				items := []any{row("Notes", "approved-folder")}
				if a.childFolders.Load() {
					id := "child-folder"
					if a.childPairControls.Load() && a.childMoved.Load() {
						id = "child-replacement"
					}
					items = append(items, folderRow(id, "交付文档", "approved-folder"))
					if a.childPairControls.Load() {
						items = append(items, folderRow("child-sibling", "相邻目录", "approved-folder"))
					}
				}
				if a.writeFixture != nil {
					for _, id := range a.writeFixture.visibleIDs("approved-folder") {
						items = append(items, row(id, "approved-folder"))
					}
				}
				writeOut(map[string]any{"items": items, "next_marker": ""})
			} else {
				t.Error("unknown marker")
				w.WriteHeader(403)
			}
		case "/adrive/v1.0/openFile/get":
			if b.Drive == "owned-resource" && a.childFolders.Load() {
				switch b.ID {
				case "child-sibling":
					writeOut(folderRow(b.ID, "相邻目录", "approved-folder"))
					return
				case "child-replacement":
					writeOut(folderRow(b.ID, "交付文档", "approved-folder"))
					return
				case "grandchild-replacement":
					writeOut(folderRow(b.ID, "归档", "child-replacement"))
					return
				case "SiblingControl":
					writeOut(row(b.ID, "child-sibling"))
					return
				case "ReplacementControl":
					writeOut(row(b.ID, "grandchild-replacement"))
					return
				case "child-folder":
					parent := "approved-folder"
					if a.childMoved.Load() {
						parent = "sibling-folder"
					}
					writeOut(folderRow(b.ID, "交付文档", parent))
					return
				case "grandchild-folder":
					writeOut(folderRow(b.ID, "归档", "child-folder"))
					return
				case "Nested":
					writeOut(row(b.ID, "grandchild-folder"))
					return
				}
			}
			if b.Drive != "owned-resource" || a.fileName(b.ID) == "" {
				t.Error("metadata escaped approved scope")
				w.WriteHeader(403)
				return
			}
			folder := "approved-folder"
			if a.writeFixture != nil {
				folder = a.writeFixture.parent(b.ID)
			}
			if a.moved.Load() {
				folder = "sibling-folder"
			}
			writeOut(row(b.ID, folder))
		case "/adrive/v1.0/openFile/getDownloadUrl":
			if b.Drive != "owned-resource" || a.fileName(b.ID) == "" {
				t.Error("unapproved URL request")
				w.WriteHeader(403)
				return
			}
			media := a.content.URL
			if a.badMedia.Load() {
				media = a.unlisted.URL
			}
			signature := "isolated-approved"
			if a.bearerInLocator.Load() {
				signature = "alipan-owned-fixture-token"
			}
			writeOut(map[string]string{"method": "GET", "url": media + "/fixture/" + b.ID + "?signed=" + signature, "expiration": time.Now().Add(time.Minute).Format(time.RFC3339Nano)})
		default:
			t.Error("unexpected Alipan contract operation", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(a.api.Close)
	return a
}
func (a *alipanBrowserFixture) attach(t *testing.T, s *Server) {
	t.Helper()
	a.attachProfile(t, s, false)
}
func (a *alipanBrowserFixture) attachProfile(t *testing.T, s *Server, qr bool) {
	t.Helper()
	var c *cloudstorage.BrowserConnection
	var e error
	cb := s.origin + "/api/cloud-storage/alipan-reference/oauth/callback"
	if qr && a.nativeWriter {
		if a.profileData == "" {
			t.Fatal("native writer must be outside application backup")
		}
		if a.profileFile == "" {
			a.profileFile = a.writeReadProfile(t, "owned-operator")
		}
		if e := s.ConfigureAlipanOwnedWriteProfile(a.profileFile, a.profileData); e != nil {
			t.Fatal(e)
		}
		return
	}
	if a.writeFixture != nil {
		f := a.writeFixture
		c, e = cloudstorage.NewAlipanOwnedQRWriteReference(a.api.URL, a.content.URL, cb, a.api.URL, f.parts.URL, "owned-client", "owned-resource", "approved-folder", f.journal, f.identity, f.fingerprint, a.api.Client().Transport)
	} else if qr && a.profileData != "" {
		if a.profileFile == "" {
			a.profileFile = a.writeReadProfile(t, "owned-operator")
		}
		if e := s.ConfigureAlipanOwnedReadProfile(a.profileFile, a.profileData); e != nil {
			t.Fatal(e)
		}
		return
	} else if qr {
		c, e = cloudstorage.NewAlipanQRBrowserReference(a.api.URL, a.content.URL, cb, a.api.URL, "owned-client", "owned-resource", "approved-folder", a.api.Client().Transport)
	} else {
		c, e = cloudstorage.NewAlipanBrowserReference(a.api.URL, a.content.URL, cb, "owned-resource", "approved-folder", a.api.Client().Transport)
	}
	if e != nil {
		t.Fatal(e)
	}
	if s.regionalStorage == nil {
		s.regionalStorage = map[string]regionalStorageProvider{}
	}
	s.regionalStorage["alipan-reference"] = c
}

func (a *alipanBrowserFixture) writeReadProfile(t *testing.T, account string) string {
	t.Helper()
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	dir = filepath.Join(dir, "private")
	if e = os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	authority := a.api.TLS.Certificates[0].Certificate[1]
	ca := filepath.Join(dir, "ca.pem")
	if e = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority}), 0600); e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(authority)
	p := map[string]any{"version": 1, "mode": "owned-reference", "apiOrigin": a.api.URL, "mediaOrigin": a.content.URL, "qrOrigin": a.api.URL, "clientId": "owned-client", "accountId": account, "driveId": "owned-resource", "folderId": "approved-folder", "caFile": ca, "caSha256": hex.EncodeToString(sum[:])}
	if a.nativeWriter {
		f := a.writeFixture
		p["mode"] = "owned-write-reference"
		p["uploadOrigin"] = f.parts.URL
		p["journalDirectory"] = f.journal
		p["journalIdentity"] = f.identity
		p["journalFingerprint"] = f.fingerprint
	}
	wire, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	out := filepath.Join(dir, "alipan.json")
	if e = os.WriteFile(out, wire, 0600); e != nil {
		t.Fatal(e)
	}
	return out
}

func TestAlipanQRBrowserConnectionRejectsCancelledAndWrongDriveGrants(t *testing.T) {
	a := newAlipanBrowserFixture(t, "https://127.0.0.1:32179")
	c, err := cloudstorage.NewAlipanQRBrowserReference(a.api.URL, a.content.URL,
		"https://127.0.0.1:32179/api/cloud-storage/alipan-reference/oauth/callback",
		a.api.URL, "owned-client", "owned-resource", "approved-folder", a.api.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	first, err := c.BeginAlipanQR(context.Background(), "owner-session-one")
	if err != nil {
		t.Fatal(err)
	}
	before := a.calls.Load()
	if _, err = c.PollAlipanQR(context.Background(), "another-admin-session", first.Handle); err == nil {
		t.Fatal("poll accepted a different admin session")
	}
	if err = c.Complete(context.Background(), "owner-session-one", first.Handle, "owned-qr-authcode"); err == nil {
		t.Fatal("QR profile accepted a direct OAuth callback")
	}
	c.Disconnect("owner-session-one")
	if _, err = c.PollAlipanQR(context.Background(), "owner-session-one", first.Handle); err == nil || before != a.calls.Load() {
		t.Fatal("cancelled QR touched the provider", err, a.calls.Load()-before)
	}
	second, err := c.BeginAlipanQR(context.Background(), "owner-session-one")
	if err != nil {
		t.Fatal(err)
	}
	a.qrApproved.Store(true)
	// The exchange succeeds, but the configured drive must belong to this
	// account before any reader is installed. A rejected grant is discarded.
	a.rejectDrive.Store(true)
	if state, err := c.PollAlipanQR(context.Background(), "owner-session-one", second.Handle); err == nil || state != "" {
		t.Fatal("wrong drive accepted", state, err)
	}
	before = a.calls.Load()
	if _, err = c.PollAlipanQR(context.Background(), "owner-session-one", second.Handle); err == nil {
		t.Fatal("consumed exchange could be replayed")
	}
	if _, err = c.List(context.Background(), "owner-session-one"); err == nil || c.Status("owner-session-one").Connected || before != a.calls.Load() || a.exchanges.Load() != 1 {
		t.Fatal("rejected grant was installed or replayed")
	}
}

func TestAlipanQRDisconnectCancelsInflightScopeCheck(t *testing.T) {
	a := newAlipanBrowserFixture(t, "https://127.0.0.1:32179")
	a.scopesEntered = make(chan struct{})
	c, err := cloudstorage.NewAlipanQRBrowserReference(a.api.URL, a.content.URL,
		"https://127.0.0.1:32179/api/cloud-storage/alipan-reference/oauth/callback",
		a.api.URL, "owned-client", "owned-resource", "approved-folder", a.api.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	a.qrStarted.Store(1)
	p, err := c.BeginAlipanQR(ctx, "owner-session")
	if err != nil {
		t.Fatal(err)
	}
	a.qrApproved.Store(true)
	done := make(chan error, 1)
	go func() {
		_, err := c.PollAlipanQR(ctx, "owner-session", p.Handle)
		done <- err
	}()
	select {
	case <-a.scopesEntered:
	case <-ctx.Done():
		t.Fatal("did not reach granted scope validation")
	}
	c.Disconnect("owner-session")
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("disconnect did not cancel the in-flight scope check")
		}
	case <-ctx.Done():
		t.Fatal("scope check did not stop")
	}
	before := a.calls.Load()
	if c.Status("owner-session").Connected {
		t.Fatal("grant installed after disconnect")
	}
	if _, err := c.List(ctx, "owner-session"); err == nil || a.calls.Load() != before {
		t.Fatal("list accessed provider after disconnect")
	}
}

func (a *alipanBrowserFixture) checkHeldSchedule(t *testing.T, js func(string) any, wait func(string, func() bool), held string) {
	t.Helper()
	const panel = "#provider-alipan-reference [data-schedule-direction=pair]"
	const check = panel + " [data-schedule-proof]"
	const result = panel + " [data-schedule-proof-result]"
	wait("proof of original uncertain upload", func() bool {
		return js(`document.querySelector("`+check+`")?.textContent.includes("`+held+`")`) == true
	})
	const prelude = `(async()=>{
	 const {sessionStamp}=await(await fetch("/api/state")).json();
	 const headers={"Content-Type":"application/json","X-Happy-Session":sessionStamp};
	 const url="/api/cloud-storage/alipan-reference/pair-schedule/";
	 const receipt=await(await fetch(url+"status",{headers})).json();
	 const receiptRevision=receipt.alipanReceiptRevision;
	 if(!/^[a-f0-9]{48}$/.test(receiptRevision))return false;
	 const send=(obj,h=headers)=>fetch(url+"check",{method:"POST",headers:h,body:JSON.stringify(obj)});
	 const matches=(v,state)=>v.receiptRevision===receiptRevision&&v.state===state&&Object.keys(v).length===2;
	`
	before, bytes := a.calls.Load(), a.transfers.Load()
	if js(prelude+`
	 const other=(receiptRevision[0]==="0"?"1":"0")+receiptRevision.slice(1);
	 return (await send({receiptRevision:other})).status===412&&
	   (await send({name:"child-02-proof-lost.bin",receiptRevision})).status===400&&
	   (await send({receiptRevision},{...headers,"X-Happy-Session":"not-current"})).status===401&&
	   (await fetch(url+"check",{headers})).status===405;
	})()`) != true || a.calls.Load() != before {
		t.Fatal("invalid revision, selector, session or method reached the provider")
	}
	a.childMoved.Store(true)
	if js(prelude+`
	 const response=await send({receiptRevision});
	 return response.status===200&&matches(await response.json(),"unknown");
	})()`) != true || a.transfers.Load() != bytes {
		t.Fatal("moved directory exposed proof or read bytes")
	}
	a.childMoved.Store(false)
	js(`document.querySelector("` + check + `").click()`)
	wait("only the original child is verified", func() bool {
		return js(`document.querySelector("`+result+`")?.dataset.outcome==="verified"`) == true
	})
	if a.transfers.Load() != bytes+1 || js(prelude+`
	 const panel=document.querySelector("`+panel+`");
	 const held=panel.querySelector("[data-alipan-timed-pair-rows] [data-outcome=unknown]");
	 return held?.textContent.includes("child-02-proof-lost.bin")&&receipt.state==="alipan-upload-unknown"&&
	   receipt.totalUploaded===1&&receipt.totalImported===0&&!receipt.active&&
	   panel.querySelector("[data-schedule-choose]").hidden&&!panel.querySelector("[data-schedule-start]")&&
	   !JSON.stringify(receipt).includes("grandchild-folder");
	})()`) != true {
		t.Fatal("verification changed the historical row, counters or restart controls")
	}
	if js(prelude+`
	 const response=await send({receiptRevision});
	 return response.status===200&&matches(await response.json(),"verified");
	})()`) != true || a.transfers.Load() != bytes+2 {
		t.Fatal("verification must return only the same revision and observation")
	}

	// Retire the actual owner session while the provider holds the body.
	// Do not model logout by changing a local JavaScript flag.
	pause := &alipanProofReadPause{entered: make(chan struct{}), release: make(chan struct{})}
	a.proofPause.Store(pause)
	func() {
		defer close(pause.release)
		if js(prelude+`
		  window.heldProof=send({receiptRevision}).then(async r=>[r.status,await r.text()]);
		  return true;
		})()`) != true {
			t.Fatal("could not start original proof read")
		}
		select {
		case <-pause.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("provider body did not enter the test gate")
		}
		if js(`(async()=>{const r=await fetch("/api/logout",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});return r.ok})()`) != true {
			t.Fatal("failed to retire the owner session")
		}
	}()
	if js(`(async()=>{const [status,raw]=await window.heldProof;
	 return status===401&&!raw.includes("verified")&&!raw.includes("receiptRevision")&&!raw.includes("child-02-proof-lost.bin");
	})()`) != true {
		t.Fatal("late provider result escaped after the owner logged out")
	}
}
