//go:build linux || darwin

package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type alipanPriorTransport func(*http.Request) (*http.Response, error)

func (tr alipanPriorTransport) RoundTrip(r *http.Request) (*http.Response, error) { return tr(r) }

// A previous attempt at z must be seen before a newly planned a or the
// inbound row can cross the transfer boundary. Only the QR lease is staged.
func TestOwnedAlipanScheduledPrior(t *testing.T) {
	testAlipanScheduled(t, []string{"clean", "other-parent", "other-name", "attempt", "bound", "other-account", "bound-only", "damaged", "namesake", "original-confirmed", "original-changed", "settled-malformed", "create-conflict", "wrong-grant", "wrong-parent", "changed-list", "late-reservation", "closed-journal"})
}

func TestOwnedAlipanScheduledProof(t *testing.T) {
	testAlipanScheduled(t, []string{"proof-exact", "proof-child", "proof-child-moved", "proof-prior", "proof-unbound",
		"proof-owner", "proof-name", "proof-revision", "proof-reconnected", "proof-account", "proof-folder",
		"proof-file", "proof-size", "proof-bytes", "proof-late-account", "proof-late-job", "proof-late-record",
		"proof-record", "proof-attempt", "proof-missing-bound", "proof-no-job"})
}

// The one-way scheduled upload task: no import, the same prior-attempt
// barrier, and the same read-only proof for a lost create reply.
func TestOwnedAlipanScheduledUploadOnly(t *testing.T) {
	testAlipanScheduled(t, []string{"upload-only", "upload-only-prior", "upload-only-proof"})
}

func testAlipanScheduled(t *testing.T, modes []string) {
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "journal")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			marker := strings.Repeat("a4", 32)
			if err := os.WriteFile(filepath.Join(dir, alipanJournalMarker), []byte(marker+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			fp, err := AlipanOwnedJournalFingerprint(dir)
			if err != nil {
				t.Fatal(err)
			}
			const api, media = "https://127.0.0.1:19200", "https://127.0.0.1:19201"
			const owner, drive, folder, account = "manager", "drive", "folder", "account"
			digest := fmt.Sprintf("%x", sha256.Sum256([]byte("ok")))
			old := alipanUploadIntent{drive, folder, "z.bin", 2, digest}
			j, err := openAlipanOwnedJournal(dir, marker, "app", fp)
			if err != nil {
				t.Fatal(err)
			}
			seed := j.(*alipanFileJournal)
			key, err := seed.key(drive, folder, old.Name)
			if err != nil {
				t.Fatal(err)
			}
			oneWay := strings.HasPrefix(mode, "upload-only")
			proving := strings.HasPrefix(mode, "proof-") || mode == "upload-only-proof"
			child := strings.HasPrefix(mode, "proof-child")
			seedMode := mode
			if proving {
				seedMode = "clean"
				if mode == "proof-prior" {
					seedMode = "bound"
				}
			}
			if mode == "upload-only" {
				seedMode = "clean"
			}
			if mode == "upload-only-prior" {
				seedMode = "bound"
			}
			switch seedMode {
			case "clean", "late-reservation", "closed-journal", "create-conflict":
			case "bound-only", "damaged":
				suffix := ".bound"
				if mode == "damaged" {
					suffix = ".attempt"
				}
				if err := os.Symlink("absent", filepath.Join(dir, key+suffix)); err != nil {
					t.Fatal(err)
				}
			default:
				if mode == "other-parent" {
					old.Parent = "elsewhere"
				}
				if mode == "other-name" {
					old.Name = "elsewhere.bin"
				}
				if err := seed.reserve(old); err != nil {
					t.Fatal(err)
				}
				if seedMode == "bound" || mode == "other-account" || mode == "namesake" || mode == "settled-malformed" || strings.HasPrefix(mode, "original-") {
					prior := account
					if mode == "other-account" {
						prior = "someone-else"
					}
					if err := seed.bind(old, prior, alipanUploadBinding{drive, "old-id", "prior-session"}); err != nil {
						t.Fatal(err)
					}
				}
			}
			if mode == "settled-malformed" {
				if err := os.WriteFile(filepath.Join(dir, key+".settled"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := seed.anchor.root.Close(); err != nil {
				t.Fatal(err)
			}
			if mode == "closed-journal" {
				probe, ok := any(seed).(interface {
					unreserved(string, string, string) bool
				})
				if !ok || probe.unreserved(drive, folder, old.Name) {
					t.Fatal("missing probe or assumed absence on a closed journal")
				}
				return
			}
			snapshot := func() map[string]string {
				t.Helper()
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				got := map[string]string{}
				for _, entry := range entries {
					path := filepath.Join(dir, entry.Name())
					if entry.Type()&os.ModeSymlink != 0 {
						link, err := os.Readlink(path)
						if err != nil {
							t.Fatal(err)
						}
						got[entry.Name()] = link
						continue
					}
					data, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					got[entry.Name()] = string(data)
				}
				return got
			}
			before := snapshot()
			var lists, reads, creates, links, bodies, saves int
			files := map[string]string{"in-id": "in.bin"}
			if mode == "namesake" {
				files["different-id"] = "z.bin"
			} else if mode == "settled-malformed" || strings.HasPrefix(mode, "original-") {
				files["old-id"] = "z.bin"
			}
			checking, current := false, true
			startFolder := folder
			if child {
				startFolder = "original-root"
			}
			alterRecord := func(suffix string) {
				t.Helper()
				for file, data := range snapshot() {
					if !strings.HasSuffix(file, suffix) {
						continue
					}
					changed := strings.Replace(data, "a-id", "other-id", 1)
					if suffix == ".attempt" {
						changed = strings.Replace(data, digest, strings.Repeat("0", 64), 1)
					}
					if changed == data || os.WriteFile(filepath.Join(dir, file), []byte(changed), 0600) != nil {
						t.Fatal("fixture record not changed")
					}
					return
				}
				t.Fatal("missing test record")
			}
			tr := alipanPriorTransport(func(r *http.Request) (*http.Response, error) {
				respond := func(body string) (*http.Response, error) {
					return &http.Response{StatusCode: 200, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}, nil
				}
				reply := func(v any) (*http.Response, error) {
					data, e := json.Marshal(v)
					if e != nil {
						t.Fatal(e)
					}
					return respond(string(data))
				}
				if r.URL.String() == media+"/exact" {
					bodies++
					if r.Method != "GET" || r.Header.Get("Authorization") != "" {
						t.Fatal("unexpected media request")
					}
					if proving && !checking {
						return nil, io.ErrUnexpectedEOF // create bound; initial readback lost
					}
					switch mode {
					case "proof-late-job":
						current = false
					case "proof-late-record":
						alterRecord(".bound")
					case "proof-bytes", "original-changed":
						return respond("no")
					}
					return respond("ok")
				}
				if r.URL.Scheme+"://"+r.URL.Host != api || r.Header.Get("Authorization") != "Bearer owned-token" {
					t.Fatal("unexpected API request")
				}
				var in map[string]any
				if r.ContentLength > 0 && json.NewDecoder(r.Body).Decode(&in) != nil {
					t.Fatal("invalid payload")
				}
				id, _ := in["file_id"].(string)
				file := func(id string) map[string]any {
					return map[string]any{"drive_id": drive, "parent_file_id": folder, "file_id": id, "type": "file", "size": 2, "name": files[id]}
				}
				switch r.URL.Path {
				case "/oauth/users/scopes":
					user := account
					if mode == "wrong-grant" || checking && (mode == "proof-account" || mode == "proof-late-account" && bodies > 1) {
						user = "wrong"
					}
					return reply(map[string]any{"id": user, "scopes": []map[string]string{{"scope": "user:base"}, {"scope": "file:all:read"}, {"scope": "file:all:write"}}})
				case "/adrive/v1.0/user/getDriveInfo":
					return respond(`{"user_id":"account","default_drive_id":"drive"}`)
				case "/adrive/v1.0/openFile/list":
					lists++
					if in["parent_file_id"] != folder || in["drive_id"] != drive {
						t.Fatal("wrong listing boundary")
					}
					row := file("in-id")
					if mode == "wrong-parent" {
						row["parent_file_id"] = "other"
					}
					if mode == "changed-list" && lists == 2 {
						row["name"] = "changed.bin"
					}
					rows := []any{row}
					if mode == "namesake" {
						rows = append(rows, file("different-id"))
					} else if mode == "settled-malformed" || strings.HasPrefix(mode, "original-") {
						rows = append(rows, file("old-id"))
					}
					if mode == "create-conflict" {
						for _, exact := range []string{"another-id", "z-id"} {
							if files[exact] != "" {
								rows = append(rows, file(exact))
							}
						}
					}
					if files["a-id"] != "" {
						rows = append(rows, file("a-id"))
					}
					return reply(map[string]any{"items": rows})
				case "/adrive/v1.0/openFile/create":
					if checking {
						t.Fatal("verification retried a create")
					}
					creates++
					if mode == "proof-unbound" {
						return nil, io.ErrUnexpectedEOF
					}
					name, _ := in["name"].(string)
					if (name != "a.bin" && name != "z.bin") || in["parent_file_id"] != folder || in["drive_id"] != drive || in["check_name_mode"] != "refuse" {
						t.Fatal("unexpected create")
					}
					if mode == "create-conflict" && name == "a.bin" {
						files["another-id"] = name
						return reply(map[string]any{"drive_id": drive, "parent_file_id": folder,
							"file_name": name, "file_id": "another-id", "exist": true})
					}
					id = name[:1] + "-id"
					files[id] = name
					return reply(map[string]any{"drive_id": drive, "parent_file_id": folder, "file_name": name, "file_id": id, "rapid_upload": true})
				case "/adrive/v1.0/openFile/get":
					if child && id == folder {
						parent := startFolder
						if checking && mode == "proof-child-moved" {
							parent = "sibling"
						}
						return reply(map[string]any{"drive_id": drive, "parent_file_id": parent, "file_id": folder, "type": "folder", "name": "child"})
					}
					row := file(id)
					if checking {
						if id != "a-id" {
							t.Fatal("did not request original file")
						}
						switch mode {
						case "proof-folder":
							row["parent_file_id"] = "other"
						case "proof-file":
							row["file_id"] = "other-id"
						case "proof-size":
							row["size"] = 3
						}
					}
					return reply(row)
				case "/adrive/v1.0/openFile/getDownloadUrl":
					links++
					return reply(map[string]any{"url": media + "/exact", "method": "GET", "expiration": time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)})
				default:
					t.Fatal("unexpected call", r.URL.Path)
					return nil, ErrScope
				}
			})
			c, err := NewAlipanOwnedNativeWriteProfile(api, media, "https://127.0.0.1:19202", "https://127.0.0.1:19203", "https://127.0.0.1:19204", "app", account, drive, startFolder, dir, marker, fp, tr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.alipanWrite.journal.(*alipanFileJournal).anchor.root.Close()
			reader, err := c.reader("owned-token")
			if err != nil {
				t.Fatal(err)
			}
			reader.(*alipanReadContract).owner = account
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.lease = &browserLease{owner: owner, expires: time.Now().Add(time.Minute), ctx: ctx, cancel: cancel, reader: reader}
			defer c.Disconnect(owner)
			target := folder
			if child {
				target = alipanFolderHandlePrefix + strings.Repeat("a", 32)
				c.lease.alipanFolderView = map[string]alipanFolderTarget{target: {
					folderSelection: true, chain: []Entry{{ID: folder, Name: "child", Kind: KindFolder}},
				}}
			}
			source, err := c.BindAlipanPairSchedule(ctx, owner, target)
			if err != nil {
				t.Fatal(err)
			}
			work := BaiduPairWork{
				Local: "local", Active: func() bool { return true },
				Check:          func(context.Context) error { return nil },
				Roster:         []BaiduPairLocal{{Name: "z.bin", Bytes: 2, SHA256: digest}, {Name: "a.bin", Bytes: 2, SHA256: digest}},
				ValidateImport: func(name string) bool { return name == "in.bin" },
				Read: func(_ context.Context, f BaiduPairLocal) ([]byte, error) {
					reads++
					if mode == "late-reservation" && reads == 1 {
						if err := c.alipanWrite.journal.reserve(alipanUploadIntent{drive, folder, f.Name, 2, digest}); err != nil {
							t.Fatal(err)
						}
					}
					return []byte("ok"), nil
				},
				Save: func(_ context.Context, d Download) (string, error) {
					saves++
					if d.Entry.Name != "in.bin" || string(d.Data) != "ok" {
						t.Fatal("wrong import")
					}
					return "verified", nil
				},
			}
			if proving {
				revision := strings.Repeat("ab", 24)
				var view BaiduPairView
				var proof AlipanPairProof
				var e error
				if oneWay {
					view, proof, e = source.RunUploadWithProof(ctx, work, revision)
				} else {
					view, proof, e = source.RunPairWithProof(ctx, work, revision)
				}
				if !errors.Is(e, ErrAlipanPairUploadUnknown) || !view.Stopped || view.Uploaded+view.Imported+saves != 0 {
					t.Fatal("expected original uncertain upload", view, e)
				}
				session, name := owner, "a.bin"
				switch mode {
				case "proof-prior":
					name = "z.bin"
				case "proof-revision":
					revision = strings.Repeat("ba", 24)
				case "proof-owner":
					session = "other-session"
				case "proof-name":
					name = "other.bin"
				case "proof-reconnected":
					c.Disconnect(owner)
					next, stop := context.WithCancel(context.Background())
					defer stop()
					c.lease = &browserLease{owner: owner, expires: time.Now().Add(time.Minute), ctx: next, cancel: stop, reader: reader}
				case "proof-record":
					alterRecord(".bound")
				case "proof-attempt":
					alterRecord(".attempt")
				case "proof-missing-bound":
					for file := range snapshot() {
						if strings.HasSuffix(file, ".bound") && os.Remove(filepath.Join(dir, file)) != nil {
							t.Fatal("could not remove fixture binding")
						}
					}
				case "proof-no-job":
					current = false
				}
				checking = true
				before = snapshot()
				l0, c0, b0, r0, u0 := lists, creates, bodies, reads, links
				e = c.VerifyAlipanPairProof(context.Background(), session, revision, name, proof, func() bool { return current })
				if mode == "proof-exact" || mode == "proof-child" || mode == "upload-only-proof" {
					if e != nil || bodies != b0+1 || links != u0+1 {
						t.Fatal("original binding failed", e)
					}
				} else if !errors.Is(e, ErrAlipanPairUnconfirmed) {
					t.Fatal("unrelated or unconfirmed result treated as proven", e)
				}
				switch mode {
				case "proof-exact", "proof-child", "upload-only-proof", "proof-bytes", "proof-late-account", "proof-late-job", "proof-late-record":
					if bodies != b0+1 || links != u0+1 {
						t.Fatal("missing single bounded read")
					}
				default:
					if bodies != b0 || links != u0 {
						t.Fatal("content read outside original scope")
					}
				}
				if lists != l0 || creates != c0 || reads != r0 || saves != 0 || mode != "proof-late-record" && !reflect.DeepEqual(snapshot(), before) {
					t.Fatal("proof retried, transferred, listed or changed history")
				}
				return
			}
			var result BaiduPairView
			if oneWay {
				result, err = source.RunUpload(ctx, work)
			} else {
				result, err = source.RunPair(ctx, work)
			}
			switch mode {
			case "upload-only":
				// Two uploads with their readbacks, and the remote-only in.bin
				// neither imported nor allowed to stop the round.
				if err != nil || result.Stopped || result.Uploaded != 2 || result.Imported != 0 || result.Kept != 0 ||
					reads != 2 || creates != 2 || links != 2 || bodies != 2 || saves != 0 || len(result.Steps) != 2 {
					t.Fatal("one-way round imported or lost an upload", result, err, reads, creates, links, bodies, saves)
				}
				for _, step := range result.Steps {
					if step.Direction != "upload" || step.State != "verified" {
						t.Fatal("one-way round planned something else", result.Steps)
					}
				}
				return
			case "upload-only-prior":
				want := []baiduPairStep{{"a.bin", "upload", "not-started"}, {"z.bin", "upload", "unknown"}}
				if !errors.Is(err, ErrAlipanPairUploadUnknown) || lists != 2 || !result.Stopped || !reflect.DeepEqual(result.Steps, want) {
					t.Fatal("one-way round lost the prior barrier or planned an import", result, err, lists)
				}
			case "clean", "other-parent", "other-name":
				if err != nil || result.Stopped || result.Uploaded != 2 || result.Imported != 1 || reads != 2 || creates != 2 || links != 3 || bodies != 3 || saves != 1 {
					t.Fatal("fresh transfer blocked", result, err, reads, creates, links, bodies, saves)
				}
				return
			case "create-conflict":
				if err != nil || result.Stopped || result.Uploaded != 1 || result.Imported != 1 || result.Kept != 1 ||
					reads != 2 || creates != 2 || links != 2 || bodies != 2 || saves != 1 {
					t.Fatal("definite no-create conflict was mistaken for an upload", result, err, reads, creates, links, bodies, saves)
				}
				if _, e := c.alipanWrite.journal.find(drive, folder, account, "a.bin"); e == nil {
					t.Fatal("another writer's file was bound as a Happy upload")
				}
				work.Roster = append(work.Roster, BaiduPairLocal{Name: "in.bin", Bytes: 2, SHA256: digest})
				again, e := source.RunPair(ctx, work)
				if e != nil || again.Stopped || again.Kept != 3 ||
					reads != 2 || creates != 2 || links != 2 || bodies != 2 || saves != 1 {
					t.Fatal("known no-create conflict blocked or caused a repeat transfer", again, e, reads, creates, links, bodies, saves)
				}
				return
			case "original-confirmed":
				if err != nil || result.Stopped || result.Uploaded != 1 || result.Imported != 1 ||
					result.Kept != 1 || reads != 1 || creates != 1 || links != 3 || bodies != 3 || saves != 1 {
					t.Fatal("original was not checked exactly before continuing the round", result, err, reads, creates, links, bodies, saves)
				}
				// Simulate the copied file appearing in the next local roster.
				// A later round must keep the settled names without reading
				// those remote bodies again or retrying either create.
				work.Roster = append(work.Roster, BaiduPairLocal{Name: "in.bin", Bytes: 2, SHA256: digest})
				again, e := source.RunPair(ctx, work)
				if e != nil || again.Stopped || again.Kept != 3 ||
					reads != 1 || creates != 1 || links != 3 || bodies != 3 || saves != 1 {
					t.Fatal("settled names were re-read or transferred again", again, e, reads, creates, links, bodies, saves)
				}
				return
			case "original-changed":
				if !errors.Is(err, ErrAlipanPairUploadUnknown) || !result.Stopped || result.Kept != 0 ||
					reads+creates+saves != 0 || links != 1 || bodies != 1 || result.Uploaded+result.Imported != 0 {
					t.Fatal("different bytes under the originally bound ID released the round", result, err, reads, creates, links, bodies, saves)
				}
				return
			case "late-reservation":
				if !errors.Is(err, ErrAlipanPairUploadUnknown) || reads != 1 || creates+links+bodies+saves != 0 {
					t.Fatal("final reservation bypassed", result, err)
				}
				return
			case "wrong-grant", "wrong-parent", "changed-list":
				if err == nil || errors.Is(err, ErrAlipanPairUploadUnknown) {
					t.Fatal("reported a journal result before scope validation", result, err)
				}
			default:
				want := []baiduPairStep{{"a.bin", "upload", "not-started"}, {"z.bin", "upload", "unknown"}, {"in.bin", "import", "not-started"}}
				if !errors.Is(err, ErrAlipanPairUploadUnknown) || lists != 2 || !result.Stopped || !reflect.DeepEqual(result.Steps, want) {
					t.Fatal("missing prior barrier", result, err, lists)
				}
			}
			if reads+creates+links+bodies+saves != 0 || result.Uploaded+result.Imported != 0 || !reflect.DeepEqual(snapshot(), before) {
				t.Fatal("earlier transfer or journal mutation", reads, creates, links, bodies, saves)
			}
		})
	}
}
